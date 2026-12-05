//! [`PublishTarget`] for [`TargetFs`] (plugin-platform §6.7): the pipeline's
//! target operations on a real (or fake) target.
//!
//! Every mutating method obtains the mutation permit itself, so a plan, audit
//! or MCP target fails closed before anything is dispatched. Observation goes
//! through the trusted-parent walk, `lstat` (never following a final link),
//! the extended-attribute inspection and the held-descriptor reader; a file
//! that changed while it was read, carries an attribute that cannot be
//! preserved, or cannot be inspected is refused, never guessed.

use super::exec::ValidatorCall;
use super::publish::{Fail, FileState, PublishTarget, Published, SelinuxMode, StageFail};
use crate::error::ErrorKind;
use crate::executor::Completion;
use crate::fsvtree::{Cleanup, Tree};
use crate::targetfs::{
    selinux_label_of, vtree_error_fail, ObjKind, PublishKind, PublishStep, StageStep, StagedObject,
    TargetFs,
};

fn fail(e: crate::error::SinterError) -> Fail {
    vtree_error_fail(&e)
}

fn parent_of(path: &str) -> Option<&str> {
    let (d, b) = path.rsplit_once('/')?;
    if b.is_empty() {
        return None;
    }
    Some(if d.is_empty() { "/" } else { d })
}

impl PublishTarget for TargetFs {
    type Staged = StagedObject;

    fn mutation_allowed(&mut self) -> Result<(), String> {
        self.mutation_permit().map(|_| ()).map_err(|e| e.message)
    }

    fn observe(&mut self, path: &str) -> Result<FileState, Fail> {
        self.check_trusted_parents_observed(path).map_err(fail)?;
        let before = self.inspect(path).map_err(fail)?;
        match before.kind {
            ObjKind::Absent => return Ok(FileState::absent()),
            ObjKind::File => {}
            other => {
                return Err(Fail::failed(format!(
                    "{} is a {}; a managed configuration file is a regular file (never followed)",
                    path,
                    other.describe()
                )))
            }
        }
        let x = self.xattrs(path).map_err(fail)?;
        if let Some(bad) = x.unsafe_attr() {
            return Err(Fail::failed(format!(
                "{} carries {}, which cannot be preserved on replacement",
                path, bad
            )));
        }
        if !x.inspected {
            return Err(Fail::failed(format!(
                "the security metadata of {} cannot be inspected",
                path
            )));
        }
        let bytes = self.read_nofollow_checked(path).map_err(fail)?;
        let nlink = self.hard_links(path).map_err(fail)?;
        let after = self.inspect(path).map_err(fail)?;
        if after.kind != ObjKind::File
            || (
                before.dev,
                before.ino,
                before.size,
                &before.mtime,
                &before.ctime,
            ) != (after.dev, after.ino, after.size, &after.mtime, &after.ctime)
            || bytes.len() as u64 != after.size
        {
            return Err(Fail::failed(format!(
                "{} changed while it was observed",
                path
            )));
        }
        let label = x
            .attrs
            .get("security.selinux")
            .and_then(|v| selinux_label_of(v));
        Ok(FileState {
            exists: true,
            bytes,
            dev: after.dev,
            ino: after.ino,
            size: after.size,
            mtime: after.mtime,
            ctime: after.ctime,
            mode: after.mode,
            uid: after.uid,
            gid: after.gid,
            xattrs: x
                .preserved_attrs()
                .map(|(n, v)| (n.clone(), v.clone()))
                .collect(),
            label,
            nlink,
        })
    }

    fn dir_id(&mut self, dir: &str) -> Result<String, Fail> {
        self.check_trusted_parents_observed(dir).map_err(fail)?;
        let st = self.inspect(dir).map_err(fail)?;
        if st.kind != ObjKind::Dir {
            return Err(Fail::failed(format!("{} is not a directory", dir)));
        }
        Ok(format!("{}:{}", st.dev, st.ino))
    }

    fn entries(&mut self, dir: &str) -> Result<Vec<String>, Fail> {
        self.dir_entries(dir).map_err(fail)
    }

    fn stage(
        &mut self,
        path: &str,
        bytes: &[u8],
        mode: u32,
        uid: u32,
        gid: u32,
        xattrs: &[(String, String)],
    ) -> Result<StagedObject, StageFail> {
        let permit = self
            .mutation_permit()
            .map_err(|e| StageFail::Rejected(e.message))?;
        let dir = parent_of(path)
            .ok_or_else(|| StageFail::Rejected(format!("{} has no parent directory", path)))?
            .to_string();
        match self.stage_file(&permit, &dir, path, bytes, mode, uid, gid, xattrs) {
            Ok(StageStep::Staged(s)) => Ok(s),
            Ok(StageStep::Rejected(r)) => Err(StageFail::Rejected(r)),
            Err(e) if e.kind == ErrorKind::Indeterminate => Err(StageFail::Unknown(e.message)),
            Err(e) => Err(StageFail::Failed(e.message)),
        }
    }

    fn discard(&mut self, s: &StagedObject) -> Cleanup {
        match self.mutation_permit() {
            Ok(p) => self.discard_staged(&p, s),
            Err(_) => Cleanup::Unknown,
        }
    }

    fn staged_path(&self, s: &StagedObject) -> String {
        s.path()
    }

    fn publish(&mut self, s: &StagedObject, new: bool, base: &str) -> Published {
        let permit = match self.mutation_permit() {
            Ok(p) => p,
            Err(e) => return Published::No(e.message),
        };
        let kind = if new {
            PublishKind::New
        } else {
            PublishKind::Replace
        };
        match self.publish_staged(&permit, s, kind, base) {
            Ok(PublishStep::Published(c)) => Published::Yes(c),
            Ok(PublishStep::NotPublished { cleanup, why }) => {
                Published::No(if cleanup.is_clean() {
                    why
                } else {
                    format!("{}; {}", why, cleanup.describe())
                })
            }
            Ok(PublishStep::Rejected(r)) => Published::No(r),
            // Refused before anything was dispatched.
            Err(e) if e.kind == ErrorKind::Schema => Published::No(e.message),
            Err(e) => Published::Unknown(e.message),
        }
    }

    fn tree_make(&mut self, root: &str, root_id: &str) -> Result<Tree, Fail> {
        let permit = self.mutation_permit().map_err(fail)?;
        self.vtree_make(&permit, root, root_id)
    }

    fn tree_put(&mut self, t: &Tree, rel: &str, mode: u32, bytes: &[u8]) -> Result<(), Fail> {
        let permit = self.mutation_permit().map_err(fail)?;
        self.vtree_put(&permit, t, rel, mode, bytes)
    }

    fn tree_discard(&mut self, t: &Tree) -> Cleanup {
        match self.mutation_permit() {
            Ok(p) => self.vtree_discard(&p, t),
            Err(_) => Cleanup::Unknown,
        }
    }

    fn validate(&mut self, call: &ValidatorCall) -> Result<Completion, Fail> {
        let permit = self.mutation_permit().map_err(fail)?;
        self.plugin_validate(&permit, call)
            .map(|o| o.completion)
            .map_err(fail)
    }

    fn selinux(&mut self) -> SelinuxMode {
        self.selinux_mode()
    }

    fn policy_label(&mut self, path: &str) -> Result<String, String> {
        self.policy_default_label(path)
    }

    fn link_text(&mut self, path: &str) -> Result<Option<String>, Fail> {
        self.check_trusted_parents_observed(path).map_err(fail)?;
        match self.inspect(path).map_err(fail)?.kind {
            ObjKind::Symlink => self.readlink(path).map(Some).map_err(fail),
            _ => Ok(None),
        }
    }

    fn remove(&mut self, path: &str) -> Result<(), Fail> {
        let permit = self.mutation_permit().map_err(fail)?;
        // The caller re-checked the file's identity immediately before; the
        // trusted-parent walk is repeated here (no symlinked parent).
        self.check_trusted_parents_observed(path).map_err(fail)?;
        self.remove_file(&permit, path).map_err(fail)
    }
}

/// The controller clock of probe runs (monotonic).
fn controller_secs() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}

impl super::probe::ProbeTarget for TargetFs {
    fn read_small(&mut self, path: &str) -> Result<Option<Vec<u8>>, String> {
        self.check_trusted_parents_observed(path)
            .map_err(|e| e.message)?;
        let st = self.inspect(path).map_err(|e| e.message)?;
        match st.kind {
            ObjKind::Absent => Ok(None),
            ObjKind::File => self
                .read_nofollow_checked(path)
                .map(Some)
                .map_err(|e| e.message),
            other => Err(format!("{} is a {}", path, other.describe())),
        }
    }

    fn log_stat(&mut self, path: &str) -> Option<super::probe::LogStat> {
        self.check_trusted_parents_observed(path).ok()?;
        let st = self.inspect(path).ok()?;
        (st.kind == ObjKind::File).then_some(super::probe::LogStat {
            size: st.size,
            dev: st.dev,
            ino: st.ino,
        })
    }

    fn file_mtime(&mut self, path: &str) -> Result<Option<String>, String> {
        self.check_trusted_parents_observed(path)
            .map_err(|e| e.message)?;
        let st = self.inspect(path).map_err(|e| e.message)?;
        match st.kind {
            ObjKind::Absent => Ok(None),
            ObjKind::File => Ok(Some(st.mtime)),
            other => Err(format!("{} is a {}", path, other.describe())),
        }
    }

    fn probe(
        &mut self,
        cmd: &super::probe::ProbeCommand,
    ) -> Result<crate::executor::Output, String> {
        self.probe_observe(cmd).map_err(|e| e.message)
    }

    fn clock_secs(&mut self) -> u64 {
        // A scripted target never sleeps: its clock is the waits it recorded,
        // so the probe sees time pass exactly as the runner waited.
        self.fake_clock_secs().unwrap_or_else(controller_secs)
    }

    fn wait(&mut self, secs: u64) {
        self.wait_secs(secs.min(super::probe::POLL_SECS))
    }
}
