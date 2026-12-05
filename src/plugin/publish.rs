//! The managed-publication pipeline (plugin-platform §6.3 steps 1–9, §6.4,
//! §6.5, §6.8; ADR 0008 §3.2, §3.10, §3.12; threat model TP-11…TP-18,
//! TP-20, TP-23, TP-24).
//!
//! For one plugin resource, which may own several files:
//!
//! 0. refuse a managed root that holds a Sinter leftover
//!    (`.sinter-stage.*` / `.sinter-vtree.*`, §6.8 rule 5) and any placement
//!    an include of the live or candidate configuration could read (§6.8
//!    rule 3) — before anything is written;
//! 1. observe every target file through the held-descriptor reader;
//! 2. compute: equal bytes and metadata → unchanged, nothing else runs;
//! 4. stage each changed candidate with `fsstage.sh` in its destination
//!    directory, owner, group, mode and the full preserved xattr set
//!    (`security.selinux` included) fixed on the staged object;
//! 5. build the staged tree with `fsvtree.sh` (main file with the managed
//!    include rewritten, mirrored unmanaged files, candidates) and run the
//!    validator (class `validator`, apply only, under the mutation permit);
//!    non-zero exit or signal → discard everything, `validation_failed`,
//!    change none; timeout or lost → `validation_unknown`, change none, no
//!    cleanup that could destroy evidence (leftovers listed);
//! 6. re-check each live file's identity against step 1 (`observe_failed`);
//! 7. keep the pre-image of every replaced file **in controller memory** —
//!    there is no operation that writes it to the target;
//! 8. publish in a fixed order: included files first, the file that
//!    includes them last; `new` = `ln -T`, `replace` = `mv -T -f`;
//! 9. verify published bytes and metadata, then the SELinux label (§6.5):
//!    a replaced file keeps the pre-image's full label, a new file has the
//!    policy default type; a mismatch fails before any handler
//!    (`publish_failed`, change changed); a check that cannot be made is
//!    noted as NOT VERIFIED, never claimed.
//!
//! Step 10 (handler and effect probe) runs after all resources and is
//! `probe.rs`. Every refusal happens before any host change; there is no
//! fallback to an unvalidated publication: a pipeline that has a tree plan
//! publishes only after its validator exited with a listed success code.
//!
//! The target-side operations are the [`PublishTarget`] trait, implemented
//! for [`crate::targetfs::TargetFs`] (each mutating method obtains the
//! mutation permit itself, so a plan or audit target fails closed) and by
//! scripted fakes in the tests.

use super::exec::ValidatorCall;
use super::include::{check_placement, glob_match_entries, is_leftover_name, Include};
use super::reason::ReasonCode;
use super::verify::VerifiedOp;
use crate::executor::Completion;
use crate::fsvtree::{Cleanup, Tree};
use std::collections::BTreeMap;

/// A failed target operation: `indeterminate` when it was dispatched and its
/// completion is unknown (timeout, lost connection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fail {
    pub indeterminate: bool,
    pub msg: String,
}

impl Fail {
    pub fn failed(m: impl Into<String>) -> Fail {
        Fail {
            indeterminate: false,
            msg: m.into(),
        }
    }
    pub fn unknown(m: impl Into<String>) -> Fail {
        Fail {
            indeterminate: true,
            msg: m.into(),
        }
    }
}

/// One live file as the held-descriptor reader saw it. `Debug` never shows
/// the bytes or the attribute values (AUDIT-P3 L-3): a configuration file
/// may hold secrets.
#[derive(Clone, PartialEq, Eq)]
pub struct FileState {
    pub exists: bool,
    pub bytes: Vec<u8>,
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime: String,
    pub ctime: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// The attributes carried over on replacement (`user.*`,
    /// `security.selinux`), raw values as the reader reported them.
    pub xattrs: Vec<(String, String)>,
    /// The decoded SELinux label, if the file has one.
    pub label: Option<String>,
    /// Hard link count of an existing file (0 when absent). A managed file
    /// with more than one link is refused before anything is written
    /// (v1.18.0 P3): replacing it by rename would leave its other names with
    /// the old bytes, so the file Sinter reports as published would not be
    /// the only configuration under those names.
    pub nlink: u64,
}

impl FileState {
    pub fn absent() -> FileState {
        FileState {
            exists: false,
            bytes: Vec::new(),
            dev: 0,
            ino: 0,
            size: 0,
            mtime: String::new(),
            ctime: String::new(),
            mode: 0,
            uid: 0,
            gid: 0,
            xattrs: Vec::new(),
            label: None,
            nlink: 0,
        }
    }

    /// v1.18.0 R0 (OD-6): whether two observations show the same object
    /// unchanged in between: (exists, dev, ino, size, mtime, ctime) equal
    /// and the same bytes. Any write (also one that restores the same
    /// bytes) changes ctime.
    pub fn unchanged_since(&self, earlier: &FileState) -> bool {
        self.identity() == earlier.identity() && self.bytes == earlier.bytes
    }

    /// (exists, dev, ino, size, mtime, ctime): what step 6 compares.
    fn identity(&self) -> (bool, u64, u64, u64, &str, &str) {
        (
            self.exists,
            self.dev,
            self.ino,
            self.size,
            &self.mtime,
            &self.ctime,
        )
    }
}

/// What staging gave back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageFail {
    /// The script refused before writing (identity not provable).
    Rejected(String),
    Failed(String),
    Unknown(String),
}

/// What a publication step did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Published {
    Yes(Cleanup),
    /// Proven not published.
    No(String),
    /// May have been published.
    Unknown(String),
}

/// The SELinux mode of the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelinuxMode {
    Enforcing,
    Permissive,
    Disabled,
    Unknown,
}

/// The target-side operations of the pipeline (plugin-platform §6.7).
pub trait PublishTarget {
    type Staged: Clone;
    /// Fail closed unless the target may be mutated (apply).
    fn mutation_allowed(&mut self) -> Result<(), String>;
    /// Observe one file (held-descriptor reader, trusted parents, no final
    /// symlink, size cap). An absent file is `FileState::absent()`.
    fn observe(&mut self, path: &str) -> Result<FileState, Fail>;
    /// `device:inode` of a directory whose parents passed the trusted walk.
    fn dir_id(&mut self, dir: &str) -> Result<String, Fail>;
    /// The names directly in a directory (for leftovers and the unmanaged
    /// files of the managed include directory).
    fn entries(&mut self, dir: &str) -> Result<Vec<String>, Fail>;
    #[allow(clippy::too_many_arguments)]
    fn stage(
        &mut self,
        path: &str,
        bytes: &[u8],
        mode: u32,
        uid: u32,
        gid: u32,
        xattrs: &[(String, String)],
    ) -> Result<Self::Staged, StageFail>;
    fn discard(&mut self, s: &Self::Staged) -> Cleanup;
    fn staged_path(&self, s: &Self::Staged) -> String;
    fn publish(&mut self, s: &Self::Staged, new: bool, base: &str) -> Published;
    fn tree_make(&mut self, root: &str, root_id: &str) -> Result<Tree, Fail>;
    fn tree_put(&mut self, t: &Tree, rel: &str, mode: u32, bytes: &[u8]) -> Result<(), Fail>;
    fn tree_discard(&mut self, t: &Tree) -> Cleanup;
    fn validate(&mut self, call: &ValidatorCall) -> Result<Completion, Fail>;
    fn selinux(&mut self) -> SelinuxMode;
    /// The policy default context for a path (`matchpathcon -n`).
    fn policy_label(&mut self, path: &str) -> Result<String, String>;
    /// Remove one regular file a publication of this run created (restore,
    /// OD-P4). The caller re-checks its identity immediately before.
    fn remove(&mut self, path: &str) -> Result<(), Fail>;
    /// v1.18.0 P4-R1: the text of a symbolic link (`readlink`, trusted
    /// parents), `None` when the path is not a symbolic link. Only the
    /// link-aware mirror of a managed directory with a link source asks.
    fn link_text(&mut self, _path: &str) -> Result<Option<String>, Fail> {
        Ok(None)
    }
}

/// v1.18.0 P4-R1: the one link form the staged tree mirrors: the text is
/// exactly `../<link source dir name>/<name>` (the link source is a sibling
/// of the managed directory, checked when the plugin is verified) or
/// `<link source>/<name>`, with `<name>` one plain component. Returns the
/// name.
pub(crate) fn link_source_name<'a>(text: &'a str, source: &str, managed: &str) -> Option<&'a str> {
    let (sdir, sbase) = source.rsplit_once('/')?;
    let (mdir, _) = managed.rsplit_once('/')?;
    let name = if let Some(n) = text.strip_prefix(&format!("../{}/", sbase)) {
        (sdir == mdir).then_some(n)?
    } else {
        text.strip_prefix(&format!("{}/", source))?
    };
    (!name.contains('/') && crate::fsvtree::relpath_ok(name)).then_some(name)
}

/// One file the resource owns, as the renderer/editor computed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// Absolute final path (normal form).
    pub path: String,
    pub bytes: Vec<u8>,
    /// `None`: preserved when the file exists, root when it is new.
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// `None`: preserved when the file exists, 0644 when it is new.
    pub mode: Option<u32>,
    /// Other candidates (paths) this file includes: they are published first.
    pub includes: Vec<String>,
    /// Where the candidate goes in the staged tree (relative path).
    pub tree_rel: Option<String>,
}

/// Core's rewrite of the main file for a staged tree: `(live bytes, tree
/// path)` → staged main bytes. A closure since v1.18.0 P3, so the config
/// runner can bind the dialect and the managed directory it derived (audit
/// P2 L-2: derivation and rewrite in one place).
pub type Rewrite = std::sync::Arc<dyn Fn(&[u8], &str) -> Result<Vec<u8>, String> + Send + Sync>;

/// How the staged tree is built (§6.4).
#[derive(Clone)]
pub struct TreePlan {
    /// The product's configuration root (the tree is made directly in it).
    pub root: String,
    /// The main file's place in the tree; the validator's
    /// `{staged_root_conf}` is `<root>/<tree>/<main_rel>`.
    pub main_rel: String,
    /// The live main file (read through the reader).
    pub main_path: String,
    /// Core's rewrite of the main file for this tree: `(live bytes, tree
    /// path)` → staged main bytes (the dialect code of `include.rs`).
    pub rewrite: Rewrite,
    /// Literal files the relative includes need: `(tree relpath, live path)`.
    pub mirrors: Vec<(String, String)>,
    /// The managed include directory, its place in the tree and the glob its
    /// include uses: its unmanaged files that match are mirrored too.
    pub managed_dir: String,
    pub managed_rel: String,
    pub managed_glob: String,
    /// v1.18.0 P4-R1: the directory an unmanaged entry of the managed
    /// directory may link to (Ubuntu `sites-available`); such a link is
    /// mirrored as a copy of its regular target. `None`: any link refuses
    /// the tree (the observe of a link fails).
    pub link_source: Option<String>,
}

impl std::fmt::Debug for TreePlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TreePlan")
            .field("root", &self.root)
            .field("main_rel", &self.main_rel)
            .field("main_path", &self.main_path)
            .field("mirrors", &self.mirrors)
            .field("managed_dir", &self.managed_dir)
            .field("managed_rel", &self.managed_rel)
            .field("managed_glob", &self.managed_glob)
            .field("link_source", &self.link_source)
            .finish_non_exhaustive()
    }
}

/// What the pipeline needs besides the candidates.
///
/// Precondition (audit P2 L-2): `run` does not scan the main configuration
/// itself. Its only caller, the config runner (`config_run.rs`,
/// `derive_config`), derives `live_includes` and `candidate_includes` with
/// [`super::include::scan`] from the bytes it observed, and the tree plan's
/// `mirrors`, `managed_glob` and `rewrite` with `managed_include`,
/// `check_include_roots` and `relative_mirrors`, refusing on any error, in
/// one function (v1.18.0 P3).
pub struct Inputs<'a> {
    pub candidates: Vec<Candidate>,
    pub tree: Option<TreePlan>,
    /// The verified, attested validator operation (required with a tree).
    pub validator: Option<&'a VerifiedOp>,
    /// Roots whose leftovers block the apply (§6.8 rule 5).
    pub managed_roots: Vec<String>,
    /// Includes of the live and the candidate main configuration (§6.8).
    pub live_includes: Vec<Include>,
    pub candidate_includes: Vec<Include>,
    pub sensitive: bool,
    /// Validate the staged tree even when no candidate changed (v1.18.0 P3,
    /// a published file the running service has not loaded): the outcome
    /// stays `Unchanged` with `validated` set, or fails without publishing.
    pub revalidate: bool,
}

/// The result change of a pipeline run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    None,
    Changed,
    Possible,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Unchanged,
    Published,
    Failed,
    Indeterminate,
}

/// The bytes and metadata of a replaced file, kept in controller memory for
/// the run only (§6.3 step 7). Never written to the target, and its
/// `Debug` never shows the bytes or the attribute values (AUDIT-P3 L-3).
#[derive(Clone, PartialEq, Eq)]
pub struct PreImage {
    pub path: String,
    pub bytes: Vec<u8>,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub xattrs: Vec<(String, String)>,
    pub label: Option<String>,
}

fn xattr_names(x: &[(String, String)]) -> Vec<&str> {
    x.iter().map(|(k, _)| k.as_str()).collect()
}

impl std::fmt::Debug for PreImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreImage")
            .field("path", &self.path)
            .field(
                "bytes",
                &format_args!("<{} bytes redacted>", self.bytes.len()),
            )
            .field("mode", &format_args!("{:o}", self.mode))
            .field("uid", &self.uid)
            .field("gid", &self.gid)
            .field("xattrs", &xattr_names(&self.xattrs))
            .field("label", &self.label)
            .finish()
    }
}

impl std::fmt::Debug for FileState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileState")
            .field("exists", &self.exists)
            .field(
                "bytes",
                &format_args!("<{} bytes redacted>", self.bytes.len()),
            )
            .field("dev", &self.dev)
            .field("ino", &self.ino)
            .field("size", &self.size)
            .field("mtime", &self.mtime)
            .field("ctime", &self.ctime)
            .field("mode", &format_args!("{:o}", self.mode))
            .field("uid", &self.uid)
            .field("gid", &self.gid)
            .field("xattrs", &xattr_names(&self.xattrs))
            .field("label", &self.label)
            .field("nlink", &self.nlink)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub status: Status,
    pub change: Change,
    /// `<reason code>: …` of a failed or indeterminate run.
    pub reason: Option<String>,
    pub notes: Vec<String>,
    /// Files published (in order).
    pub published: Vec<String>,
    /// Staging directories and trees left on the target (path, reason).
    pub leftovers: Vec<String>,
    pub pre_images: Vec<PreImage>,
    /// Whether the validator ran and accepted the staged tree.
    pub validated: bool,
    /// What step 9 verified for each published file (the restore baseline:
    /// a restore never overwrites a file that no longer has this state).
    pub published_states: Vec<(String, FileState)>,
}

impl Outcome {
    fn new() -> Outcome {
        Outcome {
            status: Status::Unchanged,
            change: Change::None,
            reason: None,
            notes: Vec::new(),
            published: Vec::new(),
            leftovers: Vec::new(),
            pre_images: Vec::new(),
            validated: false,
            published_states: Vec::new(),
        }
    }
    fn fail(mut self, code: ReasonCode, change: Change, m: impl AsRef<str>) -> Outcome {
        self.status = if matches!(
            code,
            ReasonCode::ValidationUnknown | ReasonCode::PublishUnknown
        ) || change == Change::Possible
        {
            Status::Indeterminate
        } else {
            Status::Failed
        };
        self.change = change;
        self.reason = Some(code.msg(m));
        self
    }
}

/// Fixed publication order (§6.3 step 8): every file after the files it
/// includes. A cycle or an include of a path that is not a candidate of this
/// resource is refused (nothing is published).
pub fn publish_order(cands: &[Candidate]) -> Result<Vec<usize>, String> {
    let index: BTreeMap<&str, usize> = cands
        .iter()
        .enumerate()
        .map(|(i, c)| (c.path.as_str(), i))
        .collect();
    if index.len() != cands.len() {
        return Err(ReasonCode::SchemaRefused.msg("two candidates name the same path"));
    }
    let mut order = Vec::with_capacity(cands.len());
    let mut state = vec![0u8; cands.len()]; // 0 new, 1 visiting, 2 done
    fn visit(
        i: usize,
        cands: &[Candidate],
        index: &BTreeMap<&str, usize>,
        state: &mut [u8],
        order: &mut Vec<usize>,
    ) -> Result<(), String> {
        match state[i] {
            2 => return Ok(()),
            1 => {
                return Err(ReasonCode::SchemaRefused.msg(format!(
                    "the files of the resource include each other ({})",
                    cands[i].path
                )))
            }
            _ => {}
        }
        state[i] = 1;
        for inc in &cands[i].includes {
            let j = *index.get(inc.as_str()).ok_or_else(|| {
                ReasonCode::SchemaRefused.msg(format!(
                    "{} includes {}, which is not a file of the resource",
                    cands[i].path, inc
                ))
            })?;
            visit(j, cands, index, state, order)?;
        }
        state[i] = 2;
        order.push(i);
        Ok(())
    }
    for i in 0..cands.len() {
        visit(i, cands, &index, &mut state, &mut order)?;
    }
    Ok(order)
}

/// The type field of an SELinux context `user:role:type[:level]`.
pub fn label_type(ctx: &str) -> Option<&str> {
    let mut it = ctx.split(':');
    let (_u, _r, t) = (it.next()?, it.next()?, it.next()?);
    (!t.is_empty()).then_some(t)
}

/// The result of the post-publication label check of one file (§6.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelCheck {
    Ok,
    /// The check could not be made: noted as NOT VERIFIED, never claimed.
    NotVerified(String),
    Mismatch(String),
}

/// Decide the label of a published file.
pub fn check_label(
    path: &str,
    mode: SelinuxMode,
    pre: Option<&PreImage>,
    published_label: Option<&str>,
    policy_default: Option<Result<String, String>>,
) -> LabelCheck {
    match mode {
        SelinuxMode::Disabled => return LabelCheck::Ok,
        SelinuxMode::Unknown => {
            return LabelCheck::NotVerified(format!(
                "SELinux label of {} NOT VERIFIED: the SELinux mode of the target is unknown",
                path
            ))
        }
        SelinuxMode::Enforcing | SelinuxMode::Permissive => {}
    }
    match pre {
        // A replaced file keeps the full label of the file it replaced.
        Some(p) => match (&p.label, published_label) {
            (Some(want), Some(got)) if want == got => LabelCheck::Ok,
            (Some(want), got) => LabelCheck::Mismatch(format!(
                "{}: the SELinux label after publication ({}) is not the label of the replaced file ({})",
                path,
                got.unwrap_or("none"),
                want
            )),
            (None, _) => LabelCheck::NotVerified(format!(
                "SELinux label of {} NOT VERIFIED: the replaced file had no label to compare with",
                path
            )),
        },
        // A new file has the policy default type for its path.
        None => match policy_default {
            Some(Ok(def)) => match (label_type(&def), published_label.and_then(label_type)) {
                (Some(want), Some(got)) if want == got => LabelCheck::Ok,
                (Some(want), got) => LabelCheck::Mismatch(format!(
                    "{}: the SELinux type after publication ({}) is not the policy default for the path ({})",
                    path,
                    got.unwrap_or("none"),
                    want
                )),
                (None, _) => LabelCheck::NotVerified(format!(
                    "SELinux label of {} NOT VERIFIED: the policy default could not be read",
                    path
                )),
            },
            Some(Err(why)) => LabelCheck::NotVerified(format!(
                "SELinux label of {} NOT VERIFIED: {}",
                path,
                crate::diff::sanitize_line(&why)
            )),
            None => LabelCheck::NotVerified(format!(
                "SELinux label of {} NOT VERIFIED: no policy default was read",
                path
            )),
        },
    }
}

fn parent_and_base(p: &str) -> Option<(&str, &str)> {
    let (d, b) = p.rsplit_once('/')?;
    let d = if d.is_empty() { "/" } else { d };
    (!b.is_empty()).then_some((d, b))
}

fn wanted_meta(c: &Candidate, live: &FileState) -> (u32, u32, u32) {
    if live.exists {
        (
            c.uid.unwrap_or(live.uid),
            c.gid.unwrap_or(live.gid),
            c.mode.unwrap_or(live.mode & 0o7777),
        )
    } else {
        (
            c.uid.unwrap_or(0),
            c.gid.unwrap_or(0),
            c.mode.unwrap_or(0o644),
        )
    }
}

/// Leftovers in the managed roots (plan reports them; apply refuses). An
/// unreadable root is reported as such.
pub fn leftovers<T: PublishTarget>(t: &mut T, roots: &[String]) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    for r in roots {
        let names = t
            .entries(r)
            .map_err(|e| ReasonCode::ObserveFailed.msg(format!("{}: {}", r, e.msg)))?;
        for n in names {
            if is_leftover_name(&n) {
                found.push(format!("{}/{}", r.trim_end_matches('/'), n));
            }
        }
    }
    Ok(found)
}

/// Run steps 0–9 for one plugin resource in apply.
pub fn run<T: PublishTarget>(t: &mut T, inp: &Inputs<'_>) -> Outcome {
    let out = Outcome::new();
    // No fallback: a pipeline with a tree must have a validator, and the
    // whole run needs the mutation permit (never plan, audit or MCP).
    if let Err(e) = t.mutation_allowed() {
        return out.fail(
            ReasonCode::PublishFailed,
            Change::None,
            format!("the publication pipeline runs only in apply: {}", e),
        );
    }
    if inp.tree.is_some() != inp.validator.is_some() {
        return out.fail(
            ReasonCode::SchemaRefused,
            Change::None,
            "a staged tree needs a validator and a validator needs a staged tree",
        );
    }
    if inp.candidates.is_empty() {
        return out.fail(
            ReasonCode::SchemaRefused,
            Change::None,
            "no file to publish",
        );
    }
    for c in &inp.candidates {
        if !super::fields::path_syntax_ok(&c.path) || parent_and_base(&c.path).is_none() {
            return out.fail(
                ReasonCode::PathRefused,
                Change::None,
                "a candidate path is not an absolute normal-form path",
            );
        }
        if c.bytes.len() > crate::fsvtree::MAX_PUT_BYTES {
            return out.fail(
                ReasonCode::SchemaRefused,
                Change::None,
                format!("{} is larger than the publication limit", c.path),
            );
        }
        if c.mode.is_some_and(|m| m > 0o777) {
            return out.fail(
                ReasonCode::SchemaRefused,
                Change::None,
                format!(
                    "{}: a managed configuration file has no special mode bits",
                    c.path
                ),
            );
        }
        if inp.tree.is_some()
            && !c
                .tree_rel
                .as_deref()
                .is_some_and(crate::fsvtree::relpath_ok)
        {
            return out.fail(
                ReasonCode::SchemaRefused,
                Change::None,
                format!("{} has no place in the staged tree", c.path),
            );
        }
    }
    let order = match publish_order(&inp.candidates) {
        Ok(o) => o,
        Err(e) => {
            let mut o = out;
            o.status = Status::Failed;
            o.reason = Some(e);
            return o;
        }
    };
    // Step 0: leftovers and placement, before anything is written.
    match leftovers(t, &inp.managed_roots) {
        Ok(l) if !l.is_empty() => {
            return out.fail(
                ReasonCode::PathRefused,
                Change::None,
                format!(
                    "leftover: {} (left by an earlier run; look at it and remove it, nothing is swept automatically)",
                    l.join(", ")
                ),
            )
        }
        Ok(_) => {}
        Err(e) => {
            let mut o = out;
            o.status = Status::Failed;
            o.reason = Some(e);
            return o;
        }
    }
    let mut places: Vec<String> = inp
        .candidates
        .iter()
        .filter_map(|c| parent_and_base(&c.path).map(|(d, _)| d.to_string()))
        .collect();
    if let Some(tp) = &inp.tree {
        places.push(tp.root.clone());
    }
    places.sort();
    places.dedup();
    let place_refs: Vec<&str> = places.iter().map(String::as_str).collect();
    if let Err(e) = check_placement(&inp.live_includes, &inp.candidate_includes, &place_refs) {
        let mut o = out;
        o.status = Status::Failed;
        o.reason = Some(e);
        return o;
    }
    // Step 1: observe.
    let mut live: Vec<FileState> = Vec::with_capacity(inp.candidates.len());
    for c in &inp.candidates {
        match t.observe(&c.path) {
            Ok(s) if s.exists && s.nlink != 1 => {
                return out.fail(
                    ReasonCode::PathRefused,
                    Change::None,
                    format!(
                        "{} has {} hard links; Sinter does not replace a managed file that is also reachable under another name (find the other names with `find / -xdev -samefile {}`)",
                        c.path, s.nlink, c.path
                    ),
                )
            }
            Ok(s) => live.push(s),
            Err(e) => {
                return out.fail(
                    ReasonCode::ObserveFailed,
                    Change::None,
                    format!("{}: {}", c.path, e.msg),
                )
            }
        }
    }
    // Step 2: compute.
    let changed: Vec<bool> = inp
        .candidates
        .iter()
        .zip(&live)
        .map(|(c, l)| {
            let (u, g, m) = wanted_meta(c, l);
            !(l.exists && l.bytes == c.bytes && l.uid == u && l.gid == g && (l.mode & 0o7777) == m)
        })
        .collect();
    if !changed.iter().any(|x| *x) {
        let mut out = out;
        if inp.revalidate {
            if let (Some(tp), Some(op)) = (&inp.tree, inp.validator) {
                match build_and_validate(
                    t,
                    tp,
                    op,
                    &tree_files(&inp.candidates),
                    &[],
                    inp.sensitive,
                ) {
                    Validation::Valid(left) => {
                        out.validated = true;
                        out.leftovers.extend(left);
                    }
                    Validation::Failed(m, left) => {
                        out.leftovers.extend(left);
                        return out.fail(ReasonCode::ValidationFailed, Change::None, m);
                    }
                    Validation::NotBuilt(m, left) => {
                        out.leftovers.extend(left);
                        return out.fail(ReasonCode::PublishFailed, Change::None, m);
                    }
                    Validation::Unknown(m, tree_path) => {
                        out.leftovers
                            .push(format!("{} (validation tree)", tree_path));
                        return out.fail(ReasonCode::ValidationUnknown, Change::None, m);
                    }
                }
            }
        }
        return out;
    }
    let mut out = out;
    // Step 4: stage each changed candidate in its destination directory.
    let mut staged: Vec<Option<T::Staged>> = vec![None; inp.candidates.len()];
    let discard_all = |t: &mut T, staged: &[Option<T::Staged>], out: &mut Outcome| {
        for s in staged.iter().flatten() {
            let c = t.discard(s);
            if !c.is_clean() {
                out.leftovers
                    .push(format!("{} ({})", t.staged_path(s), c.describe()));
            }
        }
    };
    for (i, c) in inp.candidates.iter().enumerate() {
        if !changed[i] {
            continue;
        }
        let (u, g, m) = wanted_meta(c, &live[i]);
        match t.stage(&c.path, &c.bytes, m, u, g, &live[i].xattrs) {
            Ok(s) => staged[i] = Some(s),
            Err(e) => {
                let indeterminate = matches!(e, StageFail::Unknown(_));
                if !indeterminate {
                    discard_all(t, &staged, &mut out);
                }
                let msg = match e {
                    StageFail::Rejected(m) | StageFail::Failed(m) | StageFail::Unknown(m) => m,
                };
                return out.fail(
                    if indeterminate {
                        ReasonCode::PublishUnknown
                    } else {
                        ReasonCode::PublishFailed
                    },
                    Change::None,
                    format!("staging {}: {}", c.path, msg),
                );
            }
        }
    }
    // Step 5: the staged tree and the validator.
    if let (Some(tp), Some(op)) = (&inp.tree, inp.validator) {
        match build_and_validate(t, tp, op, &tree_files(&inp.candidates), &[], inp.sensitive) {
            Validation::Valid(left) => {
                out.validated = true;
                // §6.8 rule 5: every staging directory or tree left is listed
                // (audit P2 L-3); the next apply refuses at step 0 until the
                // Owner removes it.
                out.leftovers.extend(left);
            }
            Validation::Failed(m, left) => {
                out.leftovers.extend(left);
                discard_all(t, &staged, &mut out);
                return out.fail(ReasonCode::ValidationFailed, Change::None, m);
            }
            Validation::NotBuilt(m, left) => {
                out.leftovers.extend(left);
                discard_all(t, &staged, &mut out);
                return out.fail(ReasonCode::PublishFailed, Change::None, m);
            }
            Validation::Unknown(m, tree_path) => {
                // No cleanup that could destroy evidence: list what is left.
                out.leftovers
                    .push(format!("{} (validation tree)", tree_path));
                for s in staged.iter().flatten() {
                    out.leftovers
                        .push(format!("{} (staging directory)", t.staged_path(s)));
                }
                return out.fail(ReasonCode::ValidationUnknown, Change::None, m);
            }
        }
    }
    // Step 6: re-check the live files.
    for (i, c) in inp.candidates.iter().enumerate() {
        if !changed[i] {
            continue;
        }
        let now = match t.observe(&c.path) {
            Ok(s) => s,
            Err(e) => {
                discard_all(t, &staged, &mut out);
                return out.fail(
                    ReasonCode::ObserveFailed,
                    Change::None,
                    format!("{}: re-check before publication: {}", c.path, e.msg),
                );
            }
        };
        if now.identity() != live[i].identity() {
            discard_all(t, &staged, &mut out);
            return out.fail(
                ReasonCode::ObserveFailed,
                Change::None,
                format!(
                    "{} changed after it was observed (someone else edited it); nothing was published",
                    c.path
                ),
            );
        }
    }
    // Step 7: pre-images in controller memory.
    for (i, c) in inp.candidates.iter().enumerate() {
        if changed[i] && live[i].exists {
            out.pre_images.push(PreImage {
                path: c.path.clone(),
                bytes: live[i].bytes.clone(),
                mode: live[i].mode & 0o7777,
                uid: live[i].uid,
                gid: live[i].gid,
                xattrs: live[i].xattrs.clone(),
                label: live[i].label.clone(),
            });
        }
    }
    // Step 8: publish in order.
    for &i in &order {
        if !changed[i] {
            continue;
        }
        let c = &inp.candidates[i];
        let s = staged[i].clone().expect("staged above");
        let (_, base) = parent_and_base(&c.path).expect("checked above");
        let change_so_far = if out.published.is_empty() {
            Change::None
        } else {
            Change::Changed
        };
        match t.publish(&s, !live[i].exists, base) {
            Published::Yes(cl) => {
                staged[i] = None;
                out.published.push(c.path.clone());
                match cl {
                    Cleanup::Clean => {}
                    Cleanup::Left(_) => out.leftovers.push(cl.describe()),
                    Cleanup::LinkRemains(_) | Cleanup::Unknown => {
                        out.leftovers.push(cl.describe());
                        let rest: Vec<Option<T::Staged>> = staged.clone();
                        discard_all(t, &rest, &mut out);
                        let m = format!("{} was published, but {}", c.path, cl.describe());
                        return partial_restore(t, inp, out, ReasonCode::PublishFailed, m);
                    }
                }
            }
            Published::No(why) => {
                staged[i] = None;
                discard_all(t, &staged, &mut out);
                if !out.published.is_empty() {
                    let m = format!(
                        "{} was not published: {} (published before: {})",
                        c.path,
                        why,
                        out.published.join(", ")
                    );
                    return partial_restore(t, inp, out, ReasonCode::PublishFailed, m);
                }
                return out.fail(
                    ReasonCode::PublishFailed,
                    change_so_far,
                    format!("{} was not published: {}", c.path, why),
                );
            }
            Published::Unknown(why) => {
                for s in staged.iter().flatten() {
                    out.leftovers
                        .push(format!("{} (staging directory)", t.staged_path(s)));
                }
                let before = if out.published.is_empty() {
                    String::new()
                } else {
                    format!(" (published before: {})", out.published.join(", "))
                };
                return out.fail(
                    ReasonCode::PublishUnknown,
                    Change::Possible,
                    format!(
                        "the publication of {} is indeterminate: {}{}",
                        c.path, why, before
                    ),
                );
            }
        }
    }
    out.status = Status::Published;
    out.change = Change::Changed;
    // Step 9: verify bytes, metadata and labels; before any handler.
    let mode = t.selinux();
    for (i, c) in inp.candidates.iter().enumerate() {
        if !changed[i] {
            continue;
        }
        let got = match t.observe(&c.path) {
            Ok(s) => s,
            Err(e) => {
                let m = format!("{}: verification after publication: {}", c.path, e.msg);
                return partial_restore(t, inp, out, ReasonCode::PublishFailed, m);
            }
        };
        let (u, g, m) = wanted_meta(c, &live[i]);
        if !got.exists
            || got.bytes != c.bytes
            || got.uid != u
            || got.gid != g
            || (got.mode & 0o7777) != m
        {
            let m = format!(
                "{}: the published file does not have the bytes and metadata Sinter staged",
                c.path
            );
            return partial_restore(t, inp, out, ReasonCode::PublishFailed, m);
        }
        let pre = out.pre_images.iter().find(|p| p.path == c.path).cloned();
        let default =
            if pre.is_none() && matches!(mode, SelinuxMode::Enforcing | SelinuxMode::Permissive) {
                Some(t.policy_label(&c.path))
            } else {
                None
            };
        match check_label(&c.path, mode, pre.as_ref(), got.label.as_deref(), default) {
            LabelCheck::Ok => {}
            LabelCheck::NotVerified(n) => out.notes.push(n),
            LabelCheck::Mismatch(m) => {
                return partial_restore(t, inp, out, ReasonCode::PublishFailed, m);
            }
        }
        out.published_states.push((c.path.clone(), got));
    }
    out
}

/// A publication that failed after at least one file was published (§6.3
/// step 8 or 9, OD-P4): the files published so far are restored at once
/// (no handler ran, so the running service still has the previous
/// configuration). The outcome stays failed with the original code; the
/// restore result is appended to the reason.
fn partial_restore<T: PublishTarget>(
    t: &mut T,
    inp: &Inputs<'_>,
    mut out: Outcome,
    code: ReasonCode,
    m: impl AsRef<str>,
) -> Outcome {
    let mut files = Vec::new();
    let mut unknown = None;
    for p in &out.published {
        let i = inp
            .candidates
            .iter()
            .position(|c| &c.path == p)
            .expect("published candidate");
        match t.observe(p) {
            Ok(st) if st.exists && st.bytes == inp.candidates[i].bytes => files.push(RestoreFile {
                path: p.clone(),
                published: st,
                pre: out.pre_images.iter().find(|x| &x.path == p).cloned(),
                tree_rel: inp.candidates[i].tree_rel.clone(),
            }),
            Ok(_) => unknown = Some(format!("{} no longer has the bytes Sinter published", p)),
            Err(e) => unknown = Some(format!("{}: {}", p, e.msg)),
        }
    }
    let r = match unknown {
        Some(why) => RestoreOutcome::Impossible(format!("{}; nothing was restored", why)),
        None => {
            let plan = RestorePlan {
                files,
                tree: inp.tree.clone(),
                validator: inp.validator.cloned(),
                managed_roots: inp.managed_roots.clone(),
                sensitive: inp.sensitive,
            };
            restore(t, &plan)
        }
    };
    out.leftovers.extend(r.leftovers().iter().cloned());
    let text = format!("{}; {}", m.as_ref(), r.reason());
    let change = if matches!(r, RestoreOutcome::Unknown(..)) {
        Change::Possible
    } else {
        Change::Changed
    };
    out.fail(code, change, text)
}

/// One file of a restore (§6.3 step 11, OD-P4).
#[derive(Clone, PartialEq, Eq)]
pub struct RestoreFile {
    pub path: String,
    /// What the publication left (step 9): the file is restored only while
    /// it still has exactly this state.
    pub published: FileState,
    /// The file before publication (bytes, owner, mode, full xattr set
    /// including the SELinux label); `None` when the publication created it,
    /// in which case the restore removes it.
    pub pre: Option<PreImage>,
    /// Its place in the staged tree.
    pub tree_rel: Option<String>,
}

impl std::fmt::Debug for RestoreFile {
    // Never the bytes: a configuration may hold secrets.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestoreFile")
            .field("path", &self.path)
            .field("new", &self.pre.is_none())
            .finish_non_exhaustive()
    }
}

/// Everything a restore needs, kept in controller memory for the run only
/// (§6.3 step 7): never written to the target, a log, an audit record or the
/// provenance. A controller crash loses it; the next run then sees the state
/// through the product's load check (OD-C9) or the file diff, never as
/// success.
#[derive(Clone)]
pub struct RestorePlan {
    /// In publication order.
    pub files: Vec<RestoreFile>,
    pub tree: Option<TreePlan>,
    pub validator: Option<VerifiedOp>,
    pub managed_roots: Vec<String>,
    pub sensitive: bool,
}

impl std::fmt::Debug for RestorePlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestorePlan")
            .field("files", &self.files)
            .finish_non_exhaustive()
    }
}

impl RestorePlan {
    /// The restore plan of a pipeline run that published (`None` when
    /// nothing was published).
    pub fn of(inp: &Inputs<'_>, out: &Outcome) -> Option<RestorePlan> {
        if out.status != Status::Published || out.published_states.is_empty() {
            return None;
        }
        let files = out
            .published_states
            .iter()
            .map(|(p, st)| RestoreFile {
                path: p.clone(),
                published: st.clone(),
                pre: out.pre_images.iter().find(|x| &x.path == p).cloned(),
                tree_rel: inp
                    .candidates
                    .iter()
                    .find(|c| &c.path == p)
                    .and_then(|c| c.tree_rel.clone()),
            })
            .collect();
        Some(RestorePlan {
            files,
            tree: inp.tree.clone(),
            validator: inp.validator.cloned(),
            managed_roots: inp.managed_roots.clone(),
            sensitive: inp.sensitive,
        })
    }

    pub fn paths(&self) -> Vec<String> {
        self.files.iter().map(|f| f.path.clone()).collect()
    }

    /// One plan for every publication of the run that notified the same
    /// failed handler (Caddy design recheck R3-M1): the handler reloads once
    /// for all of them, so they are restored together, validated as one
    /// previous configuration, and the service is checked once. Plans of
    /// different configuration trees, or with a file in two plans, are
    /// refused: the caller reports `restore_impossible` and restores nothing
    /// (never a partial restore).
    pub fn merge(plans: &[RestorePlan]) -> Result<RestorePlan, String> {
        let first = plans
            .first()
            .ok_or_else(|| "no published file is recorded".to_string())?;
        let tree_key = |p: &RestorePlan| {
            p.tree
                .as_ref()
                .map(|t| (t.root.clone(), t.main_path.clone(), t.managed_dir.clone()))
        };
        let op_key = |p: &RestorePlan| p.validator.as_ref().map(|v| v.id().to_string());
        let mut out = first.clone();
        for p in &plans[1..] {
            if tree_key(p) != tree_key(first) || op_key(p) != op_key(first) {
                return Err("the publications for this handler belong to different configuration trees; they cannot be validated and restored as one configuration".into());
            }
            for f in &p.files {
                if out.files.iter().any(|g| g.path == f.path) {
                    return Err(format!("{} was published by two resources", f.path));
                }
                out.files.push(f.clone());
            }
            for r in &p.managed_roots {
                if !out.managed_roots.contains(r) {
                    out.managed_roots.push(r.clone());
                }
            }
            out.sensitive |= p.sensitive;
        }
        Ok(out)
    }
}

/// What a restore did (OD-P4). The original failure is never changed by it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// Every file has its previous bytes and metadata again (or is gone,
    /// when the publication created it), verified on the target. The
    /// service is checked by the caller.
    Restored {
        files: Vec<String>,
        notes: Vec<String>,
        leftovers: Vec<String>,
    },
    /// Refused before any live file was written.
    Impossible(String),
    /// Attempted and proven failed.
    Failed(String, Vec<String>),
    /// Indeterminate.
    Unknown(String, Vec<String>),
}

impl RestoreOutcome {
    pub fn code(&self) -> ReasonCode {
        match self {
            RestoreOutcome::Restored { .. } => ReasonCode::Restored,
            RestoreOutcome::Impossible(_) => ReasonCode::RestoreImpossible,
            RestoreOutcome::Failed(..) => ReasonCode::RestoreFailed,
            RestoreOutcome::Unknown(..) => ReasonCode::RestoreUnknown,
        }
    }

    /// `<code>: …` (files restored, or why not).
    pub fn reason(&self) -> String {
        match self {
            RestoreOutcome::Restored { files, .. } => self.code().msg(format!(
                "the previous state of {} was restored and verified",
                files.join(", ")
            )),
            RestoreOutcome::Impossible(m)
            | RestoreOutcome::Failed(m, _)
            | RestoreOutcome::Unknown(m, _) => self.code().msg(m),
        }
    }

    pub fn leftovers(&self) -> &[String] {
        match self {
            RestoreOutcome::Restored { leftovers, .. }
            | RestoreOutcome::Failed(_, leftovers)
            | RestoreOutcome::Unknown(_, leftovers) => leftovers,
            RestoreOutcome::Impossible(_) => &[],
        }
    }
}

fn same_state(a: &FileState, b: &FileState) -> bool {
    a.identity() == b.identity()
        && a.bytes == b.bytes
        && a.uid == b.uid
        && a.gid == b.gid
        && a.mode == b.mode
}

/// Restore the files of one publication (plugin-platform §6.3 step 11,
/// Owner decision OD-P4, 2026-12-05). The common base of every config type:
///
/// 1. apply only (mutation permit), no leftover in the managed roots;
/// 2. every file must still have exactly the state the publication verified
///    (identity, bytes, owner, mode): a file someone changed afterwards is
///    never overwritten (`restore_impossible`, nothing written);
/// 3. the previous configuration is validated as a whole on a staged tree
///    (the previous bytes, without the files the publication created);
///    refused → `restore_impossible`, nothing written;
/// 4. the previous bytes are staged with their recorded owner, mode and
///    full xattr set (SELinux label included); every file is re-checked
///    just before publication; replaced files are published in reverse
///    publication order, then the created files are removed (each re-checked
///    immediately before);
/// 5. bytes, metadata and label are verified.
///
/// Unmanaged files are never written. A failure after the first live write
/// is `restore_failed` (proven) or `restore_unknown` (indeterminate), with
/// the files restored so far.
pub fn restore<T: PublishTarget>(t: &mut T, plan: &RestorePlan) -> RestoreOutcome {
    let mut leftovers = Vec::new();
    if let Err(e) = t.mutation_allowed() {
        return RestoreOutcome::Impossible(format!("a restore runs only in apply: {}", e));
    }
    if plan.files.is_empty() {
        return RestoreOutcome::Impossible("no published file is recorded".into());
    }
    if plan.tree.is_some() != plan.validator.is_some() {
        return RestoreOutcome::Impossible(
            "a staged tree needs a validator and a validator needs a staged tree".into(),
        );
    }
    match self::leftovers(t, &plan.managed_roots) {
        Ok(l) if !l.is_empty() => {
            return RestoreOutcome::Impossible(format!(
                "leftover: {}; nothing was restored",
                l.join(", ")
            ))
        }
        Ok(_) => {}
        Err(e) => return RestoreOutcome::Impossible(format!("{}; nothing was restored", e)),
    }
    // 2. Conflict check before anything is written.
    let check = |t: &mut T, f: &RestoreFile| -> Result<(), String> {
        match t.observe(&f.path) {
            Ok(st) if same_state(&st, &f.published) => Ok(()),
            Ok(_) => Err(format!(
                "{} changed after Sinter published it (someone else edited, replaced or removed it); it is not overwritten",
                f.path
            )),
            Err(e) => Err(format!("{}: {}", f.path, e.msg)),
        }
    };
    for f in &plan.files {
        if let Err(m) = check(t, f) {
            return RestoreOutcome::Impossible(format!("{}; nothing was restored", m));
        }
    }
    // 3. Validate the previous configuration as a whole.
    if let (Some(tp), Some(op)) = (&plan.tree, &plan.validator) {
        let mut tree_in: Vec<TreeFile<'_>> = Vec::new();
        let mut exclude = Vec::new();
        for f in &plan.files {
            match (&f.pre, f.tree_rel.as_deref()) {
                (Some(p), Some(rel)) => tree_in.push((f.path.as_str(), rel, p.bytes.as_slice())),
                (None, _) => {
                    if let Some((d, b)) = parent_and_base(&f.path) {
                        if d == tp.managed_dir {
                            exclude.push(b.to_string());
                        }
                    }
                }
                (Some(_), None) => {
                    return RestoreOutcome::Impossible(format!(
                        "{} has no place in the staged tree; nothing was restored",
                        f.path
                    ))
                }
            }
        }
        match build_and_validate(t, tp, op, &tree_in, &exclude, plan.sensitive) {
            Validation::Valid(left) => leftovers.extend(left),
            Validation::Failed(m, left) | Validation::NotBuilt(m, left) => {
                leftovers.extend(left);
                return RestoreOutcome::Impossible(format!(
                    "the previous configuration was not accepted ({}); nothing was restored",
                    m.trim_end_matches("; nothing was published")
                ));
            }
            Validation::Unknown(m, tree_path) => {
                leftovers.push(format!("{} (validation tree)", tree_path));
                return RestoreOutcome::Unknown(
                    format!(
                        "validating the previous configuration did not finish ({}); nothing was restored",
                        m
                    ),
                    leftovers,
                );
            }
        }
    }
    // 4. Stage the previous bytes.
    let mut staged: Vec<(usize, T::Staged)> = Vec::new();
    let discard = |t: &mut T, staged: &[(usize, T::Staged)], left: &mut Vec<String>| {
        for (_, s) in staged {
            let c = t.discard(s);
            if !c.is_clean() {
                left.push(format!("{} ({})", t.staged_path(s), c.describe()));
            }
        }
    };
    for (i, f) in plan.files.iter().enumerate() {
        let Some(p) = &f.pre else { continue };
        match t.stage(&f.path, &p.bytes, p.mode, p.uid, p.gid, &p.xattrs) {
            Ok(st) => staged.push((i, st)),
            Err(e) => {
                let (unknown, m) = match e {
                    StageFail::Unknown(m) => (true, m),
                    StageFail::Rejected(m) | StageFail::Failed(m) => (false, m),
                };
                if unknown {
                    for (_, s) in &staged {
                        leftovers.push(format!("{} (staging directory)", t.staged_path(s)));
                    }
                    return RestoreOutcome::Unknown(
                        format!(
                            "staging the previous version of {}: {}; nothing was restored",
                            f.path, m
                        ),
                        leftovers,
                    );
                }
                discard(t, &staged, &mut leftovers);
                return RestoreOutcome::Failed(
                    format!(
                        "staging the previous version of {}: {}; nothing was restored",
                        f.path, m
                    ),
                    leftovers,
                );
            }
        }
    }
    // Re-check just before the first live write.
    for f in &plan.files {
        if let Err(m) = check(t, f) {
            discard(t, &staged, &mut leftovers);
            return RestoreOutcome::Impossible(format!("{}; nothing was restored", m));
        }
    }
    let mut done: Vec<String> = Vec::new();
    let so_far = |done: &[String]| {
        if done.is_empty() {
            "nothing was restored".to_string()
        } else {
            format!("restored before: {}", done.join(", "))
        }
    };
    // Replaced files, in reverse publication order.
    for k in (0..staged.len()).rev() {
        let (i, st) = staged[k].clone();
        let f = &plan.files[i];
        let (_, base) = parent_and_base(&f.path).expect("normal form");
        match t.publish(&st, false, base) {
            Published::Yes(cl) => {
                staged.remove(k);
                done.push(f.path.clone());
                if !cl.is_clean() {
                    leftovers.push(cl.describe());
                }
            }
            Published::No(why) => {
                staged.remove(k);
                discard(t, &staged, &mut leftovers);
                return RestoreOutcome::Failed(
                    format!("{} was not restored: {} ({})", f.path, why, so_far(&done)),
                    leftovers,
                );
            }
            Published::Unknown(why) => {
                for (_, s) in &staged {
                    leftovers.push(format!("{} (staging directory)", t.staged_path(s)));
                }
                return RestoreOutcome::Unknown(
                    format!(
                        "restoring {} is indeterminate: {} ({})",
                        f.path,
                        why,
                        so_far(&done)
                    ),
                    leftovers,
                );
            }
        }
    }
    // Files the publication created: removed, each re-checked just before.
    for f in plan.files.iter().rev().filter(|f| f.pre.is_none()) {
        if let Err(m) = check(t, f) {
            return RestoreOutcome::Failed(format!("{} ({})", m, so_far(&done)), leftovers);
        }
        match t.remove(&f.path) {
            Ok(()) => done.push(format!("{} (created by this run, removed)", f.path)),
            Err(e) if e.indeterminate => {
                return RestoreOutcome::Unknown(
                    format!(
                        "removing {} is indeterminate: {} ({})",
                        f.path,
                        e.msg,
                        so_far(&done)
                    ),
                    leftovers,
                )
            }
            Err(e) => {
                return RestoreOutcome::Failed(
                    format!("{} was not removed: {} ({})", f.path, e.msg, so_far(&done)),
                    leftovers,
                )
            }
        }
    }
    // 5. Verify.
    let notes = match check_restored(t, plan) {
        Ok((_, notes)) => notes,
        Err(RestoredCheck::Unreadable(p, m)) => {
            return RestoreOutcome::Unknown(
                format!("{}: verification after the restore: {}", p, m),
                leftovers,
            )
        }
        Err(RestoredCheck::StillExists(p)) => {
            return RestoreOutcome::Failed(
                format!("{} still exists after its removal", p),
                leftovers,
            )
        }
        Err(RestoredCheck::Differs(p)) => {
            return RestoreOutcome::Failed(
                format!(
                    "{}: the restored file does not have the previous bytes and metadata",
                    p
                ),
                leftovers,
            )
        }
        Err(RestoredCheck::Label(m)) => return RestoreOutcome::Failed(m, leftovers),
    };
    RestoreOutcome::Restored {
        files: done,
        notes,
        leftovers,
    }
}

/// Why a file of a restore plan does not hold its restored state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoredCheck {
    /// The file could not be observed (path, reason): a symbolic link, a
    /// non-regular file, an attribute that cannot be preserved, an untrusted
    /// parent, a file that changed while it was read, or a failed read.
    Unreadable(String, String),
    /// A file the publication created (the restore removed it) exists.
    StillExists(String),
    /// A replaced file is missing or its bytes, owner, group or mode are not
    /// the previous ones.
    Differs(String),
    /// The SELinux label is not the previous one (the message says why).
    Label(String),
}

/// The restore contract of every file of `plan` (step 5 of [`restore`];
/// v1.18.0 R0 OD-6: also re-checked by the safe start immediately before
/// and after its one start). Read only, through the held-descriptor
/// observer (trusted parents, no final symbolic link). Every file must have
/// its restored state: a file the publication created is absent; a
/// replaced file exists with exactly the previous bytes, owner, group,
/// mode and SELinux label. An observation error is never skipped. On
/// success, the observed state of every file in plan order and the label
/// notes (NOT VERIFIED, never claimed).
#[allow(clippy::type_complexity)]
pub fn check_restored<T: PublishTarget>(
    t: &mut T,
    plan: &RestorePlan,
) -> Result<(Vec<FileState>, Vec<String>), RestoredCheck> {
    let mode = t.selinux();
    let mut notes = Vec::new();
    let mut states = Vec::new();
    for f in &plan.files {
        let got = t
            .observe(&f.path)
            .map_err(|e| RestoredCheck::Unreadable(f.path.clone(), e.msg))?;
        match &f.pre {
            None if got.exists => return Err(RestoredCheck::StillExists(f.path.clone())),
            None => {}
            Some(p) => {
                if !got.exists
                    || got.bytes != p.bytes
                    || got.uid != p.uid
                    || got.gid != p.gid
                    || (got.mode & 0o7777) != p.mode
                {
                    return Err(RestoredCheck::Differs(f.path.clone()));
                }
                match check_label(&f.path, mode, Some(p), got.label.as_deref(), None) {
                    LabelCheck::Ok => {}
                    LabelCheck::NotVerified(n) => notes.push(n),
                    LabelCheck::Mismatch(m) => return Err(RestoredCheck::Label(m)),
                }
            }
        }
        states.push(got);
    }
    Ok((states, notes))
}

enum Validation {
    /// Valid; what the tree cleanup left (listed as leftovers, §6.8 rule 5).
    Valid(Vec<String>),
    Failed(String, Vec<String>),
    NotBuilt(String, Vec<String>),
    /// Indeterminate: the tree's path.
    Unknown(String, String),
}

/// v1.18.0 P4-R1 (OD-A1 condition 4): validate the live configuration as a
/// whole (every unmanaged file included, the same staged-tree validator as
/// the publication), immediately before a safe start. Apply only (the tree
/// needs the mutation permit). `Ok` only for a validator exit the catalog
/// maps to success; the error says why and what the cleanup left.
pub fn validate_live<T: PublishTarget>(t: &mut T, plan: &RestorePlan) -> Result<(), String> {
    let (Some(tp), Some(op)) = (&plan.tree, &plan.validator) else {
        return Err("the restore plan has no staged-tree validation".into());
    };
    match build_and_validate(t, tp, op, &[], &[], plan.sensitive) {
        Validation::Valid(left) if left.is_empty() => Ok(()),
        Validation::Valid(left) => Err(format!(
            "the live configuration validated, but the validation tree was not removed ({})",
            left.join(", ")
        )),
        Validation::Failed(m, _) | Validation::NotBuilt(m, _) => Err(format!(
            "the live configuration was not accepted ({})",
            m.trim_end_matches("; nothing was published")
        )),
        Validation::Unknown(m, tree) => Err(format!(
            "validating the live configuration did not finish ({}; left: {})",
            m, tree
        )),
    }
}

/// One file of a staged tree: (final path, place in the tree, bytes).
type TreeFile<'b> = (&'b str, &'b str, &'b [u8]);

fn tree_files(cands: &[Candidate]) -> Vec<TreeFile<'_>> {
    cands
        .iter()
        .map(|c| {
            (
                c.path.as_str(),
                c.tree_rel.as_deref().expect("checked"),
                c.bytes.as_slice(),
            )
        })
        .collect()
}

/// Build the staged tree (§6.4) with `files` and run the validator. Entries
/// of the managed directory named in `exclude` are not mirrored (a restore
/// validates the configuration without the files it will remove).
fn build_and_validate<T: PublishTarget>(
    t: &mut T,
    tp: &TreePlan,
    op: &VerifiedOp,
    files_in: &[TreeFile<'_>],
    exclude: &[String],
    sensitive: bool,
) -> Validation {
    if !crate::fsvtree::relpath_ok(&tp.main_rel)
        || !crate::fsvtree::relpath_ok(&tp.managed_rel)
        || !super::fields::path_syntax_ok(&tp.root)
    {
        return Validation::NotBuilt("the staged tree plan is not well formed".into(), vec![]);
    }
    // What goes in the tree, read before the tree exists.
    let main = match t.observe(&tp.main_path) {
        Ok(s) if s.exists => s,
        Ok(_) => {
            return Validation::NotBuilt(
                format!("the main configuration {} does not exist", tp.main_path),
                vec![],
            )
        }
        Err(e) => return Validation::NotBuilt(format!("{}: {}", tp.main_path, e.msg), vec![]),
    };
    let mut files: Vec<(String, Vec<u8>, u32)> = Vec::new();
    for (rel, path) in &tp.mirrors {
        match t.observe(path) {
            Ok(s) if s.exists => files.push((rel.clone(), s.bytes, 0o600)),
            Ok(_) => {
                return Validation::NotBuilt(
                    format!(
                        "{} (included by the main configuration) does not exist",
                        path
                    ),
                    vec![],
                )
            }
            Err(e) => return Validation::NotBuilt(format!("{}: {}", path, e.msg), vec![]),
        }
    }
    let mut cand_names: Vec<String> = files_in
        .iter()
        .filter(|(p, _, _)| parent_and_base(p).is_some_and(|(d, _)| d == tp.managed_dir))
        .filter_map(|(p, _, _)| parent_and_base(p).map(|(_, b)| b.to_string()))
        .collect();
    cand_names.extend(exclude.iter().cloned());
    let names = match t.entries(&tp.managed_dir) {
        Ok(n) => n,
        Err(e) => return Validation::NotBuilt(format!("{}: {}", tp.managed_dir, e.msg), vec![]),
    };
    for n in names {
        if !glob_match_entries(&tp.managed_glob, &n) || cand_names.contains(&n) {
            continue;
        }
        let path = format!("{}/{}", tp.managed_dir, n);
        let rel = format!("{}/{}", tp.managed_rel, n);
        if !crate::fsvtree::relpath_ok(&rel) {
            return Validation::NotBuilt(
                format!("{} cannot be mirrored into the staged tree", path),
                vec![],
            );
        }
        if let Some(source) = &tp.link_source {
            match t.link_text(&path) {
                Ok(Some(text)) => {
                    let Some(name) = link_source_name(&text, source, &tp.managed_dir) else {
                        return Validation::NotBuilt(
                            format!(
                                "{} is a symbolic link that does not name one file of {} as ../<dir>/<name>; it cannot be mirrored into the staged tree",
                                path, source
                            ),
                            vec![],
                        );
                    };
                    let target = format!("{}/{}", source, name);
                    match t.observe(&target) {
                        Ok(s) if s.exists => files.push((rel, s.bytes, 0o600)),
                        Ok(_) => {
                            return Validation::NotBuilt(
                                format!("{} links to {}, which does not exist", path, target),
                                vec![],
                            )
                        }
                        Err(e) => {
                            return Validation::NotBuilt(format!("{}: {}", target, e.msg), vec![])
                        }
                    }
                    continue;
                }
                Ok(None) => {}
                Err(e) => return Validation::NotBuilt(format!("{}: {}", path, e.msg), vec![]),
            }
        }
        match t.observe(&path) {
            Ok(s) if s.exists => files.push((rel, s.bytes, 0o600)),
            Ok(_) => {}
            Err(e) => return Validation::NotBuilt(format!("{}: {}", path, e.msg), vec![]),
        }
    }
    for (_, rel, bytes) in files_in {
        files.push((rel.to_string(), bytes.to_vec(), 0o600));
    }
    // Make the tree.
    let root_id = match t.dir_id(&tp.root) {
        Ok(id) => id,
        Err(e) => return Validation::NotBuilt(format!("{}: {}", tp.root, e.msg), vec![]),
    };
    let tree = match t.tree_make(&tp.root, &root_id) {
        Ok(tr) => tr,
        Err(e) if e.indeterminate => {
            return Validation::Unknown(
                format!("making the validation tree: {}", e.msg),
                format!("{}/.sinter-vtree.* (if made)", tp.root),
            )
        }
        Err(e) => {
            return Validation::NotBuilt(
                format!("the validation tree could not be made: {}", e.msg),
                vec![],
            )
        }
    };
    let tree_path = tree.path();
    let finish = |t: &mut T, tree: &Tree| -> Vec<String> {
        match t.tree_discard(tree) {
            Cleanup::Clean => vec![],
            c => vec![crate::fsvtree::describe_cleanup(&c)],
        }
    };
    let staged_main = match (tp.rewrite)(&main.bytes, &tree_path) {
        Ok(b) => b,
        Err(e) => {
            let left = finish(t, &tree);
            return Validation::NotBuilt(e, left);
        }
    };
    let mut all = vec![(tp.main_rel.clone(), staged_main, 0o600)];
    all.extend(files);
    for (rel, bytes, mode) in &all {
        if let Err(e) = t.tree_put(&tree, rel, *mode, bytes) {
            if e.indeterminate {
                return Validation::Unknown(
                    format!("writing the validation tree: {}", e.msg),
                    tree_path,
                );
            }
            let left = finish(t, &tree);
            return Validation::NotBuilt(
                format!(
                    "the validation tree could not be written ({}): {}",
                    rel, e.msg
                ),
                left,
            );
        }
    }
    // The validator: apply only, against the staged tree.
    let call = match ValidatorCall::new(op, &tree, &tp.main_rel, sensitive) {
        Ok(c) => c,
        Err(e) => {
            let left = finish(t, &tree);
            return Validation::NotBuilt(e.message, left);
        }
    };
    let res = t.validate(&call);
    match res {
        Ok(Completion::Exited(c)) if op.exit_map().contains_key(&c) => {
            Validation::Valid(finish(t, &tree))
        }
        Ok(Completion::Exited(c)) => {
            let left = finish(t, &tree);
            Validation::Failed(
                format!(
                    "the validator {} refused the staged configuration (exit {}); nothing was published",
                    op.id(),
                    c
                ),
                left,
            )
        }
        Ok(Completion::Signaled(s)) => {
            let left = finish(t, &tree);
            Validation::Failed(
                format!(
                    "the validator {} was terminated by signal {}; nothing was published",
                    op.id(),
                    s
                ),
                left,
            )
        }
        Ok(Completion::Indeterminate { .. }) => Validation::Unknown(
            format!(
                "the validator {} did not finish (timeout or lost connection); nothing was published",
                op.id()
            ),
            tree_path,
        ),
        Err(e) if e.indeterminate => Validation::Unknown(
            format!("the validator {}: {}; nothing was published", op.id(), e.msg),
            tree_path,
        ),
        Err(e) => {
            let left = finish(t, &tree);
            Validation::Failed(
                format!(
                    "the validator {} could not run ({}); nothing was published",
                    op.id(),
                    e.msg
                ),
                left,
            )
        }
    }
}
