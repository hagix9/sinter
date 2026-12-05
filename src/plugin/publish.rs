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

/// One live file as the held-descriptor reader saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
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
/// the run only (§6.3 step 7). Never written to the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreImage {
    pub path: String,
    pub bytes: Vec<u8>,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub xattrs: Vec<(String, String)>,
    pub label: Option<String>,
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
                match build_and_validate(t, tp, op, inp) {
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
        match build_and_validate(t, tp, op, inp) {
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
                        return out.fail(
                            ReasonCode::PublishFailed,
                            Change::Changed,
                            format!("{} was published, but {}", c.path, cl.describe()),
                        );
                    }
                }
            }
            Published::No(why) => {
                staged[i] = None;
                discard_all(t, &staged, &mut out);
                let published = if out.published.is_empty() {
                    String::new()
                } else {
                    format!(" (published before: {})", out.published.join(", "))
                };
                return out.fail(
                    ReasonCode::PublishFailed,
                    change_so_far,
                    format!("{} was not published: {}{}", c.path, why, published),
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
                return out.fail(
                    ReasonCode::PublishFailed,
                    Change::Changed,
                    format!("{}: verification after publication: {}", c.path, e.msg),
                )
            }
        };
        let (u, g, m) = wanted_meta(c, &live[i]);
        if !got.exists
            || got.bytes != c.bytes
            || got.uid != u
            || got.gid != g
            || (got.mode & 0o7777) != m
        {
            return out.fail(
                ReasonCode::PublishFailed,
                Change::Changed,
                format!(
                    "{}: the published file does not have the bytes and metadata Sinter staged",
                    c.path
                ),
            );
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
                return out.fail(ReasonCode::PublishFailed, Change::Changed, m)
            }
        }
    }
    out
}

enum Validation {
    /// Valid; what the tree cleanup left (listed as leftovers, §6.8 rule 5).
    Valid(Vec<String>),
    Failed(String, Vec<String>),
    NotBuilt(String, Vec<String>),
    /// Indeterminate: the tree's path.
    Unknown(String, String),
}

fn build_and_validate<T: PublishTarget>(
    t: &mut T,
    tp: &TreePlan,
    op: &VerifiedOp,
    inp: &Inputs<'_>,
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
    let cand_names: Vec<String> = inp
        .candidates
        .iter()
        .filter(|c| parent_and_base(&c.path).is_some_and(|(d, _)| d == tp.managed_dir))
        .filter_map(|c| parent_and_base(&c.path).map(|(_, b)| b.to_string()))
        .collect();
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
        match t.observe(&path) {
            Ok(s) if s.exists => files.push((rel, s.bytes, 0o600)),
            Ok(_) => {}
            Err(e) => return Validation::NotBuilt(format!("{}: {}", path, e.msg), vec![]),
        }
    }
    for c in &inp.candidates {
        files.push((c.tree_rel.clone().expect("checked"), c.bytes.clone(), 0o600));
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
    let call = match ValidatorCall::new(op, &tree, &tp.main_rel, inp.sensitive) {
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
