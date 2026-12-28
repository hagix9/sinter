use crate::engine::{command_register_map, unknown_result, Engine, Mode};
use crate::error::{MutationState, Result, SinterError};
use crate::executor::{Completion, ExecObserver, ExecRequest, Output};
use crate::expressions::{eval_boolean, eval_value_interpolated, parse_expr, EvalVal, Scope};
use crate::manager::ManagerInput;
use crate::model::FrozenResource;
use crate::package_effects::{
    EffectSource, Inventory as PkgInventory, Knowledge as EffectKnowledge, PackageSideEffects,
    Stage as EffectStage,
};
use crate::package_progress::apt::AptProgressParser;
use crate::package_progress::dnf::DnfProgressParser;
use crate::package_progress::{PackageParser, PackageReporter};
use crate::package_removal::{
    evaluate as evaluate_removal, parse_preview as parse_removal_preview, InventoryFingerprint,
    PreviewInput, RemovalAllowList, RemovalBackend, RemovalExecutionDelta, RemovalPreview,
    RemovalSafetyDecision, RemovalSafetyError,
};
use crate::paths::{ancestor_dirs, mode_to_string, parent_and_name, parse_mode};
use crate::platform::PackageBackend;
use crate::progress::ItemRef;
use crate::result::Diff;
use crate::result::*;
use crate::targetfs::{
    absent_stat, Cleanup, NotFetched, ObjKind, Observed, PublishKind, PublishStep, StageStep, Stat,
    UnpackStep, Xattrs,
};
use crate::value::Value;
use std::collections::BTreeMap;
use std::sync::Arc;
use zeroize::Zeroizing;

mod exact_removal;
pub(crate) mod template2;

/// How a template body rendered ([`Engine::render_template_body`]).
pub(crate) enum TemplateOutcome {
    /// The text, and whether a sensitive value was read.
    Text(String, bool),
    /// A value read was Unknown.
    Unknown,
}

/// A template rendering error: the full message, and the message for a
/// sensitive template (no body text, no value).
#[derive(Debug)]
pub(crate) struct TemplateFailure {
    pub(crate) full: String,
    pub(crate) redacted: String,
}

/// The `syntax` of a template resource (v1.18.0 T1): absent or `1` is the
/// `{{ }}`-only syntax (DESIGN §26.4), `2` the control syntax (§26.4.1).
/// Anything else is refused (the load refuses it first).
pub(crate) fn template_syntax(with: &BTreeMap<String, Value>) -> std::result::Result<u8, String> {
    match with.get("syntax") {
        None | Some(Value::Int(1)) => Ok(1),
        Some(Value::Int(2)) => Ok(2),
        Some(_) => Err("template syntax must be the literal integer 1 or 2".to_string()),
    }
}

/// Mode, owner and group of an unpacked directory; `owner` only when the
/// recipe names one.
struct UnpackMeta {
    mode: u32,
    uid: u32,
    gid: u32,
    owner: Option<u32>,
}

/// Metadata desired for a filesystem object.
#[derive(Debug, Clone)]
pub(crate) struct MetaSpec {
    pub(crate) owner_uid: Option<u32>,
    pub(crate) group_gid: Option<u32>,
    pub(crate) mode: Option<u32>,
    /// Whether each dimension is explicitly managed (from the recipe).
    pub(crate) manage_owner: bool,
    pub(crate) manage_group: bool,
    pub(crate) manage_mode: bool,
}

/// Largest file a partial edit reads and rewrites. It equals the diff limit,
/// so every partial edit can show its change, and stays far below the capture
/// limit of one command.
pub(crate) const PARTIAL_EDIT_MAX_BYTES: u64 = crate::diff::MAX_DIFF_LINE_BYTES as u64;

/// DESIGN §63.2: the note of a plan whose content diff is withheld because
/// the file lies directly in a directory other accounts can write to.
pub(crate) const WITHHELD_DIFF_NOTE: &str = "content diff not shown: the file is in a directory \
     other accounts can write to, where the existing file may be one another account put there";

pub(crate) fn ev_str(m: &BTreeMap<String, EvalVal>, key: &str) -> Result<Option<(String, bool)>> {
    match m.get(key) {
        None => Ok(None),
        Some(v) => match &v.val {
            None => Err(SinterError::unknown(format!(
                "with.{} could not be evaluated (unknown)",
                key
            ))),
            Some(Value::Null) => Ok(None),
            Some(Value::Str(s)) => Ok(Some((s.clone(), v.sensitive))),
            Some(other) => Err(SinterError::apply(format!(
                "with.{} must be a string, got {}",
                key,
                other.type_name()
            ))),
        },
    }
}

pub(crate) fn ev_bool(m: &BTreeMap<String, EvalVal>, key: &str) -> Result<Option<bool>> {
    match m.get(key) {
        None => Ok(None),
        Some(v) => match &v.val {
            None => Err(SinterError::unknown(format!(
                "with.{} could not be evaluated (unknown)",
                key
            ))),
            Some(Value::Null) => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(other) => Err(SinterError::apply(format!(
                "with.{} must be a boolean, got {}",
                key,
                other.type_name()
            ))),
        },
    }
}

pub(crate) fn ev_int(m: &BTreeMap<String, EvalVal>, key: &str) -> Result<Option<i64>> {
    match m.get(key) {
        None => Ok(None),
        Some(v) => match &v.val {
            None => Err(SinterError::unknown(format!(
                "with.{} could not be evaluated (unknown)",
                key
            ))),
            Some(Value::Null) => Ok(None),
            Some(Value::Int(i)) => Ok(Some(*i)),
            Some(other) => Err(SinterError::apply(format!(
                "with.{} must be an integer, got {}",
                key,
                other.type_name()
            ))),
        },
    }
}

pub(crate) fn ev_list_str(
    m: &BTreeMap<String, EvalVal>,
    key: &str,
) -> Result<Option<(Vec<String>, bool)>> {
    match m.get(key) {
        None => Ok(None),
        Some(v) => match &v.val {
            None => Err(SinterError::unknown(format!(
                "with.{} could not be evaluated (unknown)",
                key
            ))),
            Some(Value::List(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for (i, item) in items.iter().enumerate() {
                    match item {
                        Value::Str(s) => {
                            if s.contains('\0') {
                                return Err(SinterError::schema(format!(
                                    "{}.args[{}] may not contain NUL",
                                    key, i
                                )));
                            }
                            out.push(s.clone());
                        }
                        other => {
                            return Err(SinterError::apply(format!(
                                "with.{}[{}] must be a string, got {}",
                                key,
                                i,
                                other.type_name()
                            )))
                        }
                    }
                }
                Ok(Some((out, v.sensitive)))
            }
            Some(Value::Null) => Ok(None),
            Some(other) => Err(SinterError::apply(format!(
                "with.{} must be a list, got {}",
                key,
                other.type_name()
            ))),
        },
    }
}

pub(crate) fn ev_env(
    m: &BTreeMap<String, EvalVal>,
    key: &str,
) -> Result<(BTreeMap<String, String>, bool)> {
    let Some(v) = m.get(key) else {
        return Ok((BTreeMap::new(), false));
    };
    let Some(value) = &v.val else {
        return Err(SinterError::unknown(format!(
            "with.{} could not be evaluated (unknown)",
            key
        )));
    };
    if matches!(value, Value::Null) {
        return Ok((BTreeMap::new(), v.sensitive));
    }
    let Value::Map(entries) = value else {
        return Err(SinterError::apply(format!("with.{} must be a map", key)));
    };
    let mut out = BTreeMap::new();
    for (name, value) in entries {
        let Value::Str(value) = value else {
            return Err(SinterError::apply(format!(
                "with.{} values must be strings",
                key
            )));
        };
        if value.contains('\0') || name.contains('\0') {
            return Err(SinterError::schema(format!(
                "with.{} may not contain NUL",
                key
            )));
        }
        out.insert(name.clone(), value.clone());
    }
    Ok((out, v.sensitive))
}

/// A resolved `validate` block of a `file`/`template`/`file_merge` resource: a
/// command run against the *staged* file before it is published (DESIGN §24.6).
pub(crate) struct ValidateSpec {
    program: String,
    /// Evaluated arguments. An argument may carry
    /// [`crate::model::STAGED_PLACEHOLDER_MARK`] where the recipe wrote
    /// `{{ staged }}` (COM-07); the marker is replaced by the staged path
    /// at run time.
    args: Vec<String>,
    timeout_secs: u64,
    /// Whether a refusal may quote what the command wrote. A partial edit
    /// (`file_merge`) says no: the staged file also holds lines the recipe
    /// does not manage, and a checker may quote any of them.
    show_output: bool,
}

impl ValidateSpec {
    /// The same check, with the command's output kept out of every message.
    pub(crate) fn without_output(mut self) -> Self {
        self.show_output = false;
        self
    }

    /// The check of a file that has one by its place and none of its own: a
    /// sudoers file (DESIGN §40.14). visudo may quote lines of the file.
    pub(crate) fn of_place(path: &str) -> Option<Self> {
        (crate::fsaccess::Checked::of(path) == Some(crate::fsaccess::Checked::Sudoers)).then(|| {
            ValidateSpec {
                program: "/usr/sbin/visudo".to_string(),
                args: vec!["-cf".to_string()],
                timeout_secs: 60,
                show_output: false,
            }
        })
    }

    /// Whether the recipe placed the staged path itself (`{{ staged }}`).
    fn places_staged(&self) -> bool {
        self.args
            .iter()
            .any(|a| a.contains(crate::model::STAGED_PLACEHOLDER_MARK))
    }

    /// The validation argv for `staged`: every placeholder replaced by the
    /// staged path, or — when the recipe placed none — the staged path
    /// appended as the last argument (the original contract).
    fn argv_for(&self, staged: &str) -> Vec<String> {
        if self.places_staged() {
            self.args
                .iter()
                .map(|a| a.replace(crate::model::STAGED_PLACEHOLDER_MARK, staged))
                .collect()
        } else {
            let mut v = self.args.clone();
            v.push(staged.to_string());
            v
        }
    }
}

/// Read and type-check the evaluated `with.validate` map. `None` when the field
/// is absent or null (no pre-publication validation). The returned `bool` is
/// the field's sensitivity, so a validation command derived from a secret is
/// redacted.
pub(crate) fn ev_validate(
    m: &BTreeMap<String, EvalVal>,
    key: &str,
    raw: Option<&Value>,
) -> Result<Option<(ValidateSpec, bool)>> {
    let Some(v) = m.get(key) else {
        return Ok(None);
    };
    let Some(value) = &v.val else {
        return Err(SinterError::unknown(format!(
            "with.{} could not be evaluated (unknown)",
            key
        )));
    };
    if matches!(value, Value::Null) {
        return Ok(None);
    }
    let Value::Map(entries) = value else {
        return Err(SinterError::apply(format!("with.{} must be a map", key)));
    };
    let program = match entries.get("program") {
        Some(Value::Str(s)) if !s.is_empty() => s.clone(),
        _ => {
            return Err(SinterError::apply(format!(
                "with.{}.program must be a non-empty string",
                key
            )))
        }
    };
    if !program.starts_with('/') {
        return Err(SinterError::apply(format!(
            "with.{}.program must be an absolute path{}",
            key,
            if v.sensitive { " (value redacted)" } else { "" }
        )));
    }
    // The placeholders the recipe itself wrote, per argument (COM-07): the
    // lowered declaration carries one marker per `{{ staged }}`. An evaluated
    // argument must carry exactly as many — an interpolated value that
    // brought a NUL of its own would otherwise forge a placeholder.
    let raw_marks: Vec<usize> = match raw {
        Some(Value::Map(r)) => match r.get("args") {
            Some(Value::List(items)) => items
                .iter()
                .map(|i| match i {
                    Value::Str(s) => s.matches(crate::model::STAGED_PLACEHOLDER_MARK).count(),
                    _ => 0,
                })
                .collect(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    };
    let mut args = Vec::new();
    match entries.get("args") {
        None | Some(Value::Null) => {}
        Some(Value::List(items)) => {
            for (idx, item) in items.iter().enumerate() {
                match item {
                    Value::Str(s)
                        if s.matches(crate::model::STAGED_PLACEHOLDER_MARK).count()
                            == raw_marks.get(idx).copied().unwrap_or(0) =>
                    {
                        args.push(s.clone())
                    }
                    _ => {
                        return Err(SinterError::apply(format!(
                            "with.{}.args must be strings without NUL",
                            key
                        )))
                    }
                }
            }
        }
        Some(_) => {
            return Err(SinterError::apply(format!(
                "with.{}.args must be a list of strings",
                key
            )))
        }
    }
    let timeout_secs = match entries.get("timeout_seconds") {
        None | Some(Value::Null) => 300,
        Some(Value::Int(n)) if (1..=86400).contains(n) => *n as u64,
        Some(_) => {
            return Err(SinterError::apply(format!(
                "with.{}.timeout_seconds must be an integer in 1..86400",
                key
            )))
        }
    };
    Ok(Some((
        ValidateSpec {
            program,
            args,
            timeout_secs,
            show_output: true,
        },
        v.sensitive,
    )))
}

/// The outcome of a pre-publication validation command.
enum ValidateOutcome {
    /// Exit 0: the staged content may be published.
    Accepted,
    /// Definite non-success: the staged content is refused, nothing published.
    Rejected(String),
    /// The command's own completion is unknown (timeout or lost response): the
    /// content is refused and no publication is attempted.
    Unresolved(String),
}

fn derived_sensitivity(base: bool, vals: &BTreeMap<String, EvalVal>) -> bool {
    base || vals.values().any(|v| v.sensitive)
}

/// Redact a diagnostic that would otherwise embed a sensitive raw value.
fn redact_msg(id: &str, what: &str, detail: &str) -> SinterError {
    SinterError::apply(format!("{}: {} (value redacted): {}", id, what, detail))
}

impl Engine {
    /// Plan only: a command skipped because its `creates`/`removes` guard
    /// holds may still run at apply when an earlier planned change flips the
    /// guard. Besides the lexical comparison of `PlannedEffects`, a guard
    /// path with a symlinked ancestor is observed by `stat` through that
    /// symlink, so an earlier change to the same object under its resolved
    /// spelling flips it without sharing a prefix with the guard string. Such
    /// a guard is therefore treated as flippable by any earlier planned
    /// change. The ancestors are read (one `stat` each) only when there is an
    /// earlier planned change to compare with.
    fn guard_may_flip(&mut self, command_id: &str, guard_path: &str) {
        self.planned.guarded_command_may_run(command_id, guard_path);
        if self.planned.opaque.is_some() || self.planned.paths.is_empty() {
            return;
        }
        let alias = ancestor_dirs(guard_path)
            .iter()
            .any(|d| !matches!(self.fs.inspect(d), Ok(st) if st.kind != ObjKind::Symlink));
        if alias {
            self.planned.opaque = Some(command_id.to_string());
        }
    }

    // -----------------------------------------------------------------------
    // file
    // -----------------------------------------------------------------------
    pub(crate) fn run_file(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<ResourceResult> {
        let path = res.path.clone().ok_or_else(|| {
            SinterError::schema(format!("{}: file resource missing path", res.id))
        })?;
        let vals = self.eval_with(res, item)?;
        let state = ev_str(&vals, "state")?
            .map(|(s, _)| s)
            .unwrap_or_else(|| "present".to_string());
        if state != "present" && state != "absent" {
            return Err(SinterError::schema(format!(
                "{}: file state must be present or absent",
                res.id
            )));
        }

        // Recognize system-manager input BEFORE any mutation: an unusable
        // UnitPath query stops the resource instead of being guessed around.
        let input = self.classify_manager_input(res, &path, false)?;
        let stat = self.observe_stat(res, &path)?;
        if state == "absent" {
            return self.file_absent(res, &path, stat, &input);
        }
        // v1.18.0 MIG-E4 (design §8.4): a restored host identity file is
        // bound to the recorded source host before anything else.
        let (host_notes, host_warnings) = self.source_host_check(res)?;
        let content = self.resolve_content(res, &vals)?;
        let (validate, validate_sensitive) =
            match ev_validate(&vals, "validate", res.with.get("validate"))? {
                Some((spec, s)) => (Some(spec), s),
                None => (ValidateSpec::of_place(&path), false),
            };
        let content_sensitive = content.sensitive || res.sensitive;
        let effective_content_sensitive = res.sensitive || content_sensitive || validate_sensitive;
        let meta = self.file_meta(res, &vals, stat.kind, effective_content_sensitive)?;
        let mut r = self.file_present(
            res,
            &path,
            stat,
            content.bytes,
            content.fetch.as_ref(),
            effective_content_sensitive,
            meta,
            &input,
            validate.as_ref(),
            None,
        )?;
        r.notes.extend(host_notes);
        r.warnings.extend(host_warnings);
        // A declared backup that covers this file, if it is a secret, never
        // reaches here: the run was refused before any backup
        // (MIG-BACKUP-SAFETY, `backup::check_secret_backups`).
        Ok(r)
    }

    /// `source_host` of a restored file (v1.18.0 MIG-E4, design §8.4, R1
    /// M-4, R2 RL-3, MIG-R1 F-04/F-08). The target is reached through the
    /// executor's strict host key check, so the label is bound to the key
    /// the operator accepted. A local target (no SSH host key) is refused:
    /// a host identity is restored only over SSH. Two separate paths:
    ///
    /// * same host (default): the target's key must equal the recorded
    ///   source key, and the recorded `machine_id` is required; the
    ///   target's `/etc/machine-id` is read through the secret sink,
    ///   compared in memory and dropped (only `match` is accepted; a
    ///   mismatch, an unreadable target id or an approval path refuses
    ///   before any change);
    /// * rebuilt host (`recovery`, from `restore-recipe
    ///   --rebuilt-host-recovery`): the target's key must equal the pinned
    ///   rebuilt-target key (or the source key once restored); machine-id is
    ///   not compared, and plan says so in a warning: the same-host
    ///   identity is not proven cryptographically.
    fn source_host_check(
        &mut self,
        res: &FrozenResource,
    ) -> Result<(Vec<String>, Vec<crate::result::PublicWarning>)> {
        let Some(Value::Map(m)) = res.with.get("source_host") else {
            return Ok((Vec::new(), Vec::new()));
        };
        let recorded = match m.get("ssh_host_key_sha256") {
            Some(Value::Str(s)) => s.clone(),
            _ => {
                return Err(SinterError::schema(format!(
                    "{}: source_host.ssh_host_key_sha256 is required",
                    res.id
                )))
            }
        };
        let current = self
            .fs
            .host_key_sha256()
            .and_then(|h| crate::collect_format::ssh_fingerprint_from_hex(&h));
        let Some(current) = current else {
            return Err(SinterError::apply(format!(
                "{}: a host identity file is restored only over SSH (the target has no verified \
                 SSH host key to bind the recorded source host to); nothing was changed",
                res.id
            )));
        };
        if let Some(rec) = m.get("recovery") {
            let pinned = match rec {
                Value::Map(r) => match r.get("target_ssh_host_key_sha256") {
                    Some(Value::Str(t)) => t.clone(),
                    _ => {
                        return Err(SinterError::schema(format!(
                            "{}: source_host.recovery.target_ssh_host_key_sha256 is required",
                            res.id
                        )))
                    }
                },
                _ => {
                    return Err(SinterError::schema(format!(
                        "{}: source_host.recovery must be a map",
                        res.id
                    )))
                }
            };
            if current != pinned && current != recorded {
                return Err(SinterError::apply(format!(
                    "{}: rebuilt-host recovery: the target's SSH host key is neither the rebuilt \
                     target key pinned in the recipe nor the source key; this recipe is bound to \
                     another host (nothing was changed)",
                    res.id
                )));
            }
            // MIG-R1-FINAL R3-01 / W-01: a typed warning built from validated
            // fingerprints only, naming the key the target actually presents.
            let (Some(pinned_fp), Some(current_fp)) = (
                crate::result::SshFingerprint::parse(&pinned),
                crate::result::SshFingerprint::parse(&current),
            ) else {
                return Err(SinterError::apply(format!(
                    "{}: rebuilt-host recovery: a host key fingerprint is not in the OpenSSH \
                     SHA256 form; nothing was changed",
                    res.id
                )));
            };
            let state = if current == pinned {
                crate::result::RecoveryKeyState::PinnedRebuiltKey
            } else {
                crate::result::RecoveryKeyState::SourceKeyInPlace
            };
            return Ok((
                Vec::new(),
                vec![crate::result::PublicWarning::RebuiltHostRecovery {
                    pinned: pinned_fp,
                    current: current_fp,
                    state,
                }],
            ));
        }
        if current != recorded {
            return Err(SinterError::apply(format!(
                "{}: source host: the target's SSH host key differs from the recorded source key; \
                 a host identity is restored on the same-host path only onto the same machine. \
                 For a rebuilt host, generate the recipe with `sinter secrets restore-recipe \
                 --rebuilt-host-recovery SHA256:…` (nothing was changed)",
                res.id
            )));
        }
        let reference = match m.get("machine_id") {
            None | Some(Value::Null) => {
                return Err(SinterError::apply(format!(
                    "{}: source host: same SSH host key but no machine_id is recorded; a host \
                     identity is restored on the same-host path only with its machine-id binding \
                     (nothing was changed)",
                    res.id
                )))
            }
            Some(Value::Str(s)) => s.clone(),
            Some(_) => {
                return Err(SinterError::schema(format!(
                    "{}: source_host.machine_id must be a secret file reference",
                    res.id
                )))
            }
        };
        if self.snapshot_use == crate::engine::SnapshotUse::Reused {
            return Err(redact_msg(
                &res.id,
                "source host",
                "the machine_id binding cannot be checked on an approval path; nothing was changed",
            ));
        }
        let sref = crate::secret_source::resolve_reference(&res.origin, &reference, &res.id, true)?;
        let source = self.secrets.clone().ok_or_else(|| {
            redact_msg(
                &res.id,
                "secret unavailable",
                "no secret source is configured",
            )
        })?;
        let recorded_id = source
            .borrow_mut()
            .open(&sref)
            .map_err(|e| redact_msg(&res.id, "secret unavailable", &e.message))?;
        let target_id = self.fs.read_machine_id_secret()?;
        let verdict = match target_id {
            None => "unavailable",
            Some(t) => {
                let rec = recorded_id.expose();
                let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
                if rec.len() == 32 && t.len() == 32 && crate::restore_recipe::ct_eq(rec, &t) {
                    "match"
                } else {
                    "mismatch"
                }
            }
        };
        drop(recorded_id);
        if verdict == "mismatch" {
            return Err(SinterError::apply(format!(
                "{}: source host: same SSH host key but machine_id: mismatch; a host identity is \
                 not restored onto another machine (nothing was changed)",
                res.id
            )));
        }
        if verdict == "unavailable" {
            return Err(SinterError::apply(format!(
                "{}: source host: same SSH host key but the target's machine_id is unavailable; \
                 the same-host binding cannot be checked (nothing was changed)",
                res.id
            )));
        }
        Ok((
            vec![format!(
                "source host: same host (SSH host key equal); machine_id: {}",
                verdict
            )],
            Vec::new(),
        ))
    }

    /// Observation for a resource that manages only part of a text file
    /// (`file_merge`, `dnf_repository`): the `lstat` of `path` and, when it is
    /// a regular file, its whole content.
    ///
    /// The path is observed through the same parent gate as a `file`
    /// resource. A symlink or any other object type is refused, never
    /// followed. A file larger than [`PARTIAL_EDIT_MAX_BYTES`] is refused
    /// before it is read, and a read whose length differs from the `lstat`
    /// size means the file changed while it was observed. `None` content
    /// means the path is absent; nothing is created or changed here.
    pub(crate) fn partial_observe(
        &mut self,
        res: &FrozenResource,
        path: &str,
    ) -> Result<(Stat, Option<Vec<u8>>)> {
        let stat = self.observe_stat(res, path)?;
        match stat.kind {
            ObjKind::Absent => return Ok((stat, None)),
            ObjKind::File => {}
            ObjKind::Symlink => {
                return Err(SinterError::apply(format!(
                    "{}: {} is a symlink; refusing to follow it",
                    res.id, path
                )))
            }
            other => {
                return Err(SinterError::apply(format!(
                    "{}: {} exists as {}; refusing to edit it",
                    res.id,
                    path,
                    other.describe()
                )))
            }
        }
        if stat.size > PARTIAL_EDIT_MAX_BYTES {
            return Err(SinterError::apply(format!(
                "{}: {} is larger than {} bytes; a partial edit refuses it",
                res.id, path, PARTIAL_EDIT_MAX_BYTES
            )));
        }
        let bytes = match self.fs.observed(path, |fs| fs.read_file(path))? {
            Observed::Value(b) => b,
            Observed::ParentAbsent => {
                return Err(SinterError::apply(format!(
                    "{}: a parent of {} disappeared during observation",
                    res.id, path
                )))
            }
            Observed::Gone => return Err(self.vanished(res)),
            Observed::Refused(e) => return Err(self.observation_refusal(res, path, e)),
        };
        if bytes.len() as u64 != stat.size {
            return Err(SinterError::apply(format!(
                "{}: {} changed while it was observed; refusing",
                res.id, path
            )));
        }
        // A partial edit replaces the file by a new one. A second name of
        // the same file would keep the old content, silently.
        let links = match self.fs.observed(path, |fs| partial_hard_links(fs, path))? {
            Observed::Value(n) => n,
            Observed::ParentAbsent => {
                return Err(SinterError::apply(format!(
                    "{}: a parent of {} disappeared during observation",
                    res.id, path
                )))
            }
            Observed::Gone => return Err(self.vanished(res)),
            Observed::Refused(e) => return Err(self.observation_refusal(res, path, e)),
        };
        if links != 1 {
            return Err(SinterError::apply(format!(
                "{}: {}",
                res.id,
                partial_hard_link_refusal(path, links)
            )));
        }
        Ok((stat, Some(bytes)))
    }

    /// Publish the result of a partial edit through the `file` resource's
    /// own path: the same parent checks, staging, atomic replacement,
    /// identity re-check against `stat` (the observation
    /// [`Self::partial_observe`] returned, taken before the content was
    /// read, so any later change of the file stops the replacement),
    /// metadata rules and post-change verification.
    ///
    /// `new_content` is the whole new file, or `None` when the managed part
    /// is already as desired. `owner`, `group` and `mode` are read from
    /// `vals` exactly as for `file`: unset fields keep an existing file's
    /// values. An absent path with nothing to write is left absent.
    ///
    /// `observed` is the content [`Self::partial_observe`] returned (`None`
    /// for an absent path): the bytes `new_content` was computed from. When
    /// the file is to be rewritten, the SHA-256 the target reports for it
    /// (the observation `file` makes anyway) must be the SHA-256 of those
    /// bytes; otherwise the file changed since it was read and nothing is
    /// written. This is a comparison of content, so it also catches a
    /// change that left size, inode and timestamps as they were.
    ///
    /// `validate` (`file_merge` only) is the `file` resource's own
    /// pre-publication check: it sees the whole staged result.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn partial_publish(
        &mut self,
        res: &FrozenResource,
        path: &str,
        stat: Stat,
        observed: Option<&[u8]>,
        vals: &BTreeMap<String, EvalVal>,
        new_content: Option<Vec<u8>>,
        sensitive: bool,
        validate: Option<&ValidateSpec>,
    ) -> Result<ResourceResult> {
        if new_content.is_none() && stat.kind == ObjKind::Absent {
            return Ok(unchanged_result(res, "path is absent"));
        }
        if (stat.kind == ObjKind::File) != observed.is_some() {
            return Err(SinterError::apply(format!(
                "{}: internal error: a partial edit was not given the content it was computed from",
                res.id
            )));
        }
        let input = self.classify_manager_input(res, path, false)?;
        let sensitive = sensitive || res.sensitive;
        let meta = self.file_meta(res, vals, stat.kind, sensitive)?;
        self.file_present(
            res,
            path,
            stat,
            new_content.map(Zeroizing::new),
            None,
            sensitive,
            meta,
            &input,
            validate,
            observed,
        )
    }

    fn file_absent(
        &mut self,
        res: &FrozenResource,
        path: &str,
        stat: Stat,
        input: &Option<ManagerInput>,
    ) -> Result<ResourceResult> {
        match stat.kind {
            ObjKind::Absent => Ok(unchanged_result(res, "path is already absent")),
            ObjKind::File => {
                if self.opts.mode == Mode::Plan {
                    let note = self.plan_parent_check(res, path)?;
                    self.record_manager_change(res, input);
                    let mut r = changed_result(res);
                    r.diff = Some(Diff {
                        body: DiffBody::Summary {
                            current: "file".into(),
                            desired: "absent".into(),
                        },
                    });
                    r.notes.extend(note);
                    r.notes.extend(self.plan_privilege_note(res, path));
                    return Ok(r);
                }
                // Before the last look: the permit may first record a handler.
                let permit = self.fs.mutation_permit()?;
                self.fs.check_trusted_parents(path)?;
                self.fs.reject_final_symlink(path)?;
                self.confirm_same_entry(res, path, &stat)?;
                let re = self.fs.inspect(path)?;
                if re.kind != ObjKind::File {
                    return Err(SinterError::apply(format!(
                        "{}: target drift detected before removal of {}",
                        res.id, path
                    )));
                }
                self.fs.remove_file(&permit, path)?;
                // The removal executed: recognized manager input is now stale
                // in the manager until it is reloaded.
                self.record_manager_change(res, input);
                self.verify_absent(res, path)
            }
            other => Err(SinterError::apply(format!(
                "{}: cannot remove {} of type {}",
                res.id,
                path,
                other.describe()
            ))),
        }
    }

    fn verify_absent(&mut self, res: &FrozenResource, path: &str) -> Result<ResourceResult> {
        let st = match self.fs.inspect(path) {
            Ok(st) => st,
            Err(e) => {
                // The removal already succeeded. A later observation failure
                // must never erase the known mutation.
                let mut r = changed_result(res);
                r.change = Change::Changed;
                if e.kind == crate::error::ErrorKind::Indeterminate {
                    r.execution = Execution::Indeterminate;
                    r.verification = Verification::Unknown;
                } else {
                    r.execution = Execution::Failed;
                    r.verification = Verification::Failed;
                }
                r.reason = Some(format!(
                    "removal of {} succeeded but re-observation failed: {}",
                    path, e.message
                ));
                return Ok(r);
            }
        };
        if st.kind == ObjKind::Absent {
            let mut r = changed_result(res);
            r.verification = Verification::Verified;
            Ok(r)
        } else {
            let mut r = changed_result(res);
            r.verification = Verification::Failed;
            r.execution = Execution::Failed;
            r.reason = Some(format!("path {} still exists after removal", path));
            Ok(r)
        }
    }

    /// Open the secret a resource names (`file.content` or
    /// `user.password_hash`) through the engine's source. Every failure is a
    /// redacted resource error with fixed text; with no source configured the
    /// resource fails closed.
    pub(crate) fn open_resource_secret(
        &mut self,
        res: &FrozenResource,
    ) -> Result<crate::secrets::Secret> {
        let sref = res.secret.as_ref().ok_or_else(|| {
            redact_msg(
                &res.id,
                "secret unavailable",
                "the resource names no secret",
            )
        })?;
        let source = self.secrets.clone().ok_or_else(|| {
            redact_msg(
                &res.id,
                "secret unavailable",
                "no secret source is configured",
            )
        })?;
        let secret = source
            .borrow_mut()
            .open(sref)
            .map_err(|e| redact_msg(&res.id, "secret unavailable", &e.message))?;
        Ok(secret)
    }

    /// The decrypted secret a resource names, opened at most once per run
    /// (v1.18.0 AB1, SR1 LOW-2): the plan and the re-plan open it through
    /// the source and keep it for the run (the re-plan hands it to its
    /// snapshot); the apply of an approval path never opens the source and
    /// takes only what its re-plan's snapshot holds, else it refuses
    /// (`snapshot_mismatch`). Every failure carries fixed text only.
    pub(crate) fn resource_secret(
        &mut self,
        res: &FrozenResource,
    ) -> Result<crate::approval_snapshot::SecretBytes> {
        if let Some(s) = self.controller_secrets.get(&res.id) {
            return Ok(s.clone());
        }
        if self.snapshot_use == crate::engine::SnapshotUse::Reused {
            return Err(redact_msg(
                &res.id,
                "secret unavailable",
                &format!(
                    "{}: the re-plan's snapshot holds no secret for this resource",
                    crate::approval_snapshot::MISMATCH
                ),
            ));
        }
        let secret = self.open_resource_secret(res)?;
        let bytes = std::sync::Arc::new(secret.into_zeroizing());
        self.controller_secrets
            .insert(res.id.clone(), bytes.clone());
        Ok(bytes)
    }

    /// The controller file `res` reads (a template body or a `file`
    /// `source`), as read once for the load (SR1). `spelled` is the source
    /// text this run evaluated: it must be the text the model was frozen
    /// with. The apply of an approval path never reads: a file its re-plan
    /// did not read is refused (`snapshot_mismatch`).
    pub(crate) fn controller_file_of(
        &self,
        res: &FrozenResource,
        spelled: &str,
        sensitive: bool,
    ) -> Result<std::sync::Arc<crate::ctlfile::ControllerFile>> {
        let src = res.controller_file.as_ref().ok_or_else(|| {
            SinterError::apply(format!(
                "{}: the controller file of this resource was not recorded when the recipe was loaded; nothing was read",
                res.id
            ))
        })?;
        if src.spelled() != spelled {
            return Err(if sensitive {
                redact_msg(
                    &res.id,
                    "source",
                    "it evaluated to another file than when the recipe was loaded",
                )
            } else {
                SinterError::apply(format!(
                    "{}: source evaluated to another file than when the recipe was loaded; nothing was read",
                    res.id
                ))
            });
        }
        if self.snapshot_use == crate::engine::SnapshotUse::Reused {
            return src.loaded().ok_or_else(|| {
                SinterError::apply(format!(
                    "{}: {}: the re-plan's snapshot holds no controller file for this resource; nothing was read",
                    crate::approval_snapshot::MISMATCH,
                    res.id
                ))
            });
        }
        Ok(src.load())
    }

    pub(crate) fn resolve_content(
        &mut self,
        res: &FrozenResource,
        vals: &BTreeMap<String, EvalVal>,
    ) -> Result<ContentSpec> {
        // `content: { secret: <path> }`: the bytes are the decrypted secret.
        // The resource is sensitive; every failure carries fixed text only.
        if res.secret.is_some() {
            let secret = self.resource_secret(res)?;
            return Ok(ContentSpec {
                bytes: Some(Zeroizing::new(secret.to_vec())),
                fetch: None,
                sensitive: true,
            });
        }
        let content = ev_str(vals, "content")?;
        let source = ev_str(vals, "source")?;
        match (content, source) {
            (Some((c, sens)), None) => Ok(ContentSpec {
                bytes: Some(Zeroizing::new(c.into_bytes())),
                fetch: None,
                sensitive: sens,
            }),
            (None, Some((s, sens))) => {
                // The bytes come from the controller file this source names,
                // read once for the load (SR1, `crate::ctlfile`), never here.
                // They are as sensitive as the resource or the source text:
                // a sensitive variable that chooses the file makes its
                // content sensitive (S2-10; before SR1 the diff of such a
                // file was shown).
                let sensitive = sens || res.sensitive || res.derived_sensitive;
                let file = self.controller_file_of(res, &s, sensitive)?;
                let bytes = file.bytes().map_err(|why| {
                    let src = res.controller_file.as_ref();
                    if sensitive || src.is_none() {
                        redact_msg(&res.id, "cannot read source", &why.reason())
                    } else {
                        SinterError::apply(format!(
                            "{}: cannot read source {}: {}",
                            res.id,
                            src.map(|c| c.path().display().to_string())
                                .unwrap_or_default(),
                            why.reason()
                        ))
                    }
                })?;
                Ok(ContentSpec {
                    bytes: Some(Zeroizing::new(bytes.to_vec())),
                    fetch: None,
                    sensitive,
                })
            }
            (None, None) => Ok(ContentSpec {
                bytes: None,
                fetch: crate::fetch::of_values(&res.id, vals)?,
                sensitive: false,
            }),
            (Some(_), Some(_)) => Err(SinterError::schema(format!(
                "{}: content and source are mutually exclusive",
                res.id
            ))),
        }
    }

    /// The parent path check that apply runs before every file, directory and
    /// link mutation (DESIGN §23), run by plan for a planned change, so that a
    /// refusal apply would make is reported by plan instead of a change.
    ///
    /// The check only observes (`stat`, `getfattr`/`getfacl`). Its refusal is
    /// certain only when no earlier planned change can alter what plan
    /// observed (`PlannedEffects`): then it is this resource's error and the
    /// plan fails (exit 4) with the reason apply would give. Otherwise the
    /// change stands, and the returned note says that apply decides.
    /// `Ok(None)`: the check passed.
    fn plan_parent_check(&mut self, res: &FrozenResource, path: &str) -> Result<Option<String>> {
        let refusal = match self.fs.check_trusted_parents_observed(path) {
            Ok(_) => return Ok(None),
            Err(e) if e.kind == crate::error::ErrorKind::Indeterminate => return Err(e),
            Err(e) => e,
        };
        match self.planned_effect_on_walk(path) {
            None if res.sensitive || res.derived_sensitive => Err(redact_msg(
                &res.id,
                "Sinter's parent path check would refuse this change at apply",
                "see the apply result",
            )),
            None => Err(SinterError::apply(format!(
                "{}: {} (plan: Sinter's parent path check would refuse this change at apply)",
                res.id, refusal.message
            ))),
            Some(why) => Ok(Some(self.deferral_text(&refusal, &why))),
        }
    }

    /// The earlier planned change that can alter what the parent walk of
    /// `path` observed, if any. v1.22.0 P2C-F01, P2D-F04: when the target
    /// has no `/usr/bin/getfattr`, apply looks for it again only after a
    /// `package` resource that installs `attr`, so only such an earlier
    /// resource can change the outcome. Without one the plan reports the
    /// refusal as certain, whatever else runs before.
    fn planned_effect_on_walk(&self, path: &str) -> Option<String> {
        if self.fs.lacks_getfattr() && self.planned.attr_install.is_none() {
            return None;
        }
        self.planned.affecting(path)
    }

    /// The plan text of a walk refusal that apply decides.
    fn deferral_text(&self, refusal: &SinterError, why: &str) -> String {
        match &self.planned.attr_install {
            Some(by)
                if self.fs.lacks_getfattr()
                    && crate::target_deps::is_missing_getfattr(&refusal.message) =>
            {
                crate::target_deps::missing_getfattr_deferral(by)
            }
            _ => format!(
                "parent path check deferred to apply: {} ({})",
                refusal.message, why
            ),
        }
    }

    /// L-1. The refusal an observation gets when the parent walk does not
    /// accept the path: nothing of the path was observed. Like
    /// [`Self::plan_parent_check`], plan reports the refusal apply would give
    /// unless an earlier planned change can alter what the walk saw, in which
    /// case the resource is Unknown (nothing is guessed about it).
    fn observation_refusal(
        &self,
        res: &FrozenResource,
        path: &str,
        refusal: SinterError,
    ) -> SinterError {
        if self.opts.mode != Mode::Plan {
            return refusal;
        }
        match self.planned_effect_on_walk(path) {
            None if res.sensitive || res.derived_sensitive => redact_msg(
                &res.id,
                "Sinter's parent path check would refuse this change at apply",
                "see the apply result",
            ),
            None => SinterError::apply(format!(
                "{}: {} (plan: Sinter's parent path check would refuse this change at apply)",
                res.id, refusal.message
            )),
            Some(why) => SinterError::unknown(format!(
                "{}; nothing at the path was observed",
                self.deferral_text(&refusal, &why)
            )),
        }
    }

    /// The entry directly in a shared directory was not there when the gate
    /// looked, although it had just been observed: it changed, and whatever
    /// appeared since was not vetted. Nothing is read; a sensitive resource
    /// names no path.
    fn vanished(&self, res: &FrozenResource) -> SinterError {
        if res.sensitive || res.derived_sensitive {
            redact_msg(
                &res.id,
                "the entry changed during observation",
                "see the apply result",
            )
        } else {
            SinterError::apply(format!(
                "{}: the entry changed during observation (it was not there when it was \
                 checked); run again",
                res.id
            ))
        }
    }

    /// Apply, directly in a shared directory (FS2-A1): the entry about to be
    /// changed or removed is the one that was observed. The walk's gate has
    /// just judged the entry, and a trusted principal's entry cannot be
    /// replaced by anyone else; this second look makes the check explicit and
    /// fails closed if the entry is not the observed object (a different inode,
    /// owner or type). Elsewhere it does nothing.
    fn confirm_same_entry(
        &mut self,
        res: &FrozenResource,
        path: &str,
        observed: &Stat,
    ) -> Result<()> {
        if !self.fs.shared_parent() {
            return Ok(());
        }
        let cur = self.fs.inspect(path)?;
        let same = cur.kind == observed.kind
            && cur.dev == observed.dev
            && cur.ino == observed.ino
            && cur.uid == observed.uid;
        if same {
            return Ok(());
        }
        if res.sensitive || res.derived_sensitive {
            Err(redact_msg(
                &res.id,
                "the entry is not the one that was observed",
                "see the apply result",
            ))
        } else {
            Err(SinterError::apply(format!(
                "{}: target drift detected at {} before the change; refusing",
                res.id, path
            )))
        }
    }

    /// `stat` of a managed path, observed only through a parent path the walk
    /// accepted (as the account inside another account's tree). A parent that
    /// does not exist yet means the path is absent; a refused parent means
    /// nothing is observed.
    pub(crate) fn observe_stat(&mut self, res: &FrozenResource, path: &str) -> Result<Stat> {
        match self.fs.observed_stat(path)? {
            Observed::Value(st) => Ok(st),
            Observed::ParentAbsent => Ok(absent_stat()),
            Observed::Refused(e) => Err(self.observation_refusal(res, path, e)),
            // `observed_stat` reports an absent entry as its own `Stat`.
            Observed::Gone => Ok(absent_stat()),
        }
    }

    /// Content digest of a regular file seen by [`Self::observe_stat`].
    fn observe_sha256(&mut self, res: &FrozenResource, path: &str) -> Result<Option<String>> {
        match self.fs.observed(path, |fs| fs.sha256(path))? {
            Observed::Value(sha) => Ok(sha),
            Observed::ParentAbsent => Err(SinterError::apply(format!(
                "{}: a parent of {} disappeared during observation",
                res.id, path
            ))),
            Observed::Gone => Err(self.vanished(res)),
            Observed::Refused(e) => Err(self.observation_refusal(res, path, e)),
        }
    }

    /// Target text of a symlink seen by [`Self::observe_stat`].
    pub(crate) fn observe_readlink(&mut self, res: &FrozenResource, path: &str) -> Result<String> {
        match self.fs.observed(path, |fs| fs.readlink(path))? {
            Observed::Value(t) => Ok(t),
            Observed::ParentAbsent => Err(SinterError::apply(format!(
                "{}: a parent of {} disappeared during observation",
                res.id, path
            ))),
            Observed::Gone => Err(self.vanished(res)),
            Observed::Refused(e) => Err(self.observation_refusal(res, path, e)),
        }
    }

    /// Plan-time privilege note (FS-0d) for a change that creates, replaces
    /// or removes `path`: see [`TargetFs::plan_write_note`]. Only a note, never
    /// an error and never a new status; a sensitive resource names no path.
    fn plan_privilege_note(&self, res: &FrozenResource, path: &str) -> Option<String> {
        let note = self.fs.plan_write_note(path)?;
        if res.sensitive || res.derived_sensitive {
            Some("needs root: the target user cannot write to the parent directory".to_string())
        } else {
            Some(note)
        }
    }

    /// COM-04: in plan, an owner/group that does not exist yet while an
    /// earlier resource (typically the package whose scriptlet creates the
    /// account) is still to be applied gets a pointer to the supported way:
    /// declare the account first. The error itself is unchanged.
    fn package_account_hint(&self, e: SinterError, kind: &str) -> SinterError {
        if self.opts.mode != Mode::Plan
            || self.planned.opaque.is_none()
            || !e.message.starts_with(&format!("unknown {}", kind))
        {
            return e;
        }
        SinterError {
            message: format!(
                "{} (plan cannot see an account that an earlier resource such as a package \
                 creates; name it in that package's creates_accounts.{}s, or declare the {} with a {} \
                 resource before that resource, using the attributes the package uses)",
                e.message, kind, kind, kind
            ),
            ..e
        }
    }

    /// Resolve a file `owner` name to a uid. In plan, an account that an
    /// explicit direct dependency creates is deferred (Unknown) instead of
    /// being an error; everywhere else an unknown account stays an error.
    fn resolve_owner(&mut self, res: &FrozenResource, spec: &str, sensitive: bool) -> Result<u32> {
        match self.fs.resolve_uid_sensitive(spec, sensitive) {
            Ok(uid) => Ok(uid),
            Err(e) => {
                if let Some(deferred) = self.defer_owner_for_dependency(res, "user", spec, &e)? {
                    return Err(deferred);
                }
                Err(if sensitive {
                    redact_msg(&res.id, "unknown user", "resolution failed")
                } else {
                    self.package_account_hint(e, "user")
                })
            }
        }
    }

    /// Group counterpart of [`Self::resolve_owner`].
    fn resolve_owner_group(
        &mut self,
        res: &FrozenResource,
        spec: &str,
        sensitive: bool,
    ) -> Result<u32> {
        match self.fs.resolve_gid_sensitive(spec, sensitive) {
            Ok(gid) => Ok(gid),
            Err(e) => {
                if let Some(deferred) = self.defer_owner_for_dependency(res, "group", spec, &e)? {
                    return Err(deferred);
                }
                Err(if sensitive {
                    redact_msg(&res.id, "unknown group", "resolution failed")
                } else {
                    self.package_account_hint(e, "group")
                })
            }
        }
    }

    pub(crate) fn file_meta(
        &mut self,
        res: &FrozenResource,
        vals: &BTreeMap<String, EvalVal>,
        existing: ObjKind,
        content_sensitive: bool,
    ) -> Result<MetaSpec> {
        let owner = ev_str(vals, "owner")?;
        let group = ev_str(vals, "group")?;
        let mode = match vals.get("mode") {
            None => None,
            Some(v) => match &v.val {
                None => {
                    return Err(SinterError::unknown(format!(
                        "{}: mode could not be evaluated (unknown)",
                        res.id
                    )))
                }
                Some(Value::Null) => None,
                Some(Value::Str(s)) => Some(
                    parse_mode(s)
                        .map_err(|e| SinterError::schema(format!("{}: {}", res.id, e.message)))?,
                ),
                Some(other) => {
                    return Err(SinterError::schema(format!(
                        "{}: mode must be a string, got {}",
                        res.id,
                        other.type_name()
                    )))
                }
            },
        };
        let is_existing = existing != ObjKind::Absent;
        let manage_owner = owner.is_some();
        let manage_group = group.is_some();
        let manage_mode = mode.is_some();
        let meta_sensitive = content_sensitive || res.sensitive || res.derived_sensitive;

        let owner_uid = if let Some((spec, sens)) = &owner {
            let sensitive = *sens || meta_sensitive;
            Some(self.resolve_owner(res, spec, sensitive)?)
        } else if is_existing {
            None // preserve
        } else {
            Some(self.fs.target_uid)
        };

        let group_gid = if let Some((spec, sens)) = &group {
            let sensitive = *sens || meta_sensitive;
            Some(self.resolve_owner_group(res, spec, sensitive)?)
        } else if is_existing {
            None // preserve
        } else if let Some(uid) = owner_uid {
            if uid == self.fs.target_uid {
                Some(self.fs.target_gid)
            } else {
                let psens = owner.as_ref().is_some_and(|(_, sens)| *sens) || meta_sensitive;
                let primary = self.fs.primary_gid_of_uid_sensitive(uid, psens);
                Some(primary.map_err(|e| {
                    if meta_sensitive {
                        redact_msg(&res.id, "unknown primary group", "resolution failed")
                    } else {
                        e
                    }
                })?)
            }
        } else {
            Some(self.fs.target_gid)
        };

        let mode_final = if let Some(m) = mode {
            Some(m)
        } else if is_existing {
            None // preserve
        } else if content_sensitive {
            Some(0o600)
        } else {
            Some(0o644)
        };

        Ok(MetaSpec {
            owner_uid,
            group_gid,
            mode: mode_final,
            manage_owner,
            manage_group,
            manage_mode,
        })
    }

    /// Security metadata of the file a content replacement replaces, refused
    /// when it cannot be preserved or cannot be inspected. Shared by plan and
    /// apply, so both judge a replacement the same way.
    fn replacement_xattrs(
        &mut self,
        res: &FrozenResource,
        path: &str,
        stat: &Stat,
    ) -> Result<Xattrs> {
        let xattrs: Xattrs = if stat.kind == ObjKind::File {
            if self.fs.fault() == Some("uninspectable_metadata") {
                Xattrs {
                    attrs: BTreeMap::new(),
                    inspected: false,
                }
            } else {
                self.fs.xattrs(path)?
            }
        } else {
            Xattrs {
                attrs: BTreeMap::new(),
                inspected: true,
            }
        };
        if let Some(bad) = xattrs.unsafe_attr() {
            return Err(SinterError::apply(format!(
                "{}: refusing content replacement of {} because it carries {} that cannot be safely preserved",
                res.id, path, bad
            )));
        }
        if !xattrs.inspected {
            // v1.22.0 P2C-F01: a missing program is said as such; the
            // refusal is the same.
            if self.fs.lacks_getfattr() {
                return Err(SinterError::apply(format!(
                    "{}: refusing content replacement: {}",
                    res.id,
                    self.fs.missing_getfattr_refusal(path)
                )));
            }
            return Err(SinterError::apply(format!(
                "{}: cannot inspect security metadata of {}; refusing content replacement",
                res.id, path
            )));
        }
        Ok(xattrs)
    }

    /// Apply removes only an empty directory (`rmdir`). Plan observes whether
    /// the directory has entries now; a non-empty one is this resource's error
    /// unless an earlier planned change can touch the directory or anything
    /// below it (`PlannedEffects`), in which case the returned note says apply
    /// decides. Run only for a directory whose parent path check passed.
    fn plan_rmdir_check(&mut self, res: &FrozenResource, path: &str) -> Result<Option<String>> {
        let has_entries = match self.fs.dir_has_entries(path)? {
            Some(h) => h,
            None => {
                return Ok(Some(format!(
                    "could not list {}; apply decides whether it is empty",
                    path
                )))
            }
        };
        if !has_entries {
            return Ok(None);
        }
        match self.planned.affecting_subtree(path) {
            Some(why) => Ok(Some(format!(
                "directory {} is not empty now; apply removes it only if it is empty by then ({})",
                path, why
            ))),
            None if res.sensitive || res.derived_sensitive => Err(redact_msg(
                &res.id,
                "apply would fail to remove a directory that is not empty",
                "Sinter removes only empty directories",
            )),
            None => Err(SinterError::apply(format!(
                "{}: directory {} is not empty; Sinter removes only empty directories \
                 (remove its entries first) (plan: apply would fail to remove it)",
                res.id, path
            ))),
        }
    }

    /// Plan counterpart of the replacement refusal of
    /// [`Self::replacement_xattrs`], shaped like [`Self::plan_parent_check`]:
    /// a refusal is certain only when no earlier planned change can touch the
    /// file (`PlannedEffects`), and is then this resource's error with apply's
    /// reason; otherwise the returned note says apply decides. Run only for a
    /// file whose parent path check passed.
    fn plan_replacement_check(
        &mut self,
        res: &FrozenResource,
        path: &str,
        stat: &Stat,
    ) -> Result<Option<String>> {
        let refusal = match self.replacement_xattrs(res, path, stat) {
            Ok(_) => return Ok(None),
            Err(e) if e.kind == crate::error::ErrorKind::Indeterminate => return Err(e),
            Err(e) => e,
        };
        match self.planned.affecting(path) {
            None if res.sensitive || res.derived_sensitive => Err(redact_msg(
                &res.id,
                "Sinter's security metadata check would refuse this replacement at apply",
                "see the apply result",
            )),
            None => Err(SinterError::apply(format!(
                "{} (plan: Sinter's security metadata check would refuse this change at apply)",
                refusal.message
            ))),
            Some(why) => Ok(Some(format!(
                "security metadata check deferred to apply: {} ({})",
                refusal.message, why
            ))),
        }
    }

    /// DESIGN §63.2, for plan and apply alike, after the parent walk: when the
    /// walk accepted the direct parent under the allowance writable-parent, only a
    /// whole file published through the staging script is allowed. A
    /// metadata-only change (`chown`/`chmod` by path would follow a link
    /// swapped in after the check) and a `validate` command (it reads the
    /// staged file by its path, which another account could swap in that
    /// directory) are refused. Does nothing when the walk did not use the
    /// exception.
    fn writable_parent_check(
        &self,
        res: &FrozenResource,
        path: &str,
        publishes: bool,
        validates: bool,
    ) -> Result<()> {
        let refusal = if !publishes {
            self.fs
                .writable_refusal(path, "a change of owner, group or mode alone")
        } else {
            None
        };
        let refusal = refusal.or_else(|| {
            validates
                .then(|| {
                    self.fs.writable_refusal(
                        path,
                        "a validate command (it reads the staged file by its path, which other \
                         accounts could replace there)",
                    )
                })
                .flatten()
        });
        match refusal {
            Some(e) => Err(SinterError::apply(format!("{}: {}", res.id, e.message))),
            None => Ok(()),
        }
    }

    /// The content rule package-trust (safe-system-config-edit §3) for one
    /// change of `path`: the findings of `after` that the content before the
    /// change does not have refuse the change unless the allowance is in
    /// effect for `res` (then the use is recorded). The content before is
    /// what a partial edit read (`read`), nothing for an absent file, and
    /// otherwise the file as it is now, read only here and only for a trust
    /// configuration path. A file that cannot be read for this (too large,
    /// withheld in a directory others can write to, or unreadable) counts
    /// as empty: every finding of `after` is then new. The refusal names
    /// the file, the section, entry or key and the rule, never a value; a
    /// sensitive resource's names no path.
    fn package_trust_check(
        &mut self,
        res: &FrozenResource,
        path: &str,
        stat: &Stat,
        read: Option<&[u8]>,
        after: &[u8],
        sensitive: bool,
    ) -> Result<()> {
        use crate::allowance::RiskRule;
        let Some(format) = crate::pkgtrust::format_of(path) else {
            return Ok(());
        };
        let current: Option<Vec<u8>> = match (read, stat.kind) {
            (Some(_), _) | (None, ObjKind::Absent) => None,
            (None, _) if stat.size > PARTIAL_EDIT_MAX_BYTES || self.fs.content_withheld(path) => {
                None
            }
            (None, _) => match self.fs.observed(path, |fs| fs.read_file(path)) {
                Ok(Observed::Value(b)) => Some(b),
                Ok(_) => None,
                Err(e) if e.kind == crate::error::ErrorKind::Indeterminate => return Err(e),
                Err(_) => None,
            },
        };
        let before = read.or(current.as_deref());
        let findings = crate::pkgtrust::new_findings(format, before, after);
        if findings.is_empty() {
            return Ok(());
        }
        let file = format!("{} {}", res.type_, path);
        let reason = if sensitive {
            crate::pkgtrust::describe(&findings, None)
        } else {
            crate::pkgtrust::describe(&findings, Some(&file))
        };
        if self.use_allowance(res, RiskRule::PackageTrust, &reason) {
            return Ok(());
        }
        let msg = format!(
            "{}: {} (rule package-trust). {}",
            res.id,
            reason,
            self.allowance_hint(res, RiskRule::PackageTrust)
        );
        Err(SinterError::apply(if self.opts.mode == Mode::Plan {
            format!(
                "{} (plan: Sinter's package trust check would refuse this change at apply)",
                msg
            )
        } else {
            msg
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn file_present(
        &mut self,
        res: &FrozenResource,
        path: &str,
        stat: Stat,
        desired_content: Option<Zeroizing<Vec<u8>>>,
        // The content is downloaded by the target (`desired_content` is then
        // `None`): only its digest is known here.
        fetch: Option<&crate::fetch::Fetch>,
        sensitive: bool,
        meta: MetaSpec,
        input: &Option<ManagerInput>,
        validate: Option<&ValidateSpec>,
        // Partial edits only: the bytes the desired content was computed
        // from. The file must still hold them.
        read: Option<&[u8]>,
    ) -> Result<ResourceResult> {
        let read_sha = read.map(sha256_hex);
        let read_sha = read_sha.as_deref();
        // The content may be sensitive only at run time (it comes from a
        // register or a secret): what the filesystem layer refuses from here on
        // must then name no path or uid either (the dispatcher resets this).
        if sensitive {
            self.fs.set_redact(true);
        }
        // Determine whether the object type is acceptable.
        match stat.kind {
            ObjKind::Absent | ObjKind::File => {}
            ObjKind::Symlink => {
                return Err(SinterError::apply(format!(
                    "{}: {} is a symlink; refusing to follow it",
                    res.id, path
                )))
            }
            other => {
                return Err(SinterError::apply(format!(
                    "{}: {} exists as {}; refusing to replace",
                    res.id,
                    path,
                    other.describe()
                )))
            }
        }

        // Resolve the effective desired bytes.
        let effective: Option<Zeroizing<Vec<u8>>> = match &desired_content {
            Some(c) => Some(c.clone()),
            None => {
                if stat.kind == ObjKind::Absent && fetch.is_none() {
                    Some(Zeroizing::new(Vec::new()))
                } else {
                    None // preserve existing content
                }
            }
        };

        // Compute current vs desired content change. Comparison uses remote
        // sha256 so arbitrarily large files can be compared without pulling
        // their full contents onto the controller.
        let desired_sha = match fetch {
            Some(f) => Some(f.sha256.clone()),
            None => effective.as_ref().map(|b| sha256_hex(b)),
        };
        let content_changed = match (&desired_sha, stat.kind) {
            (Some(_), ObjKind::Absent) => true,
            // DESIGN §63.2: in plan, below a directory others can write to,
            // the digest of a partial edit is the digest of the one read the
            // edit was computed from (no second read: nothing else depends on
            // content there, since no diff is shown). Apply reads again: that
            // read is the check that the file still holds those bytes.
            (Some(_), ObjKind::File)
                if self.opts.mode == Mode::Plan
                    && read_sha.is_some()
                    && self.fs.content_withheld(path) =>
            {
                read_sha != desired_sha.as_deref()
            }
            (Some(_), ObjKind::File) => {
                let remote = self.observe_sha256(res, path)?;
                if let Some(read) = read_sha {
                    if remote.as_deref() != Some(read) {
                        return Err(SinterError::apply(format!(
                            "{}: {} changed since it was read; refusing to replace it (nothing was written, run again)",
                            res.id,
                            if sensitive { "the file" } else { path }
                        )));
                    }
                }
                remote.as_deref() != desired_sha.as_deref()
            }
            (None, _) => false,
            _ => false,
        };

        // Compute metadata change.
        let mut meta_changed = false;
        if let Some(uid) = meta.owner_uid {
            if meta.manage_owner && stat.uid != uid {
                meta_changed = true;
            }
        }
        if let Some(gid) = meta.group_gid {
            if meta.manage_group && stat.gid != gid {
                meta_changed = true;
            }
        }
        if let Some(m) = meta.mode {
            if meta.manage_mode && (stat.mode & 0o7777) != m {
                meta_changed = true;
            }
        }

        let need_mutation = content_changed || meta_changed || stat.kind == ObjKind::Absent;

        // v1.18.0 MIG-E4 (design §11.3): `on_conflict: refuse` of a `file`
        // leaves an existing object that differs untouched, in plan and in
        // apply, before any change.
        if res.type_ == "file"
            && stat.kind == ObjKind::File
            && need_mutation
            && crate::model::on_conflict_refuses(&res.with)
        {
            return Err(conflict_error(res, path, sensitive));
        }

        // v1.22.0 (safe-system-config-edit §3): a change of a package trust
        // configuration file that weakens package trust needs the allowance
        // package-trust, in plan and again in apply on the content that is
        // published.
        if content_changed {
            if let Some(after) = effective.as_ref() {
                self.package_trust_check(res, path, &stat, read, after, sensitive)?;
            }
        }

        if self.opts.mode == Mode::Plan {
            if !need_mutation {
                return Ok(unchanged_result(res, "file already matches desired state"));
            }
            let parent_note = self.plan_parent_check(res, path)?;
            self.writable_parent_check(
                res,
                path,
                content_changed || stat.kind == ObjKind::Absent,
                validate.is_some(),
            )?;
            let existing_owner = (stat.kind == ObjKind::File).then_some(stat.uid);
            let explicit_owner = meta.manage_owner.then_some(meta.owner_uid).flatten();
            if let Some(e) = self
                .fs
                .tree_owner_conflict(path, explicit_owner, existing_owner)
            {
                return Err(e);
            }
            if let Some(e) = self.fs.shared_owner_conflict(path, explicit_owner) {
                return Err(e);
            }
            let parents_trusted = parent_note.is_none();
            let note = match parent_note {
                None if content_changed && stat.kind == ObjKind::File => {
                    self.plan_replacement_check(res, path, &stat)?
                }
                note => note,
            };
            let mut r = changed_result_sensitive(res, sensitive);
            if content_changed {
                // Content/existence change of recognized manager input;
                // metadata-only changes never create manager pending state.
                self.record_manager_change(res, input);
                let desired = effective.clone().unwrap_or_default();
                // Only fetch current bytes when a text diff is actually
                // possible: non-sensitive and within the diff size bound.
                let within = fetch.is_none()
                    && desired.len() <= crate::diff::MAX_DIFF_LINE_BYTES
                    && stat.size as usize <= crate::diff::MAX_DIFF_LINE_BYTES;
                // DESIGN §63.2: directly in a directory other accounts can
                // write to, the existing file may be any file another account
                // renamed there (a root-only one included): its content is
                // never shown, only the sizes.
                let withheld = stat.kind == ObjKind::File && self.fs.content_withheld(path);
                if withheld && !sensitive {
                    r.notes.push(WITHHELD_DIFF_NOTE.to_string());
                }
                // Current bytes are read only through a parent path the
                // check accepted.
                let cur_bytes = if stat.kind == ObjKind::File
                    && !sensitive
                    && !withheld
                    && within
                    && parents_trusted
                {
                    Some(self.fs.read_file(path)?)
                } else {
                    None
                };
                if sensitive {
                    r.diff = Some(Diff {
                        body: DiffBody::Redacted,
                    });
                    r.notes.push("content diff redacted (sensitive)".into());
                } else if cur_bytes.is_some() {
                    r.diff = Some(crate::diff::content_diff(
                        cur_bytes.as_deref(),
                        &desired,
                        false,
                    ));
                } else {
                    let to_come = match fetch {
                        Some(f) => f.describe(),
                        None => crate::diff::format_bytes(Some(desired.as_slice())),
                    };
                    let current = if withheld {
                        format!("{} bytes, content differs (not shown)", stat.size)
                    } else if stat.kind == ObjKind::File {
                        format!("{} bytes", stat.size)
                    } else {
                        "absent".to_string()
                    };
                    r.diff = Some(Diff {
                        body: DiffBody::Summary {
                            current,
                            desired: to_come,
                        },
                    });
                }
            } else {
                // Metadata change: report the actual current and desired values.
                let current = format!(
                    "mode={} owner={} group={}",
                    mode_to_string(stat.mode),
                    stat.uid,
                    stat.gid
                );
                let desired = format!(
                    "mode={} owner={} group={}",
                    mode_to_string(meta.mode.unwrap_or(stat.mode)),
                    meta.owner_uid.unwrap_or(stat.uid),
                    meta.group_gid.unwrap_or(stat.gid)
                );
                r.diff = Some(Diff {
                    body: DiffBody::Summary { current, desired },
                });
            }
            // A change of the content does not hide one of the mode or the
            // owner: both are in the plan (v1.23.0).
            if content_changed && !sensitive {
                let mut parts: Vec<String> = Vec::new();
                let mut say = |name: &str, now: String, then: Option<String>| {
                    if let Some(then) = then.filter(|t| *t != now) {
                        parts.push(format!("{name} {now} -> {then}"));
                    }
                };
                if stat.kind == ObjKind::File {
                    say(
                        "mode",
                        mode_to_string(stat.mode & 0o7777),
                        meta.mode.filter(|_| meta.manage_mode).map(mode_to_string),
                    );
                    say(
                        "owner",
                        stat.uid.to_string(),
                        meta.owner_uid
                            .filter(|_| meta.manage_owner)
                            .map(|u| u.to_string()),
                    );
                    say(
                        "group",
                        stat.gid.to_string(),
                        meta.group_gid
                            .filter(|_| meta.manage_group)
                            .map(|g| g.to_string()),
                    );
                    if !parts.is_empty() {
                        // Notes need --verbose; this must not be missed.
                        r.reason = Some(format!("also changes: {}", parts.join(", ")));
                    }
                }
            }
            r.notes.extend(note);
            if content_changed
                && fetch.is_some()
                && !self.fs.executable_present(crate::fetch::CURL, sensitive)?
            {
                // Visible without --verbose: the apply needs it.
                let missing = format!(
                    "{} is not on the managed host now; the download needs it (package curl)",
                    crate::fetch::CURL
                );
                r.reason = Some(match r.reason.take() {
                    Some(said) => format!("{said}; {missing}"),
                    None => missing,
                });
            }
            if stat.kind == ObjKind::Absent || content_changed {
                // Creating or replacing a file writes its parent directory;
                // a metadata-only change does not.
                r.notes.extend(self.plan_privilege_note(res, path));
            }
            return Ok(r);
        }

        // Apply mode.
        if !need_mutation {
            return Ok(unchanged_result(res, "file already matches desired state"));
        }

        self.fs.check_trusted_parents(path)?;
        self.writable_parent_check(
            res,
            path,
            content_changed || stat.kind == ObjKind::Absent,
            validate.is_some(),
        )?;
        self.fs.reject_final_symlink(path)?;
        if stat.kind != ObjKind::Absent {
            self.confirm_same_entry(res, path, &stat)?;
        }
        let existing_owner = (stat.kind == ObjKind::File).then_some(stat.uid);
        let explicit_owner = meta.manage_owner.then_some(meta.owner_uid).flatten();
        if let Some(e) = self
            .fs
            .tree_owner_conflict(path, explicit_owner, existing_owner)
        {
            return Err(e);
        }
        if let Some(e) = self.fs.shared_owner_conflict(path, explicit_owner) {
            return Err(e);
        }
        // Defaults for a new entry were fixed before the walk knew whose tree
        // this is: inside another account's tree they are that account's.
        let mut meta = meta;
        if stat.kind == ObjKind::Absent {
            let (default_uid, default_gid) = self.fs.default_owner();
            if !meta.manage_owner {
                meta.owner_uid = Some(default_uid);
            }
            if !meta.manage_group && !meta.manage_owner {
                meta.group_gid = Some(default_gid);
            }
        }

        // Capture current object for metadata preservation and xattr checks.
        let (existing_uid, existing_gid, existing_mode) = if stat.kind == ObjKind::File {
            (stat.uid, stat.gid, stat.mode)
        } else {
            // A new file belongs to the invocation, or inside another
            // account's tree to that account.
            let (uid, gid) = self.fs.default_owner();
            (uid, gid, 0o644)
        };

        // Determine which metadata to enforce.
        let enforce_uid = meta.owner_uid.unwrap_or(existing_uid);
        let enforce_gid = meta.group_gid.unwrap_or(existing_gid);
        let enforce_mode = meta.mode.unwrap_or(existing_mode);

        if content_changed || stat.kind == ObjKind::Absent {
            let xattrs = self.replacement_xattrs(res, path, &stat)?;
            let bytes = effective.clone().unwrap_or_default();
            let outcome = self.publish_file(
                res,
                path,
                &bytes,
                fetch,
                enforce_uid,
                enforce_gid,
                enforce_mode,
                &xattrs,
                stat,
                sensitive,
                validate,
            )?;

            match outcome {
                PublishOutcome::Indeterminate(reason) => {
                    let mut r = changed_result_sensitive(res, sensitive);
                    r.execution = Execution::Indeterminate;
                    r.change = Change::Possible;
                    r.verification = Verification::Unknown;
                    r.reason = Some(reason);
                    Ok(r)
                }
                PublishOutcome::FailedBeforePublish(reason) => {
                    let mut r = changed_result_sensitive(res, sensitive);
                    r.execution = Execution::Failed;
                    r.change = Change::None;
                    r.verification = Verification::NotPerformed;
                    r.reason = Some(reason);
                    Ok(r)
                }
                PublishOutcome::ValidationIndeterminate(reason) => {
                    // Validation was unresolved, so the publication was never
                    // dispatched: the destination is unchanged. The command's
                    // own completion is unknown, so execution is Indeterminate.
                    let mut r = changed_result_sensitive(res, sensitive);
                    r.execution = Execution::Indeterminate;
                    r.change = Change::None;
                    r.verification = Verification::NotPerformed;
                    r.reason = Some(reason);
                    Ok(r)
                }
                PublishOutcome::FailedAfterPublish(reason) => {
                    self.record_manager_change(res, input);
                    let mut r = changed_result_sensitive(res, sensitive);
                    r.execution = Execution::Failed;
                    r.change = Change::Changed;
                    r.verification = Verification::Failed;
                    r.reason = Some(reason);
                    Ok(r)
                }
                done @ (PublishOutcome::Published | PublishOutcome::PublishedLeft(_)) => {
                    self.record_manager_change(res, input);
                    // Re-observe and verify. Publication already happened, so a
                    // failure to re-observe must NOT be reported as change:none:
                    // the mutation is known to have occurred.
                    let mut r = changed_result_sensitive(res, sensitive);
                    r.change = Change::Changed;
                    // A harmless empty staging directory left in place does not
                    // undo the publication; it is reported beside it.
                    if let PublishOutcome::PublishedLeft(note) = done {
                        r.notes.push(note);
                    }
                    match self.verify_file(
                        res,
                        path,
                        desired_sha.as_deref(),
                        enforce_uid,
                        enforce_gid,
                        enforce_mode,
                        sensitive,
                    ) {
                        Ok(v) => {
                            if v.verification == Verification::Failed {
                                r.execution = Execution::Failed;
                                r.verification = Verification::Failed;
                                r.reason = v.reason;
                            } else {
                                r.verification = v.verification;
                                r.reason = None;
                            }
                        }
                        Err(e) if e.kind == crate::error::ErrorKind::Indeterminate => {
                            // Publication is a known mutation; verification is
                            // unknown. Change stays Changed.
                            r.execution = Execution::Indeterminate;
                            r.verification = Verification::Unknown;
                            r.reason = Some(format!(
                                "publication succeeded but re-observation was indeterminate: {}",
                                e.message
                            ));
                        }
                        Err(e) => {
                            r.execution = Execution::Failed;
                            r.verification = Verification::Unknown;
                            r.reason = Some(format!(
                                "publication succeeded but re-observation failed: {}",
                                e.message
                            ));
                        }
                    }
                    Ok(r)
                }
            }
        } else {
            // Metadata-only change. Ownership is applied before mode so set-ID
            // bits are not transiently held while owned by the wrong principal.
            // Every successful step is recorded so a later failure can never be
            // reported as change:none. Typed error state is preserved.
            let mut mutated = false;
            let mut failure: Option<SinterError> = None;
            let permit = self.fs.mutation_permit()?;

            if stat.uid != enforce_uid || stat.gid != enforce_gid {
                match self.fs.chown(&permit, path, enforce_uid, enforce_gid) {
                    Ok(()) => mutated = true,
                    Err(e) => failure = Some(e),
                }
            }
            if failure.is_none() && (stat.mode & 0o7777) != enforce_mode {
                match self.fs.chmod(&permit, path, enforce_mode) {
                    Ok(()) => mutated = true,
                    Err(e) => failure = Some(e),
                }
            }

            if let Some(e) = failure {
                return Ok(metadata_failure(res, e, mutated));
            }

            // Controlled injection: force a failure between a successful chown
            // and the chmod step, producing a genuine partial mutation.
            if self.fs.fault() == Some("fail_chmod_after_chown") && mutated {
                let mut r = changed_result_sensitive(res, sensitive);
                r.execution = Execution::Failed;
                r.change = Change::Changed;
                r.verification = Verification::NotPerformed;
                r.reason = Some("injected failure after chown, before chmod".into());
                return Ok(r);
            }

            let v = match self.verify_file(
                res,
                path,
                None,
                enforce_uid,
                enforce_gid,
                enforce_mode,
                sensitive,
            ) {
                Ok(v) => v,
                Err(e) => {
                    // Metadata mutation already completed. Verification failure
                    // must not erase the known change.
                    let mut r = changed_result_sensitive(res, sensitive);
                    r.change = Change::Changed;
                    if e.kind == crate::error::ErrorKind::Indeterminate {
                        r.execution = Execution::Indeterminate;
                        r.verification = Verification::Unknown;
                    } else {
                        r.execution = Execution::Failed;
                        r.verification = Verification::Failed;
                    }
                    r.reason = Some(format!(
                        "metadata mutation succeeded but re-observation failed: {}",
                        e.message
                    ));
                    return Ok(r);
                }
            };
            let mut r = changed_result_sensitive(res, sensitive);
            r.verification = v.verification;
            if v.verification == Verification::Failed {
                r.execution = Execution::Failed;
                r.change = if mutated {
                    Change::Changed
                } else {
                    Change::None
                };
                r.reason = v.reason;
            } else if mutated {
                r.change = Change::Changed;
            }
            Ok(r)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_file(
        &mut self,
        res: &FrozenResource,
        path: &str,
        bytes: &[u8],
        fetch: Option<&crate::fetch::Fetch>,
        uid: u32,
        gid: u32,
        mode: u32,
        xattrs: &Xattrs,
        observed: Stat,
        sensitive: bool,
        validate: Option<&ValidateSpec>,
    ) -> Result<PublishOutcome> {
        let (dir, _name) = parent_and_name(path);
        // Revalidate the protected parent and final path before writing any
        // staging bytes, and confirm the final object still matches what was
        // observed so that publication identity is established. The permit
        // comes first: it may have to record a handler.
        let permit = self.fs.mutation_permit()?;
        self.fs.check_trusted_parents(path)?;
        // FS-2. A new entry in a shared directory is published exclusively
        // (`ln -T`): another account may create the name at any moment, and
        // a rename would replace what it created. Everything else is
        // published by a rename, which is safe because what is replaced is an
        // entry of a trusted principal that nobody else can replace.
        let exclusive = self.fs.shared_parent() && observed.kind == ObjKind::Absent;
        let cur = self.fs.inspect(path)?;
        if cur.kind == ObjKind::Symlink {
            return Ok(PublishOutcome::FailedBeforePublish(format!(
                "{}: final path {} became a symlink before publication; refusing",
                res.id, path
            )));
        }
        if !same_object_identity(&observed, &cur) {
            return Ok(PublishOutcome::FailedBeforePublish(format!(
                "{}: target drift detected at {} before publication; refusing",
                res.id, path
            )));
        }
        if !self.fs.same_filesystem(&dir, path)? {
            return Ok(PublishOutcome::FailedBeforePublish(format!(
                "{}: atomic same-filesystem publication unavailable for {}",
                res.id, path
            )));
        }

        // Staging lives in a fresh private directory beside the final path
        // (FS-2): one call of the fixed staging script makes it, proves it is
        // Sinter's own, and writes the content, owner, mode and extended
        // attributes into it. It is never reached again by a name that
        // another account could have swapped (DESIGN §23.4).
        let stage_identity = self.fs.tree_identity().cloned();
        let pairs: Vec<(String, String)> = xattrs
            .preserved_attrs()
            .map(|(n, v)| (n.clone(), v.clone()))
            .collect();
        let step = match fetch {
            None => self
                .fs
                .stage_file(&permit, &dir, path, bytes, mode, uid, gid, &pairs),
            Some(f) => {
                match self
                    .fs
                    .stage_fetch(&permit, &dir, path, f, mode, uid, gid, &pairs)
                {
                    Ok(Ok(step)) => Ok(step),
                    Ok(Err(NotFetched { why, cleanup })) => {
                        let what = if sensitive {
                            "the file was not changed: the download failed (details withheld: sensitive resource)".to_string()
                        } else {
                            format!(
                                "{path} was not changed: the download of {} failed: {why}",
                                f.url
                            )
                        };
                        return Ok(PublishOutcome::FailedBeforePublish(format!(
                            "{}: {what} ({})",
                            res.id,
                            cleanup_phrase(&cleanup)
                        )));
                    }
                    Err(e) => Err(e),
                }
            }
        };
        let staged = match step {
            Ok(StageStep::Staged(s)) => s,
            Ok(StageStep::Rejected(reason)) => {
                return Ok(PublishOutcome::FailedBeforePublish(format!(
                    "{}: {} cannot be written through a staging directory here: {}",
                    res.id, path, reason
                )));
            }
            Err(e) => {
                // Destination was never published. Typed uncertainty is
                // preserved: Indeterminate preparation is not a definite
                // ordinary failure.
                if e.kind == crate::error::ErrorKind::Indeterminate {
                    return Ok(PublishOutcome::Indeterminate(format!(
                        "{}: staging preparation completion is unknown: {}",
                        res.id, e.message
                    )));
                }
                return Ok(PublishOutcome::FailedBeforePublish(format!(
                    "{}: staging preparation failed: {}",
                    res.id, e.message
                )));
            }
        };

        // Controlled failure-injection point (required by DESIGN §34.5).
        if self.fs.fault() == Some("before_publish") {
            let cleanup = self.fs.discard_staged(&permit, &staged);
            return Ok(PublishOutcome::FailedBeforePublish(format!(
                "{}: injected failure before publication ({})",
                res.id,
                cleanup_phrase(&cleanup)
            )));
        }

        // Controlled injection: the rename was dispatched but its completion is
        // unknown. This must be reported as indeterminate/possible, not as a
        // plain failure with change:none.
        if self.fs.fault() == Some("indeterminate_publish") {
            return Ok(PublishOutcome::Indeterminate(format!(
                "{}: injected indeterminate publication result",
                res.id
            )));
        }

        // Pre-publication validation (DESIGN §24.6): the command runs against
        // the STAGED file only, before the final name is touched. A failure, an
        // unknown result, or a signal refuses the content and leaves the
        // destination exactly as it was.
        if let Some(spec) = validate {
            match self.run_validate(&permit, &staged, spec, sensitive)? {
                ValidateOutcome::Accepted => {}
                ValidateOutcome::Rejected(reason) => {
                    let cleanup = self.fs.discard_staged(&permit, &staged);
                    return Ok(PublishOutcome::FailedBeforePublish(format!(
                        "{}: the new content for {} was refused by its validate command: {} ({})",
                        res.id,
                        if sensitive { "[redacted]" } else { path },
                        reason,
                        cleanup_phrase(&cleanup)
                    )));
                }
                ValidateOutcome::Unresolved(reason) => {
                    // Do not clean up: the validator may still be running.
                    return Ok(PublishOutcome::ValidationIndeterminate(format!(
                        "{}: validation of the new content for {} is unresolved and nothing was \
                         published: {}",
                        res.id,
                        if sensitive { "[redacted]" } else { path },
                        reason
                    )));
                }
            }
        }

        // Revalidate once more immediately before the publication. The
        // staging directory exists from here on (FS2-L1): whatever this
        // revalidation says, nothing has been published yet, so the staging
        // Sinter made is removed before the outcome is returned. The original
        // reason is kept as it was; a cleanup that fails is added to it.
        let revalidated = match self.fs.check_trusted_parents(path) {
            Ok(()) => self.fs.inspect(path),
            Err(e) => Err(e),
        };
        let pre = match revalidated {
            Ok(pre) => pre,
            Err(mut e) => {
                // A failed walk dropped the tree identity: take the staging
                // down as the account that made it. The script proves, by the
                // identity it recorded, that the directory is still the one
                // Sinter made, and removes it by name only where nobody else
                // can rename entries.
                self.fs.resume_identity(stage_identity);
                let cleanup = self.fs.discard_staged(&permit, &staged);
                if !cleanup.is_clean() {
                    e.message = format!(
                        "{} (staging cleanup failed: {} may remain; {})",
                        e.message,
                        staged.path(),
                        cleanup.describe()
                    );
                }
                return Err(e);
            }
        };
        if pre.kind == ObjKind::Symlink || !same_object_identity(&observed, &pre) {
            let cleanup = self.fs.discard_staged(&permit, &staged);
            return Ok(PublishOutcome::FailedBeforePublish(format!(
                "{}: target drift detected at {} immediately before publication; refusing ({})",
                res.id,
                path,
                cleanup_phrase(&cleanup)
            )));
        }

        let (_, name) = parent_and_name(path);
        let kind = if exclusive {
            PublishKind::New
        } else {
            PublishKind::Replace
        };
        let step = match self.fs.publish_staged(&permit, &staged, kind, &name) {
            Ok(step) => step,
            Err(e) => {
                // Classify publication completion BEFORE any cleanup. An
                // indeterminate publication must not trigger cleanup that
                // could destroy evidence or rewrite the publication fact.
                if e.kind == crate::error::ErrorKind::Indeterminate {
                    // If the publication is already known to have mutated
                    // (typed mutation state), it occurred: report after-publish.
                    if e.mutation == MutationState::Changed {
                        return Ok(PublishOutcome::FailedAfterPublish(format!(
                            "{}: publication completed but completion was abnormal: {}",
                            res.id, e.message
                        )));
                    }
                    return Ok(PublishOutcome::Indeterminate(format!(
                        "{}: publication completion is unknown: {}",
                        res.id, e.message
                    )));
                }
                return Err(e);
            }
        };
        match step {
            PublishStep::NotPublished { cleanup, why } => {
                // Nothing was published and nothing was replaced. Say why,
                // without reading what is there.
                if exclusive {
                    let taken =
                        matches!(self.fs.inspect(path), Ok(st) if st.kind != ObjKind::Absent);
                    let why = if taken {
                        "was created by another process after Sinter looked; Sinter did not \
                         replace it (run again)"
                            .to_string()
                    } else {
                        format!("could not be created exclusively: {}", why)
                    };
                    return Ok(PublishOutcome::FailedBeforePublish(format!(
                        "{}: {} {} ({})",
                        res.id,
                        path,
                        why,
                        cleanup_phrase(&cleanup)
                    )));
                }
                // A definite rename failure left the destination unchanged
                // (the atomic replace did not take effect).
                Ok(PublishOutcome::FailedBeforePublish(format!(
                    "{}: publication rename failed before publication: {} ({})",
                    res.id,
                    why,
                    cleanup_phrase(&cleanup)
                )))
            }
            PublishStep::Rejected(reason) => Ok(PublishOutcome::FailedBeforePublish(format!(
                "{}: the staging directory {} was not proven to be Sinter's own and nothing was \
                 published: {} (it is left as it is)",
                res.id,
                staged.path(),
                reason
            ))),
            PublishStep::Published(cleanup) => {
                // The name exists. What became of the staging directory is a
                // separate fact: it never undoes the publication, and only a
                // second name left behind (or an unknown state) is a failure
                // that needs a person.
                if cleanup.needs_attention() {
                    return Ok(PublishOutcome::FailedAfterPublish(format!(
                        "{}: published successfully but staging directory {} could not be \
                         removed ({}){}",
                        res.id,
                        staged.path(),
                        cleanup.describe(),
                        if exclusive {
                            "; it holds a second name for the new file, which Sinter refuses \
                             until that name is removed"
                        } else {
                            ""
                        }
                    )));
                }
                if self.fs.fault() == Some("after_publish") {
                    return Ok(PublishOutcome::FailedAfterPublish(
                        "injected verification failure after publication".into(),
                    ));
                }
                match cleanup {
                    Cleanup::Left(_) => Ok(PublishOutcome::PublishedLeft(cleanup.describe())),
                    _ => Ok(PublishOutcome::Published),
                }
            }
        }
    }

    /// Run a `file`/`template`/`file_merge` resource's pre-publication validation command
    /// against the staged payload file and classify its result (DESIGN §24.6).
    ///
    /// The command is argv-only (no shell): `program` `args…` with the staged
    /// file path where an argument places `{{ staged }}`, or as the last
    /// argument when none does. It never sees the production path. A
    /// definite non-success is `Rejected` (nothing is published); a timeout,
    /// lost response or signal is `Unresolved` (nothing is published, and the
    /// staging is left for evidence). A sensitive resource's command output is
    /// never placed in the reason.
    fn run_validate(
        &mut self,
        permit: &crate::targetfs::MutationPermit,
        staged: &crate::targetfs::StagedObject,
        spec: &ValidateSpec,
        sensitive: bool,
    ) -> Result<ValidateOutcome> {
        if !spec.program.starts_with('/') {
            return Err(SinterError::apply(format!(
                "the validate program must be an absolute path{}",
                if sensitive { " (value redacted)" } else { "" }
            )));
        }
        let mut req = ExecRequest::new(&spec.program);
        // COM-07: the staged path goes where the recipe placed `{{ staged }}`
        // (`--config-file={{ staged }}`), or last when it placed none.
        req.args = spec.argv_for(&staged.payload_path());
        req.env = baseline_env(self.fs.home_env());
        req.sensitive = sensitive;
        req.timeout_secs = spec.timeout_secs;
        let out = match self.fs.exec(permit, &req) {
            Ok(o) => o,
            Err(e) => {
                // No validation command completed; the content is refused.
                return Ok(ValidateOutcome::Rejected(if sensitive {
                    "the validation command could not be run".to_string()
                } else {
                    format!("the validation command could not be run: {}", e.message)
                }));
            }
        };
        match out.completion {
            Completion::Exited(0) => Ok(ValidateOutcome::Accepted),
            Completion::Exited(c) => {
                if sensitive {
                    Ok(ValidateOutcome::Rejected(format!(
                        "the validation command exited {}",
                        c
                    )))
                } else if !spec.show_output {
                    Ok(ValidateOutcome::Rejected(format!(
                        "the validation command exited {}; its output is not shown, because it \
                         may quote lines of the file this resource does not manage{}",
                        c,
                        crate::fsaccess::sudo_rs_reason(&String::from_utf8_lossy(&out.stderr))
                            .filter(|_| spec.program.ends_with("/visudo"))
                            .map(|why| format!(" ({why})"))
                            .unwrap_or_default()
                    )))
                } else {
                    let detail = String::from_utf8_lossy(&out.stderr);
                    let detail = detail.trim();
                    let detail = crate::diff::sanitize_line(detail);
                    let detail = if detail.chars().count() > 200 {
                        format!("{}…", detail.chars().take(200).collect::<String>())
                    } else {
                        detail
                    };
                    Ok(ValidateOutcome::Rejected(if detail.is_empty() {
                        format!("the validation command exited {}", c)
                    } else {
                        format!("the validation command exited {}: {}", c, detail)
                    }))
                }
            }
            Completion::Signaled(s) => Ok(ValidateOutcome::Rejected(format!(
                "the validation command was terminated by signal {}",
                s
            ))),
            Completion::Indeterminate { reason, .. } => {
                Ok(ValidateOutcome::Unresolved(if sensitive {
                    "the validation command did not complete".to_string()
                } else {
                    format!("the validation command did not complete: {}", reason)
                }))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_file(
        &mut self,
        res: &FrozenResource,
        path: &str,
        desired_sha: Option<&str>,
        uid: u32,
        gid: u32,
        mode: u32,
        _sensitive: bool,
    ) -> Result<ResourceResult> {
        if self.fs.fault() == Some("reobserve_fail") {
            return Err(SinterError::apply(
                "injected re-observation failure after publication",
            ));
        }
        let st = self.fs.inspect(path)?;
        if st.kind != ObjKind::File {
            let mut r = changed_result(res);
            r.verification = Verification::Failed;
            r.reason = Some(format!("{} is not a regular file after publication", path));
            return Ok(r);
        }
        if let Some(want_sha) = desired_sha {
            // Verify content with a remote digest so empty files and large files
            // are both checked correctly without a full transfer.
            let got_sha = self.fs.sha256(path)?;
            if got_sha.as_deref() != Some(want_sha) {
                let mut r = changed_result(res);
                r.verification = Verification::Failed;
                r.reason = Some("published content does not match desired content".into());
                return Ok(r);
            }
        }
        if st.uid != uid || st.gid != gid || (st.mode & 0o7777) != mode {
            let mut r = changed_result(res);
            r.verification = Verification::Failed;
            r.reason = Some(format!(
                "metadata mismatch after publication: got uid={} gid={} mode={}, wanted uid={} gid={} mode={}",
                st.uid,
                st.gid,
                mode_to_string(st.mode),
                uid,
                gid,
                mode_to_string(mode)
            ));
            return Ok(r);
        }
        let mut r = changed_result(res);
        r.verification = Verification::Verified;
        Ok(r)
    }

    // -----------------------------------------------------------------------
    // directory
    // -----------------------------------------------------------------------
    /// The directories above `path` that do not exist, top down (empty when
    /// the parent exists). Read-only. The first component that exists but is
    /// not a directory ends the list: the parent path check refuses it.
    fn missing_parents(&mut self, res: &FrozenResource, path: &str) -> Result<Vec<String>> {
        // The parent exists and the usual walk accepts it: nothing is
        // missing, and no ancestor is observed on its own (inside a shared
        // directory that would judge an ancestor as an entry, which the
        // walk for the directory itself does not).
        if self.fs.check_trusted_parents_observed(path).is_ok() {
            return Ok(Vec::new());
        }
        let mut missing = Vec::new();
        for dir in ancestor_dirs(path) {
            if !missing.is_empty() {
                missing.push(dir);
                continue;
            }
            if self.observe_stat(res, &dir)?.kind == ObjKind::Absent {
                missing.push(dir);
            }
        }
        Ok(missing)
    }

    /// `directory` with `parents: true` (DESIGN §49.3): create every missing
    /// directory above `path`, top down. Each is created with a plain
    /// `mkdir` (never `-p`) only after the parent path check accepted
    /// everything above it, then set to mode 0755 and the owner of the
    /// account the operation runs as, and re-observed. A directory that
    /// already exists is never changed. `created` lists what was made, also
    /// when a later step fails.
    fn create_parents(
        &mut self,
        res: &FrozenResource,
        path: &str,
        created: &mut Vec<String>,
    ) -> Result<()> {
        // Nothing is missing (see `missing_parents`).
        if self.fs.check_trusted_parents(path).is_ok() {
            return Ok(());
        }
        for dir in ancestor_dirs(path) {
            if dir == "/" {
                continue;
            }
            let st = self.observe_stat(res, &dir)?;
            match st.kind {
                ObjKind::Dir => continue,
                ObjKind::Absent => {}
                other => {
                    return Err(SinterError::apply(format!(
                        "{}: parent path {} exists as {}; refusing to create below it",
                        res.id,
                        dir,
                        other.describe()
                    )))
                }
            }
            self.fs.check_trusted_parents(&dir)?;
            if let Some(e) = self.fs.tree_owner_conflict(&dir, None, None) {
                return Err(e);
            }
            if let Some(e) = self.fs.shared_owner_conflict(&dir, None) {
                return Err(e);
            }
            let permit = self.fs.mutation_permit()?;
            // Created 0700 by the `mkdir` call itself and opened to 0755
            // only once it is owned as intended: it is never visible with
            // the mode a permissive umask would give.
            self.fs.mkdir_private(&permit, &dir)?;
            created.push(dir.clone());
            let (uid, gid) = self.fs.default_owner();
            self.fs.set_metadata(&dir, 0o755, uid, gid)?;
            let now = self.fs.inspect(&dir)?;
            if now.kind != ObjKind::Dir
                || now.mode & 0o7777 != 0o755
                || now.uid != uid
                || now.gid != gid
            {
                return Err(SinterError::apply(format!(
                    "{}: parent directory {} is not as it was created; refusing to continue",
                    res.id, dir
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn run_directory(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<ResourceResult> {
        let path = res
            .path
            .clone()
            .ok_or_else(|| SinterError::schema(format!("{}: directory missing path", res.id)))?;
        let vals = self.eval_with(res, item)?;
        let state = ev_str(&vals, "state")?
            .map(|(s, _)| s)
            .unwrap_or_else(|| "present".to_string());
        if state != "present" && state != "absent" {
            return Err(SinterError::schema(format!(
                "{}: directory state must be present or absent",
                res.id
            )));
        }
        let stat = self.observe_stat(res, &path)?;

        if state == "absent" {
            return match stat.kind {
                ObjKind::Absent => Ok(unchanged_result(res, "directory is already absent")),
                ObjKind::Dir => {
                    if self.opts.mode == Mode::Plan {
                        let note = match self.plan_parent_check(res, &path)? {
                            None => self.plan_rmdir_check(res, &path)?,
                            note => note,
                        };
                        let mut r = changed_result(res);
                        r.diff = Some(Diff {
                            body: DiffBody::Summary {
                                current: "directory".into(),
                                desired: "absent".into(),
                            },
                        });
                        r.notes.extend(note);
                        r.notes.extend(self.plan_privilege_note(res, &path));
                        return Ok(r);
                    }
                    let permit = self.fs.mutation_permit()?;
                    self.fs.check_trusted_parents(&path)?;
                    self.confirm_same_entry(res, &path, &stat)?;
                    let re = self.fs.inspect(&path)?;
                    if re.kind != ObjKind::Dir {
                        return Err(SinterError::apply(format!(
                            "{}: target drift detected before removal of {}",
                            res.id, path
                        )));
                    }
                    // Only empty directories may be removed.
                    match self.fs.rmdir(&permit, &path) {
                        Ok(()) => self.verify_absent(res, &path),
                        Err(e) => {
                            let mut r = changed_result(res);
                            r.execution = if e.kind == crate::error::ErrorKind::Indeterminate {
                                Execution::Indeterminate
                            } else {
                                Execution::Failed
                            };
                            r.change = match e.mutation {
                                MutationState::None => Change::None,
                                MutationState::Changed => Change::Changed,
                                MutationState::Possible => Change::Possible,
                            };
                            r.reason = Some(format!(
                                "directory {} is not empty or could not be removed: {}",
                                path, e.message
                            ));
                            Ok(r)
                        }
                    }
                }
                other => Err(SinterError::apply(format!(
                    "{}: cannot remove {} of type {}",
                    res.id,
                    path,
                    other.describe()
                ))),
            };
        }

        // present
        if let Some(u) = crate::unpack::of_values(&res.id, &vals)? {
            return self.run_unpacked(res, &vals, &path, &stat, &u);
        }
        let parents = matches!(res.with.get("parents"), Some(Value::Bool(true)));
        match stat.kind {
            ObjKind::Absent => {
                let meta = self.dir_meta(res, &vals, ObjKind::Absent)?;
                if self.opts.mode == Mode::Plan {
                    // `parents: true`: the parent path check is made for the
                    // first directory that does not exist (everything above
                    // it exists and is judged as always); the directories
                    // from there down are created by apply.
                    let missing = if parents {
                        self.missing_parents(res, &path)?
                    } else {
                        Vec::new()
                    };
                    let note = match missing.first() {
                        Some(first) => {
                            let note = self.plan_parent_check(res, first)?;
                            // Later resources below a created parent are
                            // planned against this change.
                            self.planned.paths.push((first.clone(), res.id.clone()));
                            note
                        }
                        None => self
                            .plan_parent_check(res, &path)
                            .map_err(|e| parents_hint(e, parents))?,
                    };
                    let explicit = meta.manage_owner.then_some(meta.owner_uid).flatten();
                    // What apply checks, in apply's order. With missing
                    // parents the walk plan made is the one for the first of
                    // them: that directory is judged as apply will create it
                    // (no declared owner). The declared directory then lies
                    // in a parent apply has just created, 0755 and owned by
                    // the account it runs as, which plan cannot walk yet;
                    // apply makes that check for real.
                    let (subject, owner) = match missing.first() {
                        Some(first) => (first.as_str(), None),
                        None => (path.as_str(), explicit),
                    };
                    if let Some(e) = self.fs.tree_owner_conflict(subject, owner, None) {
                        return Err(e);
                    }
                    if let Some(e) = self.fs.shared_owner_conflict(subject, owner) {
                        return Err(e);
                    }
                    // The declared directory lies in the same account tree as
                    // the first created parent: who may own an entry there is
                    // known already, and apply refuses the same owner.
                    if !missing.is_empty() {
                        if let Some(e) = self.fs.tree_owner_conflict(&path, explicit, None) {
                            return Err(e);
                        }
                    }
                    let mut r = changed_result(res);
                    r.diff = Some(Diff {
                        body: DiffBody::Summary {
                            current: "absent".into(),
                            desired: "directory".into(),
                        },
                    });
                    r.notes.extend(note);
                    if !missing.is_empty() {
                        r.notes.push(format!(
                            "apply also creates the missing parent directories {} (mode 0755, owned by the account apply runs as; existing directories are not changed)",
                            missing.join(", ")
                        ));
                    }
                    r.notes.extend(self.plan_privilege_note(res, &path));
                    return Ok(r);
                }
                // `parents: true`: create what is missing above the
                // directory, top down, each one only below parents the path
                // check accepts. A failure after a parent was created is a
                // failure that reports the change.
                let mut created: Vec<String> = Vec::new();
                if parents {
                    // Before anything is created: an owner the account tree of
                    // the first missing parent does not allow for the declared
                    // directory is refused now, so a refusal never leaves
                    // created parents behind (the check plan makes).
                    let missing = self.missing_parents(res, &path)?;
                    if let Some(first) = missing.first() {
                        self.fs
                            .check_trusted_parents_observed(first)
                            .map_err(|e| parents_hint(e, parents))?;
                        let explicit = meta.manage_owner.then_some(meta.owner_uid).flatten();
                        if let Some(e) = self.fs.tree_owner_conflict(&path, explicit, None) {
                            return Err(e);
                        }
                    }
                    if let Err(e) = self.create_parents(res, &path, &mut created) {
                        if created.is_empty() {
                            return Err(e);
                        }
                        let mut r = changed_result(res);
                        r.execution = if e.kind == crate::error::ErrorKind::Indeterminate {
                            Execution::Indeterminate
                        } else {
                            Execution::Failed
                        };
                        r.change = Change::Changed;
                        r.verification = Verification::NotPerformed;
                        r.reason = Some(format!(
                            "{} (the parent directories {} were created before this failure)",
                            e.message,
                            created.join(", ")
                        ));
                        return Ok(r);
                    }
                }
                let parents_made = !created.is_empty();
                let leaf_checks = (|| {
                    self.fs
                        .check_trusted_parents(&path)
                        .map_err(|e| parents_hint(e, parents))?;
                    let explicit = meta.manage_owner.then_some(meta.owner_uid).flatten();
                    if let Some(e) = self.fs.tree_owner_conflict(&path, explicit, None) {
                        return Err(e);
                    }
                    if let Some(e) = self.fs.shared_owner_conflict(&path, explicit) {
                        return Err(e);
                    }
                    Ok(())
                })();
                if let Err(e) = leaf_checks {
                    if !parents_made {
                        return Err(e);
                    }
                    let mut r = changed_result(res);
                    r.execution = Execution::Failed;
                    r.change = Change::Changed;
                    r.verification = Verification::NotPerformed;
                    r.reason = Some(format!(
                        "{} (the parent directories {} were created before this failure)",
                        e.message,
                        created.join(", ")
                    ));
                    return Ok(r);
                }
                let permit = self.fs.mutation_permit()?;
                if let Err(e) = self.fs.mkdir(&permit, &path) {
                    let mut r = changed_result(res);
                    r.execution = if e.kind == crate::error::ErrorKind::Indeterminate {
                        Execution::Indeterminate
                    } else {
                        Execution::Failed
                    };
                    r.change = if parents_made {
                        Change::Changed
                    } else if e.kind == crate::error::ErrorKind::Indeterminate {
                        Change::Possible
                    } else {
                        Change::None
                    };
                    r.verification = if r.execution == Execution::Indeterminate {
                        Verification::Unknown
                    } else {
                        Verification::NotPerformed
                    };
                    r.reason = Some(e.message);
                    return Ok(r);
                }
                let mode = meta.mode.unwrap_or(0o755);
                // What the recipe leaves open is the invocation's owner, or
                // inside another account's tree that account (the defaults in
                // `meta` were fixed before the walk knew whose tree this is).
                let (default_uid, default_gid) = self.fs.default_owner();
                let uid = if meta.manage_owner {
                    meta.owner_uid.unwrap_or(default_uid)
                } else {
                    default_uid
                };
                let gid = if meta.manage_group || meta.manage_owner {
                    meta.group_gid.unwrap_or(default_gid)
                } else {
                    default_gid
                };
                if let Err(e) = self.fs.set_metadata(&path, mode, uid, gid) {
                    // mkdir already succeeded. Later metadata uncertainty must
                    // not erase the known directory creation.
                    let _ = &permit;
                    return Ok(metadata_failure(res, e, true));
                }
                match self.verify_directory(res, &path, uid, gid, mode) {
                    Ok(v) => {
                        // A required verification mismatch is a failed resource
                        // (DESIGN §17/§30). Mutation already occurred.
                        if v.verification == Verification::Failed {
                            let mut r = v;
                            r.execution = Execution::Failed;
                            Ok(r)
                        } else {
                            Ok(v)
                        }
                    }
                    Err(e) => Ok(post_mutation_failure(res, e)),
                }
            }
            ObjKind::Dir => {
                let meta = self.dir_meta(res, &vals, ObjKind::Dir)?;
                let uid = meta.owner_uid.unwrap_or(stat.uid);
                let gid = meta.group_gid.unwrap_or(stat.gid);
                let mode = meta.mode.unwrap_or(stat.mode & 0o7777);
                let changed = (meta.manage_owner && stat.uid != uid)
                    || (meta.manage_group && stat.gid != gid)
                    || (meta.manage_mode && (stat.mode & 0o7777) != mode);
                if !changed {
                    return Ok(unchanged_result(
                        res,
                        "directory already matches desired state",
                    ));
                }
                if crate::model::on_conflict_refuses(&res.with) {
                    return Err(conflict_error(res, &path, res.sensitive));
                }
                if self.opts.mode == Mode::Plan {
                    let note = self.plan_parent_check(res, &path)?;
                    let explicit = meta.manage_owner.then_some(meta.owner_uid).flatten();
                    if let Some(e) = self.fs.tree_owner_conflict(&path, explicit, Some(stat.uid)) {
                        return Err(e);
                    }
                    if let Some(e) = self.fs.shared_owner_conflict(&path, explicit) {
                        return Err(e);
                    }
                    let mut r = changed_result(res);
                    r.diff = Some(Diff {
                        body: DiffBody::Summary {
                            current: format!(
                                "mode={} owner={} group={}",
                                mode_to_string(stat.mode),
                                stat.uid,
                                stat.gid
                            ),
                            desired: format!(
                                "mode={} owner={} group={}",
                                mode_to_string(mode),
                                uid,
                                gid
                            ),
                        },
                    });
                    r.notes.extend(note);
                    return Ok(r);
                }
                self.fs.check_trusted_parents(&path)?;
                self.confirm_same_entry(res, &path, &stat)?;
                let explicit = meta.manage_owner.then_some(meta.owner_uid).flatten();
                if let Some(e) = self.fs.tree_owner_conflict(&path, explicit, Some(stat.uid)) {
                    return Err(e);
                }
                if let Some(e) = self.fs.shared_owner_conflict(&path, explicit) {
                    return Err(e);
                }
                let mut mutated = false;
                let permit = self.fs.mutation_permit()?;
                if let Err(e) = self.fs.chown(&permit, &path, uid, gid) {
                    return Ok(metadata_failure(res, e, mutated));
                }
                mutated = true;
                if let Err(e) = self.fs.chmod(&permit, &path, mode) {
                    return Ok(metadata_failure(res, e, mutated));
                }
                match self.verify_directory(res, &path, uid, gid, mode) {
                    Ok(v) => {
                        // A required verification mismatch is a failed resource
                        // (DESIGN §17/§30). Mutation already occurred.
                        if v.verification == Verification::Failed {
                            let mut r = v;
                            r.execution = Execution::Failed;
                            Ok(r)
                        } else {
                            Ok(v)
                        }
                    }
                    Err(e) => Ok(post_mutation_failure(res, e)),
                }
            }
            other => Err(SinterError::apply(format!(
                "{}: {} exists as {}; refusing to manage as directory",
                res.id,
                path,
                other.describe()
            ))),
        }
    }

    /// `directory` with `archive`: made once from the archive, compared with
    /// its record afterwards, never replaced (`crate::unpack`).
    fn run_unpacked(
        &mut self,
        res: &FrozenResource,
        vals: &BTreeMap<String, EvalVal>,
        path: &str,
        stat: &Stat,
        u: &crate::unpack::Unpack,
    ) -> Result<ResourceResult> {
        let differs = |what: &str| {
            Err(SinterError::apply(format!(
                "{}: {path} is not the unpacked archive: {what}. An existing directory is never replaced (nothing was changed; unpack into a new one, such as NAME-VERSION, or remove this one first)",
                res.id
            )))
        };
        match stat.kind {
            ObjKind::Absent => {}
            ObjKind::Dir => {
                return match self.unpacked(res, vals, path, u)? {
                    crate::unpack::Found::Same => {
                        Ok(unchanged_result(res, "directory is the unpacked archive"))
                    }
                    crate::unpack::Found::Other(what) => differs(what),
                };
            }
            other => return differs(other.describe()),
        }
        let plan = self.opts.mode == Mode::Plan;
        let note = if plan {
            self.plan_parent_check(res, path)?
        } else {
            self.fs.check_trusted_parents(path)?;
            None
        };
        let UnpackMeta {
            mode,
            uid,
            gid,
            owner,
        } = self.unpack_metadata(res, vals)?;
        if let Some(e) = self.fs.tree_owner_conflict(path, owner, None) {
            return Err(e);
        }
        if self.fs.shared_parent() {
            return Err(SinterError::apply(format!(
                "{}: an archive is not unpacked in a directory that other accounts can write to",
                res.id
            )));
        }
        if plan {
            let mut r = changed_result(res);
            r.diff = Some(Diff {
                body: DiffBody::Summary {
                    current: "absent".into(),
                    desired: u.describe(),
                },
            });
            r.notes.extend(note);
            r.notes.push(
                "whether the archive is there and can be unpacked safely is known only at apply"
                    .to_string(),
            );
            r.notes.extend(self.plan_privilege_note(res, path));
            return Ok(r);
        }
        let permit = self.fs.mutation_permit()?;
        self.confirm_same_entry(res, path, stat)?;
        if let UnpackStep::NotUnpacked(why) = self.fs.unpack(&permit, path, u, mode, uid, gid)? {
            return Err(SinterError::apply(
                if res.sensitive || res.derived_sensitive {
                    format!(
                        "{}: the archive was not unpacked (details withheld: sensitive resource)",
                        res.id
                    )
                } else {
                    format!("{}: {} was not unpacked: {why}", res.id, u.archive)
                },
            ));
        }
        let mut r = self.verify_directory(res, path, uid, gid, mode)?;
        if r.verification == Verification::Verified {
            match self.fs.unpacked(path, u, mode, uid, gid) {
                Ok(crate::unpack::Found::Same) => {}
                Ok(crate::unpack::Found::Other(what)) => {
                    r.verification = Verification::Failed;
                    r.reason = Some(format!("after unpacking the directory is {what}"));
                }
                Err(e) => return Ok(post_mutation_failure(res, e)),
            }
        }
        if r.verification == Verification::Failed {
            r.execution = Execution::Failed;
        }
        Ok(r)
    }

    /// Whether the directory at `path` is what `u` gives with this resource's
    /// owner, group and mode. The parent is walked again: below a directory of
    /// another account the comparison runs as that account, as the unpacking
    /// did, and the default owner is that account.
    pub(crate) fn unpacked(
        &mut self,
        res: &FrozenResource,
        vals: &BTreeMap<String, EvalVal>,
        path: &str,
        u: &crate::unpack::Unpack,
    ) -> Result<crate::unpack::Found> {
        self.fs.check_trusted_parents(path)?;
        let found = self.unpack_metadata(res, vals).and_then(|m| {
            // Without `owner` nothing tells whose record it must be in a tree
            // any account may have made in a shared directory (FS-3 C-1).
            let conflict = match m.owner {
                None => self.fs.tree_owner_conflict(path, None, None),
                Some(_) => None,
            };
            match conflict {
                Some(e) => Err(e),
                None => self.fs.unpacked(path, u, m.mode, m.uid, m.gid),
            }
        });
        // As after every observation, nothing later inherits the account.
        self.fs.resume_identity(None);
        found
    }

    /// Mode, owner and group of an unpacked directory: those of a new
    /// directory with the same fields.
    fn unpack_metadata(
        &mut self,
        res: &FrozenResource,
        vals: &BTreeMap<String, EvalVal>,
    ) -> Result<UnpackMeta> {
        let meta = self.dir_meta(res, vals, ObjKind::Absent)?;
        let (default_uid, default_gid) = self.fs.default_owner();
        let uid = match meta.manage_owner {
            true => meta.owner_uid.unwrap_or(default_uid),
            false => default_uid,
        };
        let gid = match meta.manage_group || meta.manage_owner {
            true => meta.group_gid.unwrap_or(default_gid),
            false => default_gid,
        };
        Ok(UnpackMeta {
            mode: meta.mode.unwrap_or(0o755),
            uid,
            gid,
            owner: meta.manage_owner.then_some(uid),
        })
    }

    pub(crate) fn dir_meta(
        &mut self,
        res: &FrozenResource,
        vals: &BTreeMap<String, EvalVal>,
        existing: ObjKind,
    ) -> Result<MetaSpec> {
        let owner = ev_str(vals, "owner")?;
        let group = ev_str(vals, "group")?;
        let mode = match vals.get("mode") {
            None => None,
            Some(v) => match &v.val {
                None => {
                    return Err(SinterError::apply(format!(
                        "{}: mode could not be evaluated",
                        res.id
                    )))
                }
                Some(Value::Null) => None,
                Some(Value::Str(s)) => {
                    Some(parse_mode(s).map_err(|e| SinterError::schema(e.message))?)
                }
                Some(other) => {
                    return Err(SinterError::schema(format!(
                        "{}: mode must be a string, got {}",
                        res.id,
                        other.type_name()
                    )))
                }
            },
        };
        let is_existing = existing != ObjKind::Absent;
        let meta_sensitive = res.sensitive || res.derived_sensitive;
        let owner_uid = if let Some((spec, sens)) = &owner {
            let sensitive = *sens || meta_sensitive;
            Some(self.resolve_owner(res, spec, sensitive)?)
        } else if is_existing {
            None
        } else {
            Some(self.fs.target_uid)
        };
        let group_gid = if let Some((spec, sens)) = &group {
            let sensitive = *sens || meta_sensitive;
            Some(self.resolve_owner_group(res, spec, sensitive)?)
        } else if is_existing {
            None
        } else if let Some(uid) = owner_uid {
            if uid == self.fs.target_uid {
                Some(self.fs.target_gid)
            } else {
                let psens = owner.as_ref().is_some_and(|(_, sens)| *sens) || meta_sensitive;
                let primary = self.fs.primary_gid_of_uid_sensitive(uid, psens);
                Some(primary.map_err(|e| {
                    if meta_sensitive {
                        redact_msg(&res.id, "unknown primary group", "resolution failed")
                    } else {
                        e
                    }
                })?)
            }
        } else {
            Some(self.fs.target_gid)
        };
        let mode_final = if mode.is_some() {
            mode
        } else if is_existing {
            None
        } else {
            Some(0o755)
        };
        Ok(MetaSpec {
            owner_uid,
            group_gid,
            mode: mode_final,
            manage_owner: owner.is_some(),
            manage_group: group.is_some(),
            manage_mode: mode.is_some(),
        })
    }

    fn verify_directory(
        &mut self,
        res: &FrozenResource,
        path: &str,
        uid: u32,
        gid: u32,
        mode: u32,
    ) -> Result<ResourceResult> {
        let st = self.fs.inspect(path)?;
        if st.kind != ObjKind::Dir {
            let mut r = changed_result(res);
            r.verification = Verification::Failed;
            r.reason = Some(format!("{} is not a directory after mutation", path));
            return Ok(r);
        }
        if st.uid != uid || st.gid != gid || (st.mode & 0o7777) != mode {
            let mut r = changed_result(res);
            r.verification = Verification::Failed;
            r.reason = Some(format!(
                "directory metadata mismatch after mutation: got uid={} gid={} mode={}",
                st.uid,
                st.gid,
                mode_to_string(st.mode)
            ));
            return Ok(r);
        }
        let mut r = changed_result(res);
        r.verification = Verification::Verified;
        Ok(r)
    }

    // -----------------------------------------------------------------------
    // link
    // -----------------------------------------------------------------------
    pub(crate) fn run_link(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<ResourceResult> {
        let path = res
            .path
            .clone()
            .ok_or_else(|| SinterError::schema(format!("{}: link missing path", res.id)))?;
        let vals = self.eval_with(res, item)?;
        let state = ev_str(&vals, "state")?
            .map(|(s, _)| s)
            .unwrap_or_else(|| "present".to_string());
        if state != "present" && state != "absent" {
            return Err(SinterError::schema(format!(
                "{}: link state must be present or absent",
                res.id
            )));
        }
        let target = ev_str(&vals, "target")?;
        let input = self.classify_manager_input(res, &path, true)?;
        let stat = self.observe_stat(res, &path)?;

        if state == "absent" {
            return match stat.kind {
                ObjKind::Absent => Ok(unchanged_result(res, "link is already absent")),
                ObjKind::Symlink => {
                    if self.opts.mode == Mode::Plan {
                        let note = self.plan_parent_check(res, &path)?;
                        let cur = self.observe_readlink(res, &path)?;
                        self.record_manager_change(res, &input);
                        let mut r = changed_result(res);
                        r.diff = Some(Diff {
                            body: DiffBody::Summary {
                                current: format!("symlink -> {}", cur),
                                desired: "absent".to_string(),
                            },
                        });
                        r.notes.extend(note);
                        r.notes.extend(self.plan_privilege_note(res, &path));
                        return Ok(r);
                    }
                    let permit = self.fs.mutation_permit()?;
                    self.fs.check_trusted_parents(&path)?;
                    self.confirm_same_entry(res, &path, &stat)?;
                    self.fs.remove_symlink(&permit, &path)?;
                    self.record_manager_change(res, &input);
                    self.verify_absent(res, &path)
                }
                other => Err(SinterError::apply(format!(
                    "{}: {} is {}; refusing to remove as link",
                    res.id,
                    path,
                    other.describe()
                ))),
            };
        }

        let (target_val, target_sens) = target.ok_or_else(|| {
            SinterError::schema(format!("{}: link target is required when present", res.id))
        })?;
        if target_val.contains('\0') {
            return Err(SinterError::schema(format!(
                "{}: link target may not contain NUL",
                res.id
            )));
        }
        // DESIGN §31: derived/desired values from sensitive inputs stay sensitive.
        let link_sensitive = target_sens || res.sensitive || res.derived_sensitive;

        match stat.kind {
            ObjKind::Absent => {
                if self.opts.mode == Mode::Plan {
                    let note = self.plan_parent_check(res, &path)?;
                    self.record_manager_change(res, &input);
                    let mut r = changed_result_sensitive(res, link_sensitive);
                    r.notes.extend(note);
                    r.notes.extend(self.plan_privilege_note(res, &path));
                    let desired = if link_sensitive {
                        "symlink -> [redacted]".to_string()
                    } else {
                        format!("symlink -> {}", target_val)
                    };
                    r.diff = Some(Diff {
                        body: DiffBody::Summary {
                            current: "absent".to_string(),
                            desired,
                        },
                    });
                    return Ok(r);
                }
                let permit = self.fs.mutation_permit()?;
                self.fs.check_trusted_parents(&path)?;
                let left_note = self.fs.symlink_new(&permit, &target_val, &path)?;
                self.record_manager_change(res, &input);
                match self.verify_link(res, &path, &target_val, link_sensitive) {
                    Ok(mut v) => {
                        v.notes.extend(left_note);
                        // Required verification mismatch is a failed resource
                        // (DESIGN §17/§30). Mutation already occurred.
                        if v.verification == Verification::Failed {
                            let mut r = v;
                            r.execution = Execution::Failed;
                            Ok(r)
                        } else {
                            Ok(v)
                        }
                    }
                    Err(e) => Ok(post_mutation_failure_sensitive(res, e, link_sensitive)),
                }
            }
            ObjKind::Symlink => {
                let cur = self.observe_readlink(res, &path)?;
                if cur == target_val {
                    return Ok(unchanged_result(
                        res,
                        "symlink already points to desired target",
                    ));
                }
                if crate::model::on_conflict_refuses(&res.with) {
                    return Err(conflict_error(res, &path, link_sensitive));
                }
                if self.opts.mode == Mode::Plan {
                    let note = self.plan_parent_check(res, &path)?;
                    self.record_manager_change(res, &input);
                    let mut r = changed_result_sensitive(res, link_sensitive);
                    r.notes.extend(note);
                    r.notes.extend(self.plan_privilege_note(res, &path));
                    let desired = if link_sensitive {
                        "symlink -> [redacted]".to_string()
                    } else {
                        format!("symlink -> {}", target_val)
                    };
                    let current = if link_sensitive {
                        // Current target is not the secret, but keep presentation
                        // conservative when the desired side is sensitive.
                        format!("symlink -> {}", cur)
                    } else {
                        format!("symlink -> {}", cur)
                    };
                    r.diff = Some(Diff {
                        body: DiffBody::Summary { current, desired },
                    });
                    return Ok(r);
                }
                let permit = self.fs.mutation_permit()?;
                self.fs.check_trusted_parents(&path)?;
                let left_note = match self.fs.symlink_replace(&permit, &target_val, &path, &stat) {
                    Ok(note) => note,
                    Err(e) => {
                        if e.mutation == MutationState::Changed {
                            self.record_manager_change(res, &input);
                        }
                        return Err(e);
                    }
                };
                self.record_manager_change(res, &input);
                match self.verify_link(res, &path, &target_val, link_sensitive) {
                    Ok(mut v) => {
                        // A harmless empty staging directory left in place does
                        // not undo the publication; it is reported beside it.
                        v.notes.extend(left_note);
                        // Required verification mismatch is a failed resource
                        // (DESIGN §17/§30). Mutation already occurred.
                        if v.verification == Verification::Failed {
                            let mut r = v;
                            r.execution = Execution::Failed;
                            Ok(r)
                        } else {
                            Ok(v)
                        }
                    }
                    Err(e) => Ok(post_mutation_failure_sensitive(res, e, link_sensitive)),
                }
            }
            other => Err(SinterError::apply(format!(
                "{}: {} is {}; refusing to replace as symlink",
                res.id,
                path,
                other.describe()
            ))),
        }
    }

    fn verify_link(
        &mut self,
        res: &FrozenResource,
        path: &str,
        target: &str,
        sensitive: bool,
    ) -> Result<ResourceResult> {
        // Deterministic verification-failure injection (same class as
        // file `reobserve_fail`) used to prove the public result path.
        if self.fs.fault() == Some("link_verify_fail") {
            let mut r = changed_result_sensitive(res, sensitive);
            r.verification = Verification::Failed;
            r.reason = Some("injected link verification failure after mutation".into());
            return Ok(r);
        }
        let st = self.fs.inspect(path)?;
        if st.kind != ObjKind::Symlink {
            let mut r = changed_result_sensitive(res, sensitive);
            r.verification = Verification::Failed;
            r.reason = Some(format!("{} is not a symlink after mutation", path));
            return Ok(r);
        }
        let cur = self.fs.readlink(path)?;
        if cur != target {
            let mut r = changed_result_sensitive(res, sensitive);
            r.verification = Verification::Failed;
            // Never echo a sensitive desired target in the mismatch reason.
            r.reason = Some(if sensitive {
                "symlink target mismatch after mutation".to_string()
            } else {
                format!("symlink target mismatch: got {:?}", cur)
            });
            return Ok(r);
        }
        let mut r = changed_result_sensitive(res, sensitive);
        r.verification = Verification::Verified;
        Ok(r)
    }

    // -----------------------------------------------------------------------
    // template
    // -----------------------------------------------------------------------
    /// The rendering of a template body (text, and whether it is
    /// sensitive): the one function the template resource and the AB1
    /// applied digest use ([`crate::approved_plan`]). Unknown is an error
    /// here (plan, apply); audit tells it apart through
    /// [`Engine::render_template_body`].
    pub(crate) fn template_rendered(
        &self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
        template_text: &str,
    ) -> Result<(String, bool)> {
        match self.render_template_body(res, item, template_text) {
            Ok(TemplateOutcome::Text(s, sensitive)) => Ok((s, sensitive)),
            // An Unknown kind: plan shows the resource as unknown (a value
            // the body reads is known only after apply, for example a
            // register's `result.*`, v1.18.0 R1); apply refuses to change it
            // (`dispatch_resource`).
            Ok(TemplateOutcome::Unknown) => Err(SinterError::unknown(format!(
                "{}: template rendering produced Unknown",
                res.id
            ))),
            Err(f) => Err(SinterError::apply(format!(
                "{}: {}",
                res.id,
                // DESIGN §31: fragments from a sensitive template body must
                // not appear raw in diagnostics.
                if res.sensitive || res.derived_sensitive {
                    f.redacted
                } else {
                    f.full
                }
            ))),
        }
    }

    /// Render a template body read once for the load (SR1), with the
    /// resource's `syntax` (1: `{{ }}` only, DESIGN §26.4; 2: the control
    /// syntax of T1, DESIGN §26.4.1). The only rendering of a template
    /// resource: plan, apply, audit and the AB1 applied digest all come
    /// here, so they use the same evaluation rules.
    pub(crate) fn render_template_body(
        &self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
        template_text: &str,
    ) -> std::result::Result<TemplateOutcome, TemplateFailure> {
        let syntax = template_syntax(&res.with).map_err(|m| TemplateFailure {
            full: format!("template rendering error: {m}"),
            redacted: format!("template rendering error: {m}"),
        })?;
        if syntax == 2 {
            return self.render_syntax2(res, item, template_text);
        }
        // Template-local vars. Per DESIGN §26.4 these are literal values exposed
        // under template.<name>; they are NOT interpolated and do not shadow any
        // other namespace.
        let mut tvals: BTreeMap<String, EvalVal> = BTreeMap::new();
        if let Some(Value::Map(m)) = res.with.get("vars") {
            for (k, v) in m {
                tvals.insert(k.clone(), EvalVal::known(v.clone()));
            }
        }
        // Checked again at render: validation read the same file earlier.
        if let Some(tag) = crate::expressions::unsupported_template_tag(template_text) {
            let m = format!("template rendering error: {}", tag.describe());
            return Err(TemplateFailure {
                full: m.clone(),
                redacted: m,
            });
        }
        let scope = self.scope(item, None, Some(&tvals));
        match crate::expressions::eval_interpolated(template_text, &scope) {
            Ok(v) => match v.val {
                Some(Value::Str(s)) => Ok(TemplateOutcome::Text(s, v.sensitive)),
                Some(other) => match other.canonical_scalar_string() {
                    Some(s) => Ok(TemplateOutcome::Text(s, v.sensitive)),
                    // A body that is one interpolation of a list or a map
                    // (T1: was published as an empty file).
                    None => Err(TemplateFailure {
                        full: format!(
                            "template rendering error: interpolated value must be a scalar, got {}",
                            other.type_name()
                        ),
                        redacted: "template rendering error (value redacted): type error"
                            .to_string(),
                    }),
                },
                None => Ok(TemplateOutcome::Unknown),
            },
            Err(e) => Err(TemplateFailure {
                full: format!("template rendering error: {}", e),
                redacted: format!(
                    "template rendering error (value redacted): {}",
                    e.category()
                ),
            }),
        }
    }

    /// `syntax: 2`: `with.vars` values are evaluated like the other `with`
    /// values (OD-T2) and exposed under `template.<name>`; the body is
    /// parsed (the load parsed the same bytes) and rendered under the T1
    /// limits.
    fn render_syntax2(
        &self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
        template_text: &str,
    ) -> std::result::Result<TemplateOutcome, TemplateFailure> {
        let fail = |e: template2::TemplateError| TemplateFailure {
            full: format!("template rendering error: {}", e.message()),
            redacted: format!(
                "template rendering error (value redacted): {}",
                e.redacted()
            ),
        };
        let parsed = template2::parse(template_text).map_err(fail)?;
        let scope = self.scope(item, None, None);
        let mut tvals: BTreeMap<String, EvalVal> = BTreeMap::new();
        if let Some(Value::Map(m)) = res.with.get("vars") {
            for (k, v) in m {
                let ev = eval_value_interpolated(v, &scope).map_err(|e| TemplateFailure {
                    full: format!("template rendering error: with.vars.{k}: {e}"),
                    redacted: format!(
                        "template rendering error (value redacted): with.vars: {}",
                        e.category()
                    ),
                })?;
                tvals.insert(k.clone(), ev);
            }
        }
        match template2::render(&parsed, &scope, tvals, template2::Limits::default())
            .map_err(fail)?
        {
            template2::Rendered::Text { text, sensitive } => {
                Ok(TemplateOutcome::Text(text, sensitive))
            }
            template2::Rendered::Unknown => Ok(TemplateOutcome::Unknown),
        }
    }

    pub(crate) fn run_template(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<ResourceResult> {
        let path = res
            .path
            .clone()
            .ok_or_else(|| SinterError::schema(format!("{}: template missing path", res.id)))?;
        let vals = self.eval_with(res, item)?;
        let state = ev_str(&vals, "state")?
            .map(|(s, _)| s)
            .unwrap_or_else(|| "present".to_string());
        if state != "present" && state != "absent" {
            return Err(SinterError::schema(format!(
                "{}: template state must be present or absent",
                res.id
            )));
        }
        let input = self.classify_manager_input(res, &path, false)?;
        if state == "absent" {
            // Delegate to file_absent semantics.
            let stat = self.observe_stat(res, &path)?;
            return self.file_absent(res, &path, stat, &input);
        }

        let source = res
            .controller_source
            .clone()
            .ok_or_else(|| SinterError::schema(format!("{}: template missing source", res.id)))?;
        let template_sensitive = res.sensitive || res.derived_sensitive;
        // The body as read once for the load (SR1): the bytes the load
        // checked and took the referenced facts from; never read again.
        let spelled = res
            .controller_file
            .as_ref()
            .map(|c| c.spelled().to_string())
            .unwrap_or_default();
        let file = self.controller_file_of(res, &spelled, template_sensitive)?;
        let template_text = crate::model::controller_text(&file).map_err(|why| {
            if template_sensitive {
                redact_msg(&res.id, "cannot read template", &why)
            } else {
                SinterError::apply(format!(
                    "{}: cannot read template {}: {}",
                    res.id,
                    source.display(),
                    why
                ))
            }
        })?;

        let rendered = self.template_rendered(res, item, template_text)?;

        let (validate, validate_sensitive) =
            match ev_validate(&vals, "validate", res.with.get("validate"))? {
                Some((spec, s)) => (Some(spec), s),
                None => (ValidateSpec::of_place(&path), false),
            };
        let stat = self.observe_stat(res, &path)?;
        let sensitive = res.sensitive || rendered.1 || validate_sensitive;
        let meta = self.file_meta(res, &vals, stat.kind, sensitive)?;
        self.file_present(
            res,
            &path,
            stat,
            Some(Zeroizing::new(rendered.0.into_bytes())),
            None,
            sensitive,
            meta,
            &input,
            validate.as_ref(),
            None,
        )
    }

    // -----------------------------------------------------------------------
    // command
    // -----------------------------------------------------------------------

    /// Owner #73 (design §10.1): after a generated `restorecon` relabel
    /// command succeeds, confirm each managed (marked) path it was asked to
    /// relabel actually carries the policy-default SELinux type. Returns
    /// `Some(reason)` when confirmation fails (mismatch or unobservable);
    /// `None` when it passes, does not apply, or this is not a relabel
    /// command for marked paths. Read-only; changes no label itself.
    pub(crate) fn verify_relabel_poststate(
        &mut self,
        res: &FrozenResource,
        args: &[String],
        sensitive: bool,
    ) -> Option<String> {
        if res.program.as_deref() != Some("/usr/sbin/restorecon") {
            return None;
        }
        let marked: std::collections::BTreeSet<String> = self
            .model
            .resources
            .iter()
            .filter(|r| {
                (r.type_ == "file" || r.type_ == "directory")
                    && crate::model::selinux_relabel_marked(&r.with)
            })
            .filter_map(|r| r.path.clone())
            .collect();
        if marked.is_empty() {
            return None;
        }
        let candidates: Vec<String> = if args.first().map(|a| a.as_str()) == Some("-v")
            && args.get(1).map(|a| a.as_str()) == Some("--")
        {
            // New scoped form: operands are the relabel targets; verify
            // those that are marked resources of this model.
            args[2..]
                .iter()
                .filter(|p| marked.contains(*p))
                .cloned()
                .collect()
        } else if args.first().map(|a| a.as_str()) == Some("-R")
            && args.get(1).map(|a| a.as_str()) == Some("-v")
            && args.get(2).map(|a| a.as_str()) == Some("--")
        {
            // Legacy recursive form (previously generated recipes): verify
            // the marked resources at or below each root operand. The
            // command's own meaning is unchanged.
            let roots: Vec<String> = args[3..].to_vec();
            marked
                .iter()
                .filter(|p| {
                    roots
                        .iter()
                        .any(|root| crate::collect_format::is_at_or_below(p, root))
                })
                .cloned()
                .collect()
        } else {
            return None;
        };
        if candidates.is_empty() {
            return None;
        }
        let family = self.facts.os_family.clone();
        for path in &candidates {
            match crate::audit::selinux_type_verdict(&mut self.fs, &family, path) {
                crate::audit::SelinuxTypeVerdict::Match(_)
                | crate::audit::SelinuxTypeVerdict::NotApplicable => {}
                crate::audit::SelinuxTypeVerdict::Mismatch { actual, expected } => {
                    return Some(if sensitive {
                        "relabel verification failed: a relabeled path did not reach the \
                         policy-default SELinux type (details redacted)"
                            .to_string()
                    } else {
                        format!(
                            "relabel verification failed for {path}: SELinux type is {actual}, \
                             policy default is {expected}"
                        )
                    });
                }
                crate::audit::SelinuxTypeVerdict::Unobservable(why) => {
                    return Some(if sensitive {
                        "relabel verification could not confirm the SELinux type \
                         (details redacted)"
                            .to_string()
                    } else {
                        format!("relabel verification could not confirm {path}: {why}")
                    });
                }
            }
        }
        None
    }

    pub(crate) fn run_command(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<ResourceResult> {
        let program = res
            .program
            .clone()
            .ok_or_else(|| SinterError::schema(format!("{}: command missing program", res.id)))?;
        let vals = self.eval_with(res, item)?;
        let (args, args_sens) = ev_list_str(&vals, "args")?.unwrap_or((Vec::new(), false));
        let (cwd, cwd_sens) = match ev_str(&vals, "cwd")? {
            Some(v) => (Some(v.0), v.1),
            None => (None, false),
        };
        let env = match vals.get("env") {
            None => (BTreeMap::new(), false),
            Some(v) => match &v.val {
                Some(Value::Map(m)) => {
                    let mut out = BTreeMap::new();
                    for (k, val) in m {
                        match val {
                            Value::Str(s) => {
                                if s.contains('\0') || k.contains('\0') {
                                    return Err(SinterError::schema(format!(
                                        "{}: command env may not contain NUL",
                                        res.id
                                    )));
                                }
                                out.insert(k.clone(), s.clone());
                            }
                            _ => {
                                return Err(SinterError::apply(format!(
                                    "{}: command env values must be strings",
                                    res.id
                                )))
                            }
                        }
                    }
                    (out, v.sensitive)
                }
                _ => {
                    return Err(SinterError::apply(format!(
                        "{}: command env must be a map",
                        res.id
                    )))
                }
            },
        };

        let timeout = ev_int(&vals, "timeout_seconds")?.unwrap_or(300) as u64;
        let success_codes: Vec<i32> = match vals.get("success_codes") {
            None => vec![0],
            Some(v) => match &v.val {
                Some(Value::List(items)) => items
                    .iter()
                    .filter_map(|i| i.as_int().map(|n| n as i32))
                    .collect(),
                _ => vec![0],
            },
        };

        let command_sensitive = derived_sensitivity(res.sensitive, &vals); // whole-command rule

        // Guards.
        if let Some(creates) = &res.creates {
            let st = self.fs.inspect(creates)?;
            match st.kind {
                ObjKind::Absent => {}
                _ => {
                    if self.opts.mode == Mode::Plan {
                        self.guard_may_flip(&res.id, creates);
                    }
                    return self.guard_satisfied(res, "creates guard path is present");
                }
            }
        } else if let Some(removes) = &res.removes {
            let st = self.fs.inspect(removes)?;
            if st.kind == ObjKind::Absent {
                if self.opts.mode == Mode::Plan {
                    self.guard_may_flip(&res.id, removes);
                }
                return self.guard_satisfied(res, "removes guard path is absent");
            }
        }

        if self.opts.mode == Mode::Plan {
            // Plan never executes a command resource.
            if let Some(reg) = &res.register {
                self.command_registers.insert(
                    reg.clone(),
                    EvalVal::unknown_because(
                        crate::expressions::UnknownReason::RegisterNotRun,
                        Some(res.id.clone()),
                    ),
                );
            }
            let mut r = unknown_result(res);
            r.sensitive = command_sensitive;
            r.reason = Some("command not executed during plan".into());
            r.verification = Verification::NotApplicable;
            return Ok(r);
        }

        // Apply: actually execute.
        let mut req = ExecRequest::new(&program);
        req.args = args.clone();
        req.cwd = cwd.clone();
        req.env = env.0.clone();
        req.timeout_secs = timeout;
        // DESIGN §31.3/31.4: if any evaluated command input is sensitive the
        // whole command is sensitive, including internal audit records.
        req.sensitive = command_sensitive;
        // Add the fixed baseline environment.
        req.env.insert(
            "PATH".to_string(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
        );
        req.env.insert("LANG".to_string(), "C.UTF-8".to_string());
        req.env.insert("LC_ALL".to_string(), "C.UTF-8".to_string());
        req.env.insert("HOME".to_string(), self.fs.home_env());

        let permit = self.fs.mutation_permit()?;
        let out = self.fs.exec(&permit, &req)?;
        let _ = (args_sens, cwd_sens);
        let _ = cwd_sens;
        match out.completion {
            Completion::Indeterminate { ref reason, .. } => {
                if let Some(reg) = &res.register {
                    let map = command_register_map(
                        true,
                        Some(&out.completion),
                        Some(&out),
                        None,
                        "indeterminate",
                        crate::registers::register_limit(res),
                    );
                    self.command_registers
                        .insert(reg.clone(), register_eval(map, command_sensitive));
                }
                let mut r = changed_result(res);
                r.execution = Execution::Indeterminate;
                r.change = Change::Possible;
                r.verification = Verification::NotApplicable;
                r.sensitive = command_sensitive;
                r.reason = Some(reason.clone());
                Ok(r)
            }
            Completion::Signaled(sig) => {
                let map = command_register_map(
                    true,
                    Some(&out.completion),
                    Some(&out),
                    None,
                    "failed",
                    crate::registers::register_limit(res),
                );
                if let Some(reg) = &res.register {
                    self.command_registers
                        .insert(reg.clone(), register_eval(map, command_sensitive));
                }
                let mut r = changed_result(res);
                r.execution = Execution::Failed;
                r.change = Change::Possible;
                r.verification = Verification::NotApplicable;
                r.sensitive = command_sensitive;
                r.reason = Some(format!("command terminated by signal {}", sig));
                Ok(r)
            }
            Completion::Exited(code) => {
                let success = success_codes.contains(&code);
                if !success {
                    let map = command_register_map(
                        true,
                        Some(&out.completion),
                        Some(&out),
                        None,
                        "failed",
                        crate::registers::register_limit(res),
                    );
                    if let Some(reg) = &res.register {
                        self.command_registers
                            .insert(reg.clone(), register_eval(map, command_sensitive));
                    }
                    let mut r = changed_result(res);
                    r.execution = Execution::Failed;
                    r.change = Change::Possible;
                    r.verification = Verification::NotApplicable;
                    r.sensitive = command_sensitive;
                    r.reason = Some(format!(
                        "command exit code {} is not in success_codes",
                        code
                    ));
                    return Ok(r);
                }

                // Evaluate changed_when.
                let (changed, changed_err) =
                    self.eval_changed_when(res, &out, command_sensitive)?;
                if let Some(err) = changed_err {
                    let map = command_register_map(
                        true,
                        Some(&out.completion),
                        Some(&out),
                        None,
                        "failed",
                        crate::registers::register_limit(res),
                    );
                    if let Some(reg) = &res.register {
                        self.command_registers
                            .insert(reg.clone(), register_eval(map, command_sensitive));
                    }
                    let mut r = changed_result(res);
                    r.execution = Execution::Failed;
                    r.change = Change::Possible;
                    r.verification = Verification::NotApplicable;
                    r.sensitive = command_sensitive;
                    r.reason = Some(format!("changed_when evaluation failed: {}", err));
                    return Ok(r);
                }

                // Owner #73 (design §10.1): a successful relabel command
                // must have actually reached the policy-default type on
                // every managed path it was asked to relabel. The check is
                // read-only; failure here fails the resource even though
                // restorecon itself succeeded.
                if let Some(reason) = self.verify_relabel_poststate(res, &args, command_sensitive) {
                    let map = command_register_map(
                        true,
                        Some(&out.completion),
                        Some(&out),
                        None,
                        "failed",
                        crate::registers::register_limit(res),
                    );
                    if let Some(reg) = &res.register {
                        self.command_registers
                            .insert(reg.clone(), register_eval(map, command_sensitive));
                    }
                    let mut r = changed_result(res);
                    r.execution = Execution::Failed;
                    r.change = Change::Possible;
                    r.verification = Verification::NotApplicable;
                    r.sensitive = command_sensitive;
                    r.reason = Some(reason);
                    return Ok(r);
                }

                if let Some(reg) = &res.register {
                    let map = command_register_map(
                        true,
                        Some(&out.completion),
                        Some(&out),
                        changed,
                        "succeeded",
                        crate::registers::register_limit(res),
                    );
                    self.command_registers
                        .insert(reg.clone(), register_eval(map, command_sensitive));
                }
                let mut r = changed_result(res);
                r.execution = Execution::Succeeded;
                r.change = if changed == Some(true) {
                    Change::Changed
                } else {
                    Change::None
                };
                r.verification = Verification::NotApplicable;
                r.sensitive = command_sensitive;
                if let Some(reg) = &res.register {
                    r.notes.push(format!("registered {}", reg));
                }
                Ok(r)
            }
        }
    }

    fn eval_changed_when(
        &self,
        res: &FrozenResource,
        out: &Output,
        sensitive: bool,
    ) -> Result<(Option<bool>, Option<String>)> {
        let cw = match res.with.get("changed_when") {
            None => return Ok((Some(true), None)),
            Some(Value::Null) => return Ok((Some(true), None)),
            Some(Value::Str(s)) => s.clone(),
            Some(_) => {
                return Err(SinterError::schema(format!(
                    "{}: changed_when must be a string",
                    res.id
                )))
            }
        };
        let expr = parse_expr(&cw).map_err(|e| {
            if sensitive {
                SinterError::schema(format!(
                    "{}: invalid changed_when (value redacted): {}",
                    res.id,
                    e.category()
                ))
            } else {
                SinterError::schema(format!("{}: invalid changed_when: {}", res.id, e))
            }
        })?;
        let mut fields: BTreeMap<String, EvalVal> = BTreeMap::new();
        fields.insert("executed".to_string(), EvalVal::known(Value::Bool(true)));
        fields.insert(
            "exit_code".to_string(),
            EvalVal::known(match out.completion {
                Completion::Exited(c) => Value::Int(c as i64),
                _ => Value::Null,
            }),
        );
        let sel = |bytes: &[u8], trunc: bool| -> (Value, bool) {
            if trunc {
                (Value::Null, false)
            } else {
                match std::str::from_utf8(bytes) {
                    Ok(s) => (Value::Str(s.to_string()), true),
                    Err(_) => (Value::Null, false),
                }
            }
        };
        let (so, sc) = sel(&out.stdout, out.stdout_truncated);
        let (se, ec) = sel(&out.stderr, out.stderr_truncated);
        fields.insert(
            "stdout".to_string(),
            if sensitive {
                EvalVal::known_sensitive(so)
            } else {
                EvalVal::known(so)
            },
        );
        fields.insert(
            "stderr".to_string(),
            if sensitive {
                EvalVal::known_sensitive(se)
            } else {
                EvalVal::known(se)
            },
        );
        fields.insert(
            "stdout_complete".to_string(),
            EvalVal::known(Value::Bool(sc)),
        );
        fields.insert(
            "stderr_complete".to_string(),
            EvalVal::known(Value::Bool(ec)),
        );
        let scope = Scope {
            vars: Some(&self.vars),
            absent_vars: Some(&self.absent_vars),
            facts: Some(&self.facts),
            registers: Some(&self.registers),
            resources: None,
            item: None,
            result: Some(&fields),
            template: None,
            unresolved: None,
        };
        match eval_boolean(&expr, &scope) {
            Ok(v) => match v.val {
                Some(Value::Bool(b)) => Ok((Some(b), None)),
                _ => Ok((None, Some("changed_when produced Unknown".into()))),
            },
            Err(e) => Ok((
                None,
                Some(if sensitive {
                    format!("expression error (value redacted): {}", e.category())
                } else {
                    e.to_string()
                }),
            )),
        }
    }

    fn guard_satisfied(&mut self, res: &FrozenResource, reason: &str) -> Result<ResourceResult> {
        if let Some(reg) = &res.register {
            let mut map = BTreeMap::new();
            map.insert("executed".to_string(), Value::Bool(false));
            map.insert("exit_code".to_string(), Value::Null);
            map.insert("stdout".to_string(), Value::Null);
            map.insert("stderr".to_string(), Value::Null);
            map.insert("stdout_complete".to_string(), Value::Bool(true));
            map.insert("stderr_complete".to_string(), Value::Bool(true));
            map.insert("changed".to_string(), Value::Bool(false));
            map.insert("execution".to_string(), Value::Str("succeeded".into()));
            self.command_registers
                .insert(reg.clone(), register_eval(map, res.sensitive));
        }
        let mut r = changed_result(res);
        r.execution = Execution::Succeeded;
        r.change = Change::None;
        r.verification = Verification::NotApplicable;
        r.disposition = Disposition::GuardSatisfied;
        r.reason = Some(reason.to_string());
        Ok(r)
    }

    // -----------------------------------------------------------------------
    // package
    // -----------------------------------------------------------------------
    /// The package-progress reporter for one command, or `None` when the
    /// resource is sensitive or no consumer is attached. One reporter per
    /// executed command: neither grammar's state crosses a command boundary.
    ///
    /// DNF gets a reporter for the payload prefetch and for the mutation
    /// itself; the prefetch is where DNF actually downloads (its mutations run
    /// cache-only). APT's grammar is attached to its single mutation.
    fn start_package_reporter(
        &self,
        backend: PackageBackend,
        res: &FrozenResource,
        sensitive: bool,
    ) -> Option<Arc<PackageReporter>> {
        if sensitive {
            return None;
        }
        let parser: Box<dyn PackageParser> = match backend {
            PackageBackend::Apt => Box::new(AptProgressParser::new()),
            PackageBackend::Dnf => Box::new(DnfProgressParser::new()),
        };
        PackageReporter::start(
            ItemRef::resource("package", &res.id),
            backend,
            parser,
            Arc::clone(&self.progress),
        )
    }

    pub(crate) fn run_package(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<ResourceResult> {
        // v1.22.0 Phase 2-D (OD-V0-1): the side effects of an install are
        // recorded beside the result, never in it, so the result, its diff
        // and the applied digest keep their meaning.
        self.pending_package_effects = None;
        self.dnf_install_effects = None;
        let out = self.run_package_inner(res, item);
        self.dnf_install_effects = None;
        if let Some(fx) = self.pending_package_effects.take() {
            self.package_effects
                .insert((res.id.clone(), res.loop_index), fx);
        }
        out
    }

    fn run_package_inner(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<ResourceResult> {
        let name = res
            .package_name
            .clone()
            .ok_or_else(|| SinterError::schema(format!("{}: package missing name", res.id)))?;
        let vals = self.eval_with(res, item)?;
        let (package_env, env_sensitive) = ev_env(&vals, "env")?;
        let state = ev_str(&vals, "state")?
            .map(|(s, _)| s)
            .ok_or_else(|| SinterError::schema(format!("{}: package state is required", res.id)))?;
        if state != "present" && state != "absent" {
            return Err(SinterError::apply(format!(
                "{}: package state must resolve to present or absent",
                res.id
            )));
        }
        let sensitive = res.sensitive || res.derived_sensitive || env_sensitive;
        // Read before anything is dispatched: an unusable value (refused at
        // load already) can never surface half-way through a mutation.
        let mutation_timeout = crate::model::package_timeout_secs(res)?;
        // v1.22.0 P2A-01, P2A-07: the recipe's install-resolution option is
        // an install option only. A literal `state: absent` was refused at
        // load; a `state` written as an expression is checked here, before
        // anything is observed.
        if state == "absent" {
            if let Some(key) = [
                crate::model::PACKAGE_INSTALL_WEAK_DEPS,
                crate::model::PACKAGE_INSTALL_RECOMMENDS,
            ]
            .into_iter()
            .find(|k| res.with.contains_key(*k))
            {
                return Err(SinterError::schema(format!(
                    "{}: {} only affects an install and cannot be used with state: absent",
                    res.id, key
                )));
            }
        }
        // The backend was selected from detected /etc/os-release identity at
        // capability detection (DESIGN §8 phase F, §27). A package resource
        // with no supported backend is a capability error, not a guess.
        let backend = self.fs.pkg_backend.ok_or_else(|| {
            SinterError::apply(format!(
                "{}: package resources require a supported target platform",
                res.id
            ))
        })?;
        // v1.22.0 P2A-01, P2A-07: an option of the other backend is refused
        // before anything is observed (the run refused it before any
        // resource already unless the resource has `when`). The effective
        // value is decided once here; every argv of this install takes it.
        if let Some(why) = install_option_backend_refusal(res, backend) {
            return Err(SinterError::schema(why));
        }
        let (resolution, mut install_options) = self.package_install_resolution(res, backend);
        let observation = match self.observe_package_detail(backend, &name, sensitive) {
            Ok(s) => s,
            Err(e) => {
                // Initial observation is information uncertainty. No mutating
                // command has been dispatched, so Change must stay None.
                return Err(if e.kind == crate::error::ErrorKind::Indeterminate {
                    SinterError::apply(e.message)
                } else {
                    e
                });
            }
        };
        let observed = observation.state;
        let want_installed = state == "present";
        let is_installed = matches!(observed, PackageState::Installed);
        // RA2-01 revision (2026-12-01): several installed instances of the
        // name (installonly versions such as `kernel-core`, or several
        // architectures) satisfy `present`, which never removes or upgrades
        // any of them. `absent` removes exactly one installed package (DNF4
        // and APT exact removal), so it cannot honestly remove a set: it is
        // refused before any mutation, in plan and in apply alike, on every
        // backend. Nothing is dispatched.
        if !want_installed && observation.instances > 1 {
            let pkg_disp = if sensitive {
                "[redacted]"
            } else {
                name.as_str()
            };
            return Err(SinterError::apply(format!(
                "{}: state absent is refused: more than one installed instance of {} was found \
                 ({} instances: several versions or architectures); Sinter removes exactly one \
                 installed package and never a set. Remove the extra instances on the target \
                 first (for example `dnf remove <name>-<version>-<release>.<arch>`), then run \
                 again",
                res.id, pkg_disp, observation.instances
            )));
        }

        let installs = want_installed && !is_installed;
        install_options.settle(installs);
        if !install_options.is_empty() {
            self.install_options.insert(res.id.clone(), install_options);
        }

        if want_installed == is_installed {
            return Ok(unchanged_result(res, "package already in desired state"));
        }

        if self.opts.mode == Mode::Plan {
            // v1.22.0 Phase 2-D: what plan can establish read-only about the
            // other packages an install changes.
            if want_installed {
                let preview = self.plan_package_preview(backend, &name, sensitive, resolution);
                self.pending_package_effects = Some(PackageSideEffects {
                    requested: name.clone(),
                    sensitive,
                    stage: EffectStage::Plan,
                    preview,
                    actual: None,
                });
            }
            let mut r = changed_result_sensitive(res, sensitive);
            r.diff = Some(Diff {
                body: DiffBody::Summary {
                    current: if is_installed { "installed" } else { "absent" }.into(),
                    desired: if want_installed {
                        "installed"
                    } else {
                        "absent"
                    }
                    .into(),
                },
            });
            return Ok(r);
        }

        // R2: a DNF5 removal is the only path connected to the removal
        // safety seam. The permit is obtained once and reused for the
        // preview/inventory commands and the mutation; nothing in this block
        // mutates the host on a refusal.
        let permit = self.fs.mutation_permit()?;
        let mut dnf5_plan: Option<Dnf5RemovalPlan> = None;
        if backend == PackageBackend::Dnf
            && !want_installed
            && self.dnf_is_v5(&permit, &package_env)?
        {
            match self.dnf5_removal_gate(&name, sensitive, &package_env, res, &permit)? {
                Dnf5RemovalGate::Proceed(plan) => dnf5_plan = Some(plan),
                Dnf5RemovalGate::Refused(result) => return Ok(result),
            }
        }

        // WP-PKG-CORE-REPAIR: APT and DNF4 removal never lets the package
        // manager's resolver choose the removal set (`apt-get remove`,
        // `dnf remove` can remove reverse dependencies). The low-level tool
        // removes exactly the installed package and refuses when anything
        // depends on it; see `exact_removal`.
        if !want_installed && dnf5_plan.is_none() {
            return self.run_exact_package_removal(
                res,
                &name,
                sensitive,
                backend,
                &package_env,
                &permit,
            );
        }

        // DESIGN §27: a dnf install mutation runs cache-only (`-C`) against
        // a private snapshot of the metadata cache whose completeness —
        // repodata, mirror lists, and every required package payload — is
        // proven inside the snapshot immediately beforehand. The mutation
        // process itself can never fetch repository metadata; payloads are
        // prefetched into the snapshot (payload downloads are allowed).
        // A probe exit code is never used as proof: completeness is
        // established against the snapshot the mutation actually uses.
        // Failure to prove completeness fails closed before any mutation.
        let mut snapshot_dir: Option<String> = None;
        if backend == PackageBackend::Dnf && want_installed {
            match self.dnf_metadata_snapshot(&name, sensitive, &package_env, res, resolution)? {
                DnfSnapshot::Ready(p) => snapshot_dir = Some(p),
                DnfSnapshot::Refused(refusal, cleanup, context) => {
                    // dnf refused the install for a cause it reported (DNF-01,
                    // DNF-09). Nothing was dispatched that changes the host.
                    let pkg_disp = if sensitive {
                        "[redacted]"
                    } else {
                        name.as_str()
                    };
                    let mut r = changed_result_sensitive(res, sensitive);
                    r.change = Change::None;
                    r.verification = Verification::NotPerformed;
                    r.execution = Execution::Failed;
                    let mut reason = refusal.render(pkg_disp, sensitive);
                    if let Some(note) = context {
                        reason.push_str(&format!(" ({})", note));
                    }
                    r.reason = Some(reason);
                    Self::note_snapshot_cleanup_failure(&mut r, &cleanup);
                    return Ok(r);
                }
                DnfSnapshot::Blocked(detail, indeterminate) => {
                    let mut r = changed_result_sensitive(res, sensitive);
                    r.change = Change::None;
                    r.verification = Verification::NotPerformed;
                    r.execution = if indeterminate {
                        Execution::Indeterminate
                    } else {
                        Execution::Failed
                    };
                    r.reason = Some(format!(
                        "{} repository metadata not locally complete ({})",
                        backend.label(),
                        detail
                    ));
                    return Ok(r);
                }
            }
        }

        // v1.22.0 Phase 2-D (OD-V0-1): before an install, the installed
        // package list and what the install will also change (DNF: the
        // transaction it resolved above; APT: the read-only simulation with
        // the install's own resolution argv). Informational only: neither
        // ever stops the install, and nothing here mutates.
        let effects_before = if want_installed {
            let inventory = self.read_package_inventory(backend, &permit, sensitive);
            let preview = match backend {
                PackageBackend::Dnf => match self.dnf_install_effects.take() {
                    Some(set) => EffectKnowledge::Determined {
                        source: EffectSource::DnfResolution,
                        set,
                    },
                    None => EffectKnowledge::NotDetermined {
                        reason: crate::package_effects::REASON_DNF_TABLE_UNREAD,
                    },
                },
                PackageBackend::Apt => {
                    self.apt_install_preview(&permit, &name, sensitive, &package_env, resolution)
                }
            };
            Some((inventory, preview))
        } else {
            None
        };

        let mut req = ExecRequest::new(backend.manager_program());
        req.env = baseline_env(self.fs.home_env());
        req.env.extend(package_env.clone());
        req.sensitive = sensitive;
        req.args = if dnf5_plan.is_some() {
            PackageBackend::dnf5_remove_args(&name)
        } else {
            // A removal never takes the install-resolution option.
            let resolution = if want_installed { resolution } else { None };
            backend.mutate_args(want_installed, &name, snapshot_dir.as_deref(), resolution)
        };
        if snapshot_dir.is_some() {
            // This completion-only plugin writes a fixed live-cache path,
            // ignoring cachedir. Keep repository/authentication plugins enabled.
            req.args
                .insert(0, "--disableplugin=generate_completion_cache".into());
        }
        // `with.timeout_seconds` (default 300, at most 3600) bounds this one
        // mutation command; preparation steps keep their own fixed limits.
        req.timeout_secs = mutation_timeout;
        let action = if want_installed { "install" } else { "remove" };
        let pkg_disp = if sensitive {
            "[redacted]"
        } else {
            name.as_str()
        };
        // R2-05: a dispatch failure before the mutation's start can be
        // established leaves the snapshot behind. The cleanup outcome is
        // attached to the propagated error so it is never discarded by a
        // bare `?` — but the mutation itself never ran, so there is no
        // mutation truth to preserve.
        // Progress observation is additive: a reporter exists only when a
        // consumer is attached and the resource is not sensitive, and the
        // backend argv gains the machine-readable option only then. A run
        // without progress therefore sends exactly the command it sent before.
        // Creating it after the permit keeps the "created implies finished"
        // property: the only `?` between here and the mutation is gone.
        let reporter = self.start_package_reporter(backend, res, sensitive);
        let extra = progress_argv(backend, reporter.is_some());
        if !extra.is_empty() {
            let mut args: Vec<String> = extra.iter().map(|arg| (*arg).to_string()).collect();
            args.append(&mut req.args);
            req.args = args;
        }
        let out = if self.fs.fault() == Some("package_mutation_dispatch_fail") {
            Err(SinterError::apply(format!(
                "injected {} {} dispatch failure",
                backend.label(),
                action
            )))
        } else {
            let observer: Option<Arc<dyn ExecObserver>> = reporter
                .as_ref()
                .map(|r| Arc::clone(r) as Arc<dyn ExecObserver>);
            self.fs.exec_with_observer(&permit, &req, observer)
        };
        // The mutation is over: stop the reporter on every path (success,
        // non-zero exit, signal, indeterminate, dispatch error) before any
        // other command is sent to the target. `finish` is idempotent and
        // bounded by the Phase 1 sink contract.
        if let Some(reporter) = &reporter {
            reporter.finish();
        }
        // R2-02: the mutation completion state must be classified BEFORE any
        // further command is sent to the target. When the mutation's
        // completion cannot be established the remote process may still be
        // running, and dispatching anything else to this target afterwards —
        // snapshot cleanup, re-observation, retry, or a diagnostic command —
        // is forbidden. The result keeps the existing
        // Indeterminate/Possible truthfulness contract.
        let mutation_indeterminate = match &out {
            Ok(o) => matches!(o.completion, Completion::Indeterminate { .. }),
            // A pre-dispatch failure ran no command at all; the snapshot may
            // still exist and must be cleaned up (R2-05).
            Err(_) => false,
        };
        let cleanup_failure = if mutation_indeterminate {
            // R2-02: do not touch the target again. The private snapshot is
            // deliberately left in place.
            None
        } else if let Some(snap) = &snapshot_dir {
            self.dnf_snapshot_cleanup(snap)
        } else {
            None
        };
        // v1.22.0 Phase 2-D: what the install actually changed. After an
        // unfinished mutation nothing more is sent to the target (R2-02):
        // the actual changes are not determined.
        if let Some((before, preview)) = effects_before {
            let actual = match &out {
                Err(_) => EffectKnowledge::NotDetermined {
                    reason: crate::package_effects::REASON_NOT_DISPATCHED,
                },
                Ok(_) if mutation_indeterminate => EffectKnowledge::NotDetermined {
                    reason: crate::package_effects::REASON_MUTATION_UNFINISHED,
                },
                Ok(_) => self.package_actual_effects(backend, &permit, &name, sensitive, before),
            };
            self.pending_package_effects = Some(PackageSideEffects {
                requested: name.clone(),
                sensitive,
                stage: EffectStage::Apply,
                preview,
                actual: Some(actual),
            });
        }
        let out = match out {
            Ok(o) => o,
            Err(e) => {
                let mut reason = format!(
                    "{} {} {} failed to dispatch: {}",
                    backend.manager_program(),
                    action,
                    pkg_disp,
                    e.message
                );
                if let Some(msg) = &cleanup_failure {
                    reason.push_str(&format!("; private snapshot cleanup failed: {}", msg));
                }
                return Err(SinterError::apply(reason));
            }
        };
        match out.completion {
            Completion::Indeterminate { reason, .. } => {
                let mut r = changed_result_sensitive(res, sensitive);
                r.execution = Execution::Indeterminate;
                r.change = Change::Possible;
                r.verification = Verification::Unknown;
                r.reason = Some(format!(
                    "{} operation did not complete: {}",
                    backend.label(),
                    reason
                ));
                r.notes.push(PACKAGE_MUTATION_UNFINISHED_NOTE.to_string());
                return Ok(r);
            }
            Completion::Signaled(s) => {
                let mut r = changed_result_sensitive(res, sensitive);
                r.execution = Execution::Failed;
                r.change = Change::Possible;
                r.verification = Verification::Unknown;
                r.reason = Some(format!(
                    "{} operation terminated by signal {}",
                    backend.label(),
                    s
                ));
                Self::note_snapshot_cleanup_failure(&mut r, &cleanup_failure);
                return Ok(r);
            }
            Completion::Exited(code) => {
                if code != 0 {
                    let mut r = changed_result_sensitive(res, sensitive);
                    r.execution = Execution::Failed;
                    r.change = Change::Possible;
                    r.verification = Verification::Unknown;
                    // Package-manager stderr can echo the package name; never
                    // include it for a sensitive resource (DESIGN §31). It can
                    // also carry a repository URL with credentials (R-8): dnf's
                    // is reduced to a recognized cause or withheld, apt's has
                    // URL credentials redacted.
                    let stderr_note = if sensitive {
                        String::new()
                    } else {
                        package_failure_note(backend, &out, pkg_disp)
                    };
                    r.reason = Some(format!(
                        "{} {} {} failed with exit code {}{}",
                        backend.manager_program(),
                        action,
                        pkg_disp,
                        code,
                        stderr_note
                    ));
                    Self::note_snapshot_cleanup_failure(&mut r, &cleanup_failure);
                    return Ok(r);
                }
            }
        }

        // Re-observe and verify. A successful package-manager dispatch is
        // retained even if the post-mutation observation fails. The mutation
        // is already known: later uncertainty must never weaken Changed to
        // Possible/None.
        if self.fs.fault() == Some("package_reobserve_indeterminate") {
            let mut r = changed_result_sensitive(res, sensitive);
            r.change = Change::Changed;
            r.execution = Execution::Indeterminate;
            r.verification = Verification::Unknown;
            r.reason = Some("injected package re-observation indeterminate after mutation".into());
            Self::note_snapshot_cleanup_failure(&mut r, &cleanup_failure);
            return Ok(r);
        }
        if self.fs.fault() == Some("package_reobserve_fail") {
            let mut r = changed_result_sensitive(res, sensitive);
            r.change = Change::Changed;
            r.execution = Execution::Failed;
            r.verification = Verification::Failed;
            r.reason = Some("injected package re-observation failure after mutation".into());
            Self::note_snapshot_cleanup_failure(&mut r, &cleanup_failure);
            return Ok(r);
        }
        if let Some(plan) = &dnf5_plan {
            let after_inventory = match self.dnf_inventory(&permit, &package_env) {
                Ok(inventory) => inventory,
                Err(e) => {
                    let mut r = changed_result_sensitive(res, sensitive);
                    r.execution = if e.is_indeterminate() {
                        Execution::Indeterminate
                    } else {
                        Execution::Failed
                    };
                    // The remove command exited 0. Never report "unchanged"
                    // merely because the post-removal inventory is unreadable.
                    r.change = Change::Changed;
                    r.verification = Verification::Unknown;
                    r.reason = Some(format!(
                        "package removal completed but the post-removal inventory could not be read: {}",
                        e.render(sensitive)
                    ));
                    return Ok(r);
                }
            };
            let delta = match RemovalExecutionDelta::compute(
                plan.preview.planned_removals(),
                RemovalBackend::Dnf5,
                &plan.before,
                &after_inventory,
            ) {
                Ok(delta) => delta,
                Err(e) => {
                    let mut r = changed_result_sensitive(res, sensitive);
                    r.execution = Execution::Failed;
                    r.change = Change::Possible;
                    r.verification = Verification::Failed;
                    r.reason = Some(format!(
                        "package removal result could not be compared with the previewed set: {}",
                        e.render(sensitive)
                    ));
                    return Ok(r);
                }
            };
            if let Err(e) = delta.require_clean() {
                let mut r = changed_result_sensitive(res, sensitive);
                r.execution = Execution::Failed;
                r.change = if delta.actual_removals().is_empty() {
                    Change::Possible
                } else {
                    Change::Changed
                };
                r.verification = Verification::Failed;
                r.reason = Some(format!(
                    "package removal result did not match the previewed removal set: {}",
                    e.render(sensitive)
                ));
                return Ok(r);
            }
        }

        let after = match self.observe_package_sensitive(backend, &name, sensitive) {
            Ok(after) => after,
            Err(e) => {
                let mut r = changed_result_sensitive(res, sensitive);
                r.change = Change::Changed;
                r.execution = if e.kind == crate::error::ErrorKind::Indeterminate {
                    Execution::Indeterminate
                } else {
                    Execution::Failed
                };
                r.verification = if r.execution == Execution::Indeterminate {
                    Verification::Unknown
                } else {
                    Verification::Failed
                };
                r.reason = Some(format!(
                    "package mutation succeeded but re-observation failed: {}",
                    e.message
                ));
                Self::note_snapshot_cleanup_failure(&mut r, &cleanup_failure);
                return Ok(r);
            }
        };
        let verified = matches!(after, PackageState::Installed) == want_installed;
        let mut r = changed_result_sensitive(res, sensitive);
        r.change = Change::Changed;
        if verified {
            r.verification = Verification::Verified;
        } else {
            r.execution = Execution::Failed;
            r.verification = Verification::Failed;
            r.reason = Some("package state did not reach desired state after mutation".into());
        }
        Self::note_snapshot_cleanup_failure(&mut r, &cleanup_failure);
        Ok(r)
    }

    /// Surface a private-snapshot cleanup failure on a result whose mutation
    /// already definitively completed. The mutation truth (Changed) and any
    /// verification already established are preserved exactly — a leftover
    /// private snapshot is a real post-mutation defect, so the resource is
    /// not reported as cleanly successful, but the defect must never weaken
    /// what already happened (R2-05).
    fn note_snapshot_cleanup_failure(r: &mut ResourceResult, cleanup_failure: &Option<String>) {
        let Some(msg) = cleanup_failure else {
            return;
        };
        let detail = format!("; private snapshot cleanup failed: {}", msg);
        match &mut r.reason {
            Some(reason) => reason.push_str(&detail),
            None => r.reason = Some(format!("private snapshot cleanup failed: {}", msg)),
        }
        if r.execution == Execution::Succeeded {
            r.execution = Execution::Failed;
        }
    }

    /// Enforce the private snapshot root to 0700 and prove the mode and
    /// ownership by reading them back (snapshot-permission hardening). This
    /// runs before the metadata cache is copied into the root so the privacy
    /// guarantee covers the copy itself, not just the moment after it.
    fn enforce_snapshot_permissions(&mut self, snap: &str) -> Result<DnfSnapshot> {
        let mut req = ExecRequest::new("/usr/bin/chmod");
        req.args = vec!["700".to_string(), snap.to_string()];
        req.env = baseline_env(self.fs.home_env());
        match self
            .snap_exec(
                snap,
                &req,
                "snapshot permission enforcement",
                "snapshot_chmod_dispatch_fail",
            )?
            .completion
        {
            Completion::Exited(0) => {}
            Completion::Indeterminate { reason, .. } => {
                return self.dnf_snapshot_blocked(
                    snap,
                    format!(
                        "snapshot permission enforcement did not complete: {}",
                        reason
                    ),
                    true,
                );
            }
            _ => {
                return self.dnf_snapshot_blocked(
                    snap,
                    "cannot enforce the private snapshot directory permissions".to_string(),
                    false,
                );
            }
        }
        self.verify_snapshot_permissions(snap, "before the metadata cache copy")
    }

    /// Read the private snapshot root's mode and owner back and require 0700
    /// owned by the effective execution identity. A snapshot whose
    /// permissions or owner cannot be established is not usable and fails
    /// closed. `when` names the point in the snapshot lifetime for the
    /// failure reason.
    fn verify_snapshot_permissions(&mut self, snap: &str, when: &str) -> Result<DnfSnapshot> {
        let mut req = ExecRequest::new("/usr/bin/stat");
        req.args = vec![
            "-c".to_string(),
            "%a %u".to_string(),
            "--".to_string(),
            snap.to_string(),
        ];
        req.env = baseline_env(self.fs.home_env());
        let perm_out = self.snap_exec(
            snap,
            &req,
            "snapshot permission verification",
            "snapshot_stat_dispatch_fail",
        )?;
        match perm_out.completion {
            Completion::Exited(0) => {
                let text = String::from_utf8_lossy(&perm_out.stdout);
                let mut fields = text.split_whitespace();
                let (mode, uid) = (fields.next(), fields.next());
                match (mode, uid) {
                    (Some("700"), Some(uid_str)) => match uid_str.parse::<u32>() {
                        Ok(owner) if owner == self.fs.target_uid() => {}
                        Ok(owner) => {
                            return self.dnf_snapshot_blocked(
                                snap,
                                format!(
                                    "private snapshot directory is owned by uid {}, expected {}",
                                    owner,
                                    self.fs.target_uid()
                                ),
                                false,
                            );
                        }
                        Err(_) => {
                            return self.dnf_snapshot_blocked(
                                snap,
                                "cannot determine the private snapshot directory owner".to_string(),
                                false,
                            );
                        }
                    },
                    _ => {
                        return self.dnf_snapshot_blocked(
                            snap,
                            "private snapshot directory is not 0700".to_string(),
                            false,
                        );
                    }
                }
            }
            Completion::Indeterminate { reason, .. } => {
                return self.dnf_snapshot_blocked(
                    snap,
                    format!(
                        "snapshot permission verification did not complete ({}): {}",
                        when, reason
                    ),
                    true,
                );
            }
            _ => {
                return self.dnf_snapshot_blocked(
                    snap,
                    format!(
                        "cannot verify the private snapshot directory permissions ({})",
                        when
                    ),
                    false,
                );
            }
        }
        Ok(DnfSnapshot::Ready(snap.to_string()))
    }

    /// The live DNF metadata cache Sinter snapshots with `cp -a`.
    const LIVE_CACHE_ROOT: &'static str = "/var/cache/dnf";

    /// Copy the live DNF metadata cache into the private snapshot root
    /// (R4-A04). Only the *children* of the live cache root are copied.
    /// `cp -a <root>/. <dst>/` copies the source root's own metadata onto the
    /// destination as well, so a 0755 live cache root widens the private 0700
    /// snapshot root *while secret content is being placed into it* — the
    /// privacy invariant must hold for the whole copy, not only after it.
    /// Copying each child of the root into the existing snapshot directory
    /// creates new entries only and never makes the root itself a copy
    /// target, so the mode and ownership enforced before the copy hold
    /// throughout it.
    ///
    /// The children are enumerated with `find` — not a shell glob, which
    /// would miss dotfile entries and re-interpret names — and every path is
    /// a discrete argv element, so a cache entry name can never alter the
    /// command structure.
    fn copy_dnf_cache_into_snapshot(&mut self, snap: &str) -> Result<DnfSnapshot> {
        // Enumerate the live cache root's own entries, hidden ones included.
        // `-print0` keeps names with spaces or newlines discrete.
        let mut req = ExecRequest::new("/usr/bin/find");
        req.args = vec![
            Self::LIVE_CACHE_ROOT.to_string(),
            "-mindepth".to_string(),
            "1".to_string(),
            "-maxdepth".to_string(),
            "1".to_string(),
            "-print0".to_string(),
        ];
        req.env = baseline_env(self.fs.home_env());
        let list_out = self.snap_exec(
            snap,
            &req,
            "metadata cache enumeration",
            "dnf_snapshot_dispatch_fail",
        )?;
        let children: Vec<String> = match list_out.completion {
            Completion::Exited(0) => {
                // The enumeration answer is only interpretable when the whole
                // capture completed and find wrote nothing but the listing: a
                // truncated stdout could cut an entry mid-path and unexpected
                // stderr means find reported something this model does not
                // cover (R4-F01).
                if list_out.stdout_truncated || list_out.stderr_truncated {
                    return self.dnf_snapshot_blocked(
                        snap,
                        "metadata cache enumeration output was incomplete".to_string(),
                        false,
                    );
                }
                if !list_out.stderr.is_empty() {
                    return self.dnf_snapshot_blocked(
                        snap,
                        "metadata cache enumeration produced unexpected stderr".to_string(),
                        false,
                    );
                }
                // Raw bytes: untrusted entry names must never be lossily
                // re-encoded into a different string before use (R4-F01).
                match parse_cache_children(&list_out.stdout) {
                    Ok(c) => c,
                    Err(reason) => {
                        return self.dnf_snapshot_blocked(
                            snap,
                            format!("metadata cache enumeration is uninterpretable: {}", reason),
                            false,
                        );
                    }
                }
            }
            Completion::Indeterminate { reason, .. } => {
                return self.dnf_snapshot_blocked(
                    snap,
                    format!("metadata cache enumeration did not complete: {}", reason),
                    true,
                );
            }
            _ => {
                return self.dnf_snapshot_blocked(
                    snap,
                    "cannot enumerate the metadata cache".to_string(),
                    false,
                );
            }
        };
        // Each child is copied into the existing snapshot root: `-a` keeps
        // each child's own metadata, and the root's metadata is never
        // rewritten because the root is neither the source nor the
        // destination of any copy.
        for child in &children {
            let mut req = ExecRequest::new("/usr/bin/cp");
            req.args = vec![
                "-a".to_string(),
                "--".to_string(),
                child.clone(),
                format!("{}/", snap),
            ];
            req.env = baseline_env(self.fs.home_env());
            match self
                .snap_exec(
                    snap,
                    &req,
                    "metadata cache copy",
                    "dnf_snapshot_dispatch_fail",
                )?
                .completion
            {
                Completion::Exited(0) => {}
                Completion::Indeterminate { reason, .. } => {
                    return self.dnf_snapshot_blocked(
                        snap,
                        format!("metadata snapshot copy did not complete: {}", reason),
                        true,
                    );
                }
                _ => {
                    return self.dnf_snapshot_blocked(
                        snap,
                        "cannot snapshot the metadata cache".to_string(),
                        false,
                    );
                }
            }
        }
        Ok(DnfSnapshot::Ready(snap.to_string()))
    }

    /// Prepare a private snapshot of the dnf metadata cache and prove that
    /// it is locally complete for the install — every enabled repository's
    /// repodata usable offline, the resolved mirror list for repos that
    /// resolve via mirrors, and every package payload the transaction
    /// needs prefetched into the snapshot's package dirs. Only then may
    /// the `dnf -C install` mutation run, scoped to the snapshot: it has
    /// no path to remote repository metadata at all (DESIGN §27).
    ///
    /// This is deliberately not a "probe then trust" design: the checks
    /// run against the same private cachedir the mutation uses, so a
    /// disappearing or changing system cache cannot invalidate the proof.
    /// Any gap — missing repodata, a missing mirror list, an unparseable
    /// repository list, an unresolvable payload — blocks the mutation.
    ///
    /// When the snapshot's metadata completeness check fails because an
    /// enabled repository has no cached repodata (a host that has never run
    /// dnf, or a repository added since the last refresh), the metadata is
    /// fetched once the way the operator's own `dnf makecache` would, then the
    /// private snapshot is rebuilt from the refreshed cache and re-verified
    /// (see `dnf_metadata_snapshot_inner`). A warm cache fetches nothing.
    ///
    /// `weak_deps` is the install's one `install_weak_deps` value (v1.22.0
    /// P2A-01): the dry run and the payload download take it, as the
    /// install does, so all three resolve the same transaction.
    fn dnf_metadata_snapshot(
        &mut self,
        name: &str,
        sensitive: bool,
        package_env: &BTreeMap<String, String>,
        res: &FrozenResource,
        weak_deps: Option<bool>,
    ) -> Result<DnfSnapshot> {
        self.dnf_metadata_snapshot_inner(name, sensitive, package_env, res, true, weak_deps)
    }

    /// The body of [`Self::dnf_metadata_snapshot`]. `allow_refresh` bounds the
    /// metadata acquisition to one attempt: the retry after a refresh passes
    /// `false`, so a repository that stays incomplete after `dnf makecache`
    /// fails closed instead of looping.
    fn dnf_metadata_snapshot_inner(
        &mut self,
        name: &str,
        sensitive: bool,
        package_env: &BTreeMap<String, String>,
        res: &FrozenResource,
        allow_refresh: bool,
        weak_deps: Option<bool>,
    ) -> Result<DnfSnapshot> {
        let name_disp = if sensitive { "[redacted]" } else { name };
        // 1. Private snapshot directory.
        let permit = self.fs.mutation_permit()?;
        let mut req = ExecRequest::new("/usr/bin/mktemp");
        req.args = vec!["-d".to_string(), "/var/tmp/sinter-dnf.XXXXXXXX".to_string()];
        req.env = baseline_env(self.fs.home_env());
        let out = self.fs.exec(&permit, &req)?;
        // The snapshot path is helper output: it is only interpretable when the
        // whole capture completed and mktemp wrote nothing but the path, and
        // the path must be proven to be Sinter's own private snapshot
        // namespace before any operation targets it (R4-F01). Until it is
        // validated it is an unverified value: no chmod, stat, copy or cleanup
        // command may use it.
        let snap = match out.completion {
            Completion::Exited(0) => {
                if out.stdout_truncated || out.stderr_truncated {
                    return Ok(DnfSnapshot::Blocked(
                        "metadata snapshot directory output was incomplete".to_string(),
                        false,
                    ));
                }
                if !out.stderr.is_empty() {
                    return Ok(DnfSnapshot::Blocked(
                        "metadata snapshot directory creation produced unexpected stderr"
                            .to_string(),
                        false,
                    ));
                }
                match validate_snapshot_path(&out.stdout) {
                    Ok(p) => p,
                    // An unverified path must never become a target — not even
                    // a cleanup target (R2-05): the directory cannot be proven
                    // to be one Sinter created.
                    Err(reason) => {
                        return Ok(DnfSnapshot::Blocked(
                            format!(
                                "metadata snapshot directory is not in the expected private namespace: {}",
                                reason
                            ),
                            false,
                        ));
                    }
                }
            }
            Completion::Indeterminate { reason, .. } => {
                return Ok(DnfSnapshot::Blocked(
                    format!("metadata snapshot creation did not complete: {}", reason),
                    true,
                ));
            }
            _ => {
                return Ok(DnfSnapshot::Blocked(
                    "cannot create metadata snapshot directory".to_string(),
                    false,
                ));
            }
        };
        // 2. Enforce the private snapshot root to 0700 and prove mode and
        //    ownership by reading them back BEFORE any content is copied
        //    into it. The privacy guarantee then covers the copy itself
        //    rather than only the moment after it: `cp -a` copies the
        //    source *contents* into an existing directory and does not
        //    change the root's own mode, which the post-copy verification
        //    in step 3 proves independently.
        if let blocked @ DnfSnapshot::Blocked(..) = self.enforce_snapshot_permissions(&snap)? {
            return Ok(blocked);
        }
        // 3. Copy the metadata cache into the snapshot. From here on every
        //    check — and the mutation — uses this private copy, never the
        //    live system cache. Only the children of the live cache root are
        //    copied, so the private root's own 0700 metadata is never a copy
        //    target and the privacy invariant holds *during* the copy
        //    (R4-A04); the post-copy verification below still proves it
        //    independently.
        if let blocked @ DnfSnapshot::Blocked(..) = self.copy_dnf_cache_into_snapshot(&snap)? {
            return Ok(blocked);
        }
        // 3b. Re-verify the root after the copy: a snapshot whose
        //     permissions (or owner) cannot be established is not usable and
        //     fails closed, so the 0700 guarantee holds across the whole
        //     snapshot lifetime.
        if let blocked @ DnfSnapshot::Blocked(..) =
            self.verify_snapshot_permissions(&snap, "after the metadata cache copy")?
        {
            return Ok(blocked);
        }
        // 3. Prove every enabled repository's repodata loads from the
        //    snapshot alone. `-C` makes this check itself incapable of
        //    fetching; `*.skip_if_unavailable=0` turns any unusable
        //    repository into an error instead of a silent skip.
        let mut refresh_reason: Option<String> = None;
        match self.dnf_check_snapshot_metadata(&snap, name, sensitive, name_disp)? {
            DnfCheck::Complete => {}
            // An uninterpretable check (unexpected stderr, truncation, a
            // signal, or an unknown completion) is not a statement about the
            // cache: refreshing would be guesswork, so it blocks without
            // touching the host.
            DnfCheck::Unusable(detail, indeterminate) => {
                return self.dnf_snapshot_blocked(&snap, detail, indeterminate);
            }
            // A definite incompleteness: the check exited non-zero, so an
            // enabled repository's repodata is not usable from the snapshot.
            DnfCheck::Incomplete(detail) => refresh_reason = Some(detail),
        }
        if let Some(detail) = refresh_reason {
            if !allow_refresh {
                return self.dnf_snapshot_blocked(&snap, detail, false);
            }
            // Fetch the metadata the way the operator would
            // (`dnf makecache`), then rebuild the private snapshot from the
            // refreshed cache and re-verify once. The retry is bounded
            // (`allow_refresh=false`) and re-establishes every invariant from
            // scratch; the refresh only decides whether the metadata is
            // *obtainable*, never whether it may be trusted — the rebuilt
            // snapshot's completeness check still authorizes the install.
            let mut reason = detail;
            if let Some(msg) = self.dnf_snapshot_cleanup(&snap) {
                // A leftover private snapshot is a defect the run must not
                // hide behind a successful retry: block here rather than
                // continue and risk reporting success with the residue
                // unremarked (R2-05).
                reason.push_str(&format!("; private snapshot cleanup failed: {}", msg));
                return Ok(DnfSnapshot::Blocked(reason, false));
            }
            return match self.dnf_acquire_host_metadata(sensitive, name_disp, package_env) {
                Ok(()) => {
                    match self.dnf_metadata_snapshot_inner(
                        name,
                        sensitive,
                        package_env,
                        res,
                        false,
                        weak_deps,
                    )? {
                        DnfSnapshot::Blocked(detail2, indeterminate2) => Ok(DnfSnapshot::Blocked(
                            format!(
                                "{} (after refreshing repository metadata: {})",
                                reason, detail2
                            ),
                            indeterminate2,
                        )),
                        ready => Ok(ready),
                    }
                }
                // DNF-09: a refresh dnf refused because a repository's
                // metadata cannot be downloaded names that repository.
                Err((note, false, Some(refusal))) => {
                    Ok(DnfSnapshot::Refused(refusal, None, Some(note)))
                }
                Err((note, indeterminate, _)) => Ok(DnfSnapshot::Blocked(
                    format!("{}; {}", reason, note),
                    indeterminate,
                )),
            };
        }
        // 4. Enumerate enabled repositories and which resolve via a mirror
        //    list — a repo whose repodata exists but whose mirror list is
        //    missing would re-resolve over the network during the install.
        let mut req = ExecRequest::new("/usr/bin/dnf");
        req.args = PackageBackend::dnf_repolist_args();
        req.env = baseline_env(self.fs.home_env());
        req.timeout_secs = 120;
        let repos_out = self.snap_exec(&snap, &req, "repository enumeration", "")?;
        let repos = match repos_out.completion {
            Completion::Exited(0) => {
                // R2-03: reject truncated or stderr-bearing output before
                // trusting a parse of the repository list. The guard failure
                // routes through the blocked path like every other snapshot
                // defect: a bare `?` would leak the private snapshot (R2-05)
                // and bypass the metadata-contract result.
                if let Err(e) = self.dnf_output_guard(
                    &repos_out,
                    "repository enumeration",
                    &[
                        DnfStderr::MetadataExpiration,
                        DnfStderr::CompletionCachePluginAbsent,
                    ],
                ) {
                    return self.dnf_snapshot_blocked(&snap, e.message, false);
                }
                match parse_dnf_enabled_repos(&String::from_utf8_lossy(&repos_out.stdout)) {
                    Some(r) => r,
                    None => {
                        return self.dnf_snapshot_blocked(
                            &snap,
                            "cannot establish the enabled repository set".to_string(),
                            false,
                        );
                    }
                }
            }
            Completion::Indeterminate { reason, .. } => {
                return self.dnf_snapshot_blocked(
                    &snap,
                    format!("repository enumeration did not complete: {}", reason),
                    true,
                );
            }
            _ => {
                return self.dnf_snapshot_blocked(
                    &snap,
                    "cannot enumerate enabled repositories".to_string(),
                    false,
                );
            }
        };
        // 5. List the snapshot's per-repository cache dirs and mirror lists
        //    in one pass — used for both the mirror-list check below and
        //    payload placement afterwards.
        let mut req = ExecRequest::new("/usr/bin/find");
        req.args = vec![
            snap.clone(),
            "-mindepth".to_string(),
            "1".to_string(),
            "-maxdepth".to_string(),
            "2".to_string(),
        ];
        req.env = baseline_env(self.fs.home_env());
        let listing = match self.snap_exec(&snap, &req, "snapshot cache listing", "")? {
            Output {
                completion: Completion::Exited(0),
                stdout,
                ..
            } => String::from_utf8_lossy(&stdout).into_owned(),
            Output {
                completion: Completion::Indeterminate { reason, .. },
                ..
            } => {
                return self.dnf_snapshot_blocked(
                    &snap,
                    format!("snapshot cache listing did not complete: {}", reason),
                    true,
                );
            }
            _ => {
                return self.dnf_snapshot_blocked(
                    &snap,
                    "cannot list the metadata snapshot".to_string(),
                    false,
                );
            }
        };
        // For every mirror-resolving enabled repository the snapshot must
        // hold the resolved mirror list — payload URLs are composed from
        // it entirely offline. The mirror list must be in the repository's
        // own cache directory, proved by identity rather than by a name
        // prefix (R4-A03).
        for repoid in repos
            .iter()
            .filter(|(_, mirrors)| *mirrors)
            .map(|(id, _)| id)
        {
            if !listing_has_mirrorlist(&listing, &snap, repoid) {
                return self.dnf_snapshot_blocked(
                    &snap,
                    format!("repository {} mirror list missing from snapshot", repoid),
                    false,
                );
            }
        }
        // 6. Resolve the exact payload set from the snapshot alone. The
        //    `--assumeno` dry run performs full dependency resolution
        //    against cached metadata and aborts before any mutation or
        //    download — its transaction table is what the install needs.
        let mut req = ExecRequest::new("/usr/bin/dnf");
        req.args = PackageBackend::dnf_dry_run_args(&snap, name, weak_deps);
        req.env = baseline_env(self.fs.home_env());
        req.sensitive = sensitive;
        req.timeout_secs = 120;
        let dry_out = self.snap_exec(&snap, &req, "install set resolution", "")?;
        // v1.22.0 Phase 2-D: the `replacing` lines of the same table (the
        // packages the install obsoletes), for the side-effect report.
        let replaced;
        let rows = match dry_out.completion {
            // Exit 1 = "Operation aborted." after a successful resolution;
            // exit 0 = nothing to do. Anything else is a resolution error.
            // The stderr contract follows the exit status (R5-F04): the
            // CliError line is only ever expected after an aborted
            // resolution — on an exit-0 stderr it contradicts the completion
            // and is unexpected like any other line.
            Completion::Exited(0) | Completion::Exited(1) => {
                let aborted = dry_out.completion == Completion::Exited(1);
                let expected = if aborted {
                    &[
                        DnfStderr::OperationAborted,
                        DnfStderr::CompletionCachePluginAbsent,
                    ][..]
                } else {
                    &[DnfStderr::CompletionCachePluginAbsent][..]
                };
                // R2-03: the transaction table must be complete and clean
                // before it can be trusted as the exact payload set.
                if let Err(e) = self.dnf_output_guard(&dry_out, "install set resolution", expected)
                {
                    // An exit-1 resolution whose stderr is not the abort line
                    // is dnf reporting a resolution error: name the cause it
                    // printed (DNF-09) instead of a metadata claim. A
                    // truncated capture is not an answer and stays blocked.
                    // A complete table with extra stderr is not a resolution
                    // error but an output-contract violation, and stays one.
                    if aborted
                        && !dry_out.stdout_truncated
                        && !dry_out.stderr_truncated
                        && parse_dnf_install_set(&String::from_utf8_lossy(&dry_out.stdout))
                            .is_none()
                    {
                        let refusal =
                            classify_dnf_resolution_failure(name, &dry_out.stdout, &dry_out.stderr);
                        return self.dnf_snapshot_refused(&snap, refusal);
                    }
                    return self.dnf_snapshot_blocked(&snap, e.message, false);
                }
                let stdout = String::from_utf8_lossy(&dry_out.stdout);
                // DNF-01: the requested name was observed NOT installed, so a
                // "nothing to do" answer means another installed package
                // provides it. Installing would change nothing and the result
                // could never be verified — refuse before any change.
                if !aborted {
                    if let Some(providers) = parse_dnf_nothing_to_do(&stdout) {
                        return self
                            .dnf_snapshot_refused(&snap, DnfRefusal::InstalledProvider(providers));
                    }
                }
                match parse_dnf_install_set(&stdout) {
                    Some(r) => {
                        replaced = crate::package_effects::dnf_replaced(&stdout);
                        r
                    }
                    None => {
                        return self.dnf_snapshot_blocked(
                            &snap,
                            "cannot establish the install transaction set".to_string(),
                            false,
                        );
                    }
                }
            }
            Completion::Indeterminate { reason, .. } => {
                return self.dnf_snapshot_blocked(
                    &snap,
                    format!("install set resolution did not complete: {}", reason),
                    true,
                );
            }
            Completion::Exited(_) if !dry_out.stdout_truncated && !dry_out.stderr_truncated => {
                let refusal =
                    classify_dnf_resolution_failure(name, &dry_out.stdout, &dry_out.stderr);
                return self.dnf_snapshot_refused(&snap, refusal);
            }
            _ => {
                return self.dnf_snapshot_blocked(
                    &snap,
                    format!("cannot resolve the install transaction for {}", name_disp),
                    false,
                );
            }
        };
        // DNF-01: the transaction must install the requested name itself. A
        // name dnf only matched through provides (`python3` -> `python36`)
        // would install a differently named package that the name-exact
        // re-observation can never confirm; refuse before any change and name
        // the package dnf chose. An empty transaction for a name that is not
        // installed is the same mismatch.
        if let Some(providers) = dnf_provides_mismatch(name, &rows) {
            let refusal = if rows.is_empty() {
                DnfRefusal::InstalledProvider(Vec::new())
            } else if let Some(other) = dnf_other_arch_rows(name, &rows) {
                DnfRefusal::ArchMismatch(other)
            } else {
                DnfRefusal::ProvidesMismatch(providers)
            };
            return self.dnf_snapshot_refused(&snap, refusal);
        }
        // v1.22.0 Phase 2-D: what this transaction also changes, from the
        // table the install itself resolved (no further resolution).
        self.dnf_install_effects = replaced.map(|rep| {
            let conv: Vec<crate::package_effects::DnfRow<'_>> = rows
                .iter()
                .map(|r| crate::package_effects::DnfRow {
                    section: r.section,
                    name: &r.name,
                    version: match &r.epoch {
                        Some(e) => format!("{}:{}", e, r.verrel),
                        None => r.verrel.clone(),
                    },
                    arch: &r.arch,
                })
                .collect();
            crate::package_effects::from_dnf_table(name, &conv, &rep)
        });
        if !rows.is_empty() {
            match self.dnf_prefetch_payloads(
                &snap,
                &listing,
                &rows,
                sensitive,
                name_disp,
                package_env,
                res,
                weak_deps,
            )? {
                DnfSnapshot::Ready(_) => {}
                blocked => return Ok(blocked),
            }
        }
        Ok(DnfSnapshot::Ready(snap))
    }

    /// Run the private snapshot's metadata-completeness check (`dnf -C
    /// repoquery`): every enabled repository's repodata must load from the
    /// snapshot alone.
    ///
    /// [`DnfCheck::Complete`] means the snapshot is complete for the install;
    /// [`DnfCheck::Incomplete`] that the check exited non-zero (the one
    /// refreshable outcome); [`DnfCheck::Unusable`] that the answer cannot be
    /// trusted. This helper never cleans the snapshot up, so a caller can
    /// first refresh the host's metadata cache and retry the same snapshot
    /// namespace.
    fn dnf_check_snapshot_metadata(
        &mut self,
        snap: &str,
        name: &str,
        sensitive: bool,
        name_disp: &str,
    ) -> Result<DnfCheck> {
        let mut req = ExecRequest::new("/usr/bin/dnf");
        req.args = PackageBackend::dnf_snapshot_check_args(snap, name);
        req.env = baseline_env(self.fs.home_env());
        req.sensitive = sensitive;
        req.timeout_secs = 120;
        let check_out = self.snap_exec(snap, &req, "metadata completeness check", "")?;
        match check_out.completion {
            Completion::Exited(0) => {
                // R2-03: a clean check must also be a complete one. Exit 0
                // with unexpected stderr or a truncated capture cannot prove
                // the snapshot usable.
                if let Err(e) = self.dnf_output_guard(
                    &check_out,
                    "metadata completeness check",
                    &[
                        DnfStderr::MetadataExpiration,
                        DnfStderr::CompletionCachePluginAbsent,
                    ],
                ) {
                    return Ok(DnfCheck::Unusable(e.message, false));
                }
                Ok(DnfCheck::Complete)
            }
            Completion::Indeterminate { reason, .. } => Ok(DnfCheck::Unusable(
                format!("metadata completeness check did not complete: {}", reason),
                true,
            )),
            Completion::Signaled(s) => Ok(DnfCheck::Unusable(
                format!("metadata completeness check terminated by signal {}", s),
                false,
            )),
            Completion::Exited(c) => Ok(DnfCheck::Incomplete(format!(
                "snapshot repodata unusable for {} (check exited {})",
                name_disp, c
            ))),
        }
    }

    /// Populate the target's own dnf metadata cache because the private
    /// snapshot proved it incomplete for an enabled repository.
    ///
    /// This is the operator's `dnf makecache`, run by Sinter so a host whose
    /// enabled repositories hold no cached metadata — a fresh image, or a
    /// repository added since the last refresh — needs no manual preparation.
    /// Only repository *metadata* is fetched: no package payload is
    /// downloaded and no package transaction runs, and only *absent* metadata
    /// is fetched (`metadata_expire=-1`), so a warm cache incurs no traffic.
    /// Returns `Err((reason, indeterminate, refusal))` when the cache could not be
    /// established; there is no partial success and no retry (the caller's
    /// bounded retry re-runs the whole snapshot verification instead).
    /// `indeterminate` is true only when the refresh's own completion is
    /// unknown — the process may still be writing the cache — so the caller
    /// can keep the resource's execution state truthful rather than rounding
    /// it to a definite failure.
    fn dnf_acquire_host_metadata(
        &mut self,
        sensitive: bool,
        name_disp: &str,
        package_env: &BTreeMap<String, String>,
    ) -> std::result::Result<(), (String, bool, Option<DnfRefusal>)> {
        let mut req = ExecRequest::new("/usr/bin/dnf");
        req.args = PackageBackend::dnf_makecache_args();
        // The completion-cache plugin writes a fixed live-cache path; keep it
        // disabled here too so Sinter never leaves that artifact behind.
        req.args
            .insert(0, "--disableplugin=generate_completion_cache".into());
        req.env = baseline_env(self.fs.home_env());
        // The refresh touches the network, so it must carry the operation's
        // own environment (a proxy, a NO_PROXY list) exactly as the payload
        // transport below does.
        req.env.extend(package_env.clone());
        req.sensitive = sensitive;
        // Metadata refresh can be a large transfer on a cold host; give it the
        // same budget as the payload transport below rather than a shorter one.
        req.timeout_secs = 600;
        let permit = match self.fs.mutation_permit() {
            Ok(p) => p,
            Err(e) => {
                return Err((
                    format!(
                        "cannot refresh the repository metadata cache for {}: {}",
                        name_disp, e.message
                    ),
                    false,
                    None,
                ))
            }
        };
        let out = if self.fs.fault() == Some("dnf_makecache_dispatch_fail") {
            return Err((
                format!(
                    "cannot refresh the repository metadata cache for {}",
                    name_disp
                ),
                false,
                None,
            ));
        } else {
            self.fs.exec(&permit, &req)
        };
        match out {
            Ok(o) => match o.completion {
                Completion::Exited(0) => Ok(()),
                Completion::Exited(c) => Err((
                    format!("refreshing the repository metadata cache exited {}", c),
                    false,
                    if o.stderr_truncated {
                        None
                    } else {
                        classify_dnf_refresh_failure(&o.stderr)
                    },
                )),
                Completion::Signaled(s) => Err((
                    format!(
                        "refreshing the repository metadata cache terminated by signal {}",
                        s
                    ),
                    false,
                    None,
                )),
                Completion::Indeterminate { reason, .. } => Err((
                    format!(
                        "refreshing the repository metadata cache did not complete: {}",
                        reason
                    ),
                    true,
                    None,
                )),
            },
            Err(e) => Err((
                format!(
                    "refreshing the repository metadata cache failed to dispatch: {}",
                    e.message
                ),
                false,
                None,
            )),
        }
    }

    /// Prefetch every payload the install transaction needs into the
    /// snapshot's per-repository package cache, so the subsequent
    /// `dnf -C install` is provably incapable of touching the network
    /// (DESIGN §27: payload downloads allowed, metadata downloads never).
    ///
    /// Payload transport is delegated to native dnf/librepo: the frozen
    /// transaction's exact package identities are requested as NEVRA
    /// operands against the snapshot cachedir, so repository transport —
    /// mirror resolution, TLS, and any per-repository client
    /// authentication — is handled by the package stack rather than
    /// reimplemented here. dnf's own output is never trusted as evidence:
    /// afterwards the snapshot is enumerated and every payload that
    /// landed is proven to be exactly one frozen transaction row —
    /// location, file name and rpm-verified identity — before any
    /// installation runs.
    #[allow(clippy::too_many_arguments)]
    fn dnf_prefetch_payloads(
        &mut self,
        snap: &str,
        listing: &str,
        rows: &[DnfInstallRow],
        sensitive: bool,
        name_disp: &str,
        package_env: &BTreeMap<String, String>,
        res: &FrozenResource,
        weak_deps: Option<bool>,
    ) -> Result<DnfSnapshot> {
        let blocked = |s: &mut Self, reason: String, indeterminate: bool| -> Result<DnfSnapshot> {
            let mut reason = reason;
            if let Some(msg) = s.dnf_snapshot_cleanup(snap) {
                reason.push_str(&format!("; private snapshot cleanup failed: {}", msg));
            }
            Ok(DnfSnapshot::Blocked(reason, indeterminate))
        };
        // Only rows that add a package to the system carry a payload;
        // removal and cleanup rows never do.
        let payload_rows: Vec<&DnfInstallRow> = rows.iter().filter(|r| r.needs_payload).collect();
        if payload_rows.is_empty() {
            return Ok(DnfSnapshot::Ready(snap.to_string()));
        }
        // The repository cache dir inside the snapshot each payload must
        // land in. It must be provably and uniquely resolvable (R2-04,
        // R4-A03): the directory name must prove it belongs to this
        // transaction's repository — not merely share an id prefix with
        // it — and only one such directory may exist. Because the
        // expected payload path pins the repository dir, a payload dnf
        // sourced from a different repository can never silently satisfy
        // the row.
        let mut expected: Vec<(&DnfInstallRow, String)> = Vec::new();
        for row in &payload_rows {
            let prefix = format!("{}/", snap);
            let dirs: Vec<&str> = listing
                .lines()
                .filter_map(|l| {
                    let name = l.strip_prefix(&prefix)?;
                    is_repo_cache_dir(&row.repoid, name).then_some(name)
                })
                .collect();
            let repodir = match dirs.len() {
                0 => {
                    return blocked(
                        self,
                        format!("repository {} cache dir missing from snapshot", row.repoid),
                        false,
                    )
                }
                1 => format!("{}/{}", snap, dirs[0]),
                n => {
                    return blocked(
                        self,
                        format!(
                            "repository {} cache dir is not unique ({} candidate directories)",
                            row.repoid, n
                        ),
                        false,
                    )
                }
            };
            expected.push((row, repodir));
        }
        // The package directories payloads must land in, created up front
        // so a snapshot that cannot carry a payload fails before any
        // network transfer.
        let mut repodirs: Vec<&str> = expected.iter().map(|(_, d)| d.as_str()).collect();
        repodirs.sort();
        repodirs.dedup();
        for repodir in repodirs {
            let pkgdir = format!("{}/packages", repodir);
            let mut req = ExecRequest::new("/usr/bin/mkdir");
            req.args = vec!["-p".to_string(), pkgdir.clone()];
            req.env = baseline_env(self.fs.home_env());
            match self
                .snap_exec(
                    snap,
                    &req,
                    "payload directory creation",
                    "payload_mkdir_fail",
                )?
                .completion
            {
                Completion::Exited(0) => {}
                Completion::Indeterminate { reason, .. } => {
                    return blocked(
                        self,
                        format!("payload directory creation did not complete: {}", reason),
                        true,
                    );
                }
                _ => {
                    return blocked(
                        self,
                        format!("cannot create payload directory in {}", repodir),
                        false,
                    )
                }
            }
        }
        // Discard the package payloads the cache copy carried over from the
        // live cache, so the enumeration below observes ONLY what this
        // transaction's own download placed.
        //
        // `copy_dnf_cache_into_snapshot` copies each child of
        // `/var/cache/dnf` verbatim, and a host whose dnf cache holds
        // previously downloaded RPMs (any earlier dnf transaction with
        // `keepcache` on, `dnf install --downloadonly`, or an unattended
        // update) therefore lands those RPMs inside the snapshot. They are
        // not metadata, this transaction did not place them, and the set
        // equality below is about the payloads this run is responsible for.
        // Without this step such a host can never install anything: the copy
        // and the enumeration are different commands, so the leftovers are
        // already in the snapshot when the download starts.
        //
        // Only regular `*.rpm` files are removed, only inside the private
        // snapshot, and only after each enumerated path has been proven to be
        // one (R2-03/R2-04 keep their full strength: an empty starting set
        // makes "nothing unexpected may be present" mean exactly "the
        // transport delivered nothing beyond the frozen transaction").
        // repodata, mirror lists and every other cache file are untouched, so
        // the metadata completeness check above still describes this snapshot.
        if let blocked @ DnfSnapshot::Blocked(..) =
            self.discard_copied_payloads(snap, name_disp, sensitive)?
        {
            return Ok(blocked);
        }
        // Delegate payload transport to native dnf: the exact frozen
        // identities only, against the snapshot cachedir, with metadata
        // expiry disabled. The exit status is the contract — the payload
        // set itself is proven from the filesystem below, never from
        // dnf's human-readable output (R2-03).
        let nevras: Vec<String> = payload_rows.iter().map(|r| r.nevra()).collect();
        let mut req = ExecRequest::new("/usr/bin/dnf");
        req.args = PackageBackend::dnf_payload_download_args(snap, &nevras, weak_deps);
        req.env = baseline_env(self.fs.home_env());
        req.env.extend(package_env.clone());
        req.sensitive = sensitive;
        req.timeout_secs = 600;
        // The payload prefetch is the only DNF step that downloads anything
        // (the mutations themselves run cache-only), so it is observed as the
        // resource's download phase. The reporter is additive: DNF's argv is
        // unchanged and the exit status remains the contract.
        let reporter = self.start_package_reporter(PackageBackend::Dnf, res, sensitive);
        let dl_out = match &reporter {
            Some(reporter) => self.snap_exec_progress(
                snap,
                &req,
                "payload download",
                "payload_download_fail",
                reporter,
            )?,
            None => self.snap_exec(snap, &req, "payload download", "payload_download_fail")?,
        };
        match dl_out.completion {
            Completion::Exited(0) => {}
            Completion::Indeterminate { reason, .. } => {
                return blocked(
                    self,
                    format!("payload download did not complete: {}", reason),
                    true,
                );
            }
            Completion::Exited(_) if !dl_out.stderr_truncated => {
                // DNF-09: name the cause dnf printed (a signature refusal, an
                // unreachable repository) instead of a metadata claim.
                let refusal = classify_dnf_download_failure(&dl_out.stderr);
                return self.dnf_snapshot_refused(snap, refusal);
            }
            _ => {
                return blocked(
                    self,
                    format!("payload download failed for {}", name_disp),
                    false,
                )
            }
        }
        // Enumerate the payloads that actually landed in the snapshot and
        // require exact set equality with the frozen transaction: nothing
        // expected may be missing, nothing unexpected may be present
        // (R2-03, R2-04).
        let mut req = ExecRequest::new("/usr/bin/find");
        req.args = vec![
            snap.to_string(),
            "-type".to_string(),
            "f".to_string(),
            "-name".to_string(),
            "*.rpm".to_string(),
        ];
        req.env = baseline_env(self.fs.home_env());
        req.sensitive = sensitive;
        let found_out = self.snap_exec(snap, &req, "payload enumeration", "payload_enum_fail")?;
        let found: std::collections::BTreeSet<String> = match found_out.completion {
            Completion::Exited(0) => {
                if let Err(e) = self.dnf_output_guard(&found_out, "payload enumeration", &[]) {
                    return blocked(self, e.message, false);
                }
                String::from_utf8_lossy(&found_out.stdout)
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty())
                    .collect()
            }
            Completion::Indeterminate { reason, .. } => {
                return blocked(
                    self,
                    format!("payload enumeration did not complete: {}", reason),
                    true,
                );
            }
            _ => {
                return blocked(
                    self,
                    format!("cannot enumerate payloads in {}", snap),
                    false,
                )
            }
        };
        let want: std::collections::BTreeSet<String> = expected
            .iter()
            .map(|(row, repodir)| format!("{}/packages/{}", repodir, row.payload_basename()))
            .collect();
        if want.len() != expected.len() {
            return blocked(
                self,
                format!(
                    "transaction payload identity is not unique for {}",
                    name_disp
                ),
                false,
            );
        }
        for w in &want {
            if !found.contains(w) {
                return blocked(
                    self,
                    format!("expected payload missing from snapshot for {}", name_disp),
                    false,
                );
            }
        }
        for f in &found {
            if !want.contains(f) {
                return blocked(
                    self,
                    format!("unexpected payload in snapshot for {}", name_disp),
                    false,
                );
            }
        }
        // Every payload's own rpm metadata must equal its transaction row:
        // the file name located the candidate, the package header proves
        // what it is (R2-03-C).
        for (row, repodir) in &expected {
            let path = format!("{}/packages/{}", repodir, row.payload_basename());
            let mut req = ExecRequest::new("/usr/bin/rpm");
            req.args = PackageBackend::rpm_package_file_args(&path);
            req.env = baseline_env(self.fs.home_env());
            req.sensitive = sensitive;
            let id_out =
                self.snap_exec(snap, &req, "payload verification", "payload_verify_fail")?;
            match id_out.completion {
                Completion::Exited(0) => {}
                Completion::Indeterminate { reason, .. } => {
                    return blocked(
                        self,
                        format!("payload verification did not complete: {}", reason),
                        true,
                    );
                }
                _ => {
                    return blocked(
                        self,
                        format!("payload verification failed for {}", name_disp),
                        false,
                    )
                }
            }
            if let Err(e) = self.dnf_output_guard(&id_out, "payload verification", &[]) {
                return blocked(self, e.message, false);
            }
            let text = String::from_utf8_lossy(&id_out.stdout);
            let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
            let verified = lines.len() == 1
                && parse_rpm_payload_identity(lines[0])
                    .map(|id| rpm_identity_matches(row, &id))
                    .unwrap_or(false);
            if !verified {
                return blocked(
                    self,
                    format!("payload identity mismatch for {}", name_disp),
                    false,
                );
            }
        }
        Ok(DnfSnapshot::Ready(snap.to_string()))
    }

    /// Remove the package payloads the metadata-cache copy carried into the
    /// private snapshot, so the payload set equality observed after the
    /// download describes only what this transaction placed.
    ///
    /// The removal target set is established the same way every other
    /// observation in this file is: a helper command is run, its answer is
    /// only interpretable when the whole capture completed and it wrote
    /// nothing but the answer, and every path is then validated as a normalized
    /// `*.rpm` descendant *inside this snapshot* before it is used as a `rm`
    /// operand. Regular-file/type and non-following traversal rely on `find`.
    /// A single unprovable path blocks the whole snapshot; it is
    /// never skipped, narrowed, or passed through.
    ///
    /// Nothing outside the snapshot is ever a removal target: the search root
    /// is the snapshot, and `parse_snapshot_rpm_paths` rejects any path that
    /// is not a descendant of it. The live `/var/cache/dnf` is therefore never
    /// modified -- only Sinter's own 0700 copy is.
    fn discard_copied_payloads(
        &mut self,
        snap: &str,
        name_disp: &str,
        sensitive: bool,
    ) -> Result<DnfSnapshot> {
        let blocked = |s: &mut Self, reason: String, indeterminate: bool| -> Result<DnfSnapshot> {
            let mut reason = reason;
            if let Some(msg) = s.dnf_snapshot_cleanup(snap) {
                reason.push_str(&format!("; private snapshot cleanup failed: {}", msg));
            }
            Ok(DnfSnapshot::Blocked(reason, indeterminate))
        };
        // `-print0` keeps names with spaces or newlines discrete, exactly as
        // the live-cache enumeration does.
        let mut req = ExecRequest::new("/usr/bin/find");
        req.args = vec![
            snap.to_string(),
            "-type".to_string(),
            "f".to_string(),
            "-name".to_string(),
            "*.rpm".to_string(),
            "-print0".to_string(),
        ];
        req.env = baseline_env(self.fs.home_env());
        req.sensitive = sensitive;
        let out = self.snap_exec(
            snap,
            &req,
            "copied payload enumeration",
            "copied_payload_enum_fail",
        )?;
        let paths = match out.completion {
            Completion::Exited(0) => {
                if out.stdout_truncated || out.stderr_truncated {
                    return blocked(
                        self,
                        "copied payload enumeration output was incomplete".to_string(),
                        false,
                    );
                }
                if !out.stderr.is_empty() {
                    return blocked(
                        self,
                        "copied payload enumeration produced unexpected stderr".to_string(),
                        false,
                    );
                }
                match parse_snapshot_rpm_paths(&out.stdout, snap) {
                    Ok(p) => p,
                    Err(reason) => {
                        return blocked(
                            self,
                            format!("copied payload enumeration is uninterpretable: {}", reason),
                            false,
                        );
                    }
                }
            }
            Completion::Indeterminate { reason, .. } => {
                return blocked(
                    self,
                    format!("copied payload enumeration did not complete: {}", reason),
                    true,
                );
            }
            _ => {
                return blocked(
                    self,
                    "cannot enumerate copied payloads in the snapshot".to_string(),
                    false,
                )
            }
        };
        if paths.is_empty() {
            return Ok(DnfSnapshot::Ready(snap.to_string()));
        }
        // Plan every bounded request before dispatch: an oversized operand
        // must not cause a partially planned removal. All paths still come
        // from the complete, validated listing; no subset is accepted.
        let requests =
            match snapshot_payload_removal_batches(&paths, &self.fs.home_env(), sensitive) {
                Ok(requests) => requests,
                Err(reason) => return blocked(self, reason.to_string(), false),
            };
        for req in requests {
            match self
                .snap_exec(
                    snap,
                    &req,
                    "copied payload removal",
                    "copied_payload_rm_fail",
                )?
                .completion
            {
                Completion::Exited(0) => {}
                Completion::Indeterminate { reason, .. } => {
                    return blocked(
                        self,
                        format!("copied payload removal did not complete: {}", reason),
                        true,
                    )
                }
                _ => {
                    return blocked(
                        self,
                        format!("cannot discard copied payloads for {}", name_disp),
                        false,
                    )
                }
            }
        }
        Ok(DnfSnapshot::Ready(snap.to_string()))
    }

    /// Run one snapshot-preparation command. A transport-level dispatch
    /// failure (`Err`) leaves the private snapshot directory behind, so it is
    /// cleaned up here and the failure is propagated with the cleanup outcome
    /// attached — a bare `?` would leak the snapshot (R2-05).
    ///
    /// `fault` names the resource-layer fault this call models a dispatch
    /// failure for, so tests can target a specific preparation step; an empty
    /// name disables injection for that call.
    fn snap_exec(
        &mut self,
        snap: &str,
        req: &ExecRequest,
        what: &str,
        fault: &str,
    ) -> Result<Output> {
        self.snap_exec_inner(snap, req, what, fault, None)
    }

    /// The same command channel with a package-progress reporter attached to
    /// the one command it observes.
    ///
    /// The reporter is finished the moment the command returns — before the
    /// dispatch-failure cleanup below can send another command to the target —
    /// so no detail can arrive after the snapshot work has moved on. Progress
    /// observation is additive: the argv is unchanged (DNF has no
    /// `APT::Status-Fd` equivalent) and the captured output is still what the
    /// guards classify.
    fn snap_exec_progress(
        &mut self,
        snap: &str,
        req: &ExecRequest,
        what: &str,
        fault: &str,
        reporter: &Arc<PackageReporter>,
    ) -> Result<Output> {
        self.snap_exec_inner(snap, req, what, fault, Some(reporter))
    }

    fn snap_exec_inner(
        &mut self,
        snap: &str,
        req: &ExecRequest,
        what: &str,
        fault: &str,
        reporter: Option<&Arc<PackageReporter>>,
    ) -> Result<Output> {
        // DNF's bash-completion cache plugin hard-codes /var/cache/dnf/packages.db
        // in both sack and transaction hooks, even with a private cachedir.
        let private_dnf = (req.program == "/usr/bin/dnf").then(|| {
            let mut request = req.clone();
            request
                .args
                .insert(0, "--disableplugin=generate_completion_cache".into());
            request
        });
        let req = private_dnf.as_ref().unwrap_or(req);
        let permit = match self.fs.mutation_permit() {
            Ok(permit) => permit,
            Err(e) => {
                // The reporter was started for a command that will not run;
                // finishing here keeps its thread from outliving this call.
                if let Some(reporter) = reporter {
                    reporter.finish();
                }
                return Err(e);
            }
        };
        let observer: Option<Arc<dyn ExecObserver>> =
            reporter.map(|r| Arc::clone(r) as Arc<dyn ExecObserver>);
        let out = if !fault.is_empty() && self.fs.fault() == Some(fault) {
            Err(SinterError::apply(format!(
                "injected {} dispatch failure",
                what
            )))
        } else {
            self.fs.exec_with_observer(&permit, req, observer)
        };
        // The observed command is over on every path (success, non-zero
        // exit, signal, indeterminate, dispatch error): stop the reporter
        // before any cleanup command is dispatched.
        if let Some(reporter) = reporter {
            reporter.finish();
        }
        match out {
            Ok(o) => Ok(o),
            Err(e) => {
                let mut reason = format!("{} failed to dispatch: {}", what, e.message);
                if let Some(msg) = self.dnf_snapshot_cleanup(snap) {
                    reason.push_str(&format!("; private snapshot cleanup failed: {}", msg));
                }
                Err(SinterError::apply(reason))
            }
        }
    }

    /// Guard the interpretation of any dnf diagnostic output (R2-03). A result
    /// is only interpretable when the whole capture completed and dnf wrote
    /// nothing to stderr: truncated stdout/stderr means the table could be cut
    /// mid-structure, and unexpected stderr means dnf reported something this
    /// parser does not model. Both fail closed rather than guessing.
    /// Guard one dnf command's captured output before it is trusted: a
    /// truncated capture is never a complete answer, and stderr is matched
    /// line-by-line against the command's own allowlist of native benign
    /// lines (R5-F04). Real dnf 4 emits informational diagnostics on stderr
    /// for some subcommands — `Last metadata expiration check:` for
    /// `repoquery`/`repolist` (whose CLI redirects INFO to stderr) and
    /// `Operation aborted.` for `--assumeno` (a `CliError` logged at ERROR).
    /// Anything else on stderr — an unknown line, an extra line, a repeated
    /// benign line, non-UTF-8 bytes — fails closed exactly as before. stderr
    /// is never ignored wholesale.
    fn dnf_output_guard(&self, out: &Output, what: &str, benign: &[DnfStderr]) -> Result<()> {
        if out.stdout_truncated {
            return Err(SinterError::apply(format!(
                "{} output was incomplete (stdout truncated)",
                what
            )));
        }
        if out.stderr_truncated {
            return Err(SinterError::apply(format!(
                "{} output was incomplete (stderr truncated)",
                what
            )));
        }
        if out.stderr.is_empty() {
            return Ok(());
        }
        let unexpected = || {
            SinterError::apply(format!(
                "{} produced unexpected stderr ({} bytes)",
                what,
                out.stderr.len()
            ))
        };
        // A byte stream that is not UTF-8 cannot be matched against the
        // expected lines and is not a native informational message.
        let Ok(text) = std::str::from_utf8(&out.stderr) else {
            return Err(unexpected());
        };
        // Each native benign line may appear at most once: dnf emits each
        // exactly once, so a repeat is not native output.
        let mut seen = vec![false; benign.len()];
        for line in text.lines() {
            match benign.iter().position(|k| k.matches(line)) {
                Some(i) if !seen[i] => seen[i] = true,
                _ => return Err(unexpected()),
            }
        }
        Ok(())
    }

    /// Clean the private snapshot up and report a refusal dnf itself
    /// reported (DNF-01, DNF-09). A cleanup failure is carried alongside so
    /// it is never swallowed (R2-05).
    fn dnf_snapshot_refused(&mut self, snap: &str, refusal: DnfRefusal) -> Result<DnfSnapshot> {
        let cleanup = self.dnf_snapshot_cleanup(snap);
        Ok(DnfSnapshot::Refused(refusal, cleanup, None))
    }

    fn dnf_snapshot_blocked(
        &mut self,
        snap: &str,
        reason: String,
        indeterminate: bool,
    ) -> Result<DnfSnapshot> {
        let mut reason = reason;
        if let Some(msg) = self.dnf_snapshot_cleanup(snap) {
            // The blocking reason is preserved; the cleanup failure is
            // appended so it is never swallowed (R2-05).
            reason.push_str(&format!("; private snapshot cleanup failed: {}", msg));
        }
        Ok(DnfSnapshot::Blocked(reason, indeterminate))
    }

    /// Best-effort removal of a private metadata snapshot directory. Returns
    /// `Some(reason)` when the removal could not be proven successful — a
    /// non-zero exit, a signal, an indeterminate completion, or a transport
    /// failure all count. Callers must surface the failure instead of
    /// discarding it (R2-05).
    fn dnf_snapshot_cleanup(&mut self, snap: &str) -> Option<String> {
        // The path must first be proven to be Sinter's own private snapshot
        // namespace. An unverified value is never used as a removal target —
        // not even when cleanup is the intent (R4-F01, R2-05).
        if !is_valid_snapshot_path(snap) {
            return Some("snapshot path is outside the expected private namespace".to_string());
        }
        let permit = match self.fs.mutation_permit() {
            Ok(p) => p,
            Err(_) => return Some("snapshot cleanup refused: no mutation authority".to_string()),
        };
        let mut req = ExecRequest::new("/usr/bin/rm");
        req.args = vec!["-rf".to_string(), snap.to_string()];
        req.env = baseline_env(self.fs.home_env());
        match self.fs.exec(&permit, &req) {
            Ok(out) => match out.completion {
                Completion::Exited(0) => None,
                Completion::Exited(c) => Some(format!("rm -rf exited {}", c)),
                Completion::Signaled(s) => Some(format!("rm -rf terminated by signal {}", s)),
                Completion::Indeterminate { reason, .. } => Some(reason),
            },
            Err(e) => Some(e.message),
        }
    }

    pub(crate) fn observe_package_sensitive(
        &mut self,
        backend: crate::platform::PackageBackend,
        name: &str,
        sensitive: bool,
    ) -> Result<PackageState> {
        self.observe_package_detail(backend, name, sensitive)
            .map(|o| o.state)
    }

    /// [`Self::observe_package_sensitive`] with the number of installed
    /// instances the answer proved (see
    /// [`PackageBackend::classify_observation_detail`]).
    pub(crate) fn observe_package_detail(
        &mut self,
        backend: crate::platform::PackageBackend,
        name: &str,
        sensitive: bool,
    ) -> Result<crate::platform::PackageObservation> {
        // argv-only: the package name never becomes shell syntax. Each backend
        // distinguishes a confirmed "absent" query answer from any other
        // failure (inspection failed); nothing uninspectable is treated as
        // absent (DESIGN §27).
        let name_disp = if sensitive { "[redacted]" } else { name };
        if self.fs.fault() == Some("dpkg_observe_fail") {
            return Err(SinterError::apply(format!(
                "package observation failed for {}: injected query failure",
                name_disp
            )));
        }
        if self.fs.fault() == Some("dpkg_observe_indeterminate") {
            return Err(SinterError::indeterminate(format!(
                "package observation for {}: injected indeterminate query completion",
                name_disp
            )));
        }
        let out = self.fs.package_query_sensitive(name, sensitive)?;
        let first = backend.classify_observation_detail(&out, name, name_disp, sensitive);
        // The rpm answer names the version; audit --detail shows it.
        if let (PackageBackend::Dnf, Ok(o), false) = (backend, &first, sensitive) {
            if o.state == PackageState::Installed {
                let text = String::from_utf8_lossy(&out.stdout);
                let versions: Vec<String> = text
                    .lines()
                    .filter_map(|l| match l.split('|').collect::<Vec<_>>()[..] {
                        [_, _, v, r, a] => Some(format!("{v}-{r}.{a}")),
                        _ => None,
                    })
                    .collect();
                self.audit_seen = Some(format!("installed {}", versions.join(", ")));
            }
        }
        // Several architectures of one package run together in that answer;
        // read them one by one before refusing (the instance-level answer
        // replaces the first one, whatever it is).
        if first.is_err()
            && backend == PackageBackend::Apt
            && PackageBackend::looks_like_several_apt_instances(&out)
        {
            let instances = self.fs.dpkg_query_instances_sensitive(name, sensitive)?;
            return PackageBackend::classify_apt_instances(&instances, name, name_disp, sensitive)
                .map(crate::platform::PackageObservation::single);
        }
        first
    }

    // -----------------------------------------------------------------------
    // service
    // -----------------------------------------------------------------------
    pub(crate) fn run_service(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<ResourceResult> {
        let name = res
            .service_name
            .clone()
            .ok_or_else(|| SinterError::schema(format!("{}: service missing name", res.id)))?;
        let vals = self.eval_with(res, item)?;
        let want_state = ev_str(&vals, "state")?.map(|(s, _)| s);
        let want_enabled = ev_bool(&vals, "enabled")?;
        // v1.22.0 P2A-05: a literal (checked at load); unset leaves the mask
        // unmanaged, exactly as before.
        let want_masked = ev_bool(&vals, "masked")?;
        if let Some(state) = &want_state {
            if state != "running" && state != "stopped" {
                return Err(SinterError::apply(format!(
                    "{}: service state must resolve to running or stopped",
                    res.id
                )));
            }
        }
        if want_masked == Some(true)
            && (want_state.as_deref() == Some("running") || want_enabled == Some(true))
        {
            // Load refuses the literal forms; this holds interpolated values
            // to the same rule before anything is observed or changed.
            return Err(SinterError::apply(format!(
                "{}: service masked: true cannot be combined with state: running or enabled: true",
                res.id
            )));
        }
        let sensitive = res.sensitive || res.derived_sensitive;
        let apply = self.opts.mode == Mode::Apply;
        // Plan never reloads or observes a manager state it knows will change:
        // earlier managed systemd input changes make the manager's current
        // answer meaningless for this service until apply synchronizes it.
        if !apply && !self.manager.pending.is_empty() {
            let mut r = unknown_result(res);
            r.reason = Some(
                "deferred/unknown until manager synchronization at apply: managed systemd input changes are planned"
                    .into(),
            );
            return Ok(r);
        }
        // The same across the recipes of a bundle (DESIGN §49.1): an earlier
        // recipe plans to change managed systemd input on this host.
        if !apply {
            if let Some(by) = &self.planned.prior_manager_input {
                let mut r = unknown_result(res);
                r.reason = Some(format!(
                    "deferred/unknown until manager synchronization at apply: {} plans managed systemd input changes",
                    by
                ));
                return Ok(r);
            }
        }
        // Apply: synchronize the manager (pending input / NeedDaemonReload)
        // BEFORE any early return or state decision, and decide only from the
        // fresh observation taken afterwards. A failed initial observation is
        // information uncertainty: no service mutation has been dispatched, so
        // Change must stay None.
        let first = if apply {
            self.manager_sync(
                crate::manager::ManagerReloadPhase::Resource,
                Some(&res.id),
                &[(name.clone(), sensitive)],
            )
            .map(|mut v| v.remove(0))
        } else {
            self.observe_service_sensitive(&name, sensitive)
        };
        let mut obs = match first {
            Ok(obs) => obs,
            Err(mut e) => {
                // The service itself was not touched. A reload failure is
                // reported on the manager operation (`manager_reloads`), not
                // as a possible change of this resource.
                e.mutation = MutationState::None;
                return Err(if e.kind == crate::error::ErrorKind::Indeterminate {
                    SinterError::apply(e.message)
                } else {
                    e
                });
            }
        };
        if !apply && obs.need_daemon_reload {
            // The manager reports its loaded definition stale; the state after
            // apply's reload is not knowable here. Observation only, no reload.
            self.manager_plan_deferred(
                crate::manager::ManagerReloadTrigger::ObservedStale,
                &res.id,
                sensitive,
            );
            let mut r = unknown_result(res);
            r.reason = Some(
                "deferred/unknown: the manager reports NeedDaemonReload=yes; apply reloads it before deciding"
                    .into(),
            );
            return Ok(r);
        }
        // A changed package that this service explicitly depends on may have
        // installed a unit the manager has not discovered (a cached
        // not-found). One bounded discovery reload, then a fresh observation;
        // still missing is a failure, never a retry loop.
        if apply && obs.load_state == "not-found" {
            let causes: Vec<String> = self
                .present_package_deps(res)?
                .into_iter()
                .filter(|d| self.manager.changed_ids.contains(d))
                .collect();
            if !causes.is_empty() {
                // The episode is sensitive when the service or any package
                // that caused it is: diagnostics of the reload and of the
                // fresh observation inherit that.
                let disc_sensitive = sensitive
                    || causes.iter().any(|c| {
                        self.model
                            .resources
                            .iter()
                            .any(|r| &r.id == c && (r.sensitive || r.derived_sensitive))
                    });
                let idx = self
                    .manager_reload(
                        crate::manager::ManagerReloadPhase::Resource,
                        crate::manager::ManagerReloadTrigger::PackageDiscovery,
                        Some(&res.id),
                        causes,
                        disc_sensitive,
                    )
                    .map_err(|mut e| {
                        e.mutation = MutationState::None;
                        if e.kind == crate::error::ErrorKind::Indeterminate {
                            SinterError::apply(e.message)
                        } else {
                            e
                        }
                    })?;
                match self.observe_service_sensitive(&name, disc_sensitive) {
                    Ok(after) => {
                        let found = after.load_state != "not-found" && !after.need_daemon_reload;
                        self.manager.reloads[idx].verification = if found {
                            Verification::Verified
                        } else {
                            Verification::Failed
                        };
                        if !found {
                            self.manager.reloads[idx].reason =
                                Some(crate::manager::episode_reason(
                                    disc_sensitive,
                                    "the unit was still not found (or still stale) after the discovery reload",
                                ));
                        }
                        if after.load_state != "not-found" && after.need_daemon_reload {
                            // Found, but the manager still reports its loaded
                            // definition stale: synchronization is unresolved.
                            // Same bounded failure as the ordinary gate: no
                            // further reload and no service mutation.
                            return Err(SinterError::apply(
                                "NeedDaemonReload is still yes after the package-discovery \
                                 daemon-reload; the manager state could not be synchronized \
                                 (not retried)",
                            ));
                        }
                        // Still not found falls through to the not-found
                        // failure below (no mutation); a found, synchronized
                        // unit continues from this fresh observation only.
                        obs = after;
                    }
                    Err(e) => {
                        self.manager.reloads[idx].verification =
                            if e.kind == crate::error::ErrorKind::Indeterminate {
                                Verification::Unknown
                            } else {
                                Verification::Failed
                            };
                        self.manager.reloads[idx].reason =
                            Some(crate::manager::episode_reason(disc_sensitive, &e.message));
                        return Err(if e.kind == crate::error::ErrorKind::Indeterminate {
                            SinterError::apply(e.message)
                        } else {
                            e
                        });
                    }
                }
            }
        }

        if obs.load_state == "not-found" {
            if self.opts.mode == Mode::Plan && self.service_has_present_package_dep(res)? {
                let mut r = unknown_result(res);
                r.reason = Some("deferred/unknown until dependency apply".into());
                r.verification = Verification::NotPerformed;
                return Ok(r);
            }
            // A bundle cannot express `depends_on` across recipes: the order
            // of the recipes is the dependency. A unit that is not found
            // while an earlier recipe plans to install a package on this
            // host is decided at apply (DESIGN §49.1).
            if self.opts.mode == Mode::Plan {
                if let Some(by) = self.planned.prior_package_install.clone() {
                    let mut r = unknown_result(res);
                    r.reason = Some(format!(
                        "deferred/unknown until apply: the unit was not found and {} is planned to be installed first",
                        by
                    ));
                    r.verification = Verification::NotPerformed;
                    return Ok(r);
                }
            }
            let unit_disp = if sensitive {
                "[redacted]"
            } else {
                name.as_str()
            };
            return Err(if self.opts.mode == Mode::Plan {
                SinterError::plan(format!(
                    "{}: service unit {} was not found",
                    res.id, unit_disp
                ))
            } else {
                SinterError::apply(format!(
                    "{}: service unit {} was not found",
                    res.id, unit_disp
                ))
            });
        }

        // v1.22.0 P2A-05: the mask. A runtime-only mask (in /run) is not
        // what `masked` manages, and the link a mask needs must be free (or
        // already the mask); both are refused before anything changes.
        let masked_needs = match want_masked {
            Some(want) => {
                self.check_mask_link(res, &name, want, &obs.unit_file_state, sensitive)?
            }
            None => false,
        };
        if want_state.as_deref() == Some("running")
            && obs.unit_file_state == "masked"
            && want_masked != Some(false)
        {
            let unit_disp = if sensitive {
                "[redacted]"
            } else {
                name.as_str()
            };
            return Err(SinterError::apply(format!(
                "{}: service {} is masked and cannot be started",
                res.id, unit_disp
            )));
        }
        if want_enabled.is_some() && obs.unit_file_state == "static" {
            let unit_disp = if sensitive {
                "[redacted]"
            } else {
                name.as_str()
            };
            return Err(SinterError::apply(format!(
                "{}: service {} is static and cannot be enabled/disabled",
                res.id, unit_disp
            )));
        }

        // Determine required mutations.
        let mut state_needs = want_state.as_deref().map(|want| {
            let running = obs.active_state == "active";
            let failed = obs.active_state == "failed";
            let matches = if want == "running" {
                running && !failed
            } else {
                // stopped means inactive and not failed
                obs.active_state == "inactive" && !failed
            };
            !matches
        });
        let mut enabled_needs = match want_enabled {
            None => false,
            Some(want) => (obs.unit_file_state == "enabled") != want,
        };

        if state_needs != Some(true) && !enabled_needs && !masked_needs {
            return Ok(unchanged_result(
                res,
                "service already matches desired state",
            ));
        }

        if self.opts.mode == Mode::Plan {
            let mut r = changed_result(res);
            // `masked` appears only when it is declared, so the plan of a
            // recipe without it is unchanged.
            let (cur_mask, want_mask) = match want_masked {
                Some(w) => (
                    format!(" masked={}", obs.unit_file_state == "masked"),
                    format!(" masked={}", w),
                ),
                None => (String::new(), String::new()),
            };
            r.diff = Some(Diff {
                body: DiffBody::Summary {
                    current: format!(
                        "active={} enabled={}{}",
                        obs.active_state, obs.unit_file_state, cur_mask
                    ),
                    desired: format!(
                        "state={} enabled={}{}",
                        want_state.clone().unwrap_or_else(|| "unmanaged".into()),
                        want_enabled
                            .map(|b| b.to_string())
                            .unwrap_or_else(|| "unmanaged".into()),
                        want_mask
                    ),
                },
            });
            if masked_needs && want_masked == Some(false) {
                r.notes.push(
                    "the unit is unmasked first; whether it is then started or enabled/disabled \
                     is decided at apply from a fresh observation after the unmask"
                        .to_string(),
                );
            }
            return Ok(r);
        }

        // Apply ordering table. Keep mutation history local to this resource so
        // a later step cannot erase an earlier successful mutation.
        // systemctl start/stop/enable/disable can change unit state even when
        // the command exits nonzero (e.g. start transitions inactive -> failed).
        // The unit name follows `--`, as in `systemctl_show`: a
        // manifest-controlled name like `-H…` can never become an option.
        let runit = |e: &mut Self, verb: &str| -> Result<()> {
            let permit = e.fs.mutation_permit()?;
            let mut req = ExecRequest::new("/usr/bin/systemctl");
            req.args = vec![verb.to_string(), "--".to_string(), name.clone()];
            req.env = baseline_env(e.fs.home_env());
            req.sensitive = sensitive;
            let out = e.fs.exec(&permit, &req)?;
            let action = if sensitive {
                "[redacted]".to_string()
            } else {
                format!("{} {}", verb, name)
            };
            match out.completion {
                Completion::Exited(0) => Ok(()),
                Completion::Exited(c) => {
                    // Nonzero does not prove the unit state was untouched.
                    Err(SinterError::apply(format!(
                        "systemctl {} failed with exit code {}: {}",
                        action,
                        c,
                        String::from_utf8_lossy(&out.stderr).trim()
                    ))
                    .possible())
                }
                Completion::Signaled(s) => Err(SinterError::indeterminate(format!(
                    "systemctl {} terminated by signal {}",
                    action, s
                ))),
                Completion::Indeterminate { reason, .. } => Err(SinterError::indeterminate(reason)),
            }
        };

        let desired_state = want_state.as_deref().unwrap_or("");
        let desired_enabled = want_enabled;
        let mut mutated = false;
        // v1.22.0 P2A-05, `masked: false` on a masked unit: unmask first
        // (`systemctl unmask` reloads the manager itself), then observe again
        // through the same synchronization gate and decide start and
        // enablement from that fresh state only.
        if masked_needs && want_masked == Some(false) {
            if let Err(e) = runit(self, "unmask") {
                return Ok(service_step_failure(res, e, mutated, sensitive));
            }
            mutated = true;
            let fresh = match self.manager_sync(
                crate::manager::ManagerReloadPhase::Resource,
                Some(&res.id),
                &[(name.clone(), sensitive)],
            ) {
                Ok(mut v) => v.remove(0),
                Err(e) => return Ok(service_step_failure(res, e, mutated, sensitive)),
            };
            let unit_disp = if sensitive {
                "[redacted]"
            } else {
                name.as_str()
            };
            let refused =
                if fresh.unit_file_state == "masked" || fresh.unit_file_state == "masked-runtime" {
                    Some(format!(
                        "service {} is still masked after unmask",
                        unit_disp
                    ))
                } else if want_enabled.is_some() && fresh.unit_file_state == "static" {
                    Some(format!(
                        "service {} is static and cannot be enabled/disabled",
                        unit_disp
                    ))
                } else {
                    None
                };
            if let Some(why) = refused {
                let mut r = changed_result_sensitive(res, sensitive);
                r.change = Change::Changed;
                r.execution = Execution::Failed;
                r.verification = Verification::Failed;
                r.reason = Some(format!("service verification failed: {}", why));
                return Ok(r);
            }
            state_needs = want_state.as_deref().map(|want| {
                if want == "running" {
                    fresh.active_state != "active"
                } else {
                    fresh.active_state != "inactive"
                }
            });
            enabled_needs = match want_enabled {
                None => false,
                Some(want) => (fresh.unit_file_state == "enabled") != want,
            };
        }
        // Ordering:
        //  running/true  -> enable if needed then start if needed
        //  running/false -> disable if needed then start if needed
        //  stopped/true  -> stop if needed then enable if needed
        //  stopped/false -> stop if needed then disable if needed
        match (desired_state, desired_enabled) {
            ("running", Some(en)) => {
                if enabled_needs {
                    if let Err(e) = runit(self, if en { "enable" } else { "disable" }) {
                        return Ok(service_step_failure(res, e, mutated, sensitive));
                    }
                    mutated = true;
                    if state_needs == Some(true) {
                        // enable/disable natively reloads the manager. The
                        // start decision must not rest on the observation
                        // taken before that, so observe again (through the
                        // same synchronization gate) and decide from it.
                        let fresh = self.manager_sync(
                            crate::manager::ManagerReloadPhase::Resource,
                            Some(&res.id),
                            &[(name.clone(), sensitive)],
                        );
                        match fresh {
                            Ok(mut v) => {
                                let mid = v.remove(0);
                                state_needs = Some(
                                    mid.active_state != "active" || mid.active_state == "failed",
                                );
                            }
                            Err(e) => return Ok(service_step_failure(res, e, mutated, sensitive)),
                        }
                    }
                }
                if state_needs == Some(true) {
                    if let Err(e) = runit(self, "start") {
                        return Ok(service_step_failure(res, e, mutated, sensitive));
                    }
                    mutated = true;
                }
            }
            ("stopped", Some(en)) => {
                if state_needs == Some(true) {
                    if let Err(e) = self.stop_and_reset(&name, sensitive) {
                        return Ok(service_step_failure(res, e, mutated, sensitive));
                    }
                    mutated = true;
                }
                if enabled_needs {
                    if let Err(e) = runit(self, if en { "enable" } else { "disable" }) {
                        return Ok(service_step_failure(res, e, mutated, sensitive));
                    }
                    mutated = true;
                }
            }
            ("running", None) => {
                if state_needs == Some(true) {
                    if let Err(e) = runit(self, "start") {
                        return Ok(service_step_failure(res, e, mutated, sensitive));
                    }
                    mutated = true;
                }
            }
            ("stopped", None) => {
                if state_needs == Some(true) {
                    if let Err(e) = self.stop_and_reset(&name, sensitive) {
                        return Ok(service_step_failure(res, e, mutated, sensitive));
                    }
                    mutated = true;
                }
            }
            ("", Some(en)) => {
                if enabled_needs {
                    if let Err(e) = runit(self, if en { "enable" } else { "disable" }) {
                        return Ok(service_step_failure(res, e, mutated, sensitive));
                    }
                    mutated = true;
                }
            }
            ("", None) => {}
            _ => {}
        }
        // v1.22.0 P2A-05, `masked: true`: last, after any stop and disable
        // above (a mask neither stops a running unit nor removes its
        // enablement links; `state: stopped` and `enabled: false` say so).
        if masked_needs && want_masked == Some(true) {
            if let Err(e) = runit(self, "mask") {
                return Ok(service_step_failure(res, e, mutated, sensitive));
            }
            mutated = true;
        }

        // Controlled injection: successful service mutation followed by a
        // re-observation failure. Mutation truth must be preserved.
        if self.fs.fault() == Some("service_reobserve_fail") {
            return Ok(service_step_failure(
                res,
                SinterError::apply("injected service re-observation failure after mutation"),
                mutated,
                sensitive,
            ));
        }

        // Re-observe and verify every requested dimension.
        let mut after = match self.observe_service_sensitive(&name, sensitive) {
            Ok(after) => after,
            Err(e) => return Ok(service_step_failure(res, e, mutated, sensitive)),
        };
        // A unit that ran before `enable` can be `inactive` after it, while
        // its process still runs: when `enable` links an alias whose name
        // systemd already holds as not-found (`sshd.service` on Ubuntu), the
        // reload can give the unit the state of that name. Whether it does is
        // decided anew at each start of systemd. `start` puts it right.
        let mut started_again = false;
        if desired_state == "running"
            && desired_enabled == Some(true)
            && enabled_needs
            && state_needs == Some(false)
            && after.active_state == "inactive"
        {
            if let Err(e) = runit(self, "start") {
                return Ok(service_step_failure(res, e, mutated, sensitive));
            }
            started_again = true;
            after = match self.observe_service_sensitive(&name, sensitive) {
                Ok(after) => after,
                Err(e) => return Ok(service_step_failure(res, e, mutated, sensitive)),
            };
        }
        let mut ok = true;
        let mut detail = String::new();
        if let Some(want) = &want_state {
            if want == "running" {
                if after.active_state != "active" {
                    ok = false;
                    detail = format!("service is {}", after.active_state);
                }
            } else if want == "stopped"
                && (after.active_state != "inactive" || after.active_state == "failed")
            {
                ok = false;
                detail = format!("service is {}", after.active_state);
            }
        }
        if let Some(want) = want_enabled {
            if (after.unit_file_state == "enabled") != want {
                ok = false;
                detail = format!("service enabled state is {}", after.unit_file_state);
            }
        }
        if let Some(want) = want_masked {
            if (after.unit_file_state == "masked") != want {
                ok = false;
                detail = format!("service unit file state is {}", after.unit_file_state);
            }
        }
        let mut r = changed_result_sensitive(res, sensitive);
        r.change = Change::Changed;
        if started_again {
            r.notes.push(
                "systemd reported the unit as inactive after it was enabled, so it was started"
                    .to_string(),
            );
        }
        if ok {
            r.verification = Verification::Verified;
        } else {
            r.execution = Execution::Failed;
            r.verification = Verification::Failed;
            r.reason = Some(format!(
                "service verification failed: {}{}",
                detail,
                if sensitive {
                    String::new()
                } else {
                    look_at(&name)
                }
            ));
        }
        Ok(r)
    }

    /// v1.22.0 P2A-05: whether the declared `masked` needs a change, after
    /// the checks that make the change safe, all before anything runs (a
    /// plan error in `plan`, a failure without change in `apply`):
    ///
    /// * a runtime-only mask (`masked-runtime`, a link in `/run`) is refused
    ///   either way: `masked` manages only the persistent mask;
    /// * to mask, `/etc/systemd/system/<unit>` must be absent or already the
    ///   mask (a symbolic link to `/dev/null`). A unit file, a drop-in
    ///   directory, an alias or any other entry there is refused: `systemctl
    ///   mask` cannot replace it and Sinter never deletes it;
    /// * to unmask, that entry must be the mask link: a mask elsewhere (for
    ///   example a vendor mask in `/usr/lib/systemd/system`, or an empty
    ///   file) is refused, since `systemctl unmask` would not lift it.
    fn check_mask_link(
        &mut self,
        res: &FrozenResource,
        name: &str,
        want: bool,
        unit_file_state: &str,
        sensitive: bool,
    ) -> Result<bool> {
        let unit = crate::model::canonical_unit(name);
        let path = crate::model::mask_link_path(&unit);
        let shown = |s: &str| {
            if sensitive {
                "[redacted]".to_string()
            } else {
                s.to_string()
            }
        };
        let refuse = |e: &Self, why: String| -> SinterError {
            let m = format!("{}: service {} {}", res.id, shown(&unit), why);
            if e.opts.mode == Mode::Plan {
                SinterError::plan(m)
            } else {
                SinterError::apply(m)
            }
        };
        // The load checks these for a name known at load; a name that is
        // known only now (interpolated from a fact) is held to the same rules.
        if !crate::model::valid_mask_unit(&unit) {
            return Err(refuse(
                self,
                "cannot be masked or unmasked: masked needs a plain unit file name \
                 ([A-Za-z0-9:_.@-], at most 255 bytes, not starting with . or -). Nothing was \
                 changed"
                    .to_string(),
            ));
        }
        if want && crate::model::is_ssh_unit(&unit) {
            return Err(refuse(
                self,
                "is an SSH unit: masking it is refused (it would cut the management connection). \
                 Nothing was changed"
                    .to_string(),
            ));
        }
        if unit_file_state == "masked-runtime" {
            return Err(refuse(
                self,
                "is masked at runtime only (a link in /run/systemd); masked manages only the \
                 persistent mask in /etc/systemd/system. Nothing was changed; remove the runtime \
                 mask (systemctl unmask --runtime) or declare the unit without masked"
                    .to_string(),
            ));
        }
        let needs = if want {
            unit_file_state != "masked"
        } else {
            unit_file_state == "masked"
        };
        if !needs {
            return Ok(false);
        }
        let st = self.fs.inspect(&path)?;
        let is_mask_link = match st.kind {
            crate::targetfs::ObjKind::Symlink => self.fs.readlink(&path)? == "/dev/null",
            _ => false,
        };
        match (want, st.kind) {
            (true, crate::targetfs::ObjKind::Absent) => Ok(true),
            (_, _) if is_mask_link => Ok(true),
            (true, kind) => Err(refuse(
                self,
                format!(
                    "cannot be masked: {} is {} that is not the mask (a symbolic link to \
                     /dev/null); systemctl mask would not replace it and Sinter never deletes it. \
                     Nothing was changed",
                    shown(&path),
                    match kind {
                        crate::targetfs::ObjKind::Symlink => "a symbolic link",
                        crate::targetfs::ObjKind::File => "a regular file (a local unit file)",
                        crate::targetfs::ObjKind::Dir => "a directory",
                        _ => "an entry",
                    }
                ),
            )),
            (false, _) => Err(refuse(
                self,
                format!(
                    "cannot be unmasked: it is masked, but {} is not the mask link (a symbolic \
                     link to /dev/null); the mask is elsewhere (for example in \
                     /usr/lib/systemd/system), where systemctl unmask does not lift it. Nothing \
                     was changed",
                    shown(&path)
                ),
            )),
        }
    }

    fn stop_and_reset(&mut self, name: &str, sensitive: bool) -> Result<()> {
        let permit = self.fs.mutation_permit()?;
        let mut req = ExecRequest::new("/usr/bin/systemctl");
        req.args = vec!["stop".to_string(), "--".to_string(), name.to_string()];
        req.env = baseline_env(self.fs.home_env());
        req.sensitive = sensitive;
        let out = self.fs.exec(&permit, &req)?;
        let unit_disp = if sensitive { "[redacted]" } else { name };
        match out.completion {
            Completion::Exited(0) => {}
            Completion::Exited(_) | Completion::Signaled(_) => {
                // stop nonzero/signal may still have changed unit state.
                return Err(
                    SinterError::apply(format!("systemctl stop {} failed", unit_disp)).possible(),
                );
            }
            Completion::Indeterminate { reason, .. } => {
                return Err(SinterError::indeterminate(format!(
                    "systemctl stop {} did not complete: {}",
                    unit_disp, reason
                )));
            }
        }
        // Stop succeeded: the unit was mutated. Every later failure path must
        // preserve that known change (DESIGN §15/§30).
        if self.fs.fault() == Some("reset_failed_api_err") {
            // Simulate executor/API failure before a CommandResult exists.
            return Err(SinterError::apply(format!(
                "reset-failed execution API failed after successful stop of {}",
                unit_disp
            ))
            .changed());
        }
        // Clear a failed state so that "stopped" is clean, not failed.
        let mut req = ExecRequest::new("/usr/bin/systemctl");
        req.args = vec![
            "reset-failed".to_string(),
            "--".to_string(),
            name.to_string(),
        ];
        req.env = baseline_env(self.fs.home_env());
        req.sensitive = sensitive;
        let reset = match self.fs.exec(&permit, &req) {
            Ok(out) => out,
            Err(e) => {
                // API-level failure before CommandResult: stop already mutated.
                return Err(e.changed());
            }
        };
        match reset.completion {
            Completion::Exited(0) => Ok(()),
            // systemd unloads an inactive unit that nothing references, so a
            // successful stop can leave `reset-failed` with nothing to act
            // on ("Unit ... not loaded."). That is benign only when a fresh
            // observation proves nothing is left to clear: the unit is
            // inactive, not failed. Any other reset-failed failure, and any
            // doubt about the observation, stays a failure.
            Completion::Exited(_) if reset_failed_reports_not_loaded(&reset, name) => {
                match self.observe_service_sensitive(name, sensitive) {
                    Ok(obs) if obs.active_state == "inactive" => Ok(()),
                    Ok(_) => Err(SinterError::apply(format!(
                        "systemctl reset-failed {} failed",
                        unit_disp
                    ))
                    .changed()),
                    Err(e) => Err(e.changed()),
                }
            }
            Completion::Indeterminate { reason, .. } => Err(SinterError::indeterminate(format!(
                "systemctl reset-failed {} did not complete after stop: {}",
                unit_disp, reason
            ))
            .changed()),
            _ => Err(
                SinterError::apply(format!("systemctl reset-failed {} failed", unit_disp))
                    .changed(),
            ),
        }
    }

    pub(crate) fn observe_service_sensitive(
        &mut self,
        name: &str,
        sensitive: bool,
    ) -> Result<ServiceObs> {
        let out = self.fs.systemctl_show_sensitive(name, sensitive)?;
        match out.completion {
            Completion::Indeterminate { reason, .. } => {
                return Err(SinterError::indeterminate(if sensitive {
                    "service observation for [redacted] did not complete (details redacted)"
                        .to_string()
                } else {
                    format!(
                        "service observation for {} did not complete: {}",
                        name, reason
                    )
                }));
            }
            Completion::Signaled(s) => {
                return Err(SinterError::apply(format!(
                    "service observation for {} terminated by signal {}",
                    if sensitive { "[redacted]" } else { name },
                    s
                )));
            }
            Completion::Exited(_) => {}
        }
        if !out.is_success() {
            // systemctl returns non-zero for an unknown unit but still prints
            // LoadState=not-found; a non-zero with no recognizable output is an
            // observation failure.
            // stderr is diagnostic text from the target; a sensitive
            // observation never carries it.
            return Err(SinterError::apply(if sensitive {
                format!(
                    "service observation failed for [redacted]: systemctl exited {:?} (details redacted)",
                    out.exit_code()
                )
            } else {
                format!(
                    "service observation failed for {}: systemctl exited {:?} ({})",
                    name,
                    out.exit_code(),
                    String::from_utf8_lossy(&out.stderr).trim()
                )
            }));
        }
        if out.stdout_truncated || out.stderr_truncated {
            // Incomplete capture before any mutating command: this is an
            // information failure, not mutation uncertainty. Change stays None
            // when nothing was dispatched.
            return Err(SinterError::apply(format!(
                "service observation for {} was truncated or incomplete",
                if sensitive { "[redacted]" } else { name }
            )));
        }
        // The request asks for exactly four properties, so the answer is
        // exactly four property records. Extra output makes the capture
        // ambiguous: it is not silently ignored (IA-01). A missing,
        // duplicated or invalid NeedDaemonReload is never read as `no`.
        let text = std::str::from_utf8(&out.stdout).map_err(|_| {
            SinterError::apply(format!(
                "service observation for {} captured invalid UTF-8 output{}",
                if sensitive { "[redacted]" } else { name },
                if sensitive { " (value redacted)" } else { "" }
            ))
        })?;
        let lines = text.lines();
        let mut load_state = String::new();
        let mut active_state = String::new();
        let mut unit_file_state = String::new();
        let mut need_raw: Option<String> = None;
        let mut seen = 0usize;
        let mut seen_unit_file_state = false;
        for line in lines {
            let Some((k, v)) = line.split_once('=') else {
                return Err(SinterError::apply(format!(
                    "service observation for {} captured a malformed property record",
                    if sensitive { "[redacted]" } else { name }
                )));
            };
            match k {
                "LoadState" if load_state.is_empty() => load_state = v.to_string(),
                "ActiveState" if active_state.is_empty() => active_state = v.to_string(),
                "UnitFileState" if !seen_unit_file_state => {
                    seen_unit_file_state = true;
                    unit_file_state = v.to_string();
                }
                "NeedDaemonReload" if need_raw.is_none() => need_raw = Some(v.to_string()),
                _ => {
                    return Err(SinterError::apply(format!(
                        "service observation for {} captured an unexpected property record",
                        if sensitive { "[redacted]" } else { name }
                    )));
                }
            }
            seen += 1;
        }
        if seen != 4 {
            return Err(SinterError::apply(format!(
                "service observation for {} was incomplete",
                if sensitive { "[redacted]" } else { name }
            )));
        }
        if load_state.is_empty()
            || active_state.is_empty()
            || (unit_file_state.is_empty() && load_state != "not-found")
        {
            return Err(SinterError::apply(format!(
                "service observation for {} was incomplete",
                if sensitive { "[redacted]" } else { name }
            )));
        }
        let need_daemon_reload = match need_raw.as_deref().and_then(crate::manager::parse_yes_no) {
            Some(b) => b,
            None => {
                return Err(SinterError::apply(format!(
                    "service observation for {} reported an invalid NeedDaemonReload value",
                    if sensitive { "[redacted]" } else { name }
                )))
            }
        };
        Ok(ServiceObs {
            load_state,
            active_state,
            unit_file_state,
            need_daemon_reload,
        })
    }

    fn service_has_present_package_dep(&self, res: &FrozenResource) -> Result<bool> {
        Ok(!self.present_package_deps(res)?.is_empty())
    }

    /// IDs of the direct `package` dependencies of `res` whose desired state
    /// evaluates to `present`.
    fn present_package_deps(&self, res: &FrozenResource) -> Result<Vec<String>> {
        let mut found = Vec::new();
        for dep in &res.depends_on {
            // v1.18.0 W1: an allow_skipped dependency skipped in this run
            // installs nothing.
            if self.skipped_in_this_run(res, dep) {
                continue;
            }
            if let Some(d) = self.model.resources.iter().find(|r| &r.id == dep) {
                if d.type_ == "package" {
                    if let Some(value) = d.with.get("state") {
                        // Evaluate the producer in its own loop-item context.
                        // Re-evaluating without that context loses `item` and
                        // can invent a plan error for a valid defer.
                        let item = d.loop_item.as_ref().map(|v| EvalVal::known(v.clone()));
                        // The producer resource or the consumer may be
                        // sensitive; keep expression contents out of errors.
                        let dep_sensitive = d.sensitive || res.sensitive || res.derived_sensitive;
                        let evaluated =
                            eval_value_interpolated(value, &self.scope(item.as_ref(), None, None))
                                .map_err(|e| {
                                    if dep_sensitive {
                                        SinterError::plan(format!(
                                            "{}: could not evaluate package dependency state (value redacted): {}",
                                            res.id,
                                            e.category()
                                        ))
                                    } else {
                                        SinterError::plan(format!(
                                            "{}: could not evaluate package dependency state: {}",
                                            res.id, e
                                        ))
                                    }
                                })?;
                        if matches!(evaluated.val, Some(Value::Str(s)) if s == "present") {
                            found.push(d.id.clone());
                        }
                    }
                }
            }
        }
        Ok(found)
    }

    // -----------------------------------------------------------------------
    // handlers
    // -----------------------------------------------------------------------

    /// The `ca_trust` handler: refresh the system CA trust store with the
    /// operating system's own tool (`platform::CaTrustTool`, chosen from the
    /// detected OS family). It uses the same executor and mutation permit as
    /// every other change; the program and its arguments are fixed, there is no
    /// shell, and nothing in the command line comes from the recipe.
    ///
    /// Returns the outcome and, when it is not a success, the plain reason.
    /// Fail-closed: an unsupported OS family, a run without root, and a missing
    /// tool are `Failed` before anything is executed. A `Succeeded` means the
    /// tool exited 0; it does not verify any certificate.
    pub(crate) fn handler_ca_trust(
        &mut self,
        h: &crate::model::FrozenHandler,
    ) -> Result<(HandlerOutcomeState, Option<String>)> {
        let failed = |why: String| Ok((HandlerOutcomeState::Failed, Some(why)));
        let Some(tool) = crate::platform::CaTrustTool::for_os_family(&self.facts.os_family) else {
            return failed(format!(
                "no supported CA trust store tool for OS family '{}'",
                self.facts.os_family
            ));
        };
        if !self.fs.runs_as_root() {
            return failed(
                "refreshing the CA trust store needs root: connect as root or pass --sudo".into(),
            );
        }
        match self.fs.executable_present(tool.program(), false) {
            Ok(true) => {}
            Ok(false) => {
                return failed(format!(
                    "{} is not installed or not executable on the target (the ca-certificates package provides it)",
                    tool.program()
                ))
            }
            Err(e) => {
                let state = if e.kind == crate::error::ErrorKind::Indeterminate {
                    HandlerOutcomeState::Indeterminate
                } else {
                    HandlerOutcomeState::Failed
                };
                return Ok((state, Some(e.message)));
            }
        }
        let permit = self.fs.mutation_permit()?;
        let mut req = ExecRequest::new(tool.program());
        req.args = tool.args().iter().map(|a| a.to_string()).collect();
        req.env = baseline_env(self.fs.home_env());
        req.timeout_secs = CA_TRUST_TIMEOUT_SECS;
        req.sensitive = h.sensitive;
        let out = self.fs.exec(&permit, &req)?;
        match out.completion {
            Completion::Indeterminate { .. } => Ok((
                HandlerOutcomeState::Indeterminate,
                Some(format!(
                    "{} did not report completion (timeout or lost connection); the trust store may or may not have been refreshed",
                    tool.label()
                )),
            )),
            Completion::Signaled(n) => {
                failed(format!("{} was ended by signal {}", tool.label(), n))
            }
            Completion::Exited(0) => Ok((HandlerOutcomeState::Succeeded, None)),
            Completion::Exited(code) => {
                let mut why = format!("{} exited with status {}", tool.label(), code);
                if !h.sensitive {
                    let line = tool_stderr_excerpt(&out.stderr);
                    if !line.is_empty() {
                        why.push_str(": ");
                        why.push_str(&line);
                    }
                }
                failed(why)
            }
        }
    }

    /// The `command` handler: run one program after a change. It uses the same
    /// executor and mutation permit as every other change, with the program and
    /// arguments exactly as the recipe gave them (validated as static text when
    /// the recipe was read): no shell, no PATH search, the baseline environment
    /// and the handler's own timeout. It runs with the privilege of the run,
    /// like the `command` resource; it never escalates by itself.
    ///
    /// The outcome is the program's exit status: 0 is succeeded; anything else
    /// is failed, even if the program had begun to change something; an
    /// unconfirmed completion is indeterminate and is not retried. A program
    /// that is not executable fails before anything is run.
    pub(crate) fn handler_command(
        &mut self,
        h: &crate::model::FrozenHandler,
    ) -> Result<(HandlerOutcomeState, Option<String>)> {
        let failed = |why: String| Ok((HandlerOutcomeState::Failed, Some(why)));
        let Some(spec) = h.command.as_ref() else {
            // Cannot happen (the parser gives every command handler a spec);
            // refusing is the safe answer if it ever did.
            return failed("the command handler has no command".into());
        };
        // A sensitive handler's program is not named in its own reasons.
        let name = if h.sensitive {
            "the program".to_string()
        } else {
            spec.program.clone()
        };
        match self.fs.executable_present(&spec.program, h.sensitive) {
            Ok(true) => {}
            Ok(false) => return failed(format!("{name} is not an executable file on the target")),
            Err(e) => {
                let state = if e.kind == crate::error::ErrorKind::Indeterminate {
                    HandlerOutcomeState::Indeterminate
                } else {
                    HandlerOutcomeState::Failed
                };
                return Ok((state, Some(e.message)));
            }
        }
        let permit = self.fs.mutation_permit()?;
        let mut req = ExecRequest::new(&spec.program);
        req.args = spec.args.clone();
        req.env = baseline_env(self.fs.home_env());
        req.timeout_secs = spec.timeout_secs;
        req.sensitive = h.sensitive;
        let out = self.fs.exec(&permit, &req)?;
        match out.completion {
            Completion::Indeterminate { .. } => Ok((
                HandlerOutcomeState::Indeterminate,
                Some(format!(
                    "{name} did not report completion (timeout or lost connection); it may or may not have run to the end"
                )),
            )),
            Completion::Signaled(n) => failed(format!("{name} was ended by signal {n}")),
            Completion::Exited(0) => Ok((HandlerOutcomeState::Succeeded, None)),
            Completion::Exited(code) => {
                let mut why = format!("{name} exited with status {code}");
                if !h.sensitive {
                    let line = tool_stderr_excerpt(&out.stderr);
                    if !line.is_empty() {
                        why.push_str(": ");
                        why.push_str(&line);
                    }
                }
                failed(why)
            }
        }
    }

    pub(crate) fn handler_service(
        &mut self,
        h: &crate::model::FrozenHandler,
        action: &str,
    ) -> Result<HandlerOutcomeState> {
        let name = &h.service;
        let sensitive = h.sensitive;
        // Manager synchronization gate: pending managed systemd input and a
        // fresh NeedDaemonReload=yes are reloaded BEFORE the action, and the
        // action decision rests on the observation taken afterwards. Ordinary
        // application config leaves nothing pending and Need=no, so this adds
        // no reload for it.
        let obs = match self.manager_sync(
            crate::manager::ManagerReloadPhase::Handler,
            Some(&h.id),
            &[(name.clone(), sensitive)],
        ) {
            Ok(mut v) => v.remove(0),
            Err(e) => {
                // Observation or reload failure is a handler outcome, not an
                // outer report abort. Preserve indeterminate when unknown.
                self.manager.last_handler_failure = Some(e.message.clone());
                return Ok(if e.kind == crate::error::ErrorKind::Indeterminate {
                    HandlerOutcomeState::Indeterminate
                } else {
                    HandlerOutcomeState::Failed
                });
            }
        };
        // Why it failed, for the report (v1.23.0). A sensitive handler's
        // reason is redacted there as before.
        if obs.load_state == "not-found" {
            self.manager.last_handler_failure = Some("the unit does not exist".into());
            return Ok(HandlerOutcomeState::Failed);
        }
        if obs.unit_file_state == "masked" {
            self.manager.last_handler_failure = Some("the unit is masked".into());
            return Ok(HandlerOutcomeState::Failed);
        }
        // Controlled injection for the handler-indeterminate aggregate contract.
        if self.fs.fault() == Some("handler_indeterminate") {
            return Ok(HandlerOutcomeState::Indeterminate);
        }
        // Controlled injection for an outer handler error after prior report
        // state exists (resources already processed, handlers pending).
        if self.fs.fault() == Some("handler_outer_error") {
            return Err(SinterError::apply("injected handler outer error"));
        }
        let permit = self.fs.mutation_permit()?;
        let mut req = ExecRequest::new("/usr/bin/systemctl");
        req.args = vec![action.to_string(), "--".to_string(), name.to_string()];
        req.env = baseline_env(self.fs.home_env());
        req.sensitive = sensitive;
        let out = self.fs.exec(&permit, &req)?;
        match out.completion {
            Completion::Indeterminate { .. } => Ok(HandlerOutcomeState::Indeterminate),
            Completion::Signaled(n) => {
                self.manager.last_handler_failure =
                    Some(format!("systemctl was ended by signal {n}"));
                Ok(HandlerOutcomeState::Failed)
            }
            Completion::Exited(code) => {
                if code != 0 {
                    let mut why = format!("systemctl {action} exited with status {code}");
                    if !sensitive {
                        let line = tool_stderr_excerpt(&out.stderr);
                        if !line.is_empty() {
                            why.push_str(": ");
                            why.push_str(&line);
                        }
                        why.push_str(&look_at(name));
                    }
                    self.manager.last_handler_failure = Some(why);
                    return Ok(HandlerOutcomeState::Failed);
                }
                // Verification.
                let after = match self.observe_service_sensitive(name, sensitive) {
                    Ok(after) => after,
                    Err(e) => {
                        self.manager.last_handler_failure = Some(e.message.clone());
                        return Ok(if e.kind == crate::error::ErrorKind::Indeterminate {
                            HandlerOutcomeState::Indeterminate
                        } else {
                            HandlerOutcomeState::Failed
                        });
                    }
                };
                if after.active_state != "active" {
                    let mut why = format!("the service is {} afterwards", after.active_state);
                    if !sensitive {
                        why.push_str(&look_at(name));
                    }
                    self.manager.last_handler_failure = Some(why);
                }
                match action {
                    "restart" => {
                        if after.active_state == "active" {
                            Ok(HandlerOutcomeState::Succeeded)
                        } else {
                            Ok(HandlerOutcomeState::Failed)
                        }
                    }
                    "reload" => {
                        if after.active_state == "active" {
                            Ok(HandlerOutcomeState::Succeeded)
                        } else {
                            Ok(HandlerOutcomeState::Failed)
                        }
                    }
                    _ => Ok(HandlerOutcomeState::Failed),
                }
            }
        }
    }
}

/// How long the CA trust store tool may run (fixed; not a recipe setting).
const CA_TRUST_TIMEOUT_SECS: u64 = 300;

/// Where to look next when a unit did not do what was asked. The log itself is
/// not read: it can hold anything.
fn look_at(unit: &str) -> String {
    format!("; on the target see: systemctl status -- {unit} ; journalctl -u {unit} -n 50")
}

/// The first non-empty line of a tool's standard error, printable ASCII and
/// capped, for a failure reason. The capture itself is already bounded.
fn tool_stderr_excerpt(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    line.chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .take(160)
        .collect()
}

/// Outcome of preparing the private dnf metadata snapshot for an install.
/// A DNF5 removal that passed the preview gate. `before` is inventory C.
struct Dnf5RemovalPlan {
    before: InventoryFingerprint,
    preview: RemovalPreview,
}

/// The result of the DNF5 pre-mutation gate.
enum Dnf5RemovalGate {
    Proceed(Dnf5RemovalPlan),
    Refused(ResourceResult),
}

enum DnfSnapshot {
    /// Verified snapshot cachedir path; the install may run against it.
    Ready(String),
    /// Completeness could not be proven — the mutation must fail closed.
    /// (reason, indeterminate)
    Blocked(String, bool),
    /// dnf itself refused the install for a cause it reported in a recognized
    /// form (DNF-01, DNF-09). Definite, never indeterminate; the private
    /// snapshot has already been cleaned up. The first `Option<String>` is a
    /// snapshot cleanup failure to surface alongside the cause, the second a
    /// short fixed-text context note (which step failed).
    Refused(DnfRefusal, Option<String>, Option<String>),
}

/// The outcome of the private snapshot's metadata-completeness check.
enum DnfCheck {
    /// Every enabled repository's repodata loads from the snapshot alone.
    Complete,
    /// The check exited non-zero. It almost always means the snapshot's
    /// metadata is not complete for an enabled repository — the one outcome a
    /// metadata refresh may address — but `dnf -C repoquery <name>` also exits
    /// non-zero when the package itself cannot be resolved, so this is not a
    /// per-cause classification. That is safe: a refresh is only a cheap
    /// network step with no package mutation, and the re-check plus the
    /// dry-run resolution below still decide whether the install may proceed.
    Incomplete(String),
    /// The check's answer itself cannot be trusted — an unexpected or
    /// truncated stderr, a signal, or an unknown completion. A refresh would
    /// be guesswork, so it is never a refresh trigger; `bool` is whether the
    /// result is indeterminate.
    Unusable(String, bool),
}

/// A benign stderr line one dnf subcommand is known to print on a normal,
/// successful run (R5-F04). The contract is per-command and each kind is
/// matched by an exact grammar — never a prefix — so a line that merely
/// resembles the expected one still fails closed.
#[derive(Clone, Copy)]
enum DnfStderr {
    /// `Last metadata expiration check: <age> ago on <date>.` — logged at
    /// INFO when the sack is loaded from cache (dnf/base.py `fill_sack`).
    /// `repoquery` and `repolist` redirect INFO to stderr, so this line is
    /// expected there for those commands (at most once).
    MetadataExpiration,
    /// `Operation aborted.` — an `--assumeno` install resolves the
    /// transaction, prints the table, then aborts the prompt by raising
    /// `CliError`, which `main` logs at ERROR level → stderr (at most once).
    /// Expected only for the `install --assumeno` resolution step.
    OperationAborted,
    /// DNF 4 warns when this optional plugin is absent. Only requests that
    /// explicitly disable it allow this exact line, at most once.
    CompletionCachePluginAbsent,
}

impl DnfStderr {
    fn matches(&self, line: &str) -> bool {
        match self {
            Self::MetadataExpiration => is_metadata_expiration_line(line),
            Self::OperationAborted => line == "Operation aborted.",
            Self::CompletionCachePluginAbsent => {
                line == "No matches found for the following disable plugin patterns: generate_completion_cache"
            }
        }
    }
}

/// Parse `dnf repolist -v` output into `(repo id, resolves-via-mirrorlist)`
/// pairs. Every `Repo-id` line begins a block for an enabled repository
/// (`repolist` lists enabled repos only); a `Repo-mirrors` field inside a
/// block means the repo resolves through a mirror list whose cached copy
/// the snapshot must contain.
///
/// The grammar is strict but native-compatible (R4-F03/R4-F04): it accepts
/// exactly what `dnf repolist -v` prints (dnf 4.14 `RepoListCommand.run`) and
/// rejects everything else. Native output is a sequence of blocks, one per
/// enabled repository, separated by blank lines, ending with a
/// `Total packages: <count>` footer. Each block opens with `Repo-id`, always
/// shows `Repo-name`, and shows any of the other fields dnf prints
/// conditionally. `Repo-status` is *optional*: dnf only prints it for
/// `--all`/explicit-repo invocations, never for the plain `repolist -v` this
/// tool runs, so requiring it would reject valid upstream output (R4-F04).
///
/// Fail closed (R2-03, R4-A01, R4-F03): a recognized field must have the exact
/// `Repo-<name> : <value>` shape dnf prints, must be a field dnf actually
/// prints (an arbitrary `Repo-*` line is unrecognized structure, not a
/// tolerated extra), and each field must appear exactly once in its block. A
/// prefix match with a malformed separator (e.g. `Repo-idNOT_A_FIELD:
/// baseos`), an empty value, a duplicated field, a duplicated repository
/// identity, a duplicated block, an orphan field outside any block, a
/// malformed footer, or any line that is not a recognized field, the
/// structural `Updated` line, a blank separator or the footer yields `None`:
/// a partially understood repository set can never prove the snapshot is
/// complete, so it is never guessed from. One malformed block among several
/// valid ones rejects the whole output — the repository set cannot be proven,
/// so only some of it may never be trusted.
///
/// Block boundaries are explicit (R4-F03): a blank line *closes* the current
/// block; it never clears the seen fields while keeping the block open. A
/// field that appears after the closing blank has no enclosing block and is
/// malformed. A block is a complete enabled-repository record only when it
/// showed its identity (`Repo-id`) and its name (`Repo-name`) — both are
/// printed unconditionally by dnf, so a block without them is incomplete
/// output (R2-03-A). A `Repo-status` other than `enabled` contradicts
/// `repolist` semantics and is rejected.
fn parse_dnf_enabled_repos(text: &str) -> Option<Vec<(String, bool)>> {
    let mut out: Vec<(String, bool)> = Vec::new();
    // Repository identities already seen: `repolist` lists each repository
    // once, so a repeated identity is not an interpretable repository set.
    let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    // The block lifecycle. `open` means a `Repo-id` opened a block that has
    // not yet been closed by a blank separator, a new block, or the footer.
    let mut open = false;
    let mut have_name = false;
    let mut block_fields: Vec<&str> = Vec::new();
    // Completed blocks seen, so the native footer is only accepted after at
    // least one real repository block.
    let mut complete = 0usize;
    let mut footer_seen = false;
    // Preamble lines dnf prints before the first block — each at most once
    // (R5-F04). The set keeps a preamble line from repeating or reappearing
    // in preamble position after itself.
    let mut preamble_fields: Vec<&str> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if footer_seen {
            // Only blank lines may follow the native footer.
            if !t.is_empty() {
                return None;
            }
            continue;
        }
        if t.is_empty() {
            // A blank separator closes the block: an incomplete one is not a
            // repository record. It never keeps the block open with cleared
            // field state (R4-F03).
            if open {
                if !have_name {
                    return None;
                }
                complete += 1;
                open = false;
                have_name = false;
                block_fields.clear();
            }
            continue;
        }
        // Native preamble (R5-F04): before the first `Repo-id` opens a
        // block, `repolist -v` prints `Loaded plugins:`, `DNF version:` and
        // `cachedir:` lines — each matched by its own grammar and accepted
        // at most once, in any order. Once a repository id has been seen a
        // preamble-shaped line is unrecognized structure (the checks below
        // reject it), so a preamble field inside or after a block still
        // fails closed.
        if seen_ids.is_empty() {
            if let Some(kind) = repolist_preamble_line(t) {
                if !repo_field_once(&mut preamble_fields, kind) {
                    return None;
                }
                continue;
            }
        }
        // The native footer ends the repository list and is matched exactly.
        if parse_repolist_footer(t).is_some() {
            // dnf prints it directly after the last block's fields, with no
            // blank separator, so a block may still be open here. Either way
            // at least one complete block must exist, and a block still open
            // at the footer must itself be complete.
            if open && !have_name {
                return None;
            }
            if complete == 0 && !open {
                return None;
            }
            footer_seen = true;
            continue;
        }
        if let Some(id) = repo_field_value(t, "Repo-id") {
            // A new block opens; the previous one must have been complete.
            if open {
                if !have_name {
                    return None;
                }
                complete += 1;
            }
            // A duplicate repository identity is not a repository set dnf
            // prints, whatever the other fields say.
            if !seen_ids.insert(id.to_string()) {
                return None;
            }
            out.push((id.to_string(), false));
            open = true;
            have_name = false;
            block_fields.clear();
            repo_field_once(&mut block_fields, "Repo-id");
        } else if t.starts_with("Repo-id") {
            // A prefix match that is not a well-formed Repo-id field
            // (e.g. `Repo-idNOT_A_FIELD: baseos`) is unrecognized structure.
            return None;
        } else if let Some(name) = repo_field_name(t, "Repo-name") {
            // The repository name dnf prints unconditionally; a block without
            // it is incomplete.
            if !open || !repo_field_once(&mut block_fields, name) {
                return None;
            }
            have_name = true;
        } else if t.starts_with("Repo-name") {
            return None;
        } else if let Some(status) = repo_field_value(t, "Repo-status") {
            // Optional in native output: dnf prints it only for invocations
            // this tool never runs. When present it must say `enabled`, since
            // `repolist` lists enabled repositories only. A status with no
            // enclosing block is an orphan field (R4-F03).
            if !open || status != "enabled" {
                return None;
            }
            // A repeated status is malformed output even when it agrees; a
            // contradictory one was rejected by the check above.
            if !repo_field_once(&mut block_fields, "Repo-status") {
                return None;
            }
        } else if t.starts_with("Repo-status") {
            return None;
        } else if repo_field_value(t, "Repo-mirrors").is_some() {
            // A repo that resolves through a mirror list.
            if !open || !repo_field_once(&mut block_fields, "Repo-mirrors") {
                return None;
            }
            let last = out.last_mut()?;
            last.1 = true;
        } else if t.starts_with("Repo-mirrors") {
            return None;
        } else if let Some((name, _value)) = split_repo_field(t) {
            // Another field dnf prints. It must be a recognized one — an
            // arbitrary `Repo-*` line is not structure this parser models —
            // and it must sit inside an open block and appear once there.
            if !open || !is_known_repolist_field(name) || !repo_field_once(&mut block_fields, name)
            {
                return None;
            }
        } else if is_repolist_updated_line(t) {
            // The indented `Updated` timestamp dnf prints under
            // `Repo-metalink` for an enabled repository. It is structural, not
            // a `Repo-` field, and appears once in its block.
            if !open || !repo_field_once(&mut block_fields, "Updated") {
                return None;
            }
        } else if t.starts_with("Repo-") {
            // A `Repo-` line without the `name : value` shape dnf prints.
            return None;
        } else {
            // Unrecognized line structure.
            return None;
        }
    }
    // The final block must be complete too: output that stops after a bare
    // `Repo-id` is incomplete, not an enabled-repository record.
    if open && !have_name {
        return None;
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// The fields dnf 4 prints in a `repolist -v` block, from
/// `dnf/cli/commands/repolist.py::RepoListCommand.run`. `Repo-id` and
/// `Repo-name` are unconditional; the rest are conditional on loaded metadata
/// and repository configuration. An unknown `Repo-*` field is not a field
/// this parser may silently accept (R4-F03).
const KNOWN_REPOLIST_FIELDS: &[&str] = &[
    "Repo-id",
    "Repo-name",
    "Repo-status",
    "Repo-revision",
    "Repo-tags",
    "Repo-distro-tags",
    "Repo-updated",
    "Repo-pkgs",
    "Repo-available-pkgs",
    // dnf 4.20 (Rocky Linux / RHEL 10.3) prints the number of unique
    // NEVRAs after Repo-available-pkgs (observed 2026-12-01 on Rocky 10.3).
    "Repo-unique-NEVRAs",
    "Repo-size",
    "Repo-metalink",
    "Repo-mirrors",
    "Repo-baseurl",
    "Repo-expire",
    "Repo-exclude",
    "Repo-include",
    "Repo-excluded",
    "Repo-filename",
];

/// Whether a field name is one dnf prints in a `repolist -v` block.
fn is_known_repolist_field(name: &str) -> bool {
    KNOWN_REPOLIST_FIELDS.contains(&name)
}

/// The native `dnf repolist -v` footer: exactly `Total packages: <count>`
/// (dnf 4 `print(_('Total packages: {}').format(...))`), where the count is a
/// plain decimal number — dnf formats it with `%d`, so no sign, grouping or
/// leading zero. Anything else is unrecognized trailing structure.
fn parse_repolist_footer(t: &str) -> Option<usize> {
    let rest = t.strip_prefix("Total packages:")?;
    let rest = rest.trim();
    if rest.is_empty() {
        return None;
    }
    // Canonical decimal only: no leading zero (a `0` count alone is fine).
    if rest.len() > 1 && rest.starts_with('0') {
        return None;
    }
    if !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<usize>().ok()
}

/// A preamble line `dnf -C repolist -v` prints before the first repository
/// block (R5-F04): `Loaded plugins: <names>` when plugins are enabled, and
/// the `-v` debug lines `DNF version: <ver>` and `cachedir: <path>`
/// (`dnf/cli/cli.py::_log_essentials`). Each is matched by its own grammar —
/// an arbitrary banner or a field-shaped line that merely resembles one is
/// not a preamble and yields `None`.
fn repolist_preamble_line(t: &str) -> Option<&'static str> {
    if let Some(rest) = t.strip_prefix("Loaded plugins:") {
        return is_dnf_plugin_list(rest.trim()).then_some("Loaded plugins");
    }
    if let Some(rest) = t.strip_prefix("DNF version:") {
        return is_dnf_version(rest.trim()).then_some("DNF version");
    }
    if let Some(rest) = t.strip_prefix("cachedir:") {
        return is_dnf_cachedir(rest.trim()).then_some("cachedir");
    }
    None
}

/// The `Loaded plugins:` list: plugin names joined by `, `, each a Python
/// attribute name (`[A-Za-z0-9_-]+` — e.g. `config-manager`,
/// `generate_completion_cache`).
fn is_dnf_plugin_list(t: &str) -> bool {
    !t.is_empty()
        && t.split(", ").all(|n| {
            !n.is_empty()
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}

/// The `DNF version:` value: `dnf.const.VERSION`, a dotted number such as
/// `4.14.0`.
fn is_dnf_version(t: &str) -> bool {
    !t.is_empty()
        && t.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// The `cachedir:` value: an absolute path naming the metadata cache root.
/// Restricted to the printable path alphabet dnf/installroot paths use; a
/// path carrying whitespace or control bytes is not this line.
fn is_dnf_cachedir(t: &str) -> bool {
    t.len() > 1
        && t.starts_with('/')
        && t.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+' | b'=' | b'@')
        })
}

/// The informational line dnf logs at INFO after loading repository
/// metadata: `Last metadata expiration check: <age> ago on <date>.`
/// (dnf/base.py `fill_sack`: `_("Last metadata expiration check: %s ago on
/// %s.")` with a `datetime.timedelta` age and a `strftime("%c")` date). The
/// grammar is exactly what dnf renders under the C locale this tool forces —
/// anything merely resembling the line is not it.
fn is_metadata_expiration_line(t: &str) -> bool {
    let Some(rest) = t.strip_prefix("Last metadata expiration check: ") else {
        return false;
    };
    let Some((age, date)) = rest.split_once(" ago on ") else {
        return false;
    };
    is_dnf_timedelta_age(age) && is_dnf_ctime_date(date)
}

/// A `str(datetime.timedelta)` age: `H:MM:SS`, or `<N> day[s], H:MM:SS`.
/// A negative timedelta always carries a day count (`-1 day, 23:59:59`),
/// so a leading `-` is only valid in the day form.
fn is_dnf_timedelta_age(t: &str) -> bool {
    let f: Vec<&str> = t.split_whitespace().collect();
    match f.len() {
        1 => is_dnf_hms(f[0], false),
        3 => {
            let days = f[0].strip_prefix('-').unwrap_or(f[0]);
            !days.is_empty()
                && days.bytes().all(|b| b.is_ascii_digit())
                && (f[1] == "day," || f[1] == "days,")
                && is_dnf_hms(f[2], false)
        }
        _ => false,
    }
}

/// Whether `s` is exactly `w` decimal digits whose value is under `max`.
fn is_bounded_digits(s: &str, w: usize, max: u32) -> bool {
    s.len() == w && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u32>().is_ok_and(|v| v < max)
}

/// An `H:MM:SS` duration (`padded=false`: the hour is not zero-padded and
/// not bounded — timedelta renders `26:00:00` for a day-plus overflow only
/// via the day form) or a strict `HH:MM:SS` clock time (`padded=true`:
/// exactly two digits, hour < 24). Minutes and seconds are two digits < 60
/// in both forms.
fn is_dnf_hms(t: &str, padded: bool) -> bool {
    let f: Vec<&str> = t.split(':').collect();
    f.len() == 3
        && (if padded {
            is_bounded_digits(f[0], 2, 24)
        } else {
            !f[0].is_empty() && f[0].bytes().all(|b| b.is_ascii_digit())
        })
        && is_bounded_digits(f[1], 2, 60)
        && is_bounded_digits(f[2], 2, 60)
}

/// A `strftime("%c")` date under the C locale plus the message's literal
/// trailing dot: `Www Mmm D[D] HH:MM:SS YYYY.` — the day is `%e`
/// (space-padded, so it splits to one or two digits), weekday and month are
/// the C-locale abbreviations, the clock is strict `%H:%M:%S`, the year four
/// digits.
fn is_dnf_ctime_date(t: &str) -> bool {
    let Some(t) = t.strip_suffix('.') else {
        return false;
    };
    const DAYS: &[&str] = &["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: &[&str] = &[
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let f: Vec<&str> = t.split_whitespace().collect();
    f.len() == 5
        && DAYS.contains(&f[0])
        && MONTHS.contains(&f[1])
        && (1..=2).contains(&f[2].len())
        && f[2].bytes().all(|b| b.is_ascii_digit())
        && is_dnf_hms(f[3], true)
        && f[4].len() == 4
        && f[4].bytes().all(|b| b.is_ascii_digit())
}

/// The indented `Updated` line dnf prints under `Repo-metalink` for an enabled
/// repository (`fmtKeyValFill(_("  Updated          : "), ...)`). Matched
/// exactly, not by prefix: the label is `Updated`, padded to the column, then
/// ` : ` and a non-empty timestamp.
fn is_repolist_updated_line(t: &str) -> bool {
    let Some(rest) = t.strip_prefix("Updated") else {
        return false;
    };
    let rest = rest.trim_start();
    rest.starts_with(':') && !rest[1..].trim().is_empty()
}

/// Split a well-formed `Repo-<name> ... : <value>` line into its field name
/// and value (R2-03, R4-A01). dnf prints each field name left-justified in a
/// fixed-width column followed by ` : ` and the value. A line that is not
/// exactly that shape — a field name run into other characters
/// (`Repo-idNOT_A_FIELD: baseos`), an empty value, or a missing separator —
/// is not a field dnf prints and yields `None`.
fn split_repo_field(t: &str) -> Option<(&str, &str)> {
    let (name, value) = t.split_once(':')?;
    let name = name.trim();
    if !name.starts_with("Repo-") || name.len() <= "Repo-".len() {
        return None;
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return None;
    }
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    Some((name, value))
}

/// Extract the value of a `Repo-<field> ... : <value>` line. The field name
/// must match exactly: a prefix that runs into other characters
/// (`Repo-idNOT_A_FIELD: baseos`) is not the field it resembles.
fn repo_field_value<'a>(line: &'a str, field: &str) -> Option<&'a str> {
    let (name, value) = split_repo_field(line)?;
    if name == field {
        Some(value)
    } else {
        None
    }
}

/// The field name of a `Repo-<field> ... : <value>` line when it matches
/// `field` exactly. Used for fields whose presence (not value) is what the
/// block lifecycle tracks.
fn repo_field_name<'a>(line: &'a str, field: &str) -> Option<&'a str> {
    split_repo_field(line).and_then(|(name, _)| (name == field).then_some(name))
}

/// Record a field name seen once in the current repository block, rejecting a
/// repeat: dnf prints every field exactly once, so a duplicated field is
/// malformed output even when the two values agree.
fn repo_field_once<'a>(block_fields: &mut Vec<&'a str>, name: &'a str) -> bool {
    if block_fields.contains(&name) {
        return false;
    }
    block_fields.push(name);
    true
}

/// Validate the paths enumerated by `find -type f -name '*.rpm' -print0`
/// inside `snap`, returning the paths in the form `rm` will receive them.
///
/// This is the only way a snapshot file becomes a removal target, so the
/// same proof the snapshot root path needs applies per file: the answer must
/// be NUL-framed and valid UTF-8, and every entry must be an absolute path
/// strictly under `snap` whose remaining components name no `..`, no `.`, no
/// empty component and no further absolute root. A `rm` operand therefore
/// cannot lexically name the live cache or anything above the snapshot.
/// Any normalized descendant ending in `.rpm` is permitted, including a
/// direct child or a path without `packages/`; metadata names without that
/// suffix are excluded. This does not authenticate RPM archive contents.
///
/// Regular-file/type and non-following traversal semantics come from `find`,
/// not this lexical parser. The private snapshot's ownership/permissions
/// protect the interval between enumeration and deletion.
fn parse_snapshot_rpm_paths(
    stdout: &[u8],
    snap: &str,
) -> std::result::Result<Vec<String>, &'static str> {
    if stdout.is_empty() {
        return Ok(Vec::new());
    }
    if std::str::from_utf8(stdout).is_err() {
        return Err("a path is not valid UTF-8");
    }
    if stdout.last() != Some(&0) {
        return Err("the listing is not NUL-terminated");
    }
    let parts: Vec<&[u8]> = stdout.split(|b| *b == 0).collect();
    let parts = if parts.last() == Some(&&[][..]) {
        &parts[..parts.len() - 1]
    } else {
        &parts[..]
    };
    let prefix = format!("{}/", snap);
    let mut paths: Vec<String> = Vec::new();
    for entry in parts {
        if entry.is_empty() {
            return Err("the listing contains an empty entry");
        }
        let text = std::str::from_utf8(entry).map_err(|_| "a path is not valid UTF-8")?;
        let rest = match text.strip_prefix(prefix.as_str()) {
            Some(r) => r,
            None => return Err("a path is not inside the private snapshot"),
        };
        if rest.is_empty() {
            return Err("a path is the snapshot root itself");
        }
        if !rest.ends_with(".rpm") {
            return Err("a path is not an rpm payload");
        }
        for component in rest.split('/') {
            if component.is_empty() || component == "." || component == ".." {
                return Err("a path is not normalized");
            }
        }
        // The snapshot root itself is never a removal target.
        if text == snap {
            return Err("a path is the snapshot root itself");
        }
        paths.push(text.to_string());
    }
    Ok(paths)
}

// Bound the actual UTF-8 remote command string (including env, cwd, sudo,
// separators and POSIX quoting), not just the unescaped pathname lengths.
// 16 KiB is deliberately below Linux's usual 128 KiB single-argument limit;
// 128 operands also bounds execve's argv pointer overhead. These are internal
// conservative limits, not a promise that every host can execute the command:
// any dispatch/execution failure still blocks before download or install.
const SNAPSHOT_RM_COMMAND_BYTES: usize = 16 * 1024;
const SNAPSHOT_RM_MAX_PATHS: usize = 128;

fn snapshot_payload_removal_batches(
    paths: &[String],
    home: &str,
    sensitive: bool,
) -> std::result::Result<Vec<ExecRequest>, &'static str> {
    let mut req = ExecRequest::new("/usr/bin/rm");
    req.args = vec!["-f".to_string(), "--".to_string()];
    req.env = baseline_env(home.to_string());
    req.sensitive = sensitive;
    // Cover both non-sudo and sudo serialization; sudo on an already-root
    // target omits the wrapper and is shorter than this bound.
    let base = [false, true]
        .into_iter()
        .map(|sudo| crate::executor::build_remote_command(&req, sudo, home).len())
        .max()
        .expect("two serialization modes");
    let available = SNAPSHOT_RM_COMMAND_BYTES
        .checked_sub(base)
        .ok_or("copied payload removal command environment exceeds the size limit")?;
    let mut bytes = base;
    let mut requests = Vec::new();
    for path in paths {
        let cost = crate::executor::shell_quote(path)
            .len()
            .checked_add(1)
            .ok_or("copied payload removal operand size overflow")?;
        if cost > available {
            return Err("copied payload removal operand exceeds the size limit");
        }
        if req.args.len() - 2 == SNAPSHOT_RM_MAX_PATHS || cost > SNAPSHOT_RM_COMMAND_BYTES - bytes {
            requests.push(req.clone());
            req.args.truncate(2);
            bytes = base;
        }
        req.args.push(path.clone());
        bytes += cost; // Both bounds were checked before addition.
    }
    if req.args.len() > 2 {
        requests.push(req);
    }
    Ok(requests)
}

/// Interpret a `find <root> -mindepth 1 -maxdepth 1 -print0` answer as raw
/// NUL-framed bytes and prove every entry is exactly one direct child of
/// the live cache root (R4-F01). The answer is never treated as text until
/// its framing and structure are established:
///
///   * the capture is complete (the caller rejects truncation/stderr), and
///     a non-empty answer must be NUL-terminated — `find -print0` ends
///     every entry with a NUL, so a missing trailing one is truncated
///     framing, not a final entry;
///   * every entry is valid UTF-8 — invalid bytes must not be lossily
///     converted into a different path (`String::from_utf8_lossy` would
///     silently rename an entry);
///   * there is no empty entry (a doubled NUL) and no duplicate entry —
///     `find` prints each path exactly once;
///   * every entry is `<root>/<one-child>`: absolute, under the cache root,
///     a single non-empty path component, and not `.`/`..`.
///
/// Only then does an entry become a `cp` argv element. Because every entry
/// is provably a direct child, the copy can never leave the cache root,
/// and because the entries stay discrete argv elements, a name with a
/// space, a newline, or a leading `-` cannot alter the command structure.
fn parse_cache_children(stdout: &[u8]) -> std::result::Result<Vec<String>, &'static str> {
    if stdout.is_empty() {
        return Ok(Vec::new());
    }
    // Invalid UTF-8 must not be lossily re-encoded into another path.
    if std::str::from_utf8(stdout).is_err() {
        return Err("an entry is not valid UTF-8");
    }
    // NUL framing: a non-empty answer must end with a NUL.
    if stdout.last() != Some(&0) {
        return Err("the listing is not NUL-terminated");
    }
    let parts: Vec<&[u8]> = stdout.split(|b| *b == 0).collect();
    // The trailing NUL yields one final empty element; drop it. Any other
    // empty element is a doubled NUL, which `find` never prints.
    let parts = if parts.last() == Some(&&[][..]) {
        &parts[..parts.len() - 1]
    } else {
        &parts[..]
    };
    let mut children: Vec<String> = Vec::new();
    for entry in parts {
        if entry.is_empty() {
            return Err("the listing contains an empty entry");
        }
        // Prove the entry is one direct child of the cache root before it
        // is used as a copy source.
        cache_direct_child(entry)?;
        let s = std::str::from_utf8(entry)
            .expect("validated above")
            .to_string();
        if children.contains(&s) {
            return Err("the listing contains a duplicate entry");
        }
        children.push(s);
    }
    Ok(children)
}

/// Prove a `find -print0` entry is exactly one direct child of the live DNF
/// metadata cache root (R4-F01): the entry must be absolute, must start with
/// the cache root followed by a path separator, and what follows must be a
/// single non-empty path component that is not `.` or `..`. Anything else —
/// an absolute path outside the root, a relative path, the root itself, a
/// `/.` form, a `..` traversal, or a nested descendant — proves nothing about
/// the cache layout and is rejected.
fn cache_direct_child(entry: &[u8]) -> std::result::Result<(), &'static str> {
    let root = b"/var/cache/dnf";
    let Some(rest) = entry.strip_prefix(root) else {
        return Err("an entry is outside the metadata cache root");
    };
    let Some(child) = rest.strip_prefix(b"/") else {
        // The entry is the cache root itself.
        return Err("an entry is the metadata cache root, not a child");
    };
    if child.is_empty() {
        return Err("an entry is the metadata cache root, not a child");
    }
    if child == b"." || child == b".." {
        return Err("an entry is a dot entry, not a cache child");
    }
    // A direct child has no further path component. This also rejects a
    // nested descendant and any `/.`-style traversal inside the name.
    if child.contains(&b'/') {
        return Err("an entry is not a direct child of the cache root");
    }
    Ok(())
}

/// Prove a `mktemp -d /var/tmp/sinter-dnf.XXXXXXXX` answer is exactly one
/// absolute path inside Sinter's own private snapshot namespace (R4-F01). The
/// helper output is captured whole first, then framed, then validated:
///
///   * the capture is complete (the caller rejects truncation/stderr) and is
///     valid UTF-8 — no lossy re-encoding of an untrusted value;
///   * it is exactly one line (an optional trailing newline aside) — an extra
///     line is not a path mktemp prints;
///   * the path is `/var/tmp/sinter-dnf.<suffix>`, where the suffix is a
///     single path component of exactly the eight replacement characters the
///     requested template asks for (`[A-Za-z0-9]`), and not `.` or `..`.
///
/// Only a proven path may be the target of a chmod, stat, copy or cleanup
/// operation. The returned reason is a constant: an untrusted path is never
/// echoed back out (R2-01).
fn validate_snapshot_path(stdout: &[u8]) -> std::result::Result<String, &'static str> {
    let s = std::str::from_utf8(stdout).map_err(|_| "the output is not valid UTF-8")?;
    let line = s.strip_suffix('\n').unwrap_or(s);
    if line.is_empty() {
        return Err("the snapshot directory path is empty");
    }
    if line.contains('\n') {
        return Err("the snapshot helper produced more than one line");
    }
    if line.contains('\0') {
        return Err("the snapshot directory path contains a NUL");
    }
    if !is_valid_snapshot_path(line) {
        return Err("the path is not in the expected private snapshot namespace");
    }
    Ok(line.to_string())
}

/// Whether a path is a member of Sinter's private snapshot namespace:
/// `/var/tmp/sinter-dnf.` followed by exactly eight mktemp replacement
/// characters as a single path component. The namespace is the one the
/// `mktemp` template requests, so anything else — `/tmp/outside`,
/// `../outside`, `/`, `.`, `..`, an unexpected prefix, a traversal-like form,
/// or a suffix of the wrong shape — is not a directory Sinter created and may
/// never be operated on.
fn is_valid_snapshot_path(path: &str) -> bool {
    let Some(suffix) = path.strip_prefix("/var/tmp/sinter-dnf.") else {
        return false;
    };
    // Exactly the eight replacement characters the template requests; a single
    // path component with no separator, no NUL and no dot-entry form.
    suffix.len() == 8 && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Whether a snapshot cache directory name is exactly the directory DNF
/// keeps for repository `repoid` (R4-A03, R4-F05). libdnf names a repository's
/// metadata cache `<repo-id>-<hash>`; the hash is the first eight bytes of a
/// SHA-256 digest rendered as hexadecimal — exactly sixteen characters
/// (libdnf 0.69 `Repo::Impl::getHash()`: `USE_CHECKSUM_BYTES = 8` and
/// `solv_bin2hex`). A repository id may itself contain '-' but the hash never
/// does, so the identity a directory name proves is exactly the text before
/// its *last* '-' — provided the text after it is that native hash. That
/// boundary is unambiguous, so a directory either proves it belongs to
/// `repoid` or proves it does not: `baseos-extra-<hash>` proves repository
/// `baseos-extra`, never `baseos`. A hash of any other length, an empty one,
/// or a non-hexadecimal one proves no repository mapping at all.
fn is_repo_cache_dir(repoid: &str, name: &str) -> bool {
    let Some((id, hash)) = name.rsplit_once('-') else {
        return false;
    };
    // The exact native hash format: 16 lowercase/uppercase hex characters.
    !id.is_empty()
        && hash.len() == 16
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
        && id == repoid
}

/// Whether a transaction-derived package name is a valid operand for a dnf
/// package query (R4-F05). rpm package names are `[A-Za-z0-9._+-]+`; a value
/// that starts with `-` is an option, not a package, and a value containing a
/// path separator, whitespace or a control character is not a package
/// identifier either. The value reaches a dnf argv element, so the target
/// CLI's own operand semantics — not just shell quoting — must hold.
fn valid_package_name(t: &str) -> bool {
    !t.is_empty()
        && !t.starts_with('-')
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// Whether a transaction-derived architecture is one an rpm payload file name
/// carries: `[A-Za-z0-9_]+` (e.g. `x86_64`, `aarch64`, `noarch`).
fn valid_package_arch(t: &str) -> bool {
    !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Whether a transaction-derived version-release string is safe to embed in a
/// payload file name: rpm version-release text over `[A-Za-z0-9._+~^-]`, never
/// starting with `-`, `~` or `^` and never containing a path separator,
/// whitespace or control byte. `~` (sorts before: `1.0~rc1`) and `^` (sorts
/// after: `1.0^20230101git`) are the characters rpm allows in a version or
/// release besides `._+`; rpm writes them unchanged into the payload file name.
fn valid_version_release(t: &str) -> bool {
    !t.is_empty()
        && !t.starts_with(['-', '~', '^'])
        && t.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-' | b'~' | b'^')
        })
}

/// Whether a transaction-derived repository id is a value libdnf accepts as a
/// repository id *and* a safe path component (R4-F05). libdnf's
/// `REPOID_CHARS` is ASCII letters, digits, `-`, `_`, `.` and `:`, so a repo
/// id from a transaction table must be within that set; the empty string and
/// the dot entries are never repository ids. This is what lets a repo id be
/// used to recognize — never to construct — a cache directory: a value with a
/// path separator, a traversal form, a control byte or an option-like leading
/// dash proves no repository at all.
fn valid_repo_id(t: &str) -> bool {
    !t.is_empty()
        && t != "."
        && t != ".."
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Whether the snapshot listing shows the cached mirror list for repository
/// `repoid` (R4-A03). The line must be exactly `<snap>/<repoid>-<hash>/
/// mirrorlist`, where the directory name proves it belongs to `repoid` — a
/// directory that merely shares an id prefix is not this repository's.
fn listing_has_mirrorlist(listing: &str, snap: &str, repoid: &str) -> bool {
    let prefix = format!("{}/", snap);
    listing.lines().any(|l| {
        let Some(rest) = l.strip_prefix(&prefix) else {
            return false;
        };
        let Some(dirname) = rest.strip_suffix("/mirrorlist") else {
            return false;
        };
        is_repo_cache_dir(repoid, dirname)
    })
}

/// v1.22.0 Phase 2-D: the side effects an `apt-get -s install` answer shows.
fn apt_simulation_knowledge(name: &str, out: &Output) -> EffectKnowledge {
    crate::package_effects::parse_apt_simulation(
        name,
        out.completion == Completion::Exited(0),
        out.stdout_truncated || out.stderr_truncated,
        &out.stdout,
        &out.stderr,
    )
}

/// One package payload the install transaction will need, parsed from a
/// `dnf -C install --assumeno` transaction table.
#[derive(Debug)]
struct DnfInstallRow {
    name: String,
    /// the epoch the version column carries (`<epoch>:` prefix), or `None`
    /// when none is printed — including an explicit `0`, which rpm treats
    /// as identical to no epoch at all.
    epoch: Option<String>,
    /// version-release as displayed, with any leading `epoch:` stripped —
    /// rpm payload file names never carry the epoch.
    verrel: String,
    arch: String,
    repoid: String,
    /// Whether the row names a package the transaction adds to the system,
    /// so a payload must be fetched for it. Install, reinstall, upgrade
    /// and downgrade rows do; removal and cleanup rows never carry a
    /// payload.
    needs_payload: bool,
    /// The table section the row sat under (`Installing:`, `Installing
    /// dependencies:`, ...). The top-level `Installing:` rows are the
    /// packages dnf resolved the requested name to (DNF-01).
    section: &'static str,
}

impl DnfInstallRow {
    /// The exact NEVRA operand dnf resolves to this one package:
    /// `name-[epoch:]version-release.arch`.
    fn nevra(&self) -> String {
        match &self.epoch {
            Some(ep) => format!("{}-{}:{}.{}", self.name, ep, self.verrel, self.arch),
            None => format!("{}-{}.{}", self.name, self.verrel, self.arch),
        }
    }

    /// The payload file name rpm writes for this row:
    /// `name-version-release.arch.rpm` — never carries the epoch.
    fn payload_basename(&self) -> String {
        format!("{}-{}.{}.rpm", self.name, self.verrel, self.arch)
    }
}

/// The identity `rpm -qp` reports for one payload file, parsed from the
/// `name|epoch|version|release|arch` record the query format emits.
struct RpmPayloadIdentity {
    name: String,
    /// `None` when rpm reports `(none)` or `0` — rpm never distinguishes
    /// an explicit epoch 0 from no epoch at all.
    epoch: Option<String>,
    version: String,
    release: String,
    arch: String,
}

/// Parse one `rpm -qp --queryformat` record. `|` is the field separator:
/// it cannot occur inside rpm metadata, so a field count other than five
/// is a malformed answer and fails closed.
fn parse_rpm_payload_identity(line: &str) -> Option<RpmPayloadIdentity> {
    let f: Vec<&str> = line.split('|').collect();
    if f.len() != 5 {
        return None;
    }
    let epoch = match f[1] {
        "(none)" | "" | "0" => None,
        e if e.bytes().all(|b| b.is_ascii_digit()) => Some(e.to_string()),
        _ => return None,
    };
    if f[0].is_empty() || f[2].is_empty() || f[4].is_empty() {
        return None;
    }
    Some(RpmPayloadIdentity {
        name: f[0].to_string(),
        epoch,
        version: f[2].to_string(),
        release: f[3].to_string(),
        arch: f[4].to_string(),
    })
}

/// Whether an rpm-reported payload identity is exactly the frozen
/// transaction row: name, epoch, version, release and arch must all
/// agree. The row's version-release is split at its last `-` — rpm
/// versions never contain one — and a row without a release separator
/// matches only a payload whose own release is unset.
fn rpm_identity_matches(row: &DnfInstallRow, id: &RpmPayloadIdentity) -> bool {
    let (ver, rel) = match row.verrel.rsplit_once('-') {
        Some((v, r)) => (v, r),
        None => (row.verrel.as_str(), ""),
    };
    id.name == row.name
        && id.epoch == row.epoch
        && id.version == ver
        && (id.release == rel || (rel.is_empty() && matches!(id.release.as_str(), "" | "(none)")))
        && id.arch == row.arch
}

/// Recognized dnf transaction-table sections. Rows only ever appear under
/// one of these headers. A section outside this set is unknown structure and
/// fails closed rather than risk a mis-parsed or silently skipped payload
/// row (R2-03).
const DNF_TABLE_SECTIONS: &[&str] = &[
    "Installing:",
    "Installing dependencies:",
    "Installing weak dependencies:",
    "Reinstalling:",
    "Upgrading:",
    "Upgrading dependencies:",
    "Downgrading:",
    "Removing:",
    "Removing dependencies:",
    // Old versions cleaned up by an upgrade/downgrade; not counted in the
    // Transaction Summary verbs.
    "Cleanup:",
];

/// A module-streams section dnf prints inside the transaction table when it
/// enables a module stream during resolution (measured on Rocky Linux 8 /
/// dnf 4.14: `Enabling module streams:`). Its rows are `<module> <stream>`
/// pairs, not packages, so they carry no payload. Only the measured section is
/// recognized; `dnf module install` profile/group sections are not, and stay
/// fail-closed.
const DNF_MODULE_STREAM_SECTIONS: &[&str] = &["Enabling module streams:"];

/// A module-streams table token: a module name or a stream. The character set
/// is the one module names/streams use (`nodejs`, `python36`, `container-tools`,
/// `3.6`, `10`); a value with a path separator, whitespace or control byte
/// proves the line is not the module row dnf printed.
fn valid_module_token(t: &str) -> bool {
    !t.is_empty()
        && !t.starts_with('-')
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

/// A row of a module-streams section: exactly `<module> <stream>`.
fn is_module_stream_row(t: &str) -> bool {
    let f: Vec<&str> = t.split_whitespace().collect();
    f.len() == 2 && valid_module_token(f[0]) && valid_module_token(f[1])
}

/// The Transaction Summary verb a table section's rows are counted by.
fn dnf_section_verb(section: &str) -> Option<&'static str> {
    match section {
        "Installing:" | "Installing dependencies:" | "Installing weak dependencies:" => {
            Some("Install")
        }
        "Reinstalling:" => Some("Reinstall"),
        "Upgrading:" | "Upgrading dependencies:" => Some("Upgrade"),
        "Downgrading:" => Some("Downgrade"),
        "Removing:" | "Removing dependencies:" => Some("Remove"),
        // Cleanup rows accompany an upgrade/downgrade and are not counted.
        "Cleanup:" => None,
        _ => None,
    }
}

fn is_divider(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c == '=')
}

/// A `replacing` sub-line dnf appends to a transaction row when the new
/// package obsoletes an installed one: `     replacing  <name>.<arch>
/// <evr>` (dnf 4 `output.py`: `'     ' + _('replacing') + '  %s%s.%s %s'`).
/// The named package is being removed by the transaction, not downloaded,
/// so the line is only recognized — its fields are never consumed — but it
/// must still have the exact native shape.
fn is_dnf_replacing_line(t: &str) -> bool {
    let Some(rest) = t.strip_prefix("replacing") else {
        return false;
    };
    let f: Vec<&str> = rest.split_whitespace().collect();
    if f.len() != 2 {
        return false;
    }
    // `<name>.<arch> <evr>`
    let Some((n, a)) = f[0].rsplit_once('.') else {
        return false;
    };
    valid_package_name(n)
        && valid_package_arch(a)
        && !f[1].is_empty()
        && f[1].bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-' | b':' | b'~' | b'^')
        })
}

/// Parse one transaction-table row:
/// `<name> <arch> <ver-rel> <repoid> <size> [unit]`. Every field is a value
/// derived from dnf diagnostic output, so each is domain-validated before it
/// can reach a command or a path (R4-F05): the name must be a valid package
/// operand, the arch and version-release ones a payload file name can carry,
/// and the repository id one that can recognize a cache directory. The size
/// uses the same grammar as the summary's size lines (R4-F03), so a value
/// like `1..2` is not a size dnf prints.
fn parse_dnf_row(t: &str) -> Option<DnfInstallRow> {
    let f: Vec<&str> = t.split_whitespace().collect();
    if f.len() < 5 || f.len() > 6 {
        return None;
    }
    if !valid_package_name(f[0]) || !valid_package_arch(f[1]) {
        return None;
    }
    // rpm payload file names never carry the epoch the table may print, so the
    // epoch is split off before the version-release is validated as a payload
    // file name component — but it is kept for the row's exact NEVRA identity.
    // A colon that is not a leading epoch is not a version-release dnf prints
    // and is rejected by the validation below.
    let (epoch, verrel) = match f[2].split_once(':') {
        Some((ep, rest)) if !ep.is_empty() && ep.chars().all(|c| c.is_ascii_digit()) => {
            // rpm never distinguishes an explicit epoch 0 from no epoch.
            (
                if ep == "0" {
                    None
                } else {
                    Some(ep.to_string())
                },
                rest,
            )
        }
        _ => (None, f[2]),
    };
    if !valid_version_release(verrel) {
        return None;
    }
    if !valid_repo_id(f[3]) {
        return None;
    }
    // The size grammar dnf prints everywhere it prints a size, so a row and a
    // summary line can never disagree about what a size is.
    let size_ok = is_dnf_size_number(f[4]);
    let unit_ok = f.len() == 5 || is_dnf_size_unit(f[5]);
    if !size_ok || !unit_ok {
        return None;
    }
    Some(DnfInstallRow {
        name: f[0].to_string(),
        epoch,
        verrel: verrel.to_string(),
        arch: f[1].to_string(),
        repoid: f[3].to_string(),
        needs_payload: false,
        section: "",
    })
}

/// Parse a Transaction Summary count line: exactly `<Verb> <N> Package[s]`
/// (R4-A01, R4-F03). The verb must be one dnf prints, the count a canonical
/// plain decimal number — dnf formats it with `%d`, so a sign, a space, a
/// grouping separator or a leading zero (`01`) is not a count dnf prints —
/// and the noun must agree with the count — dnf prints the singular `Package`
/// only for a count of one. Any extra token is unrecognized structure and
/// fails closed.
fn parse_dnf_summary_line(t: &str) -> Option<(&'static str, usize)> {
    let f: Vec<&str> = t.split_whitespace().collect();
    if f.len() != 3 {
        return None;
    }
    let verb = match f[0] {
        "Install" => "Install",
        "Reinstall" => "Reinstall",
        "Upgrade" => "Upgrade",
        "Downgrade" => "Downgrade",
        "Remove" => "Remove",
        _ => return None,
    };
    // A canonical decimal number: digits only, and no leading zero unless the
    // count is exactly zero.
    if f[1].is_empty()
        || !f[1].bytes().all(|b| b.is_ascii_digit())
        || (f[1].len() > 1 && f[1].starts_with('0'))
    {
        return None;
    }
    let count = f[1].parse::<usize>().ok()?;
    // The noun must agree with the count: dnf prints `Package` only for one.
    let noun = if count == 1 { "Package" } else { "Packages" };
    if f[2] != noun {
        return None;
    }
    Some((verb, count))
}

/// A dnf size value: `<number> [<unit>]`, where the number is a plain decimal
/// (a single optional decimal point) and the unit one dnf prints.
fn is_dnf_size_value(t: &str) -> bool {
    let f: Vec<&str> = t.split_whitespace().collect();
    match f.len() {
        1 => is_dnf_size_number(f[0]),
        2 => is_dnf_size_number(f[0]) && is_dnf_size_unit(f[1]),
        _ => false,
    }
}

fn is_dnf_size_number(t: &str) -> bool {
    !t.is_empty()
        && t.matches('.').count() <= 1
        && t.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && t.bytes().any(|b| b.is_ascii_digit())
}

fn is_dnf_size_unit(t: &str) -> bool {
    matches!(
        t,
        "B" | "k"
            | "M"
            | "G"
            | "T"
            | "P"
            | "E"
            | "kB"
            | "MB"
            | "GB"
            | "TB"
            | "KiB"
            | "MiB"
            | "GiB"
            | "TiB"
    )
}

/// A line dnf prints after the Transaction Summary counts (R4-A01). Each is
/// matched against its exact grammar; a line that merely resembles one —
/// `Totally malformed` starting like `Total` — is unrecognized structure and
/// fails closed instead of being tolerated as a prefix.
fn is_known_trailing_line(t: &str) -> bool {
    // `Operation aborted.` is *not* a stdout line: the `--assumeno` abort is
    // a `CliError` dnf logs at ERROR → stderr (R5-F04). Its expected stream
    // is the command's stderr contract, not this table.
    for prefix in [
        "Total download size:",
        "Total size:",
        "Disk usage:",
        "Installed size:",
    ] {
        if let Some(rest) = t.strip_prefix(prefix) {
            return is_dnf_size_value(rest.trim());
        }
    }
    is_metadata_expiration_line(t)
}

/// A line dnf prints before the transaction table (R4-F03). Anything dnf
/// writes ahead of the column header is a preamble, and only the lines dnf
/// actually prints there are recognized: an error banner or a diagnostic
/// (e.g. `ERROR rpm database unavailable`) makes the whole table
/// uninterpretable, so it is not tolerated as ignored noise.
fn is_known_preamble_line(t: &str) -> bool {
    if t == "Dependencies resolved." {
        return true;
    }
    is_metadata_expiration_line(t)
}

/// The transaction-table column header dnf prints, matched as an exact
/// token sequence: a header that merely starts with `Package` and contains
/// the column words (`PackageEVIL Arch Version Repository Size`) is not the
/// header dnf prints (R4-F03). The arch and repository labels are
/// width-dependent in dnf 4 (`select_short_long` in `output.py`): a wide
/// table prints `Architecture`/`Repository`, a narrow one `Arch`/`Repo` —
/// both are native (R5-F04).
fn is_transaction_header(t: &str) -> bool {
    let f: Vec<&str> = t.split_whitespace().collect();
    f.len() == 5
        && f[0] == "Package"
        && (f[1] == "Arch" || f[1] == "Architecture")
        && f[2] == "Version"
        && (f[3] == "Repo" || f[3] == "Repository")
        && f[4] == "Size"
}

/// The continuation line of dnf 4's wrapped transaction-table header: when
/// a column is too wide for the assumed output width (e.g. a long RHUI
/// repository id), `output.py` puts `Package` on its own physical line and
/// the remaining four column labels on the next. The tokens must be exactly
/// the column labels dnf prints — no reordering, no extras, no missing
/// fields — so a lone `Package` line is never by itself a header.
fn is_wrapped_header_continuation(t: &str) -> bool {
    let f: Vec<&str> = t.split_whitespace().collect();
    f.len() == 4
        && (f[0] == "Arch" || f[0] == "Architecture")
        && f[1] == "Version"
        && (f[2] == "Repo" || f[2] == "Repository")
        && f[3] == "Size"
}

/// The detail a failed package mutation may show (R-8). dnf: a cause dnf
/// reported in a recognized form (`GPG check FAILED`, an unreachable
/// repository), otherwise only the size of the withheld output. apt: its
/// stderr, single-line, at most 300 characters, with any URL credentials
/// (`scheme://user:pass@host`) redacted.
/// The extra argv that makes the backend emit machine-readable progress, but
/// only when a reporter will actually read it. A run without progress keeps
/// the exact argv it had before.
fn progress_argv(backend: PackageBackend, enabled: bool) -> &'static [&'static str] {
    if enabled {
        backend.progress_args()
    } else {
        &[]
    }
}

fn package_failure_note(
    backend: crate::platform::PackageBackend,
    out: &Output,
    pkg_disp: &str,
) -> String {
    match backend {
        crate::platform::PackageBackend::Dnf => {
            let refusal = if out.stderr_truncated {
                None
            } else {
                match classify_dnf_download_failure(&out.stderr) {
                    DnfRefusal::PayloadDownload => None,
                    r => Some(r),
                }
            };
            match refusal {
                Some(r) => format!(": {}", r.render(pkg_disp, false)),
                None => format!(
                    " ({} bytes of dnf output withheld; run the same dnf command on the target \
                     to see it)",
                    out.stdout.len() + out.stderr.len()
                ),
            }
        }
        crate::platform::PackageBackend::Apt => {
            let text = String::from_utf8_lossy(&out.stderr);
            let line = crate::diff::sanitize_line(text.trim());
            let line = redact_url_credentials(&line);
            let line = if line.chars().count() > 300 {
                format!("{}…", line.chars().take(300).collect::<String>())
            } else {
                line
            };
            if line.is_empty() {
                String::new()
            } else {
                format!(": {}", line)
            }
        }
    }
}

/// Replace the userinfo of every `scheme://userinfo@host` in `s` with
/// `[redacted]`. Everything from `://` to the last `@` before the next
/// whitespace (or the end of text) is treated as userinfo, so a password with
/// an unencoded `/` is still covered; an `@` in a path is over-redacted, which
/// only hides more.
fn redact_url_credentials(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("://") {
        let (head, tail) = rest.split_at(i + 3);
        out.push_str(head);
        let end = tail.find(char::is_whitespace).unwrap_or(tail.len());
        match tail[..end].rfind('@') {
            Some(at) => {
                out.push_str("[redacted]");
                rest = &tail[at..];
            }
            None => rest = tail,
        }
    }
    out.push_str(rest);
    out
}

/// Why dnf refused an install before any change, for a cause dnf reported in
/// a recognized form (DNF-01, DNF-09). Every token carried here was extracted
/// from dnf output by a fixed grammar and domain-validated (a package name, a
/// repository id, a dependency capability); raw dnf output is never carried,
/// so a reason built from this cannot echo a repository URL, a credential or
/// any other unmodeled text.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DnfRefusal {
    /// `Error: Unable to find a match: <name>`: no package of that name (and
    /// nothing providing it) in the enabled repositories.
    NoMatch,
    /// The requested name is not a package name: dnf resolved it through a
    /// provides match to differently named packages (`python3` -> `python36`).
    ProvidesMismatch(Vec<String>),
    /// v1.22.0 Phase 2-D: the request is DNF's arch-qualified `NAME.ARCH`,
    /// but the transaction's top-level rows install NAME for other
    /// architectures only (each entry `name.arch`, as dnf printed them).
    ArchMismatch(Vec<String>),
    /// No package of the requested name is installed, yet dnf reports nothing
    /// to install: an installed package of another name provides it. The
    /// names are the installed packages dnf printed, when it printed any.
    InstalledProvider(Vec<String>),
    /// Dependency resolution failed. The first `nothing provides`
    /// capability, when dnf printed one in a safe form.
    Dependency(Option<String>),
    /// `Error: GPG check FAILED`: a payload is unsigned or not signed by a
    /// key the repository trusts.
    Signature,
    /// `Error: Failed to download metadata for repo '<id>'`.
    RepoMetadata(Option<String>),
    /// The payload download failed for a reason not modeled above.
    PayloadDownload,
    /// Resolution failed with output this parser does not model; only its
    /// size is reported.
    UnrecognizedResolution(usize),
}

impl DnfRefusal {
    /// The user-facing reason. `name_disp` is already redacted for a
    /// sensitive resource; every dnf-derived token is redacted the same way.
    fn render(&self, name_disp: &str, sensitive: bool) -> String {
        let tok = |t: &str| -> String {
            if sensitive {
                "[redacted]".to_string()
            } else {
                t.to_string()
            }
        };
        let names = |v: &[String]| -> String {
            if sensitive {
                "[redacted]".to_string()
            } else {
                v.join(", ")
            }
        };
        match self {
            Self::NoMatch => format!(
                "dnf found no package named {} in the enabled repositories; nothing was \
                 changed (check the name, and that the repository providing it is enabled)",
                name_disp
            ),
            Self::ProvidesMismatch(p) if p.is_empty() => format!(
                "the dnf transaction for {} does not install a package of that name (a \
                 provides match); nothing was changed. Declare the package by its own name",
                name_disp
            ),
            Self::ProvidesMismatch(p) => format!(
                "{n} is not a package name: dnf resolves it through a provides match to \
                 package {p}; nothing was changed. Declare the package by its own name \
                 (name: {first}) so the result can be verified",
                n = name_disp,
                p = names(p),
                first = p.first().map(|f| tok(f)).unwrap_or_default()
            ),
            Self::ArchMismatch(p) => format!(
                "the dnf transaction for {n} installs {p} instead of the requested \
                 architecture; nothing was changed (the architecture may not be available \
                 from the enabled repositories)",
                n = name_disp,
                p = names(p),
            ),
            Self::InstalledProvider(p) if !p.is_empty() => format!(
                "no package named {n} is installed, but dnf reports the request already \
                 satisfied by installed package {p} (a provides match); nothing was changed. \
                 Declare the package by its own name (name: {first})",
                n = name_disp,
                p = names(p),
                first = tok(&p[0])
            ),
            Self::InstalledProvider(_) => format!(
                "no package named {} is installed, but dnf reports nothing to install for it \
                 (another installed package provides it); nothing was changed. Declare the \
                 package by its own name",
                name_disp
            ),
            Self::Dependency(Some(cap)) => format!(
                "dnf cannot resolve the dependencies of {}: nothing provides {}; nothing was \
                 changed (a repository the package needs, such as CRB or PowerTools, may not \
                 be enabled)",
                name_disp,
                tok(cap)
            ),
            Self::Dependency(None) => format!(
                "dnf cannot resolve the dependencies of {} (dependency problem); nothing was \
                 changed",
                name_disp
            ),
            Self::Signature => format!(
                "dnf refused a package signature while preparing {} (GPG check FAILED: a \
                 package is unsigned or not signed by a key its repository trusts); nothing \
                 was installed",
                name_disp
            ),
            Self::RepoMetadata(Some(id)) => format!(
                "dnf could not download the metadata of repository {} while preparing {}; \
                 nothing was installed (every enabled repository must be reachable)",
                tok(id),
                name_disp
            ),
            Self::RepoMetadata(None) => format!(
                "dnf could not download repository metadata while preparing {}; nothing was \
                 installed (every enabled repository must be reachable)",
                name_disp
            ),
            Self::PayloadDownload => format!(
                "dnf could not download the packages required for {}; nothing was installed",
                name_disp
            ),
            Self::UnrecognizedResolution(n) => format!(
                "dnf could not resolve the install of {} ({} bytes of unrecognized dnf error \
                 output withheld); nothing was changed",
                name_disp, n
            ),
        }
    }
}

/// The non-empty lines of a dnf stream, without the completion-cache plugin
/// warning Sinter's own `--disableplugin` provokes. `None` for bytes that are
/// not UTF-8 — such a stream is not a message dnf printed.
fn dnf_diag_lines(bytes: &[u8]) -> Option<Vec<&str>> {
    let text = std::str::from_utf8(bytes).ok()?;
    Some(
        text.lines()
            .map(|l| l.trim_end())
            .filter(|l| !l.trim().is_empty())
            .filter(|l| !DnfStderr::CompletionCachePluginAbsent.matches(l))
            .collect(),
    )
}

/// A dependency capability as dnf prints it after `nothing provides `
/// (`lua-devel >= 5.3`, `libfoo.so.1()(64bit)`, `/usr/bin/python3`): a short
/// value over the characters capabilities use. Anything else is not reported.
fn safe_dnf_capability(t: &str) -> Option<String> {
    let ok = !t.is_empty()
        && t.len() <= 128
        && t.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'_'
                        | b'+'
                        | b'-'
                        | b'('
                        | b')'
                        | b'/'
                        | b':'
                        | b'<'
                        | b'>'
                        | b'='
                        | b' '
                        | b','
                )
        });
    ok.then(|| t.to_string())
}

/// The repository id in `Error: Failed to download metadata for repo
/// '<id>': ...`, when the line has that exact shape and the id is valid.
fn dnf_failed_metadata_repo(line: &str) -> Option<Option<String>> {
    let rest = line.strip_prefix("Error: Failed to download metadata for repo '")?;
    let id = rest.split_once('\'').map(|(id, _)| id);
    Some(id.filter(|id| valid_repo_id(id)).map(str::to_string))
}

/// Classify a failed install-set resolution (`dnf -C install --assumeno`
/// exited with an error) from the lines dnf printed (DNF-09). Only exact,
/// measured grammars are recognized; anything else is
/// [`DnfRefusal::UnrecognizedResolution`] with the stderr size only.
fn classify_dnf_resolution_failure(name: &str, stdout: &[u8], stderr: &[u8]) -> DnfRefusal {
    let unrecognized = DnfRefusal::UnrecognizedResolution(stderr.len());
    let (Some(err), Some(out)) = (dnf_diag_lines(stderr), dnf_diag_lines(stdout)) else {
        return unrecognized;
    };
    // Unable to find a match (dnf 4.7 / 4.14 / 4.20): `No match for argument:
    // <name>` (stdout or stderr, depending on the version) and the final
    // `Error: Unable to find a match: <name>` on stderr.
    let no_match_arg = format!("No match for argument: {}", name);
    let no_match_err = format!("Error: Unable to find a match: {}", name);
    if err.contains(&no_match_err.as_str())
        && err
            .iter()
            .chain(out.iter().filter(|l| !is_metadata_expiration_line(l)))
            .all(|l| *l == no_match_arg || *l == no_match_err)
    {
        return DnfRefusal::NoMatch;
    }
    // A dependency problem: `Error: ` then ` Problem: ...` and its
    // `  - ...` detail lines, optionally the `(try to add '--skip-broken'
    // ...)` hint (libdnf's solver report).
    if let Some((first, rest)) = err.split_first() {
        let first_ok = first.trim_end() == "Error:"
            || first.starts_with("Error: Problem")
            || *first == "Error: ";
        let has_problem =
            first.starts_with("Error: Problem") || rest.iter().any(|l| l.starts_with(" Problem"));
        let rest_ok = rest.iter().all(|l| {
            l.starts_with(" Problem") || l.starts_with("  - ") || l.starts_with("(try to add")
        });
        if first_ok && has_problem && rest_ok {
            let cap = rest.iter().find_map(|l| {
                let r = l.trim_start().strip_prefix("- nothing provides ")?;
                let (cap, _) = r.split_once(" needed by ")?;
                safe_dnf_capability(cap)
            });
            return DnfRefusal::Dependency(cap);
        }
    }
    unrecognized
}

/// Classify a failed payload download (`dnf install --downloadonly`) from its
/// stderr (DNF-09). A signature refusal and an unreachable repository are
/// recognized by dnf's own final error line; anything else is a plain
/// download failure.
fn classify_dnf_download_failure(stderr: &[u8]) -> DnfRefusal {
    let Some(err) = dnf_diag_lines(stderr) else {
        return DnfRefusal::PayloadDownload;
    };
    if err.iter().any(|l| l.trim() == "Error: GPG check FAILED") {
        return DnfRefusal::Signature;
    }
    if let Some(repo) = err.iter().find_map(|l| dnf_failed_metadata_repo(l)) {
        return DnfRefusal::RepoMetadata(repo);
    }
    DnfRefusal::PayloadDownload
}

/// Classify a failed metadata refresh (`dnf makecache`) from its stderr:
/// `Some` only for dnf's own `Failed to download metadata for repo` error.
fn classify_dnf_refresh_failure(stderr: &[u8]) -> Option<DnfRefusal> {
    let err = dnf_diag_lines(stderr)?;
    err.iter()
        .find_map(|l| dnf_failed_metadata_repo(l))
        .map(DnfRefusal::RepoMetadata)
}

/// The installed package name in dnf's `Package <nevra> is already
/// installed.` line: `<name>-[<epoch>:]<version>-<release>.<arch>`. Version
/// and release never contain `-`, so the name is everything before the last
/// two `-`-separated fields; each part must be domain-valid.
fn dnf_already_installed_name(line: &str) -> Option<String> {
    let nevra = line
        .strip_prefix("Package ")?
        .strip_suffix(" is already installed.")?;
    let (nvr, arch) = nevra.rsplit_once('.')?;
    let (nv, rel) = nvr.rsplit_once('-')?;
    let (name, ver) = nv.rsplit_once('-')?;
    let ver = match ver.split_once(':') {
        Some((ep, v)) if !ep.is_empty() && ep.bytes().all(|b| b.is_ascii_digit()) => v,
        _ => ver,
    };
    (valid_package_name(name)
        && valid_package_arch(arch)
        && valid_version_release(&format!("{}-{}", ver, rel)))
    .then(|| name.to_string())
}

/// Parse the "nothing to do" answer of a dry-run install (DNF-01): an
/// optional metadata-age line, zero or more `Package <nevra> is already
/// installed.` lines, an optional `Dependencies resolved.`, `Nothing to do.`
/// and an optional `Complete!` — in that order and nothing else. Returns the
/// installed package names dnf printed. Only consulted when the requested
/// name was observed NOT installed, so any such answer means another
/// installed package provides it.
fn parse_dnf_nothing_to_do(text: &str) -> Option<Vec<String>> {
    let lines: Vec<&str> = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();
    let mut i = 0;
    if lines.get(i).is_some_and(|l| is_metadata_expiration_line(l)) {
        i += 1;
    }
    let mut names = Vec::new();
    while let Some(l) = lines.get(i) {
        if !l.starts_with("Package ") {
            break;
        }
        names.push(dnf_already_installed_name(l)?);
        i += 1;
    }
    if lines.get(i) == Some(&"Dependencies resolved.") {
        i += 1;
    }
    if lines.get(i) != Some(&"Nothing to do.") {
        return None;
    }
    i += 1;
    if lines.get(i) == Some(&"Complete!") {
        i += 1;
    }
    if i != lines.len() {
        return None;
    }
    names.dedup();
    Some(names)
}

/// For DNF's arch-qualified request `NAME.ARCH` whose transaction has no
/// top-level row of that architecture: the top-level rows of NAME for other
/// architectures, as `name.arch`. `None` for a plain request, or when no
/// top-level row carries NAME (an ordinary provides mismatch).
fn dnf_other_arch_rows(name: &str, rows: &[DnfInstallRow]) -> Option<Vec<String>> {
    let (base, Some(_)) = crate::platform::split_rpm_arch(name) else {
        return None;
    };
    let mut found: Vec<String> = Vec::new();
    for r in rows
        .iter()
        .filter(|r| DNF_REQUESTED_SECTIONS.contains(&r.section) && r.name == base)
    {
        let na = format!("{}.{}", r.name, r.arch);
        if !found.contains(&na) {
            found.push(na);
        }
    }
    (!found.is_empty()).then_some(found)
}

/// The top-level sections whose rows are the packages dnf resolved the
/// requested name to (as opposed to dependencies it pulled in).
const DNF_REQUESTED_SECTIONS: &[&str] =
    &["Installing:", "Upgrading:", "Reinstalling:", "Downgrading:"];

/// DNF-01: the transaction must act on the requested name itself (a
/// top-level `Installing:`/`Upgrading:`/... row of exactly that name). When
/// the name reached dnf only through a provides match, the top-level rows name
/// other packages; returns those names so the install is refused before any
/// change. For DNF's arch-qualified request `NAME.ARCH` (v1.22.0 Phase 2-D)
/// the row must carry that name AND that architecture
/// ([`crate::platform::rpm_request_matches`]): a top-level row of another
/// architecture is a package the arch-exact re-observation could never
/// confirm, and is refused the same way.
fn dnf_provides_mismatch(name: &str, rows: &[DnfInstallRow]) -> Option<Vec<String>> {
    if rows.iter().any(|r| {
        DNF_REQUESTED_SECTIONS.contains(&r.section)
            && crate::platform::rpm_request_matches(name, &r.name, &r.arch)
    }) {
        return None;
    }
    let mut names: Vec<String> = Vec::new();
    for r in rows
        .iter()
        .filter(|r| DNF_REQUESTED_SECTIONS.contains(&r.section))
    {
        if !names.contains(&r.name) {
            names.push(r.name.clone());
        }
    }
    Some(names)
}

/// Parse a `dnf install --assumeno` transaction table into the exact
/// payload set (DESIGN §27). Fail closed (`None`) on anything that is not a
/// recognized, complete table — never a partial guess.
///
/// A complete answer is exactly one of:
///   - `Nothing to do.` as the sole content — dnf reports that no
///     transaction is needed, so the payload set is provably empty; or
///   - a full table: an optional preamble of lines dnf prints, a column
///     header (`Package Arch Version Repository Size`) with the exact token
///     sequence dnf uses, a `=` divider, one or more rows grouped
///     exclusively under recognized section headers, then a
///     `Transaction Summary` section with its own divider whose per-verb
///     package counts must equal the rows parsed for that verb. Format drift
///     fails closed.
fn parse_dnf_install_set(text: &str) -> Option<Vec<DnfInstallRow>> {
    let lines: Vec<&str> = text.lines().collect();
    // `Nothing to do.` is a complete answer only when it is the sole
    // content — anything else around it is unrecognized structure.
    let non_blank: Vec<&str> = lines
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();
    if non_blank.first() == Some(&"Nothing to do.") {
        if non_blank.len() == 1 {
            return Some(Vec::new());
        }
        return None;
    }
    // Everything before the column header is a preamble: only lines dnf
    // prints there may appear — a status line, a divider, or a metadata
    // expiration notice — so an unknown banner ahead of the table rejects it
    // instead of being skipped (R4-F03).
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        if t.is_empty() || is_divider(t) || is_transaction_header(t) {
            if is_transaction_header(t) {
                break;
            }
            i += 1;
            continue;
        }
        // Wrapped header: `Package` alone on a line, remaining columns on
        // the next. Both physical lines are consumed as one logical header
        // (header_idx lands on the continuation line, so the divider and
        // row offsets below are identical to the single-line form), and a
        // `Package` line without the exact continuation still fails closed.
        if t == "Package" {
            match lines.get(i + 1) {
                Some(next) if is_wrapped_header_continuation(next.trim()) => {
                    i += 1;
                    break;
                }
                _ => return None,
            }
        }
        if !is_known_preamble_line(t) {
            return None;
        }
        i += 1;
    }
    let header_idx = i;
    // The header must be terminated by a divider row.
    if !is_divider(lines.get(header_idx + 1)?.trim()) {
        return None;
    }
    let mut rows: Vec<(&'static str, DnfInstallRow)> = Vec::new();
    let mut counts: Vec<(&'static str, usize)> = Vec::new();
    let mut current_section: Option<&'static str> = None;
    let mut module_section = false;
    let mut seen_summary = false;
    let mut summary_divider = false;
    let mut i = header_idx + 2;
    while i < lines.len() {
        let t = lines[i].trim();
        i += 1;
        if t.is_empty() {
            continue;
        }
        if !seen_summary {
            if t == "Transaction Summary" {
                seen_summary = true;
                continue;
            }
            if is_divider(t) {
                continue;
            }
            if let Some(section) = DNF_TABLE_SECTIONS.iter().copied().find(|s| *s == t) {
                current_section = Some(section);
                module_section = false;
                continue;
            }
            // A module-streams section (`Enabling module streams:`) lists
            // `<module> <stream>` pairs, not packages. It was measured on
            // Rocky Linux 8 (dnf 4.14) when a default module stream is enabled
            // during resolution. The pairs name no payload, so they are
            // validated and skipped; they are not counted by a summary verb.
            // No other module profile/group section is recognized.
            if let Some(section) = DNF_MODULE_STREAM_SECTIONS.iter().copied().find(|s| *s == t) {
                current_section = Some(section);
                module_section = true;
                continue;
            }
            if module_section {
                if !is_module_stream_row(t) {
                    return None;
                }
                continue;
            }
            // `     replacing  <name>.<arch> <evr>` is appended under a row
            // when the transaction obsoletes an installed package
            // (`output.py` `_add_line` obsoletes). It names a package being
            // replaced — not a payload to fetch — so it is validated and
            // skipped, never pushed into the transaction rows.
            if is_dnf_replacing_line(t) {
                current_section?;
                continue;
            }
            // A payload row must sit under a recognized section header.
            let section = current_section?;
            // dnf 4 puts a package name that is too wide for its column on a physical line of its own and the
            // remaining columns, indented, on the next (`output.py` `_add_line`: a name longer than the name
            // column wraps; common with `openstack-neutron-periodic-workers`-style names). The two lines are one
            // logical row. Only a lone token followed by an indented line of the remaining 4-5 columns is joined,
            // and the joined row goes through the same field validation as any other, so anything else still
            // fails closed.
            let joined: String;
            let wrapped = t.split_whitespace().count() == 1
                && lines.get(i).is_some_and(|next| {
                    next.starts_with(char::is_whitespace)
                        && matches!(next.split_whitespace().count(), 4 | 5)
                });
            let row_text = if wrapped {
                joined = format!("{} {}", t, lines[i].trim());
                i += 1;
                joined.as_str()
            } else {
                t
            };
            let row = parse_dnf_row(row_text)?;
            rows.push((section, row));
        } else if !summary_divider {
            // The summary must be introduced by a divider.
            if !is_divider(t) {
                return None;
            }
            summary_divider = true;
        } else if let Some((verb, n)) = parse_dnf_summary_line(t) {
            // Each summary verb appears exactly once: a repeated verb is
            // malformed output, whatever the two counts say.
            if counts.iter().any(|(v, _)| *v == verb) {
                return None;
            }
            counts.push((verb, n));
        } else if is_divider(t) {
            continue;
        } else if is_known_trailing_line(t) {
            // A known line dnf prints after the counts, matched exactly.
            continue;
        } else {
            // Unrecognized trailing structure.
            return None;
        }
    }
    if !seen_summary || !summary_divider || counts.is_empty() || rows.is_empty() {
        // A summary with no rows is inconsistent: a real empty transaction
        // prints `Nothing to do.` instead (R2-03).
        return None;
    }
    // Cross-check the summary counts against the parsed rows, in both
    // directions (R2-03-B). Counting only what the summary happens to list
    // would let a body whose `Upgrading:` rows are missing from the summary
    // pass as a consistent transaction.
    let mut cleanup_rows = false;
    let mut body_counts: std::collections::BTreeMap<&'static str, usize> =
        std::collections::BTreeMap::new();
    for (section, _) in &rows {
        if *section == "Cleanup:" {
            cleanup_rows = true;
        }
        if let Some(verb) = dnf_section_verb(section) {
            *body_counts.entry(verb).or_insert(0) += 1;
        }
    }
    // Every summary line must agree with the rows counted for its verb.
    for (verb, count) in &counts {
        let matching = body_counts.get(verb).copied().unwrap_or(0);
        if matching != *count {
            return None;
        }
    }
    // And the summary must account for every counted action the body
    // performed: a verb with rows but no matching summary line is a
    // missing count, not a zero this parser may assume.
    for (verb, count) in &body_counts {
        if !counts.iter().any(|(v, c)| v == verb && c == count) {
            return None;
        }
    }
    // Cleanup rows are old versions removed during an upgrade/downgrade and
    // are not counted by a summary verb; they may only appear alongside one.
    if cleanup_rows
        && !body_counts.contains_key("Upgrade")
        && !body_counts.contains_key("Downgrade")
    {
        return None;
    }
    Some(
        rows.into_iter()
            .map(|(section, mut r)| {
                // A row whose verb adds the package to the system needs a
                // payload fetched; `Remove` and uncounted `Cleanup` rows
                // never do.
                r.needs_payload = dnf_section_verb(section).is_some_and(|v| v != "Remove");
                r.section = section;
                r
            })
            .collect(),
    )
}

/// The desired bytes of a file. They may be a decrypted secret, so they are
/// zeroized when dropped and never printed.
#[derive(Clone)]
pub(crate) struct ContentSpec {
    pub(crate) bytes: Option<Zeroizing<Vec<u8>>>,
    /// The download the content comes from instead (`url`).
    pub(crate) fetch: Option<crate::fetch::Fetch>,
    pub(crate) sensitive: bool,
}

impl std::fmt::Debug for ContentSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContentSpec")
            .field("bytes", &self.bytes.as_ref().map(|_| "[redacted]"))
            .field("sensitive", &self.sensitive)
            .finish()
    }
}

/// The outcome of a file publication attempt, preserving whether a mutation
/// definitely occurred, definitely did not, or is unknown.
enum PublishOutcome {
    /// The destination was atomically replaced and verified prerequisites held.
    Published,
    /// The destination was published, and an empty staging directory was left
    /// in place (harmless; the note says where). The publication stands.
    PublishedLeft(String),
    /// Nothing was published; the destination is unchanged.
    FailedBeforePublish(String),
    /// Publication was attempted/dispatched but failed afterwards; the
    /// destination may have changed.
    FailedAfterPublish(String),
    /// Completion of the mutation cannot be established.
    Indeterminate(String),
    /// Pre-publication validation did not complete. Unlike [`Self::Indeterminate`]
    /// the publication itself was never dispatched, so the destination is
    /// provably unchanged (change none).
    ValidationIndeterminate(String),
}

/// How a result's reason words what became of a staging directory.
fn cleanup_phrase(c: &Cleanup) -> String {
    match c {
        Cleanup::Clean => "staging cleanup succeeded".to_string(),
        Cleanup::Left(_) => format!("staging cleanup left an empty directory: {}", c.describe()),
        _ => format!("staging cleanup failed: {}", c.describe()),
    }
}

/// Whether the currently observed object is the same object as previously
/// observed, using device/inode/type identity for existing objects and
/// absent-vs-present for new ones.
fn same_object_identity(prev: &Stat, cur: &Stat) -> bool {
    if prev.kind != cur.kind {
        return false;
    }
    match prev.kind {
        ObjKind::Absent => true,
        ObjKind::Symlink => prev.ino == cur.ino && prev.dev == cur.dev,
        _ => {
            prev.ino == cur.ino
                && prev.dev == cur.dev
                && prev.kind == cur.kind
                && prev.mode == cur.mode
                && prev.uid == cur.uid
                && prev.gid == cur.gid
                && prev.size == cur.size
                && prev.mtime == cur.mtime
                && prev.ctime == cur.ctime
        }
    }
}

/// systemd unit-type suffixes. A name that already ends in one is used by
/// `systemctl` as is; any other name gets `.service` appended.
const UNIT_TYPE_SUFFIXES: &[&str] = &[
    ".service",
    ".socket",
    ".target",
    ".device",
    ".mount",
    ".automount",
    ".swap",
    ".timer",
    ".path",
    ".slice",
    ".scope",
];

/// The unit name `systemctl` prints for the requested `name`: the name itself
/// when it ends in a unit-type suffix, otherwise `<name>.service` (what
/// `expand_unit_names` produces, so `reset-failed` reports that name, not the
/// bare one). `None` for anything outside systemd's plain unit-name
/// characters (paths, globs, whitespace, empty): such a request is never
/// matched, which keeps the failure. Aliases are not resolved: the diagnostic
/// names the requested unit, never its alias target.
fn systemctl_unit_name(name: &str) -> Option<String> {
    let plain =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | '.' | '\\' | '@');
    if name.is_empty() || !name.chars().all(plain) {
        return None;
    }
    let typed = UNIT_TYPE_SUFFIXES
        .iter()
        .any(|s| name.len() > s.len() && name.ends_with(s));
    Some(if typed {
        name.to_string()
    } else {
        format!("{name}.service")
    })
}

/// Is this exactly systemd's "the unit is not loaded" refusal from
/// `systemctl reset-failed <unit>`: `Failed to reset failed state of unit
/// <U>: Unit <U> not loaded.` with `<U>` the requested unit (see
/// `systemctl_unit_name`)? The whole text must equal that sentence, with at
/// most one trailing `\n` or `\r\n`; nothing else is matched. The capture must
/// be complete (neither stream truncated) and valid UTF-8. The text is
/// systemd's own bus error (`org.freedesktop.systemd1.NoSuchUnit`), identical
/// on systemd 252, 255, 257 and 259; it is English, which holds because the
/// command runs with `LC_ALL=C.UTF-8` (`baseline_env`). Any other output
/// stays a failure.
fn reset_failed_reports_not_loaded(out: &Output, unit: &str) -> bool {
    if out.stdout_truncated || out.stderr_truncated {
        return false;
    }
    let Some(u) = systemctl_unit_name(unit) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&out.stderr) else {
        return false;
    };
    let body = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    body == format!("Failed to reset failed state of unit {u}: Unit {u} not loaded.")
}

fn service_step_failure(
    res: &FrozenResource,
    e: SinterError,
    mutated: bool,
    sensitive: bool,
) -> ResourceResult {
    let mut r = changed_result_sensitive(res, sensitive || res.sensitive || res.derived_sensitive);
    let indeterminate = e.kind == crate::error::ErrorKind::Indeterminate;
    r.execution = if indeterminate {
        Execution::Indeterminate
    } else {
        Execution::Failed
    };
    // Once a mutation is known to have occurred, later uncertainty must not
    // erase that fact. Possible is only for "may have mutated".
    r.change = if mutated || e.mutation == MutationState::Changed {
        Change::Changed
    } else if indeterminate || e.mutation == MutationState::Possible {
        Change::Possible
    } else {
        Change::None
    };
    r.verification = if indeterminate {
        Verification::Unknown
    } else {
        Verification::NotPerformed
    };
    r.reason = Some(e.message);
    r
}

/// The refusal of `on_conflict: refuse` (v1.18.0 MIG-E4, design §11.3):
/// the object exists and differs; nothing was changed. A stable leading
/// word (`conflict`) lets plan output, apply results and scripts recognise
/// it.
fn conflict_error(res: &FrozenResource, path: &str, sensitive: bool) -> SinterError {
    SinterError::apply(format!(
        "{}: conflict: {} already exists and differs from the declared state; \
         on_conflict: refuse leaves it unchanged (nothing was changed; use \
         on_conflict: replace to overwrite it)",
        res.id,
        if sensitive { "the object" } else { path }
    ))
}

fn metadata_failure(res: &FrozenResource, e: SinterError, mutated: bool) -> ResourceResult {
    let mut r = changed_result(res);
    r.execution = if e.kind == crate::error::ErrorKind::Indeterminate {
        Execution::Indeterminate
    } else {
        Execution::Failed
    };
    // Strongest known mutation truth wins. A prior successful step must not be
    // weakened to Possible by a later Indeterminate error.
    r.change = if mutated || e.mutation == MutationState::Changed {
        Change::Changed
    } else if e.mutation == MutationState::Possible {
        Change::Possible
    } else {
        Change::None
    };
    r.verification = if r.execution == Execution::Indeterminate {
        Verification::Unknown
    } else {
        Verification::NotPerformed
    };
    r.reason = Some(e.message);
    r
}

fn post_mutation_failure(res: &FrozenResource, e: SinterError) -> ResourceResult {
    post_mutation_failure_sensitive(res, e, res.sensitive || res.derived_sensitive)
}

fn post_mutation_failure_sensitive(
    res: &FrozenResource,
    e: SinterError,
    sensitive: bool,
) -> ResourceResult {
    let mut r = changed_result_sensitive(res, sensitive);
    let indeterminate = e.kind == crate::error::ErrorKind::Indeterminate;
    r.execution = if indeterminate {
        Execution::Indeterminate
    } else {
        Execution::Failed
    };
    // This helper is only used after a mutation that definitely completed.
    // Later uncertainty must not erase that fact.
    r.change = Change::Changed;
    r.verification = if indeterminate {
        Verification::Unknown
    } else {
        Verification::NotPerformed
    };
    r.reason = Some(e.message);
    r
}

/// Attached to a package mutation whose completion is unknown (its time
/// limit, `with.timeout_seconds`, ran out, or the connection was lost). The
/// command is never run again by Sinter, and nothing else is sent to the
/// target in this run (fail-fast).
pub(crate) const PACKAGE_MUTATION_UNFINISHED_NOTE: &str =
    "the package command may still be running on the target; Sinter did not run it again. \
     Check the target before the next run, which observes the package again";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageState {
    Installed,
    Absent,
}

pub(crate) struct ServiceObs {
    pub(crate) load_state: String,
    pub(crate) active_state: String,
    pub(crate) unit_file_state: String,
    /// `NeedDaemonReload` as the manager reported it. `false` is a limited
    /// observation, not proof that the loaded definition matches the disk.
    pub(crate) need_daemon_reload: bool,
}

/// A `directory` refused because a parent is missing says how to have it
/// created (DESIGN §49.3). Nothing else about the error changes.
fn parents_hint(e: SinterError, parents: bool) -> SinterError {
    if parents
        || !(e.message.contains("does not exist") || e.message.contains("may be missing"))
        || e.message.contains("parents: true")
    {
        return e;
    }
    const HINT: &str =
        " (set parents: true on this directory to create its missing parent directories)";
    // Plan appends its own remark to the reason apply gives: the hint is
    // part of that reason, so it goes before the remark.
    let message = match e.message.find(" (plan: ") {
        Some(at) => format!("{}{}{}", &e.message[..at], HINT, &e.message[at..]),
        None => format!("{}{}", e.message, HINT),
    };
    SinterError { message, ..e }
}

/// The hard link count of the file a partial edit read. A count that
/// cannot be read is an error (never "one"), said in the terms of a partial
/// edit rather than of the shared-directory rule the count also serves.
pub(crate) fn partial_hard_links(fs: &mut crate::targetfs::TargetFs, path: &str) -> Result<u64> {
    fs.hard_links(path).map_err(|mut e| {
        e.message = e.message.replace(
            "refusing in a shared directory",
            "a partial edit refuses a file whose other names it cannot rule out",
        );
        e
    })
}

/// Why a partial edit (plan, apply and audit alike) refuses a regular file
/// that has more than one name.
pub(crate) fn partial_hard_link_refusal(path: &str, links: u64) -> String {
    format!(
        "{} has {} hard links; a partial edit replaces the file, which would leave the other name(s) with the old content, so it is refused",
        path, links
    )
}

pub(crate) fn unchanged_result(res: &FrozenResource, reason: &str) -> ResourceResult {
    ResourceResult {
        id: res.id.clone(),
        type_: res.type_.clone(),
        origin: res.origin.clone(),
        execution: Execution::Succeeded,
        change: Change::None,
        verification: Verification::Verified,
        disposition: Disposition::Normal,
        reason: Some(reason.to_string()),
        unknown: false,
        sensitive: res.sensitive,
        diff: None,
        notes: Vec::new(),
        warnings: Vec::new(),
        handler_notifications: Vec::new(),
        membership_removals: Vec::new(),
        loop_index: res.loop_index,
    }
}

pub(crate) fn changed_result(res: &FrozenResource) -> ResourceResult {
    changed_result_sensitive(res, res.sensitive)
}

/// Build a changed result carrying the effective (possibly derived) sensitivity
/// so presentation paths can redact diff content and diagnostics.
pub(crate) fn changed_result_sensitive(res: &FrozenResource, sensitive: bool) -> ResourceResult {
    ResourceResult {
        id: res.id.clone(),
        type_: res.type_.clone(),
        origin: res.origin.clone(),
        execution: Execution::Succeeded,
        change: Change::Changed,
        verification: Verification::NotPerformed,
        disposition: Disposition::Normal,
        reason: None,
        unknown: false,
        sensitive,
        diff: None,
        notes: Vec::new(),
        warnings: Vec::new(),
        handler_notifications: Vec::new(),
        membership_removals: Vec::new(),
        loop_index: res.loop_index,
    }
}

fn register_eval(map: BTreeMap<String, Value>, sensitive: bool) -> EvalVal {
    if sensitive {
        EvalVal::known_sensitive(Value::Map(map))
    } else {
        EvalVal::known(Value::Map(map))
    }
}

pub(crate) fn baseline_env(home: String) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert(
        "PATH".to_string(),
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
    );
    env.insert("LANG".to_string(), "C.UTF-8".to_string());
    env.insert("LC_ALL".to_string(), "C.UTF-8".to_string());
    env.insert("HOME".to_string(), home);
    env
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    let d = h.finalize();
    let mut s = String::with_capacity(64);
    for b in d {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// v1.22.0 P2A-01, P2A-07: the refusal of a core `package` resource whose
/// install-resolution option is not one of this target's backend:
/// `install_weak_deps` is DNF's, `install_recommends` APT's, and neither is
/// ever mapped onto the other (they differ in what they cover). `None`:
/// nothing to refuse.
pub(crate) fn install_option_backend_refusal(
    res: &FrozenResource,
    backend: PackageBackend,
) -> Option<String> {
    if res.type_ != "package" {
        return None;
    }
    match backend {
        PackageBackend::Apt
            if res
                .with
                .contains_key(crate::model::PACKAGE_INSTALL_WEAK_DEPS) =>
        {
            Some(format!(
                "{}: install_weak_deps is a DNF option and this target uses APT; APT's \
                 Recommends are set with install_recommends (Sinter never maps one onto the \
                 other). Leave it out on APT targets, for example with \
                 when: \"facts.os.family == 'redhat'\"; nothing was changed",
                res.id
            ))
        }
        PackageBackend::Dnf
            if res
                .with
                .contains_key(crate::model::PACKAGE_INSTALL_RECOMMENDS) =>
        {
            Some(format!(
                "{}: install_recommends is an APT option and this target uses DNF; DNF's \
                 weak dependencies are set with install_weak_deps (Sinter never maps one onto \
                 the other). Leave it out on DNF targets, for example with \
                 when: \"facts.os.family == 'debian'\"; nothing was changed",
                res.id
            ))
        }
        _ => None,
    }
}

impl Engine {
    /// v1.22.0 P2A-01, P2A-07: before any resource of a plan or apply, every
    /// core `package` resource without `when` whose install-resolution
    /// option this target's backend does not have is refused (exit 2). A
    /// resource with `when` is checked when it runs, after its condition.
    pub(crate) fn check_install_options_for_backend(&self) -> Result<()> {
        let Some(backend) = self.fs.pkg_backend else {
            return Ok(());
        };
        let refused: Vec<String> = self
            .model
            .resources
            .iter()
            .filter(|r| r.when.is_none())
            .filter_map(|r| install_option_backend_refusal(r, backend))
            .collect();
        if refused.is_empty() {
            Ok(())
        } else {
            Err(SinterError::schema(refused.join("; ")))
        }
    }

    /// The one effective install-resolution value of a core `package`
    /// resource on `backend`, and what to record about it (v1.22.0 P2A-01,
    /// P2A-07). Precedence on DNF: `--install-weak-deps`, then the recipe's
    /// `install_weak_deps`, else nothing (the host's DNF configuration
    /// decides). On APT: the recipe's `install_recommends`, else nothing;
    /// `--install-weak-deps` is not applied there. A package a plugin type
    /// expanded never takes the command line. The backend refusal
    /// ([`install_option_backend_refusal`]) has been checked before.
    pub(crate) fn package_install_resolution(
        &self,
        res: &FrozenResource,
        backend: PackageBackend,
    ) -> (Option<bool>, crate::result::PackageInstallOptions) {
        use crate::result::{
            InstallOptionSource as Src, InstallOptionStatus as St, InstallOptionUse,
        };
        let mut rec = crate::result::PackageInstallOptions::default();
        let recipe_weak = crate::model::package_install_option(
            &res.with,
            crate::model::PACKAGE_INSTALL_WEAK_DEPS,
        );
        let recipe_rec = crate::model::package_install_option(
            &res.with,
            crate::model::PACKAGE_INSTALL_RECOMMENDS,
        );
        let cli = self.install_weak_deps_cli;
        if res.plugin_origin.is_some() {
            if cli.is_some() {
                rec.install_weak_deps = Some(InstallOptionUse {
                    effective: None,
                    source: Src::CommandLine,
                    recipe: None,
                    status: St::NotAppliedPluginType,
                });
            }
            return (None, rec);
        }
        match backend {
            PackageBackend::Dnf => {
                let effective = cli.or(recipe_weak);
                if let Some(v) = effective {
                    rec.install_weak_deps = Some(InstallOptionUse {
                        effective: Some(v),
                        source: if cli.is_some() {
                            Src::CommandLine
                        } else {
                            Src::Recipe
                        },
                        recipe: recipe_weak,
                        status: St::Applies,
                    });
                }
                (effective, rec)
            }
            PackageBackend::Apt => {
                if cli.is_some() {
                    rec.install_weak_deps = Some(InstallOptionUse {
                        effective: None,
                        source: Src::CommandLine,
                        recipe: None,
                        status: St::NotAppliedAptTarget,
                    });
                }
                if let Some(v) = recipe_rec {
                    rec.install_recommends = Some(InstallOptionUse {
                        effective: Some(v),
                        source: Src::Recipe,
                        recipe: Some(v),
                        status: St::Applies,
                    });
                }
                (recipe_rec, rec)
            }
        }
    }

    /// Record that `--install-weak-deps` was not applied to a resource.
    pub(crate) fn note_install_weak_deps_not_applied(
        &mut self,
        res: &FrozenResource,
        status: crate::result::InstallOptionStatus,
    ) {
        self.install_options.insert(
            res.id.clone(),
            crate::result::PackageInstallOptions {
                install_weak_deps: Some(crate::result::InstallOptionUse {
                    effective: None,
                    source: crate::result::InstallOptionSource::CommandLine,
                    recipe: None,
                    status,
                }),
                install_recommends: None,
            },
        );
    }
}

/// Classify a dpkg-query status string into a clean package state. Any broken,
/// half-configured, or otherwise non-clean state is an error (DESIGN §27).
///
/// The string must be the exact record `dpkg-query -f=${Status}` emits: it is
/// never trimmed or normalized by this function, and an empty record is not a
/// status at all (a real exit-0 answer always carries one). Callers validate
/// the record framing before reaching this point (RA2-01).
///
/// dpkg 1.22 answers some names that have no status stanza — for example a
/// source name of an installed package, or a name purged earlier — with the
/// complete record `unknown ok not-installed` and exit 0. Its third field is
/// dpkg's status field, and `not-installed` is the defined terminal state
/// meaning no files and no registration; the second field is `ok` (no error).
/// Only that exact record is accepted as absent: `unknown` is never accepted
/// with another status, and broken states (`half-configured`, `unpacked`,
/// `reinstreq`, `triggers-awaited`, …) keep a different status and stay
/// errors. No trimming, prefix matching or whitespace folding is performed
/// (RA2-01).
pub fn classify_dpkg_status(status: &str) -> Result<PackageState> {
    match status {
        "install ok installed" => Ok(PackageState::Installed),
        "deinstall ok config-files"
        | "deinstall ok not-installed"
        | "purge ok not-installed"
        | "purge ok config-files" => Ok(PackageState::Absent),
        // A defined, non-error "not installed" answer. The status field says
        // not-installed, so no installed package can be misclassified; every
        // broken state keeps a different status and is rejected below.
        "unknown ok not-installed" => Ok(PackageState::Absent),
        "" => Err(SinterError::apply(
            "package observation produced an empty status record",
        )),
        other => Err(SinterError::apply(format!(
            "package is in an unsupported or non-clean state: {}",
            other
        ))),
    }
}

impl Engine {
    /// Detect the target's DNF generation from the binary the target's
    /// `/usr/bin/dnf` actually resolves to. DNF4 on Rocky/DNF4 systems
    /// resolves to `dnf-3`/`dnf-4` and is left on its existing path; DNF5
    /// (Fedora 43) resolves to `/usr/bin/dnf5`. A regular `/usr/bin/dnf` is
    /// resolved with the version fallback; any unknown answer fails closed.
    fn dnf_is_v5(
        &mut self,
        permit: &crate::targetfs::MutationPermit,
        package_env: &BTreeMap<String, String>,
    ) -> Result<bool> {
        let mut req = ExecRequest::new("/usr/bin/readlink");
        req.args = vec!["-f".to_string(), "/usr/bin/dnf".to_string()];
        req.env = baseline_env(self.fs.home_env());
        req.env.extend(package_env.clone());
        req.timeout_secs = 30;
        let out = self.fs.exec(permit, &req)?;
        if out.stdout_truncated
            || out.stderr_truncated
            || !out.stderr.is_empty()
            || out.completion != Completion::Exited(0)
        {
            return Err(SinterError::apply(
                "dnf binary identity could not be established; refusing the package removal",
            ));
        }
        let text = std::str::from_utf8(&out.stdout).map_err(|_| {
            SinterError::apply(
                "dnf binary identity is not valid UTF-8; refusing the package removal",
            )
        })?;
        let target = text.trim();
        let basename = std::path::Path::new(target)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if basename == "dnf5" {
            return Ok(true);
        }
        if basename.starts_with("dnf-") || basename.starts_with("dnf4") {
            return Ok(false);
        }
        if basename == "dnf" {
            return self.dnf_version_is_v5(permit, package_env);
        }
        Err(SinterError::apply(
            "dnf binary identity is not recognized; refusing the package removal",
        ))
    }

    /// Fallback for a regular `/usr/bin/dnf` (not a symlink): ask the binary
    /// itself. This is only reached on unusual layouts, so the common DNF4
    /// path keeps its one-command behavior.
    fn dnf_version_is_v5(
        &mut self,
        permit: &crate::targetfs::MutationPermit,
        package_env: &BTreeMap<String, String>,
    ) -> Result<bool> {
        let mut req = ExecRequest::new("/usr/bin/dnf");
        req.args = vec!["--version".to_string()];
        req.env = baseline_env(self.fs.home_env());
        req.env.extend(package_env.clone());
        req.timeout_secs = 30;
        let out = self.fs.exec(permit, &req)?;
        if out.stdout_truncated
            || out.stderr_truncated
            || !out.stderr.is_empty()
            || out.completion != Completion::Exited(0)
        {
            return Err(SinterError::apply(
                "dnf version could not be established; refusing the package removal",
            ));
        }
        let text = std::str::from_utf8(&out.stdout).map_err(|_| {
            SinterError::apply("dnf version is not valid UTF-8; refusing the package removal")
        })?;
        let first = text.lines().next().unwrap_or("").trim();
        if first.starts_with("dnf5 version ") {
            Ok(true)
        } else if first.starts_with("4.") || first.starts_with("dnf 4") {
            Ok(false)
        } else {
            Err(SinterError::apply(
                "dnf version is not recognized; refusing the package removal",
            ))
        }
    }

    /// v1.22.0 Phase 2-D: plan's read-only preview of what an install also
    /// changes. APT: `apt-get -s install` with the install's resolution argv
    /// through the read-only simulation channel. DNF: plan adds no metadata
    /// refresh and no resolution, so it says the changes are determined at
    /// apply.
    fn plan_package_preview(
        &mut self,
        backend: PackageBackend,
        name: &str,
        sensitive: bool,
        resolution: Option<bool>,
    ) -> EffectKnowledge {
        match backend {
            PackageBackend::Dnf => EffectKnowledge::NotDetermined {
                reason: crate::package_effects::REASON_DNF_AT_APPLY,
            },
            PackageBackend::Apt if !self.plan_package_simulation => {
                EffectKnowledge::NotDetermined {
                    reason: crate::package_effects::REASON_PLAN_NO_SIMULATION,
                }
            }
            PackageBackend::Apt => {
                let args = PackageBackend::apt_install_simulation_args(name, resolution);
                match self.fs.observe_apt_install_simulation(&args, sensitive) {
                    Ok(out) => apt_simulation_knowledge(name, &out),
                    Err(_) => EffectKnowledge::NotDetermined {
                        reason: crate::package_effects::REASON_SIMULATION_NOT_RUN,
                    },
                }
            }
        }
    }

    /// v1.22.0 Phase 2-D: the same simulation right before an APT install,
    /// with the install's environment (`with.env`) and resolution argv.
    fn apt_install_preview(
        &mut self,
        permit: &crate::targetfs::MutationPermit,
        name: &str,
        sensitive: bool,
        package_env: &BTreeMap<String, String>,
        resolution: Option<bool>,
    ) -> EffectKnowledge {
        let mut req = ExecRequest::new(PackageBackend::Apt.manager_program());
        req.args = PackageBackend::apt_install_simulation_args(name, resolution);
        req.env = baseline_env(self.fs.home_env());
        req.env.extend(package_env.clone());
        req.sensitive = sensitive;
        req.timeout_secs = 120;
        match self.fs.exec(permit, &req) {
            Ok(out) => apt_simulation_knowledge(name, &out),
            Err(_) => EffectKnowledge::NotDetermined {
                reason: crate::package_effects::REASON_SIMULATION_NOT_RUN,
            },
        }
    }

    /// v1.22.0 Phase 2-D: the versioned installed-package list (a read-only
    /// query). `None` when it cannot be read or recognized: never an empty
    /// list.
    fn read_package_inventory(
        &mut self,
        backend: PackageBackend,
        permit: &crate::targetfs::MutationPermit,
        sensitive: bool,
    ) -> Option<PkgInventory> {
        let mut req = ExecRequest::new(backend.query_program());
        req.args = backend.versioned_inventory_args();
        // A package query, like `rpm -q` / `dpkg-query`: the baseline
        // environment only, never the recipe or resource `env`.
        req.env = baseline_env(self.fs.home_env());
        req.timeout_secs = 120;
        req.sensitive = sensitive;
        let out = self.fs.exec(permit, &req).ok()?;
        if out.completion != Completion::Exited(0)
            || out.stdout_truncated
            || out.stderr_truncated
            || !out.stderr.is_empty()
        {
            return None;
        }
        crate::package_effects::parse_inventory(backend, &out.stdout)
    }

    /// v1.22.0 Phase 2-D: what an install that finished (whatever its exit
    /// status) actually changed: the installed-package list now against the
    /// one read before it.
    fn package_actual_effects(
        &mut self,
        backend: PackageBackend,
        permit: &crate::targetfs::MutationPermit,
        name: &str,
        sensitive: bool,
        before: Option<PkgInventory>,
    ) -> EffectKnowledge {
        let unreadable = EffectKnowledge::NotDetermined {
            reason: crate::package_effects::REASON_INVENTORY_UNREADABLE,
        };
        let Some(before) = before else {
            return unreadable;
        };
        match self.read_package_inventory(backend, permit, sensitive) {
            Some(after) => EffectKnowledge::Determined {
                source: EffectSource::Inventory,
                set: crate::package_effects::diff_inventories_for(backend, name, &before, &after),
            },
            None => unreadable,
        }
    }

    /// Read the complete RPM package inventory through the same target
    /// identity and environment as the mutation. Empty/malformed/truncated
    /// answers fail closed; no inventory means no removal.
    fn dnf_inventory(
        &mut self,
        permit: &crate::targetfs::MutationPermit,
        package_env: &BTreeMap<String, String>,
    ) -> std::result::Result<InventoryFingerprint, RemovalSafetyError> {
        let mut req = ExecRequest::new("/usr/bin/rpm");
        req.args = vec![
            "-qa".to_string(),
            "--qf".to_string(),
            "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n".to_string(),
        ];
        req.env = baseline_env(self.fs.home_env());
        req.env.extend(package_env.clone());
        req.timeout_secs = 120;
        req.sensitive = true;
        let out = match self.fs.exec(permit, &req) {
            Ok(out) => out,
            Err(_) => return Err(RemovalSafetyError::command_failed()),
        };
        if out.completion != Completion::Exited(0)
            || out.stdout_truncated
            || out.stderr_truncated
            || !out.stderr.is_empty()
        {
            return Err(RemovalSafetyError::command_failed());
        }
        InventoryFingerprint::from_records(RemovalBackend::Dnf5, &out.stdout)
    }

    /// Run one DNF5 `remove --assumeno` preview. `no_autoremove=false` is the
    /// policy probe that would expose DNF's default unused-dependency cascade;
    /// `true` is the exact setting the mutation uses.
    fn dnf5_preview(
        &mut self,
        name: &str,
        sensitive: bool,
        package_env: &BTreeMap<String, String>,
        permit: &crate::targetfs::MutationPermit,
        no_autoremove: bool,
    ) -> std::result::Result<RemovalPreview, RemovalSafetyError> {
        let mut req = ExecRequest::new("/usr/bin/dnf");
        req.args = PackageBackend::dnf5_remove_preview_args_for(name, no_autoremove);
        req.env = baseline_env(self.fs.home_env());
        req.env.extend(package_env.clone());
        req.sensitive = sensitive;
        req.timeout_secs = 120;
        let out = match self.fs.exec(permit, &req) {
            Ok(out) => out,
            Err(_) => return Err(RemovalSafetyError::command_failed()),
        };
        let exit_code = match out.completion {
            Completion::Exited(code) => code,
            _ => return Err(RemovalSafetyError::command_failed()),
        };
        parse_removal_preview(
            RemovalBackend::Dnf5,
            name,
            PreviewInput {
                exit_code,
                stdout: &out.stdout,
                stderr: &out.stderr,
                stdout_truncated: out.stdout_truncated,
                stderr_truncated: out.stderr_truncated,
                backend_version: None,
            },
            no_autoremove,
        )
    }

    fn dnf5_error_result(
        res: &FrozenResource,
        sensitive: bool,
        error: RemovalSafetyError,
    ) -> ResourceResult {
        let mut r = changed_result_sensitive(res, sensitive);
        r.change = Change::None;
        r.execution = if error.is_indeterminate() {
            Execution::Indeterminate
        } else {
            Execution::Failed
        };
        r.verification = if error.is_indeterminate() {
            Verification::Unknown
        } else {
            Verification::NotPerformed
        };
        r.reason = Some(error.render(sensitive));
        r
    }

    fn dnf5_decision_result(
        res: &FrozenResource,
        sensitive: bool,
        decision: RemovalSafetyDecision,
    ) -> ResourceResult {
        match decision {
            RemovalSafetyDecision::Allowed { .. } => {
                // The gate only calls this for a non-allowed decision.
                Self::dnf5_error_result(res, sensitive, RemovalSafetyError::identity())
            }
            RemovalSafetyDecision::Denied { .. } => {
                let mut r = changed_result_sensitive(res, sensitive);
                r.change = Change::None;
                r.execution = Execution::Failed;
                r.verification = Verification::NotPerformed;
                r.reason = Some(decision.render(sensitive));
                r
            }
            RemovalSafetyDecision::Indeterminate { error } => {
                Self::dnf5_error_result(res, sensitive, error)
            }
        }
    }

    /// DNF5-only pre-mutation gate: inventory A, default preview, inventory B,
    /// exact-no-autoremove preview, inventory C, exact-set evaluation. Both
    /// previews must be allowed; the second is the execution-matched one.
    fn dnf5_removal_gate(
        &mut self,
        name: &str,
        sensitive: bool,
        package_env: &BTreeMap<String, String>,
        res: &FrozenResource,
        permit: &crate::targetfs::MutationPermit,
    ) -> Result<Dnf5RemovalGate> {
        if !self.fs.runs_as_root() {
            // The preview, inventory and mutation all need the package
            // manager's privileged view. Refuse before dispatching any of
            // them so a non-root run cannot report a possible mutation.
            return Ok(Dnf5RemovalGate::Refused(Self::dnf5_error_result(
                res,
                sensitive,
                RemovalSafetyError::privilege_required(),
            )));
        }
        let a = match self.dnf_inventory(permit, package_env) {
            Ok(fingerprint) => fingerprint,
            Err(e) => {
                return Ok(Dnf5RemovalGate::Refused(Self::dnf5_error_result(
                    res, sensitive, e,
                )))
            }
        };
        let default_preview = match self.dnf5_preview(name, sensitive, package_env, permit, false) {
            Ok(preview) => preview,
            Err(e) => {
                return Ok(Dnf5RemovalGate::Refused(Self::dnf5_error_result(
                    res, sensitive, e,
                )))
            }
        };
        let b = match self.dnf_inventory(permit, package_env) {
            Ok(fingerprint) => fingerprint,
            Err(e) => {
                return Ok(Dnf5RemovalGate::Refused(Self::dnf5_error_result(
                    res, sensitive, e,
                )))
            }
        };
        if a != b {
            return Ok(Dnf5RemovalGate::Refused(Self::dnf5_error_result(
                res,
                sensitive,
                RemovalSafetyError::inventory_changed(),
            )));
        }
        let noauto_preview = match self.dnf5_preview(name, sensitive, package_env, permit, true) {
            Ok(preview) => preview,
            Err(e) => {
                return Ok(Dnf5RemovalGate::Refused(Self::dnf5_error_result(
                    res, sensitive, e,
                )))
            }
        };
        let c = match self.dnf_inventory(permit, package_env) {
            Ok(fingerprint) => fingerprint,
            Err(e) => {
                return Ok(Dnf5RemovalGate::Refused(Self::dnf5_error_result(
                    res, sensitive, e,
                )))
            }
        };
        if b != c {
            return Ok(Dnf5RemovalGate::Refused(Self::dnf5_error_result(
                res,
                sensitive,
                RemovalSafetyError::inventory_changed(),
            )));
        }

        let allow = RemovalAllowList::empty();
        let default_decision = evaluate_removal(&default_preview, &allow);
        if !default_decision.is_allowed() {
            return Ok(Dnf5RemovalGate::Refused(Self::dnf5_decision_result(
                res,
                sensitive,
                default_decision,
            )));
        }
        let noauto_decision = evaluate_removal(&noauto_preview, &allow);
        if !noauto_decision.is_allowed() {
            return Ok(Dnf5RemovalGate::Refused(Self::dnf5_decision_result(
                res,
                sensitive,
                noauto_decision,
            )));
        }
        Ok(Dnf5RemovalGate::Proceed(Dnf5RemovalPlan {
            before: c,
            preview: noauto_preview,
        }))
    }
}

#[cfg(test)]
mod package_tests {
    use super::*;

    #[test]
    fn a_content_spec_never_prints_its_bytes() {
        let spec = ContentSpec {
            bytes: Some(Zeroizing::new(b"CANARY-CONTENT-BYTES".to_vec())),
            fetch: None,
            sensitive: true,
        };
        for text in [
            format!("{:?}", spec),
            format!("{:#?}", spec),
            format!("{:?}", vec![&spec]),
        ] {
            assert!(!text.contains("CANARY"), "{text}");
            assert!(!text.contains("67, 65, 78"), "no byte dump either: {text}");
        }
    }

    #[test]
    fn clean_states() {
        assert_eq!(
            classify_dpkg_status("install ok installed").unwrap(),
            PackageState::Installed
        );
        for state in [
            "deinstall ok config-files",
            "deinstall ok not-installed",
            "purge ok not-installed",
            "purge ok config-files",
            // P5-01: dpkg 1.22's defined "no files, no registration" answer
            // for a name with no status stanza (source name of an installed
            // package, or a purged name).
            "unknown ok not-installed",
        ] {
            assert_eq!(
                classify_dpkg_status(state).unwrap(),
                PackageState::Absent,
                "{state:?}"
            );
        }
    }

    #[test]
    fn a_not_installed_answer_is_only_absent_as_the_exact_record() {
        // P5-01: the one accepted `unknown` record is the defined terminal
        // not-installed state. It is matched whole; `unknown` grants nothing
        // to any other status, and no whitespace or extra field is folded in.
        assert_eq!(
            classify_dpkg_status("unknown ok not-installed").unwrap(),
            PackageState::Absent
        );
        for state in [
            "unknown ok installed",
            "unknown ok half-configured",
            "unknown ok unpacked",
            "unknown ok triggers-awaited",
            "unknown ok half-installed",
            "unknown reinstreq not-installed",
            "install ok not-installed",
            "deinstall ok installed",
            "unknown  ok not-installed",
            "unknown ok  not-installed",
            "unknown ok not-installed ",
            " unknown ok not-installed",
            "unknown ok not-installed\n",
            "Unknown ok not-installed",
            "unknown ok notinstalled",
            "unknown ok not-installed extra",
            "unknown",
        ] {
            assert!(
                classify_dpkg_status(state).is_err(),
                "state {state:?} must be rejected"
            );
        }
    }

    #[test]
    fn empty_status_is_an_error_not_absence() {
        // An empty record is not a dpkg answer: it must not be normalized into
        // a clean absent state (RA2-01).
        assert!(classify_dpkg_status("").is_err());
    }

    #[test]
    fn whitespace_is_not_normalized_into_a_status() {
        // The record must be the exact bytes dpkg-query emits; surrounding
        // whitespace is protocol-invalid and must not be trimmed into a
        // trusted state.
        assert!(classify_dpkg_status(" install ok installed").is_err());
        assert!(classify_dpkg_status("install ok installed ").is_err());
        assert!(classify_dpkg_status("install ok installed\n").is_err());
    }

    #[test]
    fn inconsistent_states_error() {
        for s in [
            "install ok half-configured",
            "install ok unpacked",
            "install ok half-installed",
            "install ok triggers-awaited",
            "install reinstreq half-installed",
            "install reinstreq half-configured",
        ] {
            assert!(
                classify_dpkg_status(s).is_err(),
                "state {:?} must be rejected",
                s
            );
        }
    }

    fn table(body: &str) -> String {
        table_summary(body, "Install  1 Package")
    }

    /// Build a transaction table with an explicit Transaction Summary line.
    fn table_summary(body: &str, summary: &str) -> String {
        format!(
            "Dependencies resolved.\n\
             ================================================================================\n \
             Package                Arch        Version                Repository      Size\n\
             ================================================================================\n\
             {}\
             Transaction Summary\n\
             ================================================================================\n\
             {}\n",
            body, summary
        )
    }

    /// v1.22.0 Phase 2-D (DNF-01 with `NAME.ARCH`): `dnf install glibc.i686`
    /// resolves to the top-level row `glibc i686`; that row is the requested
    /// package. A top-level row of another architecture is not.
    #[test]
    fn an_arch_qualified_request_is_its_name_and_arch_row() {
        let i686 = parse_dnf_install_set(&table(
            "Installing:\n glibc   i686   2.34-100.el9   baseos   1.9 M\n",
        ))
        .unwrap();
        assert_eq!(dnf_provides_mismatch("glibc.i686", &i686), None);
        let x86 = parse_dnf_install_set(&table(
            "Installing:\n glibc   x86_64   2.34-100.el9   baseos   1.9 M\n",
        ))
        .unwrap();
        assert_eq!(
            dnf_provides_mismatch("glibc.i686", &x86),
            Some(vec!["glibc".to_string()])
        );
        // The bare name accepts any architecture's row, as before.
        assert_eq!(dnf_provides_mismatch("glibc", &i686), None);
        assert_eq!(
            dnf_other_arch_rows("glibc.i686", &x86),
            Some(vec!["glibc.x86_64".to_string()])
        );
        assert_eq!(dnf_other_arch_rows("glibc", &x86), None);
        assert_eq!(dnf_other_arch_rows("nano.i686", &x86), None);
        let r = DnfRefusal::ArchMismatch(vec!["glibc.x86_64".into()]);
        assert!(r
            .render("glibc.i686", false)
            .contains("installs glibc.x86_64 instead"));
        assert!(!r.render("[redacted]", true).contains("glibc"));
        // A dotted name that is not NAME.ARCH stays whole.
        let py = parse_dnf_install_set(&table(
            "Installing:\n python3.11   x86_64   3.11.7-1.el9   appstream   30 k\n",
        ))
        .unwrap();
        assert_eq!(dnf_provides_mismatch("python3.11", &py), None);
    }

    #[test]
    fn url_credentials_are_redacted() {
        assert_eq!(
            redact_url_credentials("E: fetch https://u:p@h.example/x and http://h2/y"),
            "E: fetch https://[redacted]@h.example/x and http://h2/y"
        );
        assert_eq!(
            redact_url_credentials("ftp://a@b c://d@e"),
            "ftp://[redacted]@b c://[redacted]@e"
        );
        assert_eq!(redact_url_credentials("no url here @x"), "no url here @x");
        assert_eq!(
            redact_url_credentials("E: https://u:pa/ss@h.example/x failed"),
            "E: https://[redacted]@h.example/x failed"
        );
        assert_eq!(
            redact_url_credentials("https://h/p@q"),
            "https://[redacted]@q"
        );
        assert_eq!(
            redact_url_credentials("https://h.example/x y@z"),
            "https://h.example/x y@z"
        );
        assert_eq!(redact_url_credentials("x://"), "x://");
    }

    #[test]
    fn dnf_install_set_parses_exact_rows() {
        let out = table_summary(
            "Installing:\n \
             httpd                  x86_64      2.4.62-13.el9_8.6      appstream       46 k\n\
             Installing dependencies:\n \
             apr                    x86_64      1.7.0-12.el9_3         appstream      122 k\n \
             mailcap                noarch      2.1.49-5.el9.0.2       baseos          32 k\n\n",
            "Install  3 Packages",
        );
        let rows = parse_dnf_install_set(&out).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].name, "httpd");
        assert_eq!(rows[0].arch, "x86_64");
        assert_eq!(rows[0].verrel, "2.4.62-13.el9_8.6");
        assert_eq!(rows[0].repoid, "appstream");
        assert_eq!(rows[2].repoid, "baseos");
    }

    #[test]
    fn dnf_install_set_accepts_a_measured_module_streams_section() {
        // Real dnf 4.14 output on Rocky Linux 8.10 installing `nodejs`: the
        // default module stream is enabled during resolution, and the table
        // carries an `Enabling module streams:` section naming `<module>
        // <stream>` pairs that are not packages. The pairs carry no payload and
        // must not enter the frozen transaction set.
        let out = table_summary(
            "Installing:\n \
             nodejs x86_64 1:10.24.0-1.module+el8.3.0+101+f84c7154 appstream 8.8 M\n\
             Installing dependencies:\n \
             npm x86_64 1:6.14.11-1.10.24.0.1.module+el8.3.0+101+f84c7154 appstream 3.7 M\n\
             Installing weak dependencies:\n \
             nodejs-full-i18n x86_64 1:10.24.0-1.module+el8.3.0+101+f84c7154 appstream 7.3 M\n\
             Enabling module streams:\n \
             nodejs 10\n\n",
            "Install  3 Packages",
        );
        let rows = parse_dnf_install_set(&out).unwrap();
        assert_eq!(rows.len(), 3, "only the package rows are payloads");
        assert!(rows.iter().all(|r| r.needs_payload));
        assert_eq!(rows[0].name, "nodejs");
        assert_eq!(rows[0].epoch.as_deref(), Some("1"));
        assert_eq!(
            rows[0].payload_basename(),
            "nodejs-10.24.0-1.module+el8.3.0+101+f84c7154.x86_64.rpm"
        );
        assert_eq!(
            rows[0].nevra(),
            "nodejs-1:10.24.0-1.module+el8.3.0+101+f84c7154.x86_64"
        );
    }

    #[test]
    fn dnf_install_set_rejects_a_malformed_module_stream_row() {
        // Under a module-streams header only `<module> <stream>` is native; a
        // row with an extra token, a path separator, or an empty field fails
        // closed rather than being tolerated.
        for row in ["nodejs 10 extra", "nodejs ../etch", "nodejs", "nodejs 10/2"] {
            let out = table_summary(
                &format!(
                    "Installing:\n \
                     nodejs x86_64 1:10.24.0-1.module+el8.3.0+101+f84c7154 appstream 8.8 M\n\
                     Enabling module streams:\n \
                     {row}\n\n"
                ),
                "Install  1 Package",
            );
            assert!(
                parse_dnf_install_set(&out).is_none(),
                "module row {row:?} must fail closed"
            );
        }
    }

    #[test]
    fn dnf_install_set_rejects_an_unmeasured_module_section() {
        // Only `Enabling module streams:` was measured. A profile/group module
        // section that Sinter does not model stays fail-closed.
        let out = table_summary(
            "Installing module profiles:\n \
             nodejs 10\n\
             Installing:\n \
             nodejs x86_64 1:10.24.0-1.module+el8.3.0+101+f84c7154 appstream 8.8 M\n\n",
            "Install  1 Package",
        );
        assert!(parse_dnf_install_set(&out).is_none());
    }

    #[test]
    fn dnf_install_set_joins_a_name_that_dnf_wrapped_onto_its_own_line() {
        // Real dnf 4 output (Rocky 10.2): a name wider than the name column is alone on a line and the other
        // columns follow, indented, on the next. Found installing openstack-neutron-periodic-workers.
        let out = table_summary(
            "Installing:\n \
             openstack-neutron-periodic-workers\n                                   \
             noarch 1:28.0.2-2.el10 sinter-gazpacho  12 k\n \
             httpd                  x86_64      2.4.62-13.el9_8.6      appstream       46 k\n\n",
            "Install  2 Packages",
        );
        let rows = parse_dnf_install_set(&out).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "openstack-neutron-periodic-workers");
        assert_eq!(rows[0].epoch.as_deref(), Some("1"));
        assert_eq!(rows[0].verrel, "28.0.2-2.el10");
        assert_eq!(rows[0].arch, "noarch");
        assert_eq!(rows[0].repoid, "sinter-gazpacho");
        assert_eq!(rows[1].name, "httpd");
    }

    #[test]
    fn dnf_install_set_wrapped_rows_edge_cases() {
        // two consecutive wrapped rows, the first right after the divider and the last right before the summary;
        // a 4-token continuation (size without unit); a tab-indented continuation
        let out = table_summary(
            "Installing:\n openstack-neutron-periodic-workers\n                                   \
             noarch 1:28.0.2-2.el10 sinter-gazpacho  12 k\n openstack-neutron-ovn-maintenance-worker\n\t\
             noarch 1:28.0.2-2.el10 sinter-gazpacho  0\n\n",
            "Install  2 Packages",
        );
        let rows = parse_dnf_install_set(&out).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].name, "openstack-neutron-ovn-maintenance-worker");
        // a wrapped row followed by a `replacing` line, in an Upgrading section
        let out = table_summary(
            "Upgrading:\n openstack-neutron-periodic-workers\n                                   \
             noarch 1:28.0.2-2.el10 sinter-gazpacho  12 k\n     replacing  openstack-neutron-periodic-workers.noarch 1:28.0.1-1.el10\n\n",
            "Upgrade  1 Package",
        );
        let rows = parse_dnf_install_set(&out).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "openstack-neutron-periodic-workers");
    }

    #[test]
    fn dnf_install_set_still_rejects_a_lone_name_without_a_valid_continuation() {
        // A lone token that is not followed by an indented, well-formed remainder is not a row.
        for body in [
            // nothing follows but the next row
            "Installing:\n openstack-neutron-periodic-workers\n \
             httpd                  x86_64      2.4.62-13.el9_8.6      appstream       46 k\n\n",
            // remainder not indented
            "Installing:\n openstack-neutron-periodic-workers\nnoarch 1:28.0.2-2.el10 sinter-gazpacho  12 k\n\n",
            // remainder with an invalid arch
            "Installing:\n openstack-neutron-periodic-workers\n   $bad 1:28.0.2-2.el10 sinter-gazpacho  12 k\n\n",
            // remainder with an invalid size
            "Installing:\n openstack-neutron-periodic-workers\n   noarch 1:28.0.2-2.el10 sinter-gazpacho  1..2 k\n\n",
            // a blank line between the name and its remainder
            "Installing:\n openstack-neutron-periodic-workers\n\n   noarch 1:28.0.2-2.el10 sinter-gazpacho  12 k\n\n",
            // a genuine 5-token row after a lone name (the name would be taken as the arch, and fails)
            "Installing:\n lonely\n bar x86_64 1.0-1 repo 0\n\n",
            // continuations of 3 and 6 tokens
            "Installing:\n openstack-neutron-periodic-workers\n   noarch 1:28.0.2-2.el10 sinter-gazpacho\n\n",
            "Installing:\n openstack-neutron-periodic-workers\n   noarch 1:28.0.2-2.el10 sinter-gazpacho 12 k extra\n\n",
        ] {
            let out = table_summary(body, "Install  1 Package");
            assert!(parse_dnf_install_set(&out).is_none(), "{body}");
        }
    }

    #[test]
    fn dnf_install_set_strips_epoch_for_basename() {
        // rpm payload file names never carry the epoch; the table shows it.
        let out = table_summary(
            "Installing:\n \
             coreutils              x86_64      1:8.32-38.el9          baseos         1.1 M\n",
            "Install  1 Package",
        );
        let rows = parse_dnf_install_set(&out).unwrap();
        assert_eq!(rows[0].verrel, "8.32-38.el9");
        // …but the epoch is preserved for the exact NEVRA identity handed
        // to the native payload transport.
        assert_eq!(rows[0].epoch.as_deref(), Some("1"));
        assert_eq!(rows[0].nevra(), "coreutils-1:8.32-38.el9.x86_64");
        assert_eq!(
            rows[0].payload_basename(),
            "coreutils-8.32-38.el9.x86_64.rpm"
        );
    }

    #[test]
    fn dnf_row_nevra_and_basename_without_epoch() {
        let out = table_summary(
            "Installing:\n \
             tree                   x86_64      1.8.0-10.el9           baseos         59 k\n",
            "Install  1 Package",
        );
        let rows = parse_dnf_install_set(&out).unwrap();
        assert_eq!(rows[0].epoch, None);
        assert_eq!(rows[0].nevra(), "tree-1.8.0-10.el9.x86_64");
        assert_eq!(rows[0].payload_basename(), "tree-1.8.0-10.el9.x86_64.rpm");
        assert!(rows[0].needs_payload);
    }

    #[test]
    fn dnf_row_epoch_zero_is_no_epoch() {
        // An explicit `0:` prefix is the same identity as no epoch.
        let out = table_summary(
            "Installing:\n \
             tree                   x86_64      0:1.8.0-10.el9         baseos         59 k\n",
            "Install  1 Package",
        );
        let rows = parse_dnf_install_set(&out).unwrap();
        assert_eq!(rows[0].epoch, None);
        assert_eq!(rows[0].nevra(), "tree-1.8.0-10.el9.x86_64");
    }

    #[test]
    fn dnf_remove_and_cleanup_rows_need_no_payload() {
        // A transaction that installs one package and removes another only
        // needs the installing payload — the removed package is never a
        // download target.
        let out = table_summary(
            "Installing:\n \
             nano                   x86_64      1.0-1.el9              baseos         1 k\n\
             Removing:\n \
             oldnano                x86_64      0.9-1.el9              baseos         1 k\n",
            "Install  1 Package\nRemove  1 Package",
        );
        let rows = parse_dnf_install_set(&out).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows[0].needs_payload);
        assert_eq!(rows[0].name, "nano");
        assert!(!rows[1].needs_payload);
        assert_eq!(rows[1].name, "oldnano");
    }

    #[test]
    fn rpm_payload_identity_parses_and_matches() {
        let id = parse_rpm_payload_identity("nano|(none)|1.0|1.el9|x86_64").unwrap();
        assert_eq!(id.name, "nano");
        assert_eq!(id.epoch, None);
        assert_eq!(id.version, "1.0");
        assert_eq!(id.release, "1.el9");
        assert_eq!(id.arch, "x86_64");
        // An explicit epoch and a release-less package form are covered.
        let id = parse_rpm_payload_identity("coreutils|1|8.32|38.el9|x86_64").unwrap();
        assert_eq!(id.epoch.as_deref(), Some("1"));
        // rpm reports `(none)` for a missing epoch; `0` means the same.
        assert_eq!(parse_rpm_payload_identity("n|0|1|1|a").unwrap().epoch, None);
        // Malformed records fail closed.
        assert!(parse_rpm_payload_identity("nano|1.0|1.el9|x86_64").is_none());
        assert!(parse_rpm_payload_identity("a|b|c|d|e|f").is_none());
        assert!(parse_rpm_payload_identity("nano|x|1.0|1.el9|x86_64").is_none());
        assert!(parse_rpm_payload_identity("|(none)|1.0|1.el9|x86_64").is_none());
        assert!(parse_rpm_payload_identity("").is_none());
    }

    #[test]
    fn rpm_identity_must_equal_the_frozen_row() {
        let out = table_summary(
            "Installing:\n \
             nano                   x86_64      1.0-1.el9              baseos         1 k\n",
            "Install  1 Package",
        );
        let rows = parse_dnf_install_set(&out).unwrap();
        let row = &rows[0];
        let ok = parse_rpm_payload_identity("nano|(none)|1.0|1.el9|x86_64").unwrap();
        assert!(rpm_identity_matches(row, &ok));
        for bad in [
            "other|(none)|1.0|1.el9|x86_64", // name
            "nano|1|1.0|1.el9|x86_64",       // epoch
            "nano|(none)|9.9|1.el9|x86_64",  // version
            "nano|(none)|1.0|9.el9|x86_64",  // release
            "nano|(none)|1.0|1.el9|aarch64", // arch
        ] {
            let id = parse_rpm_payload_identity(bad).unwrap();
            assert!(!rpm_identity_matches(row, &id), "mismatch: {}", bad);
        }
    }

    #[test]
    fn dnf_install_set_nothing_to_do_is_an_empty_set() {
        // `Nothing to do.` is a complete, unambiguous answer: the payload set
        // is provably empty (R2-03: code, comment, and test agree).
        let rows = parse_dnf_install_set("Nothing to do.\n").unwrap();
        assert!(rows.is_empty());
    }

    #[test]
    fn dnf_install_set_rejects_malformed_and_incomplete() {
        // No transaction summary at all — truncated output must not parse.
        assert!(parse_dnf_install_set("Installing:\n httpd x86_64 1-1 appstream 1 k\n").is_none());
        // A non-row line inside the table fails closed.
        assert!(parse_dnf_install_set(&table("Installing:\n garbage line here\n")).is_none());
        // A row with a non-numeric size fails closed.
        assert!(parse_dnf_install_set(&table_summary(
            "Installing:\n httpd x86_64 1-1 appstream huge\n",
            "Install  1 Package"
        ))
        .is_none());
        // A table header with a Transaction Summary but no package rows is
        // inconsistent — a real empty transaction prints "Nothing to do."
        assert!(parse_dnf_install_set(&table_summary("", "Install  0 Packages")).is_none());
        // A header that is not followed by a divider fails closed.
        assert!(parse_dnf_install_set(
            "Package Arch Version Repository Size\nhttpd x86_64 1-1 appstream 1 k\n"
        )
        .is_none());
        // An unknown transaction section is unrecognized structure.
        assert!(
            parse_dnf_install_set(&table("Bogus:\n httpd x86_64 1-1 appstream 1 k\n")).is_none()
        );
        // A row outside any section header fails closed.
        assert!(parse_dnf_install_set(&table_summary(
            "httpd x86_64 1-1 appstream 1 k\n",
            "Install  1 Package"
        ))
        .is_none());
        // `Nothing to do.` buried in other output is not a sole answer.
        assert!(parse_dnf_install_set("Nothing to do.\nextra noise\n").is_none());
        // Transaction Summary counts must match the parsed rows.
        assert!(parse_dnf_install_set(&table_summary(
            "Installing:\n httpd x86_64 1-1 appstream 1 k\n",
            "Install  2 Packages"
        ))
        .is_none());
        // A Transaction Summary without its divider fails closed.
        assert!(
            parse_dnf_install_set(
                "Dependencies resolved.\n\
                 ================================================================================\n \
                 Package                Arch        Version                Repository      Size\n\
                 ================================================================================\n\
                 Installing:\n \
                 httpd                  x86_64      1-1                    appstream       1 k\n\
                 Transaction Summary\n\
                 Install  1 Package\n"
            )
            .is_none()
        );
    }

    /// Real `dnf -C install --assumeno tree` stdout captured on RHEL 9.8
    /// (GCE RHUI, 2026-09-20): the long `rhui-…` repository id makes dnf 4
    /// wrap the transaction-table column header onto two physical lines —
    /// `Package` alone, then the remaining four columns. stderr carried the
    /// expected `Operation aborted.` line and is not part of this capture.
    const RHEL9_WRAPPED_DRY_RUN: &str =
        "Last metadata expiration check: 0:33:42 ago on Sun Sep 20 14:15:36 2026.\n\
         Dependencies resolved.\n\
         ================================================================================\n \
         Package\n \
               Arch     Version        Repository                                 Size\n\
         ================================================================================\n\
         Installing:\n \
         tree   x86_64   1.8.0-10.el9   rhui-rhel-9-for-x86_64-baseos-rhui-rpms    58 k\n\
         \n\
         Transaction Summary\n\
         ================================================================================\n\
         Install  1 Package\n\
         \n\
         Total download size: 58 k\n\
         Installed size: 113 k\n";

    /// Real capture on RHEL 10.2 — same wrapped structure, slightly
    /// different continuation whitespace (dnf column spacing is
    /// width-dependent; only the token sequence is significant).
    const RHEL10_WRAPPED_DRY_RUN: &str =
        "Last metadata expiration check: 0:25:42 ago on Sun Sep 20 14:24:13 2026.\n\
         Dependencies resolved.\n\
         ================================================================================\n \
         Package\n \
              Arch    Version          Repository                                 Size\n\
         ================================================================================\n\
         Installing:\n \
         tree  x86_64  2.1.0-8.el10     rhui-rhel-10-for-x86_64-baseos-rhui-rpms   59 k\n\
         \n\
         Transaction Summary\n\
         ================================================================================\n\
         Install  1 Package\n\
         \n\
         Total download size: 59 k\n\
         Installed size: 108 k\n";

    #[test]
    fn dnf_install_set_accepts_wrapped_header_rhel9() {
        let rows = parse_dnf_install_set(RHEL9_WRAPPED_DRY_RUN).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "tree");
        assert_eq!(rows[0].arch, "x86_64");
        assert_eq!(rows[0].verrel, "1.8.0-10.el9");
        assert_eq!(rows[0].repoid, "rhui-rhel-9-for-x86_64-baseos-rhui-rpms");
    }

    #[test]
    fn dnf_install_set_accepts_wrapped_header_rhel10() {
        let rows = parse_dnf_install_set(RHEL10_WRAPPED_DRY_RUN).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "tree");
        assert_eq!(rows[0].arch, "x86_64");
        assert_eq!(rows[0].verrel, "2.1.0-8.el10");
        assert_eq!(rows[0].repoid, "rhui-rhel-10-for-x86_64-baseos-rhui-rpms");
    }

    /// Build a transaction table whose column header is the wrapped
    /// two-line form dnf 4 emits when a field is wide.
    fn table_wrapped(body: &str) -> String {
        format!(
            "Dependencies resolved.\n\
             ================================================================================\n \
             Package\n \
                    Arch     Version        Repository                                 Size\n\
             ================================================================================\n\
             {}\
             Transaction Summary\n\
             ================================================================================\n\
             Install  2 Packages\n",
            body
        )
    }

    #[test]
    fn dnf_install_set_wrapped_header_parses_multiple_rows() {
        let out = table_wrapped(
            "Installing:\n \
             httpd  x86_64  2.4.62-13.el9_8.6  rhui-rhel-9-for-x86_64-appstream-rhui-rpms  46 k\n \
             Installing dependencies:\n \
             apr    x86_64  1.7.0-12.el9_3     rhui-rhel-9-for-x86_64-appstream-rhui-rpms 122 k\n\n",
        );
        let rows = parse_dnf_install_set(&out).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "httpd");
        assert_eq!(rows[1].name, "apr");
        assert_eq!(rows[1].repoid, "rhui-rhel-9-for-x86_64-appstream-rhui-rpms");
    }

    #[test]
    fn dnf_install_set_rejects_malformed_wrapped_headers() {
        // A `Package` line whose continuation is not the exact remaining
        // column labels fails closed — the lone line alone is never proof
        // of a transaction table.
        for cont in [
            "garbage",
            "Arch Version Repository",
            "Arch Version Repository Size EXTRA",
            "Arch Version WrongField Size",
            "Package Arch Version Repository Size",
            "",
        ] {
            let out = format!(
                "Dependencies resolved.\n\
                 ================================================================================\n \
                 Package\n \
                 {}\n\
                 ================================================================================\n\
                 Installing:\n \
                 tree   x86_64   1.8.0-10.el9   rhui-rhel-9-for-x86_64-baseos-rhui-rpms    58 k\n\n\
                 Transaction Summary\n\
                 ================================================================================\n\
                 Install  1 Package\n",
                cont
            );
            assert!(
                parse_dnf_install_set(&out).is_none(),
                "continuation {:?} must be rejected",
                cont
            );
        }
        // `Package` as the last physical line — no continuation exists.
        assert!(parse_dnf_install_set(
            "Dependencies resolved.\n\
             ================================================================================\n \
             Package\n"
        )
        .is_none());
        // A lone `Package` line with a valid continuation but no
        // terminating divider still fails closed downstream.
        assert!(parse_dnf_install_set(
            "Dependencies resolved.\n\
             ================================================================================\n \
             Package\n \
                    Arch     Version        Repository                                 Size\n\
             Installing:\n \
             tree   x86_64   1.8.0-10.el9   baseos    58 k\n"
        )
        .is_none());
    }

    #[test]
    fn dnf_enabled_repos_parses_strictly() {
        let text = "Repo-id            : baseos\nRepo-name          : BaseOS\nRepo-status        : enabled\nRepo-mirrors       : https://mirrors.example/?repo=baseos\n\nRepo-id            : appstream\nRepo-name          : AppStream\nRepo-status        : enabled\n\n";
        let repos = parse_dnf_enabled_repos(text).unwrap();
        assert_eq!(repos.len(), 2);
        assert_eq!(repos[0], ("baseos".to_string(), true));
        assert_eq!(repos[1], ("appstream".to_string(), false));
    }

    #[test]
    fn dnf_enabled_repos_accepts_dnf_4_20_output() {
        // Shape of `dnf -C repolist -v` on Rocky Linux 10.3 (dnf 4.20.0),
        // captured on a pilot VM; mirror host names replaced.
        let text = "Loaded plugins: builddep, changelog, config-manager\n\
DNF version: 4.20.0\n\
cachedir: /var/cache/dnf\n\
Repo-id            : appstream\n\
Repo-name          : Rocky Linux 10 - AppStream\n\
Repo-revision      : 10.3\n\
Repo-distro-tags      : [cpe:/o:rocky:rocky:10.3]:  ,  , ., 0, 1, 3, L, R, c, i, k, n, o, u, x, y\n\
Repo-updated       : Mon Nov 30 16:31:25 2026\n\
Repo-pkgs          : 4980\n\
Repo-available-pkgs: 4980\n\
Repo-unique-NEVRAs : 4980\n\
Repo-size          : 11 G\n\
Repo-mirrors       : https://mirrors.example/mirrorlist?arch=aarch64&repo=AppStream-10\n\
Repo-baseurl       : https://mirror.example/pub/rocky/10.3/AppStream/aarch64/os/ (31 more)\n\
Repo-expire        : 21600 second(s) (last: Tue Dec  1 00:07:08 2026)\n\
Repo-filename      : /etc/yum.repos.d/rocky.repo\n\
\n\
Repo-id            : extras\n\
Repo-name          : Rocky Linux 10 - Extras\n\
Repo-unique-NEVRAs : 28\n\
Repo-baseurl       : https://mirror.example/pub/rocky/10.3/extras/aarch64/os/\n\
Repo-filename      : /etc/yum.repos.d/rocky-extras.repo\n\
Total packages: 6069\n";
        let repos = parse_dnf_enabled_repos(text).expect("dnf 4.20 output parses");
        assert_eq!(
            repos,
            vec![
                ("appstream".to_string(), true),
                ("extras".to_string(), false)
            ]
        );
        // Still once per block, and still an unknown field is refused.
        assert!(parse_dnf_enabled_repos(&text.replace(
            "Repo-unique-NEVRAs : 28\n",
            "Repo-unique-NEVRAs : 28\nRepo-unique-NEVRAs : 28\n"
        ))
        .is_none());
        assert!(parse_dnf_enabled_repos(
            &text.replace("Repo-unique-NEVRAs : 28", "Repo-invented-field : 28")
        )
        .is_none());
    }

    #[test]
    fn dnf_enabled_repos_rejects_malformed_fields() {
        // A Repo-id prefix match with a malformed separator (R2-03
        // reproduction) must not be accepted as a repository id.
        assert!(parse_dnf_enabled_repos("Repo-idNOT_A_FIELD: baseos\n").is_none());
        // An empty value is not a repository id.
        assert!(parse_dnf_enabled_repos("Repo-id            : \n").is_none());
        // A Repo- field with no separator is unrecognized structure.
        assert!(parse_dnf_enabled_repos("Repo-namegarbage\n").is_none());
        // A non-Repo- line is unrecognized structure.
        assert!(parse_dnf_enabled_repos("Repo-id : baseos\nsome other line\n").is_none());
        // A mirror field with no enclosing block is malformed.
        assert!(parse_dnf_enabled_repos("Repo-mirrors : https://x\n").is_none());
        // No repos at all cannot establish completeness.
        assert!(parse_dnf_enabled_repos("").is_none());
    }

    #[test]
    fn dnf_enabled_repos_rejects_incomplete_blocks() {
        // R2-03-A: seeing a repo id alone proves nothing about the repository
        // — the block must be a complete record dnf prints, which always
        // shows the repository name as well.
        assert!(parse_dnf_enabled_repos("Repo-id            : baseos\n").is_none());
        // A block whose name line is missing at the blank separator.
        assert!(parse_dnf_enabled_repos(
            "Repo-id            : baseos\n\nRepo-name          : BaseOS\n"
        )
        .is_none());
        // A name field with no enclosing block is an orphan (R4-F03).
        assert!(parse_dnf_enabled_repos("Repo-name          : BaseOS\n").is_none());
        // A status that is not `enabled` contradicts `repolist` semantics.
        assert!(parse_dnf_enabled_repos(
            "Repo-id            : baseos\nRepo-name          : BaseOS\nRepo-status        : disabled\n"
        )
        .is_none());
        // A status field with no enclosing block is malformed.
        assert!(parse_dnf_enabled_repos("Repo-status        : enabled\n").is_none());
        // A complete single block parses — `Repo-status` is optional in
        // native `repolist -v` output (R4-F04).
        let repos = parse_dnf_enabled_repos(
            "Repo-id            : baseos\nRepo-name          : BaseOS\nRepo-status        : enabled\n",
        )
        .unwrap();
        assert_eq!(repos, vec![("baseos".to_string(), false)]);
        // The native upstream shape — no `Repo-status`, other dnf fields, and
        // the `Total packages:` footer — is accepted (R4-F04).
        assert!(parse_dnf_enabled_repos(
            "Repo-id            : baseos\nRepo-name          : Rocky Linux 9 - BaseOS\nRepo-baseurl       : https://mirror.example/baseos\nRepo-expire        : Never (last: unknown)\nRepo-filename      : /etc/yum.repos.d/rocky.repo\nTotal packages: 0\n"
        )
        .is_some());
    }

    #[test]
    fn dnf_install_set_summary_must_account_for_the_body() {
        // R2-03-B: the body performs an Upgrade the summary never reports;
        // reading only the summary lines would miss it.
        assert!(parse_dnf_install_set(&table_summary(
            "Installing:\n httpd x86_64 1-1 appstream 1 k\nUpgrading:\n foo x86_64 2-1 appstream 1 k\n",
            "Install  1 Package"
        ))
        .is_none());
        // A summary verb with no body rows is inconsistent in the other
        // direction as well.
        assert!(parse_dnf_install_set(&table_summary(
            "Installing:\n httpd x86_64 1-1 appstream 1 k\n",
            "Install  1 Package\nUpgrade  1 Package"
        ))
        .is_none());
        // A consistent multi-action table parses, and every section under a
        // shared verb is counted together.
        let rows = parse_dnf_install_set(&table_summary(
            "Installing:\n httpd x86_64 1-1 appstream 1 k\nInstalling dependencies:\n apr x86_64 1-1 appstream 1 k\nUpgrading:\n foo x86_64 2-1 appstream 1 k\n",
            "Install  2 Packages\nUpgrade  1 Package"
        ))
        .unwrap();
        assert_eq!(rows.len(), 3);
    }

    /// R4-F01: the `find -print0` answer is raw bytes whose framing and path
    /// domain must be proven before any entry reaches a copy argv.
    #[test]
    fn cache_children_framing_and_domain() {
        // The native answer: one NUL-terminated entry per direct child.
        let ok = format!(
            "{}\0{}\0",
            "/var/cache/dnf/baseos-cafebabecafebabe", "/var/cache/dnf/appstream-deadbeefdeadbeef"
        );
        let children = parse_cache_children(ok.as_bytes()).expect("native listing parses");
        assert_eq!(
            children,
            vec![
                "/var/cache/dnf/baseos-cafebabecafebabe",
                "/var/cache/dnf/appstream-deadbeefdeadbeef"
            ]
        );
        // An empty cache root yields no children.
        assert!(parse_cache_children(b"").unwrap().is_empty());
        // Legal but unusual child names stay discrete entries.
        let odd = [
            "/var/cache/dnf/.hidden",
            "/var/cache/dnf/name with spaces",
            "/var/cache/dnf/name\nwith newline",
            "/var/cache/dnf/-leading-dash",
            "/var/cache/dnf/underscore_child",
        ]
        .join("\0")
            + "\0";
        let odd_children = parse_cache_children(odd.as_bytes()).expect("odd names parse");
        assert_eq!(odd_children.len(), 5);
        // Missing trailing NUL is truncated framing.
        assert!(parse_cache_children(b"/var/cache/dnf/baseos-abcdef0123456789").is_err());
        // An empty (doubled-NUL) entry.
        assert!(parse_cache_children(b"/var/cache/dnf/a\0\0/var/cache/dnf/b\0").is_err());
        // A duplicate entry.
        let dup = "/var/cache/dnf/a\0/var/cache/dnf/a\0";
        assert!(parse_cache_children(dup.as_bytes()).is_err());
        // Invalid UTF-8 must not be lossily re-encoded into another path.
        let bad_utf8 = b"/var/cache/dnf/\xff\0";
        assert!(parse_cache_children(bad_utf8).is_err());
        // Entries outside the cache root or not a direct child.
        assert!(parse_cache_children(b"/etc/passwd\0").is_err());
        assert!(parse_cache_children(b"../../etc\0").is_err());
        assert!(parse_cache_children(b"/var/cache/dnf/../../etc\0").is_err());
        assert!(parse_cache_children(b"/var/cache/dnf/.\0").is_err());
        assert!(parse_cache_children(b"/var/cache/dnf/..\0").is_err());
        assert!(parse_cache_children(b"/var/cache/dnf\0").is_err());
        assert!(parse_cache_children(b"/var/cache/dnf/sub/nested\0").is_err());
        // A sibling root that merely shares the prefix.
        assert!(parse_cache_children(b"/var/cache/dnf-evil/x\0").is_err());
    }

    /// R4-F01: the snapshot helper's path is validated before any operation
    /// targets it, and an unverified value is never a cleanup target.
    #[test]
    fn snapshot_path_namespace_is_validated() {
        // The value mktemp prints for the requested template.
        assert_eq!(
            validate_snapshot_path(b"/var/tmp/sinter-dnf.fakesnap\n").unwrap(),
            "/var/tmp/sinter-dnf.fakesnap"
        );
        assert_eq!(
            validate_snapshot_path(b"/var/tmp/sinter-dnf.Ab3xK9pQ").unwrap(),
            "/var/tmp/sinter-dnf.Ab3xK9pQ"
        );
        // Outside the private namespace.
        assert!(validate_snapshot_path(b"/tmp/outside\n").is_err());
        assert!(validate_snapshot_path(b"../outside\n").is_err());
        assert!(validate_snapshot_path(b"/\n").is_err());
        assert!(validate_snapshot_path(b".\n").is_err());
        assert!(validate_snapshot_path(b"..\n").is_err());
        assert!(validate_snapshot_path(b"/var/tmp/sinter-dnf.\n").is_err());
        // A suffix of the wrong shape.
        assert!(validate_snapshot_path(b"/var/tmp/sinter-dnf.short\n").is_err());
        assert!(validate_snapshot_path(b"/var/tmp/sinter-dnf.too-long\n").is_err());
        assert!(validate_snapshot_path(b"/var/tmp/sinter-dnf.dots-..\n").is_err());
        assert!(validate_snapshot_path(b"/var/tmp/sinter-dnf.with/slash\n").is_err());
        assert!(validate_snapshot_path(b"/var/tmp/other.fakesnap\n").is_err());
        // Extra output, malformed bytes, truncation of the value itself.
        assert!(validate_snapshot_path(b"/var/tmp/sinter-dnf.fakesnap\nextra\n").is_err());
        assert!(validate_snapshot_path(b"\0").is_err());
        assert!(validate_snapshot_path(b"\xff\n").is_err());
        assert!(validate_snapshot_path(b"").is_err());
    }

    /// R4-F05: a transaction-derived identifier is domain-validated before it
    /// can reach a command or a path.
    #[test]
    fn transaction_identifiers_are_domain_validated() {
        // Package names: real names pass, option-like and path-like fail.
        assert!(valid_package_name("nano"));
        assert!(valid_package_name("python3-pip"));
        assert!(valid_package_name("libstdc++"));
        assert!(valid_package_name("perl-Foo.Bar"));
        assert!(!valid_package_name("--refresh"));
        assert!(!valid_package_name("-x"));
        assert!(!valid_package_name("../x"));
        assert!(!valid_package_name("a/b"));
        assert!(!valid_package_name("a\nb"));
        assert!(!valid_package_name(""));
        // Architectures.
        assert!(valid_package_arch("x86_64"));
        assert!(valid_package_arch("noarch"));
        assert!(valid_package_arch("aarch64"));
        assert!(!valid_package_arch("x86_64.rpm"));
        assert!(!valid_package_arch("-x"));
        // Version-release, including an epoch-stripped value.
        assert!(valid_version_release("1.0-1.el9"));
        assert!(valid_version_release("2.4.62-13.el9_8.6"));
        assert!(!valid_version_release("-1.el9"));
        assert!(!valid_version_release("a/b"));
        // rpm's tilde (pre-release) and caret (post-release snapshot).
        assert!(valid_version_release("1.0~rc1-1.el9"));
        assert!(valid_version_release("2.0^20230101git3c2f1e-1.fc39"));
        assert!(valid_version_release("1.0~beta2^post1-3.el10"));
        for bad in [
            "~1-1", "^1-1", "", "1.0 -1", "1.0\t-1", "1.0-1\n", "1.0/2-1", "1.0-1;x", "1.0-$(x)",
            "1.0-1'x", "1.0-1:2", "1.0-1*",
        ] {
            assert!(!valid_version_release(bad), "{bad:?}");
        }
        // A transaction row with them keeps its exact payload name and NEVRA.
        let row =
            parse_dnf_row("postgresql17-server x86_64 17.0~rc1^20240901-1PGDG.rhel9 pgdg17 6.9 M")
                .expect("tilde and caret are rpm version characters");
        assert_eq!(
            row.payload_basename(),
            "postgresql17-server-17.0~rc1^20240901-1PGDG.rhel9.x86_64.rpm"
        );
        assert_eq!(
            row.nevra(),
            "postgresql17-server-17.0~rc1^20240901-1PGDG.rhel9.x86_64"
        );
        let row = parse_dnf_row("foo noarch 2:1.0~b1-1.el10 appstream 12 k").unwrap();
        assert_eq!(row.nevra(), "foo-2:1.0~b1-1.el10.noarch");
        assert!(parse_dnf_row("foo noarch ~1-1.el10 appstream 12 k").is_none());
        assert!(parse_dnf_row("foo noarch 1.0~a/b-1 appstream 12 k").is_none());
        // Repository ids: the libdnf REPOID_CHARS domain, minus the dot
        // entries, so a repo id is always a safe path component.
        assert!(valid_repo_id("baseos"));
        assert!(valid_repo_id("appstream"));
        assert!(valid_repo_id("my-repo"));
        assert!(valid_repo_id("my_repo"));
        assert!(valid_repo_id("my.repo"));
        assert!(!valid_repo_id("../escape"));
        assert!(!valid_repo_id("."));
        assert!(!valid_repo_id(".."));
        assert!(!valid_repo_id("/absolute"));
        assert!(!valid_repo_id("a/b"));
        assert!(!valid_repo_id("a\\b"));
        assert!(!valid_repo_id("a\nb"));
        assert!(!valid_repo_id(""));
    }

    /// R4-F05: the cache directory hash is the exact native libdnf format —
    /// the first eight bytes of a SHA-256 digest as sixteen hex characters.
    #[test]
    fn cache_dir_hash_is_the_native_format() {
        assert!(is_repo_cache_dir("baseos", "baseos-cafebabecafebabe"));
        assert!(is_repo_cache_dir(
            "baseos-extra",
            "baseos-extra-abcdef0123456789"
        ));
        // A repo id that itself contains '-' still resolves by identity.
        assert!(is_repo_cache_dir("my-repo", "my-repo-0123456789abcdef"));
        // A directory that proves a different repository.
        assert!(!is_repo_cache_dir(
            "baseos",
            "baseos-extra-abcdef0123456789"
        ));
        // A hash of the wrong length or shape proves nothing.
        assert!(!is_repo_cache_dir("baseos", "baseos-cafebabef00d"));
        assert!(!is_repo_cache_dir("baseos", "baseos-cafebabecafebabe00"));
        assert!(!is_repo_cache_dir("baseos", "baseos-xyzzyxyzzyxyzzy"));
        assert!(!is_repo_cache_dir("baseos", "baseos-"));
        assert!(!is_repo_cache_dir("baseos", "baseos"));
        assert!(!is_repo_cache_dir("baseos", "-cafebabecafebabe"));
    }

    /// R4-F04: the native `Total packages:` footer is matched exactly.
    #[test]
    fn repolist_footer_grammar_is_exact() {
        assert_eq!(parse_repolist_footer("Total packages: 0"), Some(0));
        assert_eq!(parse_repolist_footer("Total packages: 1"), Some(1));
        assert_eq!(parse_repolist_footer("Total packages: 1234"), Some(1234));
        assert!(parse_repolist_footer("Total packages: 01").is_none());
        assert!(parse_repolist_footer("Total packages: -1").is_none());
        assert!(parse_repolist_footer("Total packages: 1,234").is_none());
        assert!(parse_repolist_footer("Total packages: abc").is_none());
        assert!(parse_repolist_footer("Total packages:").is_none());
        assert!(parse_repolist_footer("Total packages: 1 extra").is_none());
        assert!(parse_repolist_footer("Totally packages: 1").is_none());
        assert!(parse_repolist_footer("Total packages 1").is_none());
    }

    /// R4-F03: a transaction-table header is the exact token sequence dnf
    /// prints, and a preamble only carries lines dnf prints.
    #[test]
    fn transaction_header_and_preamble_are_exact() {
        assert!(is_transaction_header(
            " Package                Arch        Version                Repository      Size"
        ));
        assert!(is_transaction_header(
            "Package Arch Version Repository Size"
        ));
        // The wide layout native dnf prints when the columns allow the long
        // labels (real Rocky 9.8 capture, R5-F04).
        assert!(is_transaction_header(
            " Package        Architecture     Version                 Repository        Size"
        ));
        // A header whose first token merely starts with `Package`.
        assert!(!is_transaction_header(
            "PackageEVIL Arch Version Repository Size"
        ));
        assert!(!is_transaction_header(
            "Package Arch Version Repository Size Extra"
        ));
        assert!(!is_transaction_header("Package Arch Version Repository"));
        assert!(is_known_preamble_line("Dependencies resolved."));
        assert!(is_known_preamble_line(
            "Last metadata expiration check: 0:12:34 ago on Tue Sep 16 04:00:00 2026."
        ));
        // An error banner is not a preamble dnf prints before the table.
        assert!(!is_known_preamble_line("ERROR rpm database unavailable"));
        assert!(!is_known_preamble_line("some other noise"));
    }

    /// R5-F04: the `Last metadata expiration check:` line is matched by the
    /// exact grammar dnf renders under the C locale — `timedelta ago on
    /// strftime("%c")` plus the message's trailing dot. Anything merely
    /// resembling it is not the native line.
    #[test]
    fn metadata_expiration_line_grammar_is_exact() {
        // The real Rocky 9.8 / dnf 4.14.0 capture.
        assert!(is_metadata_expiration_line(
            "Last metadata expiration check: 1:35:13 ago on Wed Sep 16 10:28:01 2026."
        ));
        // A space-padded day (%e) and a day-count timedelta are native too.
        assert!(is_metadata_expiration_line(
            "Last metadata expiration check: 2 days, 3:04:05 ago on Tue Sep  1 05:55:47 2026."
        ));
        // The line alone, or with a different tail, is not the message.
        assert!(!is_metadata_expiration_line(
            "Last metadata expiration check:"
        ));
        assert!(!is_metadata_expiration_line(
            "Last metadata expiration check: 0:30:00 ago"
        ));
        assert!(!is_metadata_expiration_line(
            "Last metadata expiration check: soon ago on Wed Sep 16 10:28:01 2026."
        ));
        assert!(!is_metadata_expiration_line(
            "Last metadata expiration check: 0:30:00 ago on yesterday."
        ));
        // A malformed clock is not a %c date.
        assert!(!is_metadata_expiration_line(
            "Last metadata expiration check: 0:30:00 ago on Wed Sep 16 25:28:01 2026."
        ));
        // Missing trailing dot — not the message dnf prints.
        assert!(!is_metadata_expiration_line(
            "Last metadata expiration check: 0:30:00 ago on Wed Sep 16 10:28:01 2026"
        ));
        // Trailing content after the native line.
        assert!(!is_metadata_expiration_line(
            "Last metadata expiration check: 0:30:00 ago on Wed Sep 16 10:28:01 2026. extra"
        ));
    }

    /// R5-F04: the `repolist -v` preamble accepts exactly the three lines
    /// native dnf prints before the first block, each by its own grammar.
    #[test]
    fn repolist_preamble_grammar_is_exact() {
        // The real Rocky 9.8 capture.
        assert_eq!(
            repolist_preamble_line(
                "Loaded plugins: builddep, changelog, config-manager, copr, debug, \
                 debuginfo-install, download, generate_completion_cache, groups-manager, \
                 needs-restarting, playground, repoclosure, repodiff, repograph, \
                 repomanage, reposync, system-upgrade"
            ),
            Some("Loaded plugins")
        );
        assert_eq!(
            repolist_preamble_line("DNF version: 4.14.0"),
            Some("DNF version")
        );
        assert_eq!(
            repolist_preamble_line("cachedir: /var/cache/dnf"),
            Some("cachedir")
        );
        // Malformed or unknown preambles are not native lines.
        assert_eq!(repolist_preamble_line("Loaded plugins:"), None);
        assert_eq!(repolist_preamble_line("DNF version:"), None);
        assert_eq!(repolist_preamble_line("DNF version: 4.x"), None);
        assert_eq!(repolist_preamble_line("cachedir: relative/path"), None);
        assert_eq!(repolist_preamble_line("Banner: hello"), None);
        assert_eq!(repolist_preamble_line("Loaded pluginz: x"), None);
    }

    /// R4-F03: the repolist block lifecycle — a blank closes a block, so a
    /// field after it is an orphan, and an unknown `Repo-*` is not tolerated.
    #[test]
    fn repolist_block_boundary_is_explicit() {
        // Native upstream output without Repo-status and with the footer.
        assert!(parse_dnf_enabled_repos(
            "Repo-id            : baseos\nRepo-name          : Rocky Linux 9 - BaseOS\nRepo-baseurl       : https://mirror.example/baseos\nRepo-expire        : Never (last: unknown)\nRepo-filename      : /etc/yum.repos.d/rocky.repo\nTotal packages: 0\n"
        )
        .is_some());
        // Multiple repos, native style: blank-separated blocks with a single
        // footer dnf prints after the last one.
        assert!(parse_dnf_enabled_repos(
            "Repo-id            : baseos\nRepo-name          : BaseOS\nRepo-mirrors       : https://m/?repo=baseos\n\nRepo-id            : appstream\nRepo-name          : AppStream\nRepo-mirrors       : https://m/?repo=appstream\nTotal packages: 1\n"
        )
        .is_some());
        // An orphan status field after a closed block (R4-F03 reproduction).
        assert!(parse_dnf_enabled_repos(
            "Repo-id            : baseos\nRepo-name          : BaseOS\n\nRepo-status        : enabled\n"
        )
        .is_none());
        // An arbitrary Repo- field is not structure dnf prints.
        assert!(parse_dnf_enabled_repos(
            "Repo-id            : baseos\nRepo-name          : BaseOS\nRepo-nonsense      : x\n"
        )
        .is_none());
        // Garbage after the footer.
        assert!(parse_dnf_enabled_repos(
            "Repo-id            : baseos\nRepo-name          : BaseOS\nTotal packages: 0\ngarbage\n"
        )
        .is_none());
        // A malformed footer.
        assert!(parse_dnf_enabled_repos(
            "Repo-id            : baseos\nRepo-name          : BaseOS\nTotal packages: none\n"
        )
        .is_none());
        // A footer with no repository block at all.
        assert!(parse_dnf_enabled_repos("Total packages: 0\n").is_none());
    }

    /// Rocky Linux 10 ships dnf 4.20.0 and rpm 4.19. Native `repolist -v`
    /// output (captured on a real Rocky 10.2 target under Sinter's pinned
    /// C.UTF-8 locale) uses the same field grammar as dnf 4.14, with two
    /// newer fields this parser already knows: `Repo-distro-tags` and
    /// `Repo-available-pkgs`. A mirror-resolving repo carries `Repo-mirrors`
    /// and a `Repo-baseurl` whose value ends in `(32 more)` (the mirror list
    /// has more than one entry) and contains a doubled separator — native
    /// upstream output, not a defect.
    const ROCKY10_REPOLIST: &str = "\
Loaded plugins: builddep, changelog, config-manager, copr, debuginfo-install, download, generate_completion_cache, groups-manager, needs-restarting, playground, repoclosure, repodiff, repograph, repomanage, reposync, system-upgrade\n\
DNF version: 4.20.0\n\
cachedir: /var/cache/dnf\n\
Repo-id            : appstream\n\
Repo-name          : Rocky Linux 10 - AppStream\n\
Repo-revision      : 10.2\n\
Repo-distro-tags      : [cpe:/o:rocky:rocky:10.2]:  ,  , ., 0, 1, 2, L, R, c, i, k, n, o, u, x, y\n\
Repo-updated       : Thu Sep 17 07:46:26 2026\n\
Repo-pkgs          : 6773\n\
Repo-available-pkgs: 6773\n\
Repo-size          : 19 G\n\
Repo-mirrors       : https://mirrors.rockylinux.org/mirrorlist?arch=x86_64&repo=AppStream-10\n\
Repo-baseurl       : https://rocky-linux-asia-northeast1.production.gcp.mirrors.ctrliq.cloud/pub/rocky//10.2/AppStream/x86_64/os/ (32 more)\n\
Repo-expire        : 21600 second(s) (last: Thu Sep 17 20:41:17 2026)\n\
Repo-filename      : /etc/yum.repos.d/rocky.repo\n\
\n\
Repo-id            : baseos\n\
Repo-name          : Rocky Linux 10 - BaseOS\n\
Repo-revision      : 10.2\n\
Repo-distro-tags      : [cpe:/o:rocky:rocky:10.2]:  ,  , ., 0, 1, 2, L, R, c, i, k, n, o, u, x, y\n\
Repo-updated       : Thu Sep 17 07:49:34 2026\n\
Repo-pkgs          : 2311\n\
Repo-available-pkgs: 2311\n\
Repo-size          : 13 G\n\
Repo-mirrors       : https://mirrors.rockylinux.org/mirrorlist?arch=x86_64&repo=BaseOS-10\n\
Repo-baseurl       : https://rocky-linux-asia-northeast1.production.gcp.mirrors.ctrliq.cloud/pub/rocky//10.2/BaseOS/x86_64/os/ (32 more)\n\
Repo-expire        : 21600 second(s) (last: Thu Sep 17 20:41:17 2026)\n\
Repo-filename      : /etc/yum.repos.d/rocky.repo\n\
\n\
Repo-id            : extras\n\
Repo-name          : Rocky Linux 10 - Extras\n\
Repo-revision      : 10.2\n\
Repo-updated       : Tue Sep  1 07:41:40 2026\n\
Repo-pkgs          : 23\n\
Repo-available-pkgs: 23\n\
Repo-size          : 66 M\n\
Repo-mirrors       : https://mirrors.rockylinux.org/mirrorlist?arch=x86_64&repo=extras-10\n\
Repo-baseurl       : https://rocky-linux-asia-northeast1.production.gcp.mirrors.ctrliq.cloud/pub/rocky//10.2/extras/x86_64/os/ (32 more)\n\
Repo-expire        : 21600 second(s) (last: Thu Sep 17 20:41:18 2026)\n\
Repo-filename      : /etc/yum.repos.d/rocky-extras.repo\n\
Total packages: 9107\n";

    #[test]
    fn rocky10_dnf420_repolist_parses_with_mirror_flags() {
        let repos = parse_dnf_enabled_repos(ROCKY10_REPOLIST)
            .expect("real Rocky 10 / dnf 4.20.0 repolist -v output must parse");
        assert_eq!(
            repos,
            vec![
                ("appstream".to_string(), true),
                ("baseos".to_string(), true),
                ("extras".to_string(), true),
            ]
        );
    }

    #[test]
    fn rocky10_dnf420_repolist_footer_is_ungrouped_under_pinned_locale() {
        // dnf 4.20 groups the footer count with a comma in some locales
        // (`Total packages: 10,900`), but Sinter pins LANG/LC_ALL to C.UTF-8
        // for every dnf command, where it prints a plain decimal. The strict
        // grammar therefore accepts the real pinned-locale form and rejects
        // any grouped variant without loosening: a count this parser cannot
        // prove decimal cannot prove the repository set is complete.
        assert!(parse_repolist_footer("Total packages: 9107").is_some());
        assert!(parse_repolist_footer("Total packages: 10,900").is_none());
        // The full Rocky 10 stream with a grouped footer is rejected whole.
        let grouped = ROCKY10_REPOLIST.replace("Total packages: 9107", "Total packages: 9,107");
        assert!(parse_dnf_enabled_repos(&grouped).is_none());
    }

    #[test]
    fn rocky10_dnf420_install_table_parses() {
        // Real cache-only `dnf install --assumeno tree` on Rocky 10.2: the
        // INFO metadata-age line lands on stdout (dnf 4.20 routes it there
        // for install), `Operation aborted.` alone on stderr, exit 1 — the
        // exact contract the stderr allowlist models for dnf 4.14.
        let out = "Last metadata expiration check: 0:44:34 ago on Thu Sep 17 20:41:18 2026.\n\
Dependencies resolved.\n\
================================================================================\n\
 Package        Architecture     Version                 Repository        Size\n\
================================================================================\n\
Installing:\n\
 tree           x86_64           2.1.0-8.el10            baseos            56 k\n\
\n\
Transaction Summary\n\
================================================================================\n\
Install  1 Package\n\
\n\
Total download size: 56 k\n\
Installed size: 108 k\n";
        let rows = parse_dnf_install_set(out).expect("real Rocky 10 transaction table must parse");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "tree");
        assert_eq!(rows[0].verrel, "2.1.0-8.el10");
        assert_eq!(rows[0].arch, "x86_64");
        assert_eq!(rows[0].repoid, "baseos");
    }

    #[test]
    fn rocky10_metadata_expiration_line_is_native() {
        // dnf 4.20 emits the same INFO line; under the pinned C locale the
        // date is `Www Mmm D D HH:MM:SS YYYY` with a space-padded day.
        assert!(is_metadata_expiration_line(
            "Last metadata expiration check: 0:44:34 ago on Thu Sep 17 20:41:18 2026."
        ));
        assert!(is_metadata_expiration_line(
            "Last metadata expiration check: 1 day, 2:03:04 ago on Tue Sep  1 07:41:40 2026."
        ));
        // A locale-rendered date is not the C-locale form this tool forces.
        assert!(!is_metadata_expiration_line(
            "Last metadata expiration check: 0:44:34 ago on Thu Sep 17 08:41:18 PM UTC."
        ));
    }
}

#[cfg(test)]
mod reset_failed_classifier_tests {
    use super::*;

    fn out(stderr: &[u8]) -> Output {
        Output {
            completion: Completion::Exited(1),
            stdout: Vec::new(),
            stderr: stderr.to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    fn formal(u: &str) -> String {
        format!("Failed to reset failed state of unit {u}: Unit {u} not loaded.")
    }

    #[test]
    fn requested_name_maps_to_the_name_systemctl_prints() {
        for (asked, printed) in [
            ("foo.service", "foo.service"),
            ("foo", "foo.service"),
            ("foo.bar", "foo.bar.service"),
            ("getty@tty1.service", "getty@tty1.service"),
            ("getty@tty1", "getty@tty1.service"),
            ("backup.timer", "backup.timer"),
            ("dev-disk-by\\x2dlabel.mount", "dev-disk-by\\x2dlabel.mount"),
            ("a:b_c-d.socket", "a:b_c-d.socket"),
        ] {
            assert_eq!(
                systemctl_unit_name(asked).as_deref(),
                Some(printed),
                "{asked}"
            );
        }
        // Anything outside plain unit-name characters is never matched.
        for asked in [
            "", "foo*", "foo?", "foo[1]", "/etc/foo", "foo bar", "foo\n", "föö", "-x y",
        ] {
            assert_eq!(systemctl_unit_name(asked), None, "{asked:?}");
        }
    }

    #[test]
    fn only_the_complete_sentence_for_the_requested_unit_matches() {
        let f = formal("foo.service");
        assert!(reset_failed_reports_not_loaded(
            &out(f.as_bytes()),
            "foo.service"
        ));
        assert!(reset_failed_reports_not_loaded(
            &out(format!("{f}\n").as_bytes()),
            "foo.service"
        ));
        assert!(reset_failed_reports_not_loaded(
            &out(format!("{f}\r\n").as_bytes()),
            "foo.service"
        ));
        assert!(reset_failed_reports_not_loaded(&out(f.as_bytes()), "foo"));
        for bad in [
            format!("{f}\n\n"),
            format!("{f}\r\r\n"),
            format!("\n{f}\n"),
            format!(" {f}"),
            format!("{f}\nx\n"),
            format!("x\n{f}\n"),
            formal("other.service"),
            formal("foo"),
            "Failed to reset failed state of unit permission denied not loaded.".to_string(),
            String::new(),
        ] {
            assert!(
                !reset_failed_reports_not_loaded(&out(bad.as_bytes()), "foo.service"),
                "{bad:?}"
            );
        }
        assert!(!reset_failed_reports_not_loaded(
            &out(f.as_bytes()),
            "other.service"
        ));
        assert!(!reset_failed_reports_not_loaded(&out(f.as_bytes()), "foo*"));
        assert!(!reset_failed_reports_not_loaded(
            &out(b"\xff"),
            "foo.service"
        ));
    }

    #[test]
    fn a_truncated_capture_never_matches() {
        let f = formal("foo.service");
        for (o, e) in [(false, true), (true, false), (true, true)] {
            let mut x = out(f.as_bytes());
            x.stdout_truncated = o;
            x.stderr_truncated = e;
            assert!(!reset_failed_reports_not_loaded(&x, "foo.service"));
        }
    }
}

#[cfg(test)]
mod snapshot_rpm_path_tests {
    use super::{
        baseline_env, parse_snapshot_rpm_paths, snapshot_payload_removal_batches,
        SNAPSHOT_RM_COMMAND_BYTES, SNAPSHOT_RM_MAX_PATHS,
    };
    use crate::executor::{build_remote_command, ExecRequest};

    const SNAP: &str = "/var/tmp/sinter-dnf.abcdefgh";

    fn framed(paths: &[&str]) -> Vec<u8> {
        let mut v: Vec<u8> = Vec::new();
        for p in paths {
            v.extend_from_slice(p.as_bytes());
            v.push(0);
        }
        v
    }

    /// The ordinary case: rpm payloads directly under a repository's package
    /// directory of this snapshot are accepted and returned verbatim.
    #[test]
    fn accepts_rpm_files_inside_the_snapshot() {
        let a = format!("{SNAP}/baseos-1111111111111111/packages/tree-1.8.0-10.el9.x86_64.rpm");
        let b = format!("{SNAP}/appstream-2222222222222222/packages/curl-8.0-1.el9.x86_64.rpm");
        let got = parse_snapshot_rpm_paths(&framed(&[&a, &b]), SNAP).expect("accepted");
        assert_eq!(got, vec![a, b]);
    }

    /// A snapshot with no rpm answers an empty listing, not a failure.
    #[test]
    fn an_empty_listing_is_not_a_payload_list() {
        assert!(parse_snapshot_rpm_paths(b"", SNAP)
            .expect("accepted")
            .is_empty());
    }

    /// Names with spaces and newlines survive NUL framing untouched: the path
    /// handed to `rm` is byte-identical to the path `find` reported.
    #[test]
    fn unusual_names_survive_nul_framing() {
        let a = format!(
            "{SNAP}/baseos-1111111111111111/packages/name with spaces-1.0-1.el9.x86_64.rpm"
        );
        let b = format!(
            "{SNAP}/baseos-1111111111111111/packages/name\nwith\nnewline-1.0-1.el9.x86_64.rpm"
        );
        let got = parse_snapshot_rpm_paths(&framed(&[&a, &b]), SNAP).expect("accepted");
        assert_eq!(got, vec![a, b]);
    }

    /// Every way a listed path can fail to be a plain rpm file inside this
    /// snapshot is rejected. A rejected listing blocks the run; it is never
    /// narrowed, skipped, or passed through to `rm`.
    #[test]
    fn rejects_everything_that_is_not_an_rpm_inside_the_snapshot() {
        let cases: Vec<(&str, Vec<u8>)> = vec![
            // the live cache itself
            (
                "live cache path",
                framed(&["/var/cache/dnf/baseos-1111111111111111/packages/x-1.0.rpm"]),
            ),
            // the snapshot root, with and without a trailing separator
            ("snapshot root", framed(&[SNAP])),
            (
                "snapshot root with separator",
                framed(&[&format!("{SNAP}/")]),
            ),
            // traversal out of the snapshot
            (
                "parent traversal",
                framed(&[&format!("{SNAP}/../escape.rpm")]),
            ),
            (
                "embedded parent traversal",
                framed(&[&format!("{SNAP}/a/../../escape.rpm")]),
            ),
            // a sibling whose name merely starts with the snapshot's
            (
                "sibling prefix",
                framed(&[&format!("{SNAP}-other/packages/x-1.0.rpm")]),
            ),
            // not an rpm payload
            (
                "repodata",
                framed(&[&format!(
                    "{SNAP}/baseos-1111111111111111/repodata/repomd.xml"
                )]),
            ),
            (
                "mirror list",
                framed(&[&format!("{SNAP}/baseos-1111111111111111/mirrorlist")]),
            ),
            // relative and empty
            ("relative path", framed(&["packages/x-1.0.rpm"])),
            ("empty entry", framed(&[""])),
            (
                "doubled NUL",
                framed(&[""]).into_iter().chain([0u8]).collect(),
            ),
            // framing defects
            (
                "no NUL terminator",
                format!("{SNAP}/a/packages/x-1.0.rpm").into_bytes(),
            ),
            // invalid UTF-8
            ("invalid utf-8", {
                let mut v = format!("{SNAP}/a/packages/").into_bytes();
                v.push(0xff);
                v.push(0x2e);
                v.extend_from_slice(b"rpm\0");
                v
            }),
        ];
        for (what, bytes) in cases {
            assert!(
                parse_snapshot_rpm_paths(&bytes, SNAP).is_err(),
                "must reject: {}",
                what
            );
        }
    }

    /// Layout does not restrict deletion to `packages/`: the existing rule
    /// admits any normalized descendant with the `.rpm` suffix, verbatim.
    #[test]
    fn accepts_rpm_descendants_without_a_packages_component() {
        let paths = [format!("{SNAP}/x.rpm"), format!("{SNAP}/repo/nested/x.rpm")];
        assert_eq!(
            parse_snapshot_rpm_paths(&framed(&[&paths[0], &paths[1]]), SNAP).unwrap(),
            paths
        );
        for path in [
            format!("{SNAP}/packages/repomd.xml"),
            format!("{SNAP}/x.rpm/metadata"),
            format!("{SNAP}/repo//x.rpm"),
            format!("{SNAP}/repo/./x.rpm"),
        ] {
            assert!(parse_snapshot_rpm_paths(&framed(&[&path]), SNAP).is_err());
        }
    }

    #[test]
    fn removal_batches_bound_operand_count_and_preserve_every_path() {
        for count in [0, 1, SNAPSHOT_RM_MAX_PATHS, SNAPSHOT_RM_MAX_PATHS + 1, 1025] {
            let paths: Vec<_> = (0..count).map(|i| format!("{SNAP}/{i}.rpm")).collect();
            let batches = snapshot_payload_removal_batches(&paths, "/root", true).unwrap();
            assert_eq!(batches.len(), count.div_ceil(SNAPSHOT_RM_MAX_PATHS));
            assert_eq!(
                batches
                    .iter()
                    .flat_map(|b| b.args[2..].iter().cloned())
                    .collect::<Vec<_>>(),
                paths
            );
            for b in batches {
                assert_eq!(&b.args[..2], &["-f", "--"]);
                assert!(b.sensitive);
                assert!(b.args.len() - 2 <= SNAPSHOT_RM_MAX_PATHS);
                for sudo in [false, true] {
                    assert!(
                        build_remote_command(&b, sudo, "/root").len() <= SNAPSHOT_RM_COMMAND_BYTES
                    );
                }
            }
        }
    }

    #[test]
    fn removal_batches_accept_exact_byte_limit_and_reject_one_byte_over() {
        let mut base = ExecRequest::new("/usr/bin/rm");
        base.args = vec!["-f".into(), "--".into()];
        base.env = baseline_env("/root".into());
        let overhead = build_remote_command(&base, true, "/root").len();
        let prefix = format!("{SNAP}/");
        let exact = format!(
            "{}{}.rpm",
            prefix,
            "x".repeat(SNAPSHOT_RM_COMMAND_BYTES - overhead - 3 - prefix.len() - 4)
        );
        let batches =
            snapshot_payload_removal_batches(std::slice::from_ref(&exact), "/root", false).unwrap();
        assert_eq!(
            build_remote_command(&batches[0], true, "/root").len(),
            SNAPSHOT_RM_COMMAND_BYTES
        );
        let over = format!("{prefix}x{}", &exact[prefix.len()..]);
        assert!(snapshot_payload_removal_batches(
            &[format!("{SNAP}/safe.rpm"), over],
            "/root",
            false
        )
        .is_err());
        assert!(snapshot_payload_removal_batches(
            &[exact],
            &"x".repeat(SNAPSHOT_RM_COMMAND_BYTES),
            false
        )
        .is_err());
    }

    #[test]
    fn removal_batches_bound_quoted_utf8_and_environment_bytes() {
        let paths: Vec<_> = (0..20)
            .map(|i| format!("{SNAP}/{}-{i}.rpm", "'\n\tあ\\".repeat(200)))
            .collect();
        let home = "/home/odd'home\nあ";
        let batches = snapshot_payload_removal_batches(&paths, home, false).unwrap();
        assert!(
            batches.len() > 1,
            "the byte limit must split below 128 operands"
        );
        assert_eq!(
            batches
                .iter()
                .flat_map(|b| b.args[2..].iter().cloned())
                .collect::<Vec<_>>(),
            paths
        );
        for b in batches {
            assert_eq!(b.env, baseline_env(home.into()));
            for sudo in [false, true] {
                assert!(build_remote_command(&b, sudo, home).len() <= SNAPSHOT_RM_COMMAND_BYTES);
            }
        }
    }
}

#[cfg(test)]
mod progress_wiring_tests {
    use super::*;

    #[test]
    fn progress_argv_is_added_only_when_a_reporter_reads_it() {
        assert_eq!(
            progress_argv(PackageBackend::Apt, true),
            &["-o", "APT::Status-Fd=1"][..]
        );
        assert!(
            progress_argv(PackageBackend::Apt, false).is_empty(),
            "a run without progress must keep the exact argv it had before"
        );
        assert!(
            progress_argv(PackageBackend::Dnf, true).is_empty(),
            "DNF has no machine-readable progress protocol (Phase 3)"
        );
        assert!(PackageBackend::Apt.progress_args() == &["-o", "APT::Status-Fd=1"][..]);
    }
}
