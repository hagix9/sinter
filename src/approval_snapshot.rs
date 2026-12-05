//! The snapshot an approval path hands from its re-plan to its apply
//! (v1.18.0 SR1; design `vars-facts-when-register-template.md` §11.8 and
//! `low3-approval-binding.md` §3.2 S2-5, S2-6).
//!
//! On an approval path (the local `apply --approval` and the operate
//! runner) a read-only re-plan is compared with the approval, then a second
//! run applies. Before SR1 the apply run collected the facts again and read
//! the controller files again, so `when` and `with` could see other values
//! than the re-plan that was compared with the approval. Now:
//!
//! * the re-plan is built with [`crate::engine::Engine::new_approval_replan`]:
//!   it always reads `boot.id` (whatever the recipe references) and fails
//!   closed when it cannot (`snapshot_host_unproven`), reads every
//!   controller file of the model before contact, and its report carries an
//!   [`ApprovalSnapshot`] ([`crate::engine::RunReport::approval_snapshot`]);
//! * the apply is built with [`crate::engine::Engine::new_approved_apply`],
//!   which takes the snapshot **by value** (there is no other way to build
//!   an approval-path apply: an apply run with an approval context and
//!   without a reused snapshot refuses to start, `snapshot_required`). It
//!   reads only `hostname` and `boot.id` and stops before any change when
//!   either differs (`snapshot_host_changed`), uses the snapshot's facts
//!   instead of collecting them, and checks that its model reads the very
//!   same controller files (the same bytes in memory) as the re-plan
//!   (`snapshot_mismatch`).
//!
//! The snapshot is controller memory only. It holds no probe (F3 is not
//! implemented). Nothing here is written, logged or digested.
//!
//! # The controller inputs of an approval path (v1.18.0 AB1, SR1 LOW-2)
//!
//! What an approval-path run reads on the controller while it runs is a
//! closed list, and each entry comes **only** from this snapshot in the
//! apply: the body of a `template` and the `source` of a `file`
//! ([`crate::ctlfile`], read once per load, before contact), and the
//! plaintext of an encrypted secret named by `content: { secret: … }`
//! (opened once by the re-plan, never again by the apply). The apply has no
//! other way to read any of them ([`crate::engine::Engine`]'s accessors refuse
//! with `snapshot_mismatch`), so a new kind of controller input cannot be
//! read by an apply unless it is added here. Every entry is bound to the
//! approval by the applied digest of its resource
//! ([`crate::approved_plan`]).

use crate::error::{Result, SinterError};
use crate::facts::FactSnapshot;
use std::collections::BTreeMap;
use std::sync::Arc;

/// What a re-plan of an approval path collected, for its apply. Not
/// `Clone`: one re-plan, one apply.
pub struct ApprovalSnapshot {
    facts: FactSnapshot,
    /// Resource id -> the controller file the re-plan's model read.
    files: BTreeMap<String, Arc<crate::ctlfile::ControllerFile>>,
    /// Resource id -> the decrypted secret the re-plan opened for it
    /// (AB1, SR1 LOW-2). Zeroized when the last holder drops it.
    secrets: BTreeMap<String, SecretBytes>,
}

/// The plaintext of one opened secret, shared within one approval path.
pub type SecretBytes = Arc<zeroize::Zeroizing<Vec<u8>>>;

impl std::fmt::Debug for ApprovalSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalSnapshot")
            .field("files", &self.files.len())
            .field("secrets", &self.secrets.len())
            .finish_non_exhaustive()
    }
}

/// The reason code of an approval path that cannot prove the host.
pub const HOST_UNPROVEN: &str = "snapshot_host_unproven";
/// The reason code of an apply on another host (or boot) than its re-plan.
pub const HOST_CHANGED: &str = "snapshot_host_changed";
/// The reason code of an apply whose model reads other controller files.
pub const MISMATCH: &str = "snapshot_mismatch";
/// The reason code of an approval-path apply built without a snapshot.
pub const REQUIRED: &str = "snapshot_required";

impl ApprovalSnapshot {
    /// The snapshot of a finished approval re-plan: its facts as collected
    /// when it connected, and every controller file its model read. Fails
    /// closed when `boot.id` is not known or a file was not read.
    pub(crate) fn from_replan(
        facts: FactSnapshot,
        model: &crate::model::Model,
        secrets: BTreeMap<String, SecretBytes>,
    ) -> Result<Self> {
        if facts.host_identity().0.is_none() {
            return Err(unproven());
        }
        let mut files = BTreeMap::new();
        for r in &model.resources {
            if let Some(cf) = &r.controller_file {
                let f = cf.loaded().ok_or_else(|| {
                    SinterError::apply(format!(
                        "{}: {}: the controller file was not read by the re-plan; nothing was changed",
                        MISMATCH, r.id
                    ))
                })?;
                files.insert(r.id.clone(), f);
            }
        }
        for id in secrets.keys() {
            if !model
                .resources
                .iter()
                .any(|r| &r.id == id && r.secret.is_some())
            {
                return Err(SinterError::apply(format!(
                    "{}: {}: a secret was opened for a resource that names none; nothing was changed",
                    MISMATCH, id
                )));
            }
        }
        Ok(ApprovalSnapshot {
            facts,
            files,
            secrets,
        })
    }

    /// The secrets the re-plan opened, by resource id.
    pub(crate) fn secrets(&self) -> &BTreeMap<String, SecretBytes> {
        &self.secrets
    }

    /// The facts as the re-plan collected them (generation 0).
    pub fn facts(&self) -> &FactSnapshot {
        &self.facts
    }

    /// How many controller files the snapshot holds.
    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    /// The model of the apply must read exactly the files of the re-plan:
    /// the same resources, each the very same bytes in memory (never a
    /// second read). Anything else stops before any change.
    pub(crate) fn check_model(&self, model: &crate::model::Model) -> Result<()> {
        let mut seen = 0usize;
        for r in &model.resources {
            let Some(cf) = &r.controller_file else {
                continue;
            };
            seen += 1;
            let same = match (cf.loaded(), self.files.get(&r.id)) {
                (Some(a), Some(b)) => Arc::ptr_eq(&a, b),
                _ => false,
            };
            if !same {
                return Err(SinterError::apply(format!(
                    "{}: {}: the apply would use another controller file than the re-plan compared with the approval; nothing was changed",
                    MISMATCH, r.id
                )));
            }
        }
        for id in self.secrets.keys() {
            if !model
                .resources
                .iter()
                .any(|r| &r.id == id && r.secret.is_some())
            {
                return Err(SinterError::apply(format!(
                    "{}: {}: the apply's recipe does not name the secret the re-plan opened; nothing was changed",
                    MISMATCH, id
                )));
            }
        }
        if seen != self.files.len() {
            return Err(SinterError::apply(format!(
                "{}: the apply's recipe does not read the controller files of the re-plan; nothing was changed",
                MISMATCH
            )));
        }
        Ok(())
    }

    /// The same-host check of the apply (design §11.8): `boot` and
    /// `hostname` as read by the apply right after it connected.
    pub(crate) fn check_host(&self, boot: Option<&str>, hostname: &str) -> Result<()> {
        let (want_boot, want_host) = self.facts.host_identity();
        let Some(want_boot) = want_boot else {
            return Err(unproven());
        };
        match boot {
            None => Err(SinterError::apply(format!(
                "{}: the target's boot.id could not be read by the apply, so it cannot be shown to be the host and boot the re-plan saw; nothing was changed",
                HOST_UNPROVEN
            ))),
            Some(b) if b != want_boot => Err(SinterError::apply(format!(
                "{}: the target rebooted (its boot.id differs) since the re-plan that was compared with the approval; nothing was changed, re-plan and approve again",
                HOST_CHANGED
            ))),
            Some(_) if hostname != want_host => Err(SinterError::apply(format!(
                "{}: the target's hostname differs from the re-plan that was compared with the approval; nothing was changed, re-plan and approve again",
                HOST_CHANGED
            ))),
            Some(_) => Ok(()),
        }
    }
}

fn unproven() -> SinterError {
    SinterError::apply(format!(
        "{}: the target's boot.id could not be read, so the apply cannot be shown to run on the host and boot the re-plan saw; an approval cannot be used on it; nothing was changed",
        HOST_UNPROVEN
    ))
}
