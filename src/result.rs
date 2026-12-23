#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Execution {
    NotRun,
    Succeeded,
    Failed,
    Indeterminate,
}

impl Execution {
    pub fn label(self) -> &'static str {
        match self {
            Execution::NotRun => "not_run",
            Execution::Succeeded => "succeeded",
            Execution::Failed => "failed",
            Execution::Indeterminate => "indeterminate",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    None,
    Changed,
    Possible,
}

impl Change {
    pub fn label(self) -> &'static str {
        match self {
            Change::None => "none",
            Change::Changed => "changed",
            Change::Possible => "possible",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verification {
    NotApplicable,
    NotPerformed,
    Verified,
    Failed,
    Unknown,
}

impl Verification {
    pub fn label(self) -> &'static str {
        match self {
            Verification::NotApplicable => "not_applicable",
            Verification::NotPerformed => "not_performed",
            Verification::Verified => "verified",
            Verification::Failed => "failed",
            Verification::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    Normal,
    SkippedByCondition,
    GuardSatisfied,
    BlockedByDependency,
    BlockedByFailFast,
}

impl Disposition {
    pub fn label(self) -> &'static str {
        match self {
            Disposition::Normal => "normal",
            Disposition::SkippedByCondition => "skipped_by_condition",
            Disposition::GuardSatisfied => "guard_satisfied",
            Disposition::BlockedByDependency => "blocked_by_dependency",
            Disposition::BlockedByFailFast => "blocked_by_fail_fast",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffBody {
    Text {
        removed: Vec<String>,
        added: Vec<String>,
    },
    Summary {
        current: String,
        desired: String,
    },
    Redacted,
}

#[derive(Debug, Clone)]
pub struct Diff {
    pub body: DiffBody,
}

/// The four-way result of a resource's `when` (v1.18.0 W1, design §4.5,
/// §12.3): what plan and apply did with it, recorded next to the result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConditionResult {
    True,
    False,
    /// A value the run could not know (a fact or probe that was not given,
    /// a resource result only apply produces). Never false.
    Unknown,
    /// The condition could not be evaluated (a type error, a missing key,
    /// a limit).
    Error,
}

impl ConditionResult {
    pub fn label(self) -> &'static str {
        match self {
            ConditionResult::True => "true",
            ConditionResult::False => "false",
            ConditionResult::Unknown => "unknown",
            ConditionResult::Error => "error",
        }
    }
}

/// Where the effective install-resolution value of a package came from
/// (v1.22.0 P2A-01, P2A-07).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallOptionSource {
    /// `--install-weak-deps` of `plan` / `apply`.
    CommandLine,
    /// The resource's own `install_weak_deps` / `install_recommends`.
    Recipe,
}

impl InstallOptionSource {
    pub fn label(self) -> &'static str {
        match self {
            InstallOptionSource::CommandLine => "command_line",
            InstallOptionSource::Recipe => "recipe",
        }
    }
}

/// What an install-resolution option did for one package resource of this
/// run (v1.22.0 P2A-01, P2A-07).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallOptionStatus {
    /// An install is planned (plan) or ran (apply) with the effective value.
    Applies,
    /// Nothing to install: the package is installed already, or the resource
    /// removes it. Nothing is ever removed because of the option.
    NothingToInstall,
    /// `--install-weak-deps` on an APT target: not applied (APT has
    /// `install_recommends` instead; the two are never mapped).
    NotAppliedAptTarget,
    /// `--install-weak-deps` and a package a plugin type installs: not
    /// applied (plugin types have their own validated argv).
    NotAppliedPluginType,
}

impl InstallOptionStatus {
    pub fn label(self) -> &'static str {
        match self {
            InstallOptionStatus::Applies => "applies",
            InstallOptionStatus::NothingToInstall => "nothing_to_install",
            InstallOptionStatus::NotAppliedAptTarget => "not_applied_apt_target",
            InstallOptionStatus::NotAppliedPluginType => "not_applied_plugin_type",
        }
    }

    /// Whether the value reached the package manager of this resource (or
    /// would have, had there been something to install).
    pub fn applied(self) -> bool {
        matches!(
            self,
            InstallOptionStatus::Applies | InstallOptionStatus::NothingToInstall
        )
    }
}

/// One install-resolution option of one package resource (v1.22.0
/// P2A-01, P2A-07): the effective value (`None` when it is not applied), its
/// source, the recipe's own value when it has one, and what it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstallOptionUse {
    pub effective: Option<bool>,
    pub source: InstallOptionSource,
    pub recipe: Option<bool>,
    pub status: InstallOptionStatus,
}

impl InstallOptionUse {
    pub fn to_json(&self) -> serde_json::Value {
        let mut v = serde_json::json!({
            "effective": self.effective,
            "source": self.source.label(),
            "status": self.status.label(),
        });
        if let Some(r) = self.recipe {
            v["recipe"] = serde_json::json!(r);
        }
        v
    }
}

/// The install-resolution options of one package resource of a run
/// (v1.22.0 P2A-01, P2A-07). Recorded only for a resource that has one (a
/// recipe value, or `--install-weak-deps`), so every other result keeps its
/// shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PackageInstallOptions {
    pub install_weak_deps: Option<InstallOptionUse>,
    pub install_recommends: Option<InstallOptionUse>,
}

impl PackageInstallOptions {
    pub fn is_empty(&self) -> bool {
        self.install_weak_deps.is_none() && self.install_recommends.is_none()
    }

    /// Once observation decided whether an install happens: an applied
    /// option of a resource that installs nothing has no effect.
    pub fn settle(&mut self, installs: bool) {
        for u in [&mut self.install_weak_deps, &mut self.install_recommends]
            .into_iter()
            .flatten()
        {
            if u.status == InstallOptionStatus::Applies && !installs {
                u.status = InstallOptionStatus::NothingToInstall;
            }
        }
    }
}

/// The record of one evaluated `when` (v1.18.0 W1): the result, a reason
/// code for `unknown` and `error` (never a value), and the names the
/// condition reads. `sensitive`: the names are withheld.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionRecord {
    pub result: ConditionResult,
    pub reason: Option<String>,
    pub inputs: Vec<String>,
    pub sensitive: bool,
}

impl ConditionRecord {
    /// `{ result, reason, inputs }`; the inputs of a sensitive condition are
    /// `"<redacted>"`.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "result": self.result.label(),
            "reason": self.reason,
            "inputs": if self.sensitive {
                serde_json::Value::String("<redacted>".to_string())
            } else {
                serde_json::json!(self.inputs)
            },
        })
    }
}

/// An SSH host key fingerprint in OpenSSH form: `SHA256:` followed by 43
/// unpadded standard base64 characters. Validated on construction, so a
/// [`PublicWarning`] can show it unredacted (MIG-R1-FINAL R3-01): no other
/// text, no control character and no line break can be carried in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshFingerprint(String);

impl SshFingerprint {
    pub fn parse(s: &str) -> Option<Self> {
        let b = s.strip_prefix("SHA256:")?;
        let ok = b.len() == 43
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/');
        ok.then(|| SshFingerprint(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Which key the target of a rebuilt-host recovery presents (MIG-R1-FINAL
/// W-01): the rebuilt key pinned in the recipe, or the recorded source key
/// (the host identity was already restored).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryKeyState {
    PinnedRebuiltKey,
    SourceKeyInPlace,
}

/// A safety warning whose text is built only from fixed wording and
/// validated public fields (MIG-R1-FINAL R3-01). It is shown in plan and
/// apply without `--verbose` and is never redacted, also for a sensitive
/// resource; free-form notes stay in `ResourceResult::notes` and keep their
/// redaction. No variant holds a free string: a note that merely looks like
/// a warning can never be shown through this path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicWarning {
    /// V19-MIG-20 F-13 (design §8.4 "plan repeats the list"): a `file`,
    /// `directory` or `link` that would be created, replaced or removed
    /// below a privileged location. `root` is one of the fixed labels of
    /// `restore_recipe::privileged_root`; the path itself is not shown (it
    /// may belong to a sensitive resource).
    PrivilegedPath { root: &'static str },
    /// V19-MIG-20 F-13: a `user` that would be created or changed with a
    /// membership-relevant group (`group` or `groups`), one of
    /// `operate::policy::PRIVILEGED_GROUPS`.
    PrivilegedAccount { group: &'static str },
    /// v1.19.0 OD-4 (c): a `user` or `group` name was resolved through the
    /// name service and the record it returned carries a different name
    /// (`case_only`: the names differ only in ASCII letter case). The id is
    /// used unchanged. The names are not part of the warning (they may
    /// belong to a sensitive resource); a note carries them when the
    /// resource is not sensitive.
    AccountNameMismatch { kind: &'static str, case_only: bool },
    /// v1.19.0 C: a `user` that would be changed and whose literal
    /// `groups_absent` names one of `operate::policy::PRIVILEGED_GROUPS`
    /// (removing a privileged membership). Only the fixed label is shown.
    PrivilegedMembershipRemoved { group: &'static str },
    /// A host identity file restored on the rebuilt-host recovery path.
    RebuiltHostRecovery {
        pinned: SshFingerprint,
        current: SshFingerprint,
        state: RecoveryKeyState,
    },
}

impl PublicWarning {
    pub fn kind(&self) -> &'static str {
        match self {
            PublicWarning::RebuiltHostRecovery { .. } => "rebuilt_host_recovery",
            PublicWarning::PrivilegedPath { .. } => "privileged_path",
            PublicWarning::PrivilegedAccount { .. } => "privileged_account",
            PublicWarning::AccountNameMismatch { .. } => "account_name_mismatch",
            PublicWarning::PrivilegedMembershipRemoved { .. } => "privileged_membership_removed",
        }
    }

    pub fn text(&self) -> String {
        match self {
            PublicWarning::PrivilegedPath { root } => format!(
                "WARNING: privileged path: this resource creates, replaces or removes a path \
                 below {}; review it before apply",
                root
            ),
            PublicWarning::PrivilegedAccount { group } => format!(
                "WARNING: privileged account: this user is created or changed with membership \
                 of the group {}; review it before apply",
                group
            ),
            PublicWarning::AccountNameMismatch { kind, case_only } => format!(
                "WARNING: account name mismatch: the name service answered a {} name with a \
                 record whose name {}; the numeric id of that record is used unchanged (no \
                 case folding); check that the recipe names the intended account",
                kind,
                if *case_only {
                    "differs only in letter case"
                } else {
                    "is different"
                }
            ),
            PublicWarning::PrivilegedMembershipRemoved { group } => format!(
                "WARNING: privileged membership removal: this user is changed and its \
                 groups_absent removes membership of the group {}; review it before apply",
                group
            ),
            PublicWarning::RebuiltHostRecovery {
                pinned,
                current,
                state: RecoveryKeyState::PinnedRebuiltKey,
            } => format!(
                "WARNING: rebuilt-host recovery: the source host identity is written onto the \
                 rebuilt host whose current SSH host key {} is the key pinned in the recipe \
                 ({}); machine_id: not compared; the same-host identity is not proven \
                 cryptographically (bound by the operator's known_hosts entry and the key \
                 pinned in the recipe)",
                current.as_str(),
                pinned.as_str()
            ),
            PublicWarning::RebuiltHostRecovery {
                pinned,
                current,
                state: RecoveryKeyState::SourceKeyInPlace,
            } => format!(
                "WARNING: rebuilt-host recovery: the current SSH host key {} is the recorded \
                 source key (the host identity is already in place); the rebuilt-target key \
                 pinned in the recipe is {}; machine_id: not compared; the same-host identity \
                 is not proven cryptographically (bound by the operator's known_hosts entry \
                 and the key pinned in the recipe)",
                current.as_str(),
                pinned.as_str()
            ),
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        match self {
            PublicWarning::PrivilegedPath { root } => serde_json::json!({
                "kind": self.kind(),
                "privileged_root": root,
                "text": self.text(),
            }),
            PublicWarning::PrivilegedAccount { group }
            | PublicWarning::PrivilegedMembershipRemoved { group } => serde_json::json!({
                "kind": self.kind(),
                "group": group,
                "text": self.text(),
            }),
            PublicWarning::AccountNameMismatch { kind, case_only } => serde_json::json!({
                "kind": self.kind(),
                "account_kind": kind,
                "case_only": case_only,
                "text": self.text(),
            }),
            PublicWarning::RebuiltHostRecovery {
                pinned,
                current,
                state,
            } => serde_json::json!({
                "kind": self.kind(),
                "pinned_target_ssh_host_key_sha256": pinned.as_str(),
                "current_ssh_host_key_sha256": current.as_str(),
                "current_key": match state {
                    RecoveryKeyState::PinnedRebuiltKey => "pinned_rebuilt_key",
                    RecoveryKeyState::SourceKeyInPlace => "source_key_in_place",
                },
                "text": self.text(),
            }),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResourceResult {
    pub id: String,
    pub type_: String,
    pub origin: String,
    pub execution: Execution,
    pub change: Change,
    pub verification: Verification,
    pub disposition: Disposition,
    pub reason: Option<String>,
    pub unknown: bool,
    pub sensitive: bool,
    pub diff: Option<Diff>,
    pub notes: Vec<String>,
    /// Public safety warnings (MIG-R1-FINAL R3-01), shown without
    /// `--verbose` and never redacted.
    pub warnings: Vec<PublicWarning>,
    pub handler_notifications: Vec<String>,
    pub loop_index: Option<usize>,
    /// v1.19.0 C (M-03): per `groups_absent` group of a `user` whose apply
    /// did not end verified after a removal was attempted, the result of its
    /// `gpasswd -d` and the membership re-observed (read-only) afterwards.
    /// Empty for every other result, so other results keep their shape.
    pub membership_removals: Vec<MembershipRemoval>,
}

/// v1.19.0 C (M-03): what the `gpasswd -d` of one `groups_absent` group
/// returned. A command result only: it says nothing about the membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalCommand {
    Succeeded,
    Failed,
    Indeterminate,
    /// Not run: an earlier removal failed first.
    NotRun,
}

impl RemovalCommand {
    pub fn label(self) -> &'static str {
        match self {
            RemovalCommand::Succeeded => "succeeded",
            RemovalCommand::Failed => "failed",
            RemovalCommand::Indeterminate => "indeterminate",
            RemovalCommand::NotRun => "not_run",
        }
    }
}

/// v1.19.0 C (M-03): the membership of one `groups_absent` group as
/// re-observed after the commands. `Unknown` when the re-observation
/// failed: never read as removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedMembership {
    /// Observed: not a member (or the group no longer exists).
    NotMember,
    /// Observed: still a member.
    Member,
    /// Not observed: the re-observation failed or was not conclusive.
    Unknown,
}

impl ObservedMembership {
    pub fn label(self) -> &'static str {
        match self {
            ObservedMembership::NotMember => "not_member",
            ObservedMembership::Member => "member",
            ObservedMembership::Unknown => "unknown",
        }
    }
}

/// v1.19.0 C (M-03): one `groups_absent` group of a removal that did not
/// end verified: the command result and the observed membership, kept
/// apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipRemoval {
    pub group: String,
    pub command: RemovalCommand,
    pub observed: ObservedMembership,
}

impl ResourceResult {
    pub fn skipped(id: &str, type_: &str, origin: &str) -> Self {
        ResourceResult {
            id: id.to_string(),
            type_: type_.to_string(),
            origin: origin.to_string(),
            execution: Execution::NotRun,
            change: Change::None,
            verification: Verification::NotPerformed,
            disposition: Disposition::SkippedByCondition,
            reason: Some("condition evaluated to false".to_string()),
            unknown: false,
            sensitive: false,
            diff: None,
            notes: Vec::new(),
            warnings: Vec::new(),
            handler_notifications: Vec::new(),
            loop_index: None,
            membership_removals: Vec::new(),
        }
    }

    /// Whether this result satisfies a dependent resource's dependency.
    pub fn satisfies_dependency(&self) -> bool {
        match self.disposition {
            Disposition::GuardSatisfied => true,
            Disposition::SkippedByCondition
            | Disposition::BlockedByDependency
            | Disposition::BlockedByFailFast => false,
            Disposition::Normal => {
                self.execution == Execution::Succeeded
                    && self.verification != Verification::Failed
                    && self.verification != Verification::Unknown
            }
        }
    }

    /// Whether this result represents an unresolved/unknown dependency rather
    /// than a definite block. In plan mode a command that was not executed is
    /// Unknown, so its dependents cannot be predicted either.
    pub fn is_unknown_dependency(&self) -> bool {
        self.unknown
            || (self.disposition == Disposition::Normal
                && self.execution == Execution::Succeeded
                && self.verification == Verification::Unknown)
    }

    pub fn is_failure(&self) -> bool {
        self.execution == Execution::Failed
    }

    pub fn is_indeterminate(&self) -> bool {
        self.execution == Execution::Indeterminate
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandlerOutcomeState {
    NotRun,
    Succeeded,
    Failed,
    Indeterminate,
}

#[derive(Debug, Clone)]
pub struct HandlerResult {
    pub id: String,
    /// The handler's type (reported as `type` in JSON output).
    pub kind: crate::ir::HandlerKind,
    pub service: String,
    pub action: String,
    pub state: HandlerOutcomeState,
    pub reason: Option<String>,
    pub sensitive: bool,
    /// A `plugin` handler's provenance (plugin and catalog id, version,
    /// SHA-256, operation); `None` for other handler types.
    pub provenance: Option<String>,
}

#[cfg(test)]
mod public_warning_tests {
    use super::*;

    /// MIG-R1-FINAL R3-01: only the exact OpenSSH SHA256 form is accepted, so
    /// a warning field cannot carry other text, line breaks or controls.
    #[test]
    fn ssh_fingerprint_accepts_only_the_openssh_sha256_form() {
        let good = format!("SHA256:{}", "A".repeat(42) + "w");
        assert_eq!(SshFingerprint::parse(&good).unwrap().as_str(), good);
        let b43 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123+/9";
        assert_eq!(b43.len(), 43);
        assert!(SshFingerprint::parse(&format!("SHA256:{}", b43)).is_some());
        for bad in [
            String::new(),
            "SHA256:".to_string(),
            format!("SHA256:{}", "A".repeat(42)),
            format!("SHA256:{}", "A".repeat(44)),
            format!("SHA256:{}=", "A".repeat(42)),
            format!("sha256:{}", "A".repeat(43)),
            format!("MD5:{}", "A".repeat(43)),
            format!(" SHA256:{}", "A".repeat(43)),
            format!("SHA256:{}\n", "A".repeat(42)),
            format!("SHA256:{}\u{1b}", "A".repeat(42)),
            format!("SHA256:{}-", "A".repeat(42)),
            format!("SHA256:{}_", "A".repeat(42)),
            format!("SHA256:{}é", "A".repeat(41)),
            format!("SHA256:{} x", "A".repeat(41)),
        ] {
            assert!(SshFingerprint::parse(&bad).is_none(), "{:?}", bad);
        }
    }

    #[test]
    fn warning_text_and_json_carry_only_fixed_wording_and_validated_fields() {
        let p = SshFingerprint::parse(&format!("SHA256:{}", "P".repeat(43))).unwrap();
        let c = SshFingerprint::parse(&format!("SHA256:{}", "C".repeat(43))).unwrap();
        for state in [
            RecoveryKeyState::PinnedRebuiltKey,
            RecoveryKeyState::SourceKeyInPlace,
        ] {
            let w = PublicWarning::RebuiltHostRecovery {
                pinned: p.clone(),
                current: c.clone(),
                state,
            };
            let t = w.text();
            assert!(t.starts_with("WARNING: rebuilt-host recovery:"), "{}", t);
            assert!(t.contains(p.as_str()) && t.contains(c.as_str()), "{}", t);
            assert!(t.contains("not proven cryptographically"), "{}", t);
            assert!(
                !t.contains('\n') && !t.chars().any(|ch| ch.is_control()),
                "{}",
                t
            );
            let j = w.to_json();
            assert_eq!(j["kind"], "rebuilt_host_recovery");
            assert_eq!(j["pinned_target_ssh_host_key_sha256"], p.as_str());
            assert_eq!(j["current_ssh_host_key_sha256"], c.as_str());
        }
    }
}
