//! Stable reason codes of the plugin platform (plugin-platform §2.1).
//!
//! A code is the first token of a message or result reason
//! (`<code>: …`), so that no JSON key changes. Every code maps to an
//! existing exit code (DESIGN §33). v1.18.0 P1 emits `plugin_refused`,
//! `schema_refused` and `os_unsupported`; P3 (the first config type) adds the
//! publication-pipeline and effect-probe codes. `restored` and
//! `restore_unknown` stay reserved (Owner decision OD-P4), the SQL codes for
//! P6. All are listed so that `sinter plugin describe` and the Skills can
//! show one closed table.

/// The closed set of reason codes (plugin-platform §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReasonCode {
    /// Verification, trust, digest, registry or `requires_core` refused the
    /// plugin (exit 2).
    PluginRefused,
    /// No OS profile of the type matches the target's facts (exit 5 at the
    /// resource, no change; audit: error).
    OsUnsupported,
    /// A value, field or expansion the type does not allow (exit 2).
    SchemaRefused,
    /// A path outside the declared roots (P2).
    PathRefused,
    /// Observation failed (P2).
    ObserveFailed,
    /// The validator refused the staged tree (P2).
    ValidationFailed,
    /// The validator did not finish (P2).
    ValidationUnknown,
    /// Publication failed (P2).
    PublishFailed,
    /// Publication outcome unknown (P2).
    PublishUnknown,
    /// The handler failed (P2).
    ReloadFailed,
    /// The handler ran but the effect probe saw the old configuration (P2).
    ReloadNotEffective,
    /// The effect probe could not decide (P2).
    ReloadUnknown,
    /// Pre-image restored (only with Owner decision OD-P4).
    Restored,
    /// Restore could not be verified (only with Owner decision OD-P4).
    RestoreUnknown,
    /// Typed SQL policy refusal (P6).
    SqlRefused,
    /// Typed SQL statement error (P6).
    SqlFailed,
}

impl ReasonCode {
    pub const ALL: &'static [ReasonCode] = &[
        ReasonCode::PluginRefused,
        ReasonCode::OsUnsupported,
        ReasonCode::SchemaRefused,
        ReasonCode::PathRefused,
        ReasonCode::ObserveFailed,
        ReasonCode::ValidationFailed,
        ReasonCode::ValidationUnknown,
        ReasonCode::PublishFailed,
        ReasonCode::PublishUnknown,
        ReasonCode::ReloadFailed,
        ReasonCode::ReloadNotEffective,
        ReasonCode::ReloadUnknown,
        ReasonCode::Restored,
        ReasonCode::RestoreUnknown,
        ReasonCode::SqlRefused,
        ReasonCode::SqlFailed,
    ];

    /// The code as it appears in messages and reasons.
    pub fn as_str(self) -> &'static str {
        match self {
            ReasonCode::PluginRefused => "plugin_refused",
            ReasonCode::OsUnsupported => "os_unsupported",
            ReasonCode::SchemaRefused => "schema_refused",
            ReasonCode::PathRefused => "path_refused",
            ReasonCode::ObserveFailed => "observe_failed",
            ReasonCode::ValidationFailed => "validation_failed",
            ReasonCode::ValidationUnknown => "validation_unknown",
            ReasonCode::PublishFailed => "publish_failed",
            ReasonCode::PublishUnknown => "publish_unknown",
            ReasonCode::ReloadFailed => "reload_failed",
            ReasonCode::ReloadNotEffective => "reload_not_effective",
            ReasonCode::ReloadUnknown => "reload_unknown",
            ReasonCode::Restored => "restored",
            ReasonCode::RestoreUnknown => "restore_unknown",
            ReasonCode::SqlRefused => "sql_refused",
            ReasonCode::SqlFailed => "sql_failed",
        }
    }

    /// Whether this Sinter can produce the code. v1.18.0 P3 (the first
    /// config type, nginx 0.1.0) emits the publication-pipeline and
    /// effect-probe codes; `restored`/`restore_unknown` need the Owner
    /// decision OD-P4 and the SQL codes P6.
    pub fn emitted(self) -> bool {
        !matches!(
            self,
            ReasonCode::Restored
                | ReasonCode::RestoreUnknown
                | ReasonCode::SqlRefused
                | ReasonCode::SqlFailed
        )
    }

    /// `<code>: <message>`.
    pub fn msg(self, m: impl AsRef<str>) -> String {
        format!("{}: {}", self.as_str(), m.as_ref())
    }

    /// A load-time refusal (exit 2) whose message starts with the code.
    pub fn schema_error(self, m: impl AsRef<str>) -> crate::error::SinterError {
        crate::error::SinterError::schema(self.msg(m))
    }
}
