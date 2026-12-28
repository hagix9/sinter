//! Local `group` and `user` resources.
//!
//! Scope (the reviewed contract, narrowed by the resource-type gap analysis):
//!
//! * local accounts only: every observation uses `getent -s files`, and an
//!   account that only another identity source (LDAP, SSSD, ...) provides is
//!   an error, never a create (a `useradd` would shadow it);
//! * only the dimensions a recipe names are managed; everything else is left
//!   alone;
//! * an existing account is never renumbered (uid/gid mismatch is refused),
//!   renamed, or have its home directory moved;
//! * supplementary membership in `groups` is additive and never removes; only
//!   the groups named in `groups_absent` are removed, one `gpasswd -d` each,
//!   never the primary group and never from a protected account;
//! * `absent` is `userdel`/`groupdel` without `-r`/`-f`; the home directory
//!   and mail spool are kept;
//! * every command is a fixed executable with explicit argv, never a shell,
//!   and every mutation goes through the engine's mutation permit;
//! * `password_hash` (a secret reference, never a literal) is set with
//!   `chpasswd -e` reading `name:hash` on standard input, compared in memory
//!   against `getent -s files shadow`, requires root (a root login or `--sudo`), and is never shown.

use crate::engine::{unknown_result, Engine, Mode};
use crate::error::{ErrorKind, Result, SinterError};
use crate::executor::{Completion, ExecRequest, Output};
use crate::expressions::EvalVal;
use crate::model::FrozenResource;
use crate::resources::{ev_bool, ev_int, ev_list_str, ev_str};
use crate::result::*;
use crate::targetfs::TargetFs;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const CHAGE: &str = "/usr/bin/chage";
const CHPASSWD: &str = "/usr/sbin/chpasswd";
const GROUPADD: &str = "/usr/sbin/groupadd";
const GROUPDEL: &str = "/usr/sbin/groupdel";
const USERADD: &str = "/usr/sbin/useradd";
const USERMOD: &str = "/usr/sbin/usermod";
const USERDEL: &str = "/usr/sbin/userdel";
/// v1.19.0 C (OD-4): removal of one supplementary membership,
/// `gpasswd -d USER GROUP`. The path is the shadow-utils / passwd package
/// location on the EL and Ubuntu families as documented; it is checked with
/// `test -x` before use and is NOT VERIFIED on a real host.
const GPASSWD: &str = "/usr/bin/gpasswd";

/// Largest id the kernel accepts for an account (`(uid_t)-1` is reserved).
const MAX_ID: i64 = 4_294_967_294;

// ---------------------------------------------------------------------------
// validation
// ---------------------------------------------------------------------------

/// A portable local account/group name: `[A-Za-z_][A-Za-z0-9_.-]*`, at most
/// 32 bytes. ASCII upper case is accepted and kept as written: Sinter never
/// lowercases or case-folds a name, and `OpsAdmin` and `opsadmin` are two
/// different accounts. Whether the target's account tools accept upper case
/// is the target OS's policy, reported as it refuses (Sinter never adds
/// `--badname`). Since v1.22.0 (safe-system-config-edit §2, GS-33) a `.`
/// is accepted inside a name (`first.last`): never first, so a name is
/// never `.`, `..` or a hidden-looking `.x`. Otherwise stricter than
/// shadow-utils on purpose: a name can never be numeric, begin with `-` (an
/// option) or `.`, or contain `$` `:` `,` `/` whitespace, a non-ASCII or a
/// control character that would corrupt a passwd/group record, a path or an
/// argv list.
pub(crate) fn valid_account_name(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 32 {
        return false;
    }
    if !(b[0].is_ascii_alphabetic() || b[0] == b'_') {
        return false;
    }
    b.iter()
        .all(|c| c.is_ascii_alphabetic() || c.is_ascii_digit() || matches!(*c, b'_' | b'-' | b'.'))
}

/// An absolute path usable as a passwd home or shell field: a valid Sinter
/// path that is not `/`, and contains none of the characters that would end
/// or corrupt a colon-separated record (`:`, newline, any control character).
pub(crate) fn valid_account_path(s: &str) -> bool {
    if s == "/" || crate::paths::validate_path(s).is_err() {
        return false;
    }
    !s.chars().any(|c| c == ':' || c == ',' || c.is_control())
}

/// Largest `comment` (GECOS) in bytes (v1.22.0 P2A-04).
pub(crate) const MAX_COMMENT: usize = 255;

/// The rule of [`valid_comment`] in words, for messages.
const COMMENT_RULE: &str =
    "printable ASCII only (no ':', no newline or other control character), at most 255 bytes";

/// v1.22.0 P2A-04: a `comment` (the GECOS field 5 of a passwd record, set
/// with `useradd -c` / `usermod -c`): at most [`MAX_COMMENT`] bytes of
/// printable ASCII (`0x20`-`0x7e`) without `:`, so it can neither end the
/// field nor the record. `,` is allowed (it separates the GECOS
/// sub-fields); the empty string empties the field. Non-ASCII text is not
/// accepted: how shadow-utils treats it differs between versions and was not
/// measured.
pub(crate) fn valid_comment(s: &str) -> bool {
    s.len() <= MAX_COMMENT && s.bytes().all(|b| (0x20..=0x7e).contains(&b) && b != b':')
}

/// Validate the literal, statically-known parts of an account `with` map.
/// Interpolated values are validated again after evaluation at run time.
pub(crate) fn validate_account_literals(
    kind: &str,
    with: &BTreeMap<String, crate::value::Value>,
    ctx: &str,
    redact: bool,
) -> std::result::Result<(), SinterError> {
    use crate::value::Value;
    let shown = |v: &str| {
        if redact {
            "(value redacted)".to_string()
        } else {
            format!("{:?}", v)
        }
    };
    let literal = |v: &Value| -> Option<String> {
        match v {
            Value::Str(s) if !crate::expressions::has_interpolation(s) => Some(s.clone()),
            _ => None,
        }
    };
    for key in ["gid", "uid"] {
        if let Some(v) = with.get(key) {
            match v {
                Value::Int(i) if (1..=MAX_ID).contains(i) => {}
                Value::Int(_) => {
                    return Err(SinterError::schema(format!(
                        "{}: {} must be between 1 and {}",
                        ctx, key, MAX_ID
                    )))
                }
                Value::Str(s) if crate::expressions::has_interpolation(s) => {}
                Value::Null => {}
                _ => {
                    return Err(SinterError::schema(format!(
                        "{}: {} must be an integer",
                        ctx, key
                    )))
                }
            }
        }
    }
    for key in ["system", "create_home"] {
        if let Some(v) = with.get(key) {
            match v {
                Value::Bool(_) | Value::Null => {}
                Value::Str(s) if crate::expressions::has_interpolation(s) => {}
                _ => {
                    return Err(SinterError::schema(format!(
                        "{}: {} must be a boolean",
                        ctx, key
                    )))
                }
            }
        }
    }
    if kind == "user" {
        if let Some(v) = with.get("password_hash") {
            // Only a secret reference: a hash is secret material and is never
            // written in a recipe, and there is no plaintext `password`.
            match crate::secret_source::content_shape(v) {
                Ok(crate::secret_source::ContentShape::Secret(_)) => {}
                _ => {
                    return Err(SinterError::schema(format!(
                        "{}: password_hash must be {{ secret: <path> }} (a hash is secret and is \
                         never written in a recipe)",
                        ctx
                    )))
                }
            }
            if matches!(with.get("state"), Some(Value::Str(s)) if s == "absent") {
                return Err(SinterError::schema(format!(
                    "{}: password_hash cannot be combined with state: absent",
                    ctx
                )));
            }
        }
        validate_password_fence_literals(with, ctx)?;
        validate_expires_literal(with, ctx, redact)?;
        match with.get("comment") {
            None | Some(Value::Null) => {}
            Some(v @ Value::Str(_)) => {
                if let Some(c) = literal(v) {
                    if !valid_comment(&c) {
                        return Err(SinterError::schema(format!(
                            "{}: comment must be {}, got {}",
                            ctx,
                            COMMENT_RULE,
                            shown(&c)
                        )));
                    }
                }
            }
            Some(_) => {
                return Err(SinterError::schema(format!(
                    "{}: comment must be a string",
                    ctx
                )))
            }
        }
        if let Some(v) = with.get("group") {
            if !matches!(v, Value::Null) {
                match v {
                    Value::Str(_) => {
                        if let Some(s) = literal(v) {
                            if !valid_account_name(&s) {
                                return Err(SinterError::schema(format!(
                                    "{}: group must be a valid group name, got {}",
                                    ctx,
                                    shown(&s)
                                )));
                            }
                        }
                    }
                    _ => {
                        return Err(SinterError::schema(format!(
                            "{}: group must be a group name string",
                            ctx
                        )))
                    }
                }
            }
        }
        for key in ["shell", "home"] {
            match with.get(key) {
                None | Some(Value::Null) => {}
                Some(v @ Value::Str(_)) => {
                    if let Some(s) = literal(v) {
                        if !valid_account_path(&s) {
                            return Err(SinterError::schema(format!(
                                "{}: {} must be an absolute path without ':' ',' or control characters, got {}",
                                ctx,
                                key,
                                shown(&s)
                            )));
                        }
                    }
                }
                Some(_) => {
                    return Err(SinterError::schema(format!(
                        "{}: {} must be an absolute path string",
                        ctx, key
                    )))
                }
            }
        }
        let groups = literal_group_list(with, "groups", ctx, &shown, &literal)?;
        if let (Some(seen), Some(Value::Str(p))) = (&groups, with.get("group")) {
            if seen.contains(p) {
                return Err(SinterError::schema(format!(
                    "{}: the primary group {} must not also be listed in groups",
                    ctx,
                    shown(p)
                )));
            }
        }
        // v1.19.0 C: `groups_absent` names the supplementary groups the user
        // must not be a member of (one `gpasswd -d` per group). Same type and
        // name rules as `groups`; an empty list removes nothing (there is no
        // "remove all"). Names are compared byte for byte.
        let absent = literal_group_list(with, "groups_absent", ctx, &shown, &literal)?;
        if !matches!(with.get("groups_absent"), None | Some(Value::Null))
            && matches!(with.get("state"), Some(Value::Str(s)) if s == "absent")
        {
            return Err(SinterError::schema(format!(
                "{}: groups_absent cannot be combined with state: absent",
                ctx
            )));
        }
        if let Some(absent) = &absent {
            if let Some(Value::Str(p)) = with.get("group") {
                if absent.contains(p) {
                    return Err(SinterError::schema(format!(
                        "{}: the primary group {} must not be listed in groups_absent (the primary \
                         group is never removed)",
                        ctx,
                        shown(p)
                    )));
                }
            }
            if let Some(g) = groups
                .as_ref()
                .and_then(|groups| absent.iter().find(|a| groups.contains(a)))
            {
                return Err(SinterError::schema(format!(
                    "{}: {} is listed in both groups and groups_absent",
                    ctx,
                    shown(g)
                )));
            }
        }
    }
    Ok(())
}

/// The literal entries of a `groups`-shaped key (`groups`, `groups_absent`):
/// a list of valid group names without repetition. Interpolated entries are
/// checked after evaluation and are not returned. `None` when the key is
/// absent, null or one interpolated string.
fn literal_group_list(
    with: &BTreeMap<String, crate::value::Value>,
    key: &str,
    ctx: &str,
    shown: &dyn Fn(&str) -> String,
    literal: &dyn Fn(&crate::value::Value) -> Option<String>,
) -> std::result::Result<Option<Vec<String>>, SinterError> {
    use crate::value::Value;
    match with.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::List(items)) => {
            let mut seen = Vec::new();
            for it in items {
                match it {
                    Value::Str(_) => {
                        if let Some(s) = literal(it) {
                            if !valid_account_name(&s) {
                                return Err(SinterError::schema(format!(
                                    "{}: {} entry must be a valid group name, got {}",
                                    ctx,
                                    key,
                                    shown(&s)
                                )));
                            }
                            if seen.contains(&s) {
                                return Err(SinterError::schema(format!(
                                    "{}: {} lists {} more than once",
                                    ctx,
                                    key,
                                    shown(&s)
                                )));
                            }
                            seen.push(s);
                        }
                    }
                    _ => {
                        return Err(SinterError::schema(format!(
                            "{}: {} entries must be group name strings",
                            ctx, key
                        )))
                    }
                }
            }
            Ok(Some(seen))
        }
        Some(Value::Str(s)) if crate::expressions::has_interpolation(s) => Ok(None),
        Some(_) => Err(SinterError::schema(format!(
            "{}: {} must be a list of group names",
            ctx, key
        ))),
    }
}

// ---------------------------------------------------------------------------
// password lock and aging (v1.18.0 MIG-E3, design
// `migration-collect-restore.md` §7.3)
// ---------------------------------------------------------------------------

/// The shadow aging fields 3–8 a `user` may declare in `password_aging`, in
/// record order. Field 9 (reserved) is never restored.
pub(crate) const AGING_FIELDS: [&str; 6] = [
    "last_change",
    "min_days",
    "max_days",
    "warn_days",
    "inactive_days",
    "expire_date",
];

/// v1.22.0 P2A-04: the aging fields `password_aging` may name without
/// `password_hash` (a non-empty subset; the others stay unmanaged).
pub(crate) const HASHLESS_AGING_FIELDS: [&str; 5] = [
    "min_days",
    "max_days",
    "warn_days",
    "inactive_days",
    "expire_date",
];

/// The plan dimension names of [`AGING_FIELDS`].
const AGING_DIMS: [&str; 6] = [
    "password_aging.last_change",
    "password_aging.min_days",
    "password_aging.max_days",
    "password_aging.warn_days",
    "password_aging.inactive_days",
    "password_aging.expire_date",
];

/// Largest value of an aging field (2^31 - 1).
const MAX_AGING: i64 = i32::MAX as i64;

/// Shadow fields 3–8: integers, `None` = empty field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Aging(pub [Option<i64>; 6]);

impl Aging {
    pub(crate) fn expire_date(&self) -> Option<i64> {
        self.0[5]
    }

    /// The first day PAM refuses the account because its password was not
    /// changed in time (`last_change` + `max_days` + `inactive_days`), as
    /// pam_unix computes it. `None`: no such day.
    fn inactive_from(&self) -> Option<i64> {
        match (self.0[0], self.0[2], self.0[4]) {
            (Some(last), Some(max), Some(inactive)) if last > 0 => Some(last + max + inactive + 1),
            _ => None,
        }
    }

    /// These fields with those of `want` that `managed` names in their place.
    fn with(&self, want: &Aging, managed: &[bool; 6]) -> Aging {
        let mut a = *self;
        for (i, m) in managed.iter().enumerate() {
            if *m {
                a.0[i] = want.0[i];
            }
        }
        a
    }

    /// Parse fields 3–8 of a shadow record (each empty or decimal digits).
    fn from_fields(f: &[&str]) -> Option<Aging> {
        if f.len() != 6 {
            return None;
        }
        let mut a = [None; 6];
        for (i, v) in f.iter().enumerate() {
            if v.is_empty() {
                continue;
            }
            if v.len() > 10 || !v.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let n: i64 = v.parse().ok()?;
            if n > MAX_AGING {
                return None;
            }
            a[i] = Some(n);
        }
        Some(Aging(a))
    }
}

/// How a value is written to `chage` (`-1` = empty field).
fn chage_value(v: Option<i64>) -> String {
    v.map(|n| n.to_string()).unwrap_or_else(|| "-1".to_string())
}

fn show_aging_value(v: Option<i64>) -> String {
    v.map(|n| n.to_string())
        .unwrap_or_else(|| "empty".to_string())
}

fn is_password_dim(d: &str) -> bool {
    d == "password_hash" || d == "password_locked" || d.starts_with("password_aging.")
}

/// Whether a shell is not one of the two that refuse every login.
pub(crate) fn login_shell(shell: &str) -> bool {
    !matches!(shell.rsplit('/').next(), Some("nologin" | "false"))
}

/// The dimension of `expires`: its own command, after every other one.
const EXPIRES_DIM: &str = "expires";

/// The literal `password_locked` (validated at load).
fn literal_lock(with: &BTreeMap<String, crate::value::Value>) -> Option<bool> {
    match with.get("password_locked") {
        Some(crate::value::Value::Bool(b)) => Some(*b),
        _ => None,
    }
}

/// Which of [`AGING_FIELDS`] the literal `password_aging` names (all six in
/// the restore form; a subset without `password_hash`).
fn literal_aging_managed(with: &BTreeMap<String, crate::value::Value>) -> [bool; 6] {
    let mut m = [false; 6];
    if let Some(crate::value::Value::Map(map)) = with.get("password_aging") {
        for (i, k) in AGING_FIELDS.iter().enumerate() {
            m[i] = map.contains_key(*k);
        }
    }
    m
}

/// The literal `password_aging` (validated at load).
fn literal_aging(with: &BTreeMap<String, crate::value::Value>) -> Option<Aging> {
    use crate::value::Value;
    let Some(Value::Map(m)) = with.get("password_aging") else {
        return None;
    };
    let mut a = [None; 6];
    for (i, k) in AGING_FIELDS.iter().enumerate() {
        a[i] = match m.get(*k) {
            Some(Value::Int(n)) if *n >= 0 => Some(*n),
            _ => None,
        };
    }
    Some(Aging(a))
}

/// `password_locked` and `password_aging` (design §7.3): optional, and only
/// literals are accepted (the value that runs is the value written).
///
/// With `password_hash` (the migration restore form) `password_aging` is a
/// map of exactly the six fields of [`AGING_FIELDS`] (the five others when
/// `expires` declares the expiry), each an integer 0..=2^31-1, or `-1`/`null`
/// for an empty field, applied under the expiry fence. `expire_date` is a day
/// `expires` could name ([`LAST_DAY`]).
///
/// Without `password_hash` (v1.22.0 P2A-04) both manage an account whose
/// password Sinter does not set: `password_aging` names a non-empty subset
/// of [`HASHLESS_AGING_FIELDS`] (only the named fields are managed;
/// `last_change` records when a password was set and belongs to the restore
/// form), and they are applied without the fence ([`Engine::run_lock_aging`]).
/// Neither is accepted with `state: absent`.
fn validate_password_fence_literals(
    with: &BTreeMap<String, crate::value::Value>,
    ctx: &str,
) -> std::result::Result<(), SinterError> {
    use crate::value::Value;
    let hashless = !with.contains_key("password_hash");
    for key in ["password_locked", "password_aging"] {
        if with.contains_key(key)
            && matches!(with.get("state"), Some(Value::Str(s)) if s == "absent")
        {
            return Err(SinterError::schema(format!(
                "{}: {} cannot be combined with state: absent",
                ctx, key
            )));
        }
    }
    if let Some(v) = with.get("password_locked") {
        if !matches!(v, Value::Bool(_)) {
            return Err(SinterError::schema(format!(
                "{}: password_locked must be the literal true or false",
                ctx
            )));
        }
    }
    if let Some(v) = with.get("password_aging") {
        let Value::Map(m) = v else {
            return Err(SinterError::schema(format!(
                "{}: password_aging must be a map of {}",
                ctx,
                AGING_FIELDS.join(", ")
            )));
        };
        if hashless {
            if m.is_empty()
                || !m
                    .keys()
                    .all(|k| HASHLESS_AGING_FIELDS.contains(&k.as_str()))
            {
                return Err(SinterError::schema(format!(
                    "{}: password_aging without password_hash must name one or more of {} \
                     (last_change only with password_hash)",
                    ctx,
                    HASHLESS_AGING_FIELDS.join(", ")
                )));
            }
        } else {
            // `expires` declares the sixth field; both at once is refused by
            // `validate_expires_literal`.
            let expires = !matches!(with.get("expires"), None | Some(Value::Null));
            let required = if expires && !m.contains_key("expire_date") {
                &AGING_FIELDS[..5]
            } else {
                &AGING_FIELDS[..]
            };
            if m.len() != required.len() || !required.iter().all(|k| m.contains_key(*k)) {
                return Err(SinterError::schema(format!(
                    "{}: password_aging must name exactly {} (expire_date is left out when \
                     expires is declared)",
                    ctx,
                    AGING_FIELDS.join(", ")
                )));
            }
        }
        if let Some(Value::Int(n)) = m.get("expire_date") {
            if *n == 0 || *n > LAST_DAY {
                return Err(SinterError::schema(format!(
                    "{}: password_aging.expire_date {} is not a usable day: it counts days (not \
                     seconds) since 1970-01-01, from 1 to {} (9999-12-31); 0 is read differently \
                     by different programs. Use expires with a date YYYY-MM-DD, never or expired \
                     instead, or -1/null for no expiry",
                    ctx, n, LAST_DAY
                )));
            }
        }
        for (k, v) in m {
            match v {
                Value::Null => {}
                Value::Int(n) if *n == -1 || (0..=MAX_AGING).contains(n) => {}
                _ => {
                    return Err(SinterError::schema(format!(
                    "{}: password_aging.{} must be an integer 0..{} or -1/null for an empty field",
                    ctx, k, MAX_AGING
                )))
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// account expiry (v1.25.0, design `v1.25.0/r1-features-accounts-selinux.md` §1)
// ---------------------------------------------------------------------------

/// The expiry of the account (shadow field 8) a `user` declares with
/// `expires`. Not the expiry of the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Expiry {
    /// No expiry date.
    Never,
    /// Unusable now: any date that is not in the future.
    Expired,
    /// The first day (since 1970-01-01, UTC) the account cannot be used.
    On(i64),
}

/// The rule of [`parse_expiry`] in words, for messages.
const EXPIRES_RULE: &str = "a date YYYY-MM-DD, never or expired";

/// The day `Expiry::Expired` sets when the account is not expired yet: the
/// one the expiry fence uses (0 is ambiguous, shadow(5)).
const EXPIRED_DAY: i64 = 1;

/// 9999-12-31, the last day `YYYY-MM-DD` can name.
pub(crate) const LAST_DAY: i64 = 2_932_896;

/// Groups whose members administer a host by the defaults of the supported
/// systems (`%wheel` / `%sudo`; `%admin` on older Ubuntu).
const ADMIN_GROUPS: [&str; 3] = ["wheel", "sudo", "admin"];

/// `YYYY-MM-DD` of a day number.
pub(crate) fn day_text(day: i64) -> String {
    let s = crate::backup::utc_stamp(day.max(0) as u64 * 86_400);
    let n = s.find('T').unwrap_or(8);
    format!("{}-{}-{}", &s[..n - 4], &s[n - 4..n - 2], &s[n - 2..n])
}

pub(crate) fn parse_expiry(s: &str) -> Option<Expiry> {
    match s {
        "never" => Some(Expiry::Never),
        "expired" => Some(Expiry::Expired),
        _ => {
            let secs = crate::plugin::probe::timestamp_epoch(&format!("{} 00:00:00 +0000", s))?;
            let day = secs.div_euclid(86_400);
            // The round trip refuses a day the month does not have.
            (day > 0 && day_text(day) == s).then_some(Expiry::On(day))
        }
    }
}

fn show_expiry(day: Option<i64>) -> String {
    day.map(day_text).unwrap_or_else(|| "never".to_string())
}

impl Expiry {
    fn text(self) -> String {
        match self {
            Expiry::Never => "never".to_string(),
            Expiry::Expired => "expired".to_string(),
            Expiry::On(d) => day_text(d),
        }
    }

    /// The declared field 8 of `password_aging`.
    fn of_field(day: Option<i64>) -> Expiry {
        day.map_or(Expiry::Never, Expiry::On)
    }

    /// The value of field 8 that is written.
    fn field(self) -> Option<i64> {
        match self {
            Expiry::Never => None,
            Expiry::Expired => Some(EXPIRED_DAY),
            Expiry::On(d) => Some(d),
        }
    }

    /// Whether the stored field 8 already is what is declared. `today` is
    /// the host's day, needed for `expired` only.
    fn met(self, field: Option<i64>, today: Option<i64>) -> bool {
        match (self, field, today) {
            (Expiry::Expired, Some(d), Some(t)) => d > 0 && d <= t,
            (Expiry::Expired, _, _) => false,
            _ => self.field() == field,
        }
    }
}

/// `expires` as written: a date, `never` or `expired`; an expression is
/// checked once it is evaluated.
fn validate_expires_literal(
    with: &BTreeMap<String, crate::value::Value>,
    ctx: &str,
    redact: bool,
) -> std::result::Result<(), SinterError> {
    use crate::value::Value;
    match with.get("expires") {
        None | Some(Value::Null) => return Ok(()),
        Some(Value::Str(s)) if crate::expressions::has_interpolation(s) => {}
        Some(Value::Str(s)) if parse_expiry(s).is_some() => {}
        Some(v) => {
            return Err(SinterError::schema(format!(
                "{}: expires must be {}{}",
                ctx,
                EXPIRES_RULE,
                match v {
                    Value::Str(s) if !redact => format!(", got {:?}", s),
                    _ => String::new(),
                }
            )))
        }
    }
    if matches!(with.get("state"), Some(Value::Str(s)) if s == "absent") {
        return Err(SinterError::schema(format!(
            "{}: expires cannot be combined with state: absent",
            ctx
        )));
    }
    if matches!(with.get("password_aging"), Some(Value::Map(m)) if m.contains_key("expire_date")) {
        return Err(SinterError::schema(format!(
            "{}: expires and password_aging.expire_date set the same field; declare one of them \
             (with expires, leave expire_date out of password_aging)",
            ctx
        )));
    }
    Ok(())
}

/// Operating systems on which the `chage` / `usermod -L` forms of the expiry
/// fence were measured (design §5.6, §7.3, NV-R2; MIG-R1 F-36): `(os.id, major
/// version, architecture)`.
/// Elsewhere `password_locked` / `password_aging` refuse the user and the
/// hash is not applied either (a restore that dropped expiry or lock would
/// widen login). Rocky Linux 10.2 aarch64 (shadow-utils 4.15.0, sudo 1.9.17)
/// was measured on 2026-12-06: `chpasswd -e` rewrites a locked field as
/// unlocked and resets the last-change day (hence steps 3 and 4), and
/// `chage -E 1` denies publickey SSH and NOPASSWD sudo at the PAM account
/// stage.
pub(crate) const FENCE_MEASURED_OS: &[(&str, &str, &str)] = &[
    ("rocky", "10", "aarch64"),
    // v1.20.0 NR-12, 2026-12-19, Rocky Linux 10.3
    ("rocky", "10", "x86_64"),
    // v1.20.0 NR-12, 2026-12-19, Ubuntu 26.04 (sudo-rs: --sudo stays refused)
    ("ubuntu", "26.04", "x86_64"),
    // v1.20.0 NR-12, 2026-12-19, Ubuntu 24.04
    ("ubuntu", "24.04", "x86_64"),
    // v1.20.0 NR-12, 2026-12-19, AlmaLinux 10.3
    ("almalinux", "10", "x86_64"),
    // v1.20.0 NR-12, 2026-12-19, Rocky Linux 9.9 ($y$ hashes stay refused on EL 9)
    ("rocky", "9", "x86_64"),
    // v1.20.0 NR-12, 2026-12-19, AlmaLinux 9.9 ($y$ hashes stay refused on EL 9)
    ("almalinux", "9", "x86_64"),
    // v1.21.1 R1, 2026-12-21, Rocky Linux 8.10 (Hyper-V); RHEL 8 is not measured and stays refused
    ("rocky", "8", "x86_64"),
    // v1.21.1 R1, 2026-12-21, AlmaLinux 8.10 (Hyper-V)
    ("almalinux", "8", "x86_64"),
    // v1.22.0, 2026-12-24, RHEL 9.9 (Hyper-V; $y$ hashes stay refused on EL 9)
    ("rhel", "9", "x86_64"),
    // v1.22.0, 2026-12-24, RHEL 10.3 (Hyper-V)
    ("rhel", "10", "x86_64"),
];

/// The fixed refusal of the expiry fence for the connection account, the
/// `--sudo` invoker, uid 0 or an undeterminable connection account (design
/// §7.3, R2 RH-1). No option relaxes it.
pub(crate) const FENCE_ACCOUNT_REFUSAL: &str = "the expiry fence cannot be applied to the account \
     used to connect or to uid 0; nothing was changed. Connect with another administrative account \
     and run plan/apply again, or set the password, lock and aging at the console with \
     chpasswd -e, usermod -L and chage";

/// The plan/audit note for a locked account whose hash already matches while
/// `password_locked: false` is declared (design §7.3, R2 RL-4).
pub(crate) const NEVER_UNLOCKS_NOTE: &str =
    "password_locked: not applied: account is locked; Sinter never unlocks";

/// The note of a failed fence step (design §7.3) when `password_aging` or
/// `expires` is declared: a re-run sets the declared expiry at step 5.
const FENCE_LEFT_EXPIRED: &str = "the account was left expired (expiry fence up) and cannot log \
     in; fix the cause and run apply again, which repeats the fence and ends with the recorded \
     lock and expiry. Do not lift the fence by hand with chage -E -1: the new hash might be left \
     unlocked";

/// The note of a failed fence step without `password_aging` (V19-MIG-20
/// F-11, MIG-E audit C L-2): step 5 restores the expiry observed just before
/// step 1, which on a re-run is the fence's own, so a re-run alone keeps the
/// account expired. Only a hand-written recipe can lack the aging
/// (restore-recipe always emits it).
const FENCE_LEFT_EXPIRED_NO_AGING: &str = "the account was left expired (expiry fence up) and \
     cannot log in; the recipe declares no password_aging, so running apply again keeps the \
     expiry it observes, which is now the fence's: fix the cause, declare password_aging with \
     the intended expire_date and run apply again. Do not lift the fence by hand with chage -E \
     -1: the new hash might be left unlocked";

// ---------------------------------------------------------------------------
// desired state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) struct GroupDesired {
    pub name: String,
    pub present: bool,
    pub gid: Option<u32>,
    pub system: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct UserDesired {
    pub name: String,
    pub present: bool,
    pub uid: Option<u32>,
    pub group: Option<String>,
    pub groups: Vec<String>,
    /// v1.19.0 C: supplementary groups the user must not be a member of
    /// (`groups_absent`). Empty when not declared or declared empty.
    pub groups_absent: Vec<String>,
    pub shell: Option<String>,
    pub home: Option<String>,
    /// v1.22.0 P2A-04: the GECOS field (`comment`), when declared.
    pub comment: Option<String>,
    /// v1.25.0: the expiry of the account (`expires`), when declared.
    pub expires: Option<Expiry>,
    pub create_home: bool,
    pub system: bool,
}

fn desired_state(vals: &BTreeMap<String, EvalVal>, id: &str, kind: &str) -> Result<bool> {
    match ev_str(vals, "state")?.map(|(s, _)| s).as_deref() {
        None | Some("present") => Ok(true),
        Some("absent") => Ok(false),
        Some(_) => Err(SinterError::apply(format!(
            "{}: {} state must resolve to present or absent",
            id, kind
        ))),
    }
}

fn desired_id(vals: &BTreeMap<String, EvalVal>, id: &str, key: &str) -> Result<Option<u32>> {
    match ev_int(vals, key)? {
        None => Ok(None),
        Some(i) if (1..=MAX_ID).contains(&i) => Ok(Some(i as u32)),
        Some(_) => Err(SinterError::apply(format!(
            "{}: {} must be between 1 and {}",
            id, key, MAX_ID
        ))),
    }
}

fn desired_name(v: &str, id: &str, what: &str, sensitive: bool) -> Result<String> {
    if valid_account_name(v) {
        Ok(v.to_string())
    } else if sensitive {
        Err(SinterError::apply(format!(
            "{}: {} is not a valid account name (value redacted)",
            id, what
        )))
    } else {
        Err(SinterError::apply(format!(
            "{}: {} {:?} is not a valid account name",
            id, what, v
        )))
    }
}

fn desired_path(
    vals: &BTreeMap<String, EvalVal>,
    id: &str,
    key: &str,
    sensitive: bool,
) -> Result<Option<String>> {
    match ev_str(vals, key)? {
        None => Ok(None),
        Some((p, _)) if valid_account_path(&p) => Ok(Some(p)),
        Some(_) if sensitive => Err(SinterError::apply(format!(
            "{}: {} is not a valid absolute path (value redacted)",
            id, key
        ))),
        Some((p, _)) => Err(SinterError::apply(format!(
            "{}: {} {:?} is not a valid absolute path (no ':' ',' or control characters)",
            id, key, p
        ))),
    }
}

/// v1.22.0 P2A-04: the evaluated `comment` (GECOS), held to
/// [`valid_comment`] like a literal is at load.
fn desired_comment(
    vals: &BTreeMap<String, EvalVal>,
    id: &str,
    sensitive: bool,
) -> Result<Option<String>> {
    match ev_str(vals, "comment")? {
        None => Ok(None),
        Some((c, _)) if valid_comment(&c) => Ok(Some(c)),
        Some(_) if sensitive => Err(SinterError::apply(format!(
            "{}: comment is not a valid GECOS comment (value redacted)",
            id
        ))),
        Some((c, _)) => Err(SinterError::apply(format!(
            "{}: comment {:?} is not a valid GECOS comment ({})",
            id, c, COMMENT_RULE
        ))),
    }
}

/// The evaluated `expires`, held to the rule of a literal.
fn desired_expiry(
    vals: &BTreeMap<String, EvalVal>,
    id: &str,
    sensitive: bool,
) -> Result<Option<Expiry>> {
    let Some((s, _)) = ev_str(vals, "expires")? else {
        return Ok(None);
    };
    parse_expiry(&s).map(Some).ok_or_else(|| {
        SinterError::apply(format!(
            "{}: expires must be {}{}",
            id,
            EXPIRES_RULE,
            if sensitive {
                " (value redacted)".to_string()
            } else {
                format!(", got {:?}", s)
            }
        ))
    })
}

pub(crate) fn group_desired(
    res: &FrozenResource,
    vals: &BTreeMap<String, EvalVal>,
    sensitive: bool,
) -> Result<GroupDesired> {
    let name = res
        .account_name
        .clone()
        .ok_or_else(|| SinterError::schema(format!("{}: group missing name", res.id)))?;
    let name = desired_name(&name, &res.id, "group name", sensitive)?;
    Ok(GroupDesired {
        name,
        present: desired_state(vals, &res.id, "group")?,
        gid: desired_id(vals, &res.id, "gid")?,
        system: ev_bool(vals, "system")?.unwrap_or(false),
    })
}

pub(crate) fn user_desired(
    res: &FrozenResource,
    vals: &BTreeMap<String, EvalVal>,
    sensitive: bool,
) -> Result<UserDesired> {
    let name = res
        .account_name
        .clone()
        .ok_or_else(|| SinterError::schema(format!("{}: user missing name", res.id)))?;
    let name = desired_name(&name, &res.id, "user name", sensitive)?;
    let group = match ev_str(vals, "group")? {
        None => None,
        Some((g, _)) => Some(desired_name(&g, &res.id, "primary group", sensitive)?),
    };
    let mut groups: Vec<String> = Vec::new();
    if let Some((list, _)) = ev_list_str(vals, "groups")? {
        for g in list {
            let g = desired_name(&g, &res.id, "supplementary group", sensitive)?;
            if groups.contains(&g) {
                return Err(SinterError::apply(format!(
                    "{}: groups lists a group more than once",
                    res.id
                )));
            }
            groups.push(g);
        }
    }
    if let Some(p) = &group {
        if groups.contains(p) {
            return Err(SinterError::apply(format!(
                "{}: the primary group must not also be listed in groups",
                res.id
            )));
        }
    }
    let present = desired_state(vals, &res.id, "user")?;
    // v1.19.0 C: the evaluated `groups_absent`, checked like `groups` (the
    // literal parts were checked at validation; this also covers
    // interpolated values). Byte-exact comparisons only.
    let mut groups_absent: Vec<String> = Vec::new();
    if let Some((list, _)) = ev_list_str(vals, "groups_absent")? {
        if !present {
            return Err(SinterError::apply(format!(
                "{}: groups_absent cannot be combined with state: absent",
                res.id
            )));
        }
        for g in list {
            let g = desired_name(&g, &res.id, "group in groups_absent", sensitive)?;
            if groups_absent.contains(&g) {
                return Err(SinterError::apply(format!(
                    "{}: groups_absent lists a group more than once",
                    res.id
                )));
            }
            if groups.contains(&g) {
                return Err(SinterError::apply(format!(
                    "{}: a group is listed in both groups and groups_absent",
                    res.id
                )));
            }
            if group.as_ref() == Some(&g) {
                return Err(SinterError::apply(format!(
                    "{}: the primary group must not be listed in groups_absent (the primary group \
                     is never removed)",
                    res.id
                )));
            }
            groups_absent.push(g);
        }
    }
    let expires = desired_expiry(vals, &res.id, sensitive)?;
    if expires.is_some() && !present {
        return Err(SinterError::apply(format!(
            "{}: expires cannot be combined with state: absent",
            res.id
        )));
    }
    Ok(UserDesired {
        name,
        present,
        uid: desired_id(vals, &res.id, "uid")?,
        group,
        groups,
        groups_absent,
        shell: desired_path(vals, &res.id, "shell", sensitive)?,
        home: desired_path(vals, &res.id, "home", sensitive)?,
        comment: desired_comment(vals, &res.id, sensitive)?,
        expires,
        create_home: ev_bool(vals, "create_home")?.unwrap_or(false),
        system: ev_bool(vals, "system")?.unwrap_or(false),
    })
}

/// The declared password hash of a user (secret material).
#[derive(Clone)]
pub(crate) struct PasswordSpec {
    /// The declared hash; `None` for a user that declares
    /// `password_locked`/`password_aging` without `password_hash` (v1.22.0
    /// P2A-04: the password itself is not managed).
    pub hash: Option<Zeroizing<String>>,
    /// `password_locked` (design §7.3); `None` when not declared.
    pub locked: Option<bool>,
    /// `password_aging` (design §7.3); `None` when not declared.
    pub aging: Option<Aging>,
    /// Which fields of `aging` are managed (all six with a hash; the named
    /// subset without one).
    pub aging_managed: [bool; 6],
}

impl PasswordSpec {
    /// Whether changes to this password go through the expiry fence: only
    /// when a hash is declared together with `password_locked` or
    /// `password_aging` (a recipe with `password_hash` alone keeps the
    /// existing behaviour; without a hash nothing is set that the fence
    /// would have to cover).
    pub(crate) fn fenced(&self) -> bool {
        self.hash.is_some() && (self.locked.is_some() || self.aging.is_some())
    }

    /// v1.22.0 P2A-04: the lock and/or aging of an account whose password
    /// Sinter does not manage.
    pub(crate) fn hashless(&self) -> bool {
        self.hash.is_none()
    }
}

impl std::fmt::Debug for PasswordSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PasswordSpec([redacted])")
    }
}

// ---------------------------------------------------------------------------
// observation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupRec {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UserRec {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
    /// Field 5 (GECOS, the comment), byte for byte (v1.22.0 P2A-04).
    pub gecos: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Lookup<T> {
    /// No local record, and no other identity source answers either.
    Absent,
    /// A record in the local database.
    Local(T),
    /// Not in the local database, but another identity source (NSS) has it.
    NssOnly,
}

/// A decimal id: ASCII digits only (`"+5"` is not an id).
fn parse_id(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn parse_group_line(line: &str) -> Option<GroupRec> {
    let f: Vec<&str> = line.split(':').collect();
    if f.len() != 4 || f[0].is_empty() {
        return None;
    }
    Some(GroupRec {
        name: f[0].to_string(),
        gid: parse_id(f[2])?,
        members: f[3]
            .split(',')
            .filter(|m| !m.is_empty())
            .map(String::from)
            .collect(),
    })
}

fn parse_user_line(line: &str) -> Option<UserRec> {
    let f: Vec<&str> = line.split(':').collect();
    if f.len() != 7 || f[0].is_empty() {
        return None;
    }
    Some(UserRec {
        name: f[0].to_string(),
        uid: parse_id(f[2])?,
        gid: parse_id(f[3])?,
        home: f[5].to_string(),
        shell: f[6].to_string(),
        gecos: f[4].to_string(),
    })
}

fn shown(key: &str, sensitive: bool) -> &str {
    if sensitive {
        "[redacted]"
    } else {
        key
    }
}

/// One strict record from a `getent` capture: complete, valid UTF-8, no
/// diagnostic, exactly one newline-terminated line.
fn single_record<'a>(out: &'a Output, what: &str) -> Result<&'a str> {
    if out.stdout_truncated || out.stderr_truncated {
        return Err(SinterError::apply(format!(
            "account lookup for {} captured truncated output: the result is incomplete",
            what
        )));
    }
    if !out.stderr.is_empty() {
        return Err(SinterError::apply(format!(
            "account lookup for {} returned an unexpected diagnostic",
            what
        )));
    }
    let text = std::str::from_utf8(&out.stdout).map_err(|_| {
        SinterError::apply(format!(
            "account lookup for {} captured invalid UTF-8 output",
            what
        ))
    })?;
    let line = text.strip_suffix('\n').ok_or_else(|| {
        SinterError::apply(format!(
            "account lookup for {} returned an unterminated record",
            what
        ))
    })?;
    if line.is_empty() || line.contains('\n') || line.contains('\r') {
        return Err(SinterError::apply(format!(
            "account lookup for {} did not return exactly one record",
            what
        )));
    }
    Ok(line)
}

fn lookup_failure(what: &str, out: &Output) -> SinterError {
    match &out.completion {
        Completion::Indeterminate { reason, .. } => SinterError::indeterminate(format!(
            "account lookup for {} did not complete: {}",
            what, reason
        )),
        Completion::Signaled(s) => SinterError::apply(format!(
            "account lookup for {} terminated by signal {}",
            what, s
        )),
        Completion::Exited(c) => SinterError::apply(format!(
            "account lookup for {} failed unexpectedly (exit {})",
            what, c
        )),
    }
}

/// Look one record up: local database first (`getent -s files`), then, only
/// when the local database has no such record, the NSS-wide answer to tell a
/// true absence from an externally provided account. Exit status 2 is
/// getent's only "key not found"; every other failure is an observation
/// error, never an absence.
fn lookup<T>(
    fs: &mut TargetFs,
    database: &str,
    key: &str,
    sensitive: bool,
    parse: fn(&str) -> Option<T>,
    key_matches: impl Fn(&T) -> bool,
) -> Result<Lookup<T>> {
    let what = shown(key, sensitive);
    let out = fs.account_getent(true, database, Some(key), sensitive)?;
    match out.completion {
        Completion::Exited(0) => {
            let line = single_record(&out, what)?;
            let rec = parse(line).ok_or_else(|| {
                SinterError::apply(format!(
                    "account lookup for {} returned a malformed record",
                    what
                ))
            })?;
            if !key_matches(&rec) {
                return Err(SinterError::apply(format!(
                    "account lookup for {} returned a different account",
                    what
                )));
            }
            Ok(Lookup::Local(rec))
        }
        Completion::Exited(2) => {
            let nss = fs.account_getent(false, database, Some(key), sensitive)?;
            match nss.completion {
                Completion::Exited(0) => Ok(Lookup::NssOnly),
                Completion::Exited(2) => Ok(Lookup::Absent),
                _ => Err(lookup_failure(what, &nss)),
            }
        }
        _ => Err(lookup_failure(what, &out)),
    }
}

pub(crate) fn lookup_group(
    fs: &mut TargetFs,
    name: &str,
    sensitive: bool,
) -> Result<Lookup<GroupRec>> {
    lookup(
        fs,
        "group",
        name,
        sensitive,
        parse_group_line,
        |r: &GroupRec| r.name == name,
    )
}

pub(crate) fn lookup_group_gid(
    fs: &mut TargetFs,
    gid: u32,
    sensitive: bool,
) -> Result<Lookup<GroupRec>> {
    lookup(
        fs,
        "group",
        &gid.to_string(),
        sensitive,
        parse_group_line,
        move |r: &GroupRec| r.gid == gid,
    )
}

pub(crate) fn lookup_user(
    fs: &mut TargetFs,
    name: &str,
    sensitive: bool,
) -> Result<Lookup<UserRec>> {
    lookup(
        fs,
        "passwd",
        name,
        sensitive,
        parse_user_line,
        |r: &UserRec| r.name == name,
    )
}

pub(crate) fn lookup_user_uid(
    fs: &mut TargetFs,
    uid: u32,
    sensitive: bool,
) -> Result<Lookup<UserRec>> {
    lookup(
        fs,
        "passwd",
        &uid.to_string(),
        sensitive,
        parse_user_line,
        move |r: &UserRec| r.uid == uid,
    )
}

/// Every local user, from `getent -s files passwd`.
pub(crate) fn local_users(fs: &mut TargetFs, sensitive: bool) -> Result<Vec<UserRec>> {
    let out = fs.account_getent(true, "passwd", None, sensitive)?;
    match out.completion {
        Completion::Exited(0) => {}
        _ => return Err(lookup_failure("the local user list", &out)),
    }
    if out.stdout_truncated || out.stderr_truncated || !out.stderr.is_empty() {
        return Err(SinterError::apply(
            "account enumeration was incomplete or returned a diagnostic",
        ));
    }
    let text = std::str::from_utf8(&out.stdout)
        .map_err(|_| SinterError::apply("account enumeration captured invalid UTF-8 output"))?;
    let body = text
        .strip_suffix('\n')
        .ok_or_else(|| SinterError::apply("account enumeration returned an unterminated record"))?;
    let mut users = Vec::new();
    for line in body.split('\n') {
        users.push(parse_user_line(line).ok_or_else(|| {
            SinterError::apply("account enumeration returned a malformed passwd record")
        })?);
    }
    if users.is_empty() {
        return Err(SinterError::apply(
            "account enumeration returned no local users",
        ));
    }
    Ok(users)
}

// ---------------------------------------------------------------------------
// comparison (pure)
// ---------------------------------------------------------------------------

/// One drifting dimension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Dim {
    pub dimension: &'static str,
    pub observed: String,
    pub desired: String,
}

fn dim(dimension: &'static str, observed: impl Into<String>, desired: impl Into<String>) -> Dim {
    Dim {
        dimension,
        observed: observed.into(),
        desired: desired.into(),
    }
}

#[derive(Debug, Default)]
pub(crate) struct Compare {
    pub dims: Vec<Dim>,
    /// Changes the contract refuses to make (renumbering).
    pub refusals: Vec<String>,
    /// Groups the desired state names that do not exist locally.
    pub missing_groups: Vec<String>,
    /// Drift that `audit` reports but plan and apply never act on (a locked
    /// account whose hash matches while `password_locked: false` is
    /// declared: Sinter never unlocks, design §7.3 R2 RL-4).
    pub audit_dims: Vec<Dim>,
    /// Notes for the plan, apply and audit results (fixed texts).
    pub notes: Vec<String>,
    /// The observed aging fields 3–8 (when `password_aging` or the fence
    /// needed them) and whether the stored field was locked.
    pub observed_aging: Option<Aging>,
    pub observed_locked: bool,
}

pub(crate) fn compare_group(d: &GroupDesired, o: &Lookup<GroupRec>) -> Result<Compare> {
    let mut c = Compare::default();
    match (o, d.present) {
        (Lookup::NssOnly, _) => return Err(nss_only_error("group")),
        (Lookup::Absent, true) => c.dims.push(dim("state", "absent", "present")),
        (Lookup::Absent, false) => {}
        (Lookup::Local(_), false) => c.dims.push(dim("state", "present", "absent")),
        (Lookup::Local(g), true) => {
            if let Some(gid) = d.gid {
                if gid != g.gid {
                    c.dims.push(dim("gid", g.gid.to_string(), gid.to_string()));
                    c.refusals.push(format!(
                        "the group has gid {} but gid {} is declared; an existing group is never renumbered",
                        g.gid, gid
                    ));
                }
            }
        }
    }
    Ok(c)
}

fn nss_only_error(what: &str) -> SinterError {
    SinterError::apply(format!(
        "the {} resolves through a non-local identity source (NSS) but is not in the local database; \
         refusing to manage it",
        what
    ))
}

pub(crate) struct UserObservation {
    pub user: Lookup<UserRec>,
    /// The declared primary group, when one is declared.
    pub primary: Option<Lookup<GroupRec>>,
    pub supplementary: Vec<(String, Lookup<GroupRec>)>,
    /// v1.19.0 C: the groups named in `groups_absent`, in declaration order.
    pub absent_groups: Vec<(String, Lookup<GroupRec>)>,
}

/// v1.19.0 C: the refusal for a `groups_absent` group that is the user's
/// current primary group (by gid). Fixed text without names, so it is safe
/// for a sensitive resource.
const PRIMARY_GID_REFUSAL: &str = "a group listed in groups_absent is the user's primary group \
     (by gid); removing a member entry would leave the membership through the gid, and the \
     primary group is never removed";

pub(crate) fn compare_user(d: &UserDesired, o: &UserObservation) -> Result<Compare> {
    let mut c = Compare::default();
    if matches!(o.user, Lookup::NssOnly) {
        return Err(nss_only_error("user"));
    }
    if let Some(Lookup::NssOnly) = o.primary {
        return Err(nss_only_error("primary group"));
    }
    if o.supplementary.iter().any(|(_, l)| *l == Lookup::NssOnly) {
        return Err(nss_only_error("supplementary group"));
    }
    if o.absent_groups.iter().any(|(_, l)| *l == Lookup::NssOnly) {
        return Err(nss_only_error("group listed in groups_absent"));
    }
    if d.present {
        if let (Some(name), Some(Lookup::Absent)) = (&d.group, &o.primary) {
            c.missing_groups.push(name.clone());
        }
        for (name, l) in &o.supplementary {
            if *l == Lookup::Absent {
                c.missing_groups.push(name.clone());
            }
        }
    }
    match (&o.user, d.present) {
        (Lookup::NssOnly, _) => {}
        (Lookup::Absent, true) => c.dims.push(dim("state", "absent", "present")),
        (Lookup::Absent, false) => {}
        (Lookup::Local(_), false) => c.dims.push(dim("state", "present", "absent")),
        (Lookup::Local(u), true) => {
            if let Some(uid) = d.uid {
                if uid != u.uid {
                    c.dims.push(dim("uid", u.uid.to_string(), uid.to_string()));
                    c.refusals.push(format!(
                        "the user has uid {} but uid {} is declared; an existing user is never renumbered",
                        u.uid, uid
                    ));
                }
            }
            if let (Some(name), Some(p)) = (&d.group, &o.primary) {
                match p {
                    Lookup::Local(g) => {
                        if g.gid != u.gid {
                            c.dims.push(dim(
                                "group",
                                format!("gid {}", u.gid),
                                format!("{} (gid {})", name, g.gid),
                            ));
                        }
                    }
                    _ => c.dims.push(dim(
                        "group",
                        format!("gid {}", u.gid),
                        format!("{} (does not exist)", name),
                    )),
                }
            }
            if let Some(shell) = &d.shell {
                if *shell != u.shell {
                    c.dims.push(dim("shell", u.shell.clone(), shell.clone()));
                }
            }
            if let Some(home) = &d.home {
                if *home != u.home {
                    c.dims.push(dim("home", u.home.clone(), home.clone()));
                }
            }
            if let Some(comment) = &d.comment {
                if *comment != u.gecos {
                    c.dims
                        .push(dim("comment", u.gecos.clone(), comment.clone()));
                }
            }
            let missing = missing_memberships(d, o, &u.name);
            let nonexistent: Vec<&String> = o
                .supplementary
                .iter()
                .filter(|(_, l)| *l == Lookup::Absent)
                .map(|(n, _)| n)
                .collect();
            if !missing.is_empty() || !nonexistent.is_empty() {
                let have: Vec<String> = d
                    .groups
                    .iter()
                    .filter(|g| !missing.contains(g) && !nonexistent.contains(g))
                    .cloned()
                    .collect();
                let mut observed = if have.is_empty() {
                    "none of the declared groups".to_string()
                } else {
                    have.join(",")
                };
                if !nonexistent.is_empty() {
                    observed.push_str(&format!(
                        " (nonexistent: {})",
                        nonexistent
                            .iter()
                            .map(|g| g.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    ));
                }
                c.dims.push(dim("groups", observed, d.groups.join(",")));
            }
            // v1.19.0 C: a member of a `groups_absent` group drifts; a group
            // that does not exist is "not a member" already.
            let remove = memberships_to_remove(o, u);
            if !remove.is_empty() {
                if o.absent_groups.iter().any(
                    |(n, l)| matches!(l, Lookup::Local(g) if g.gid == u.gid && remove.contains(n)),
                ) {
                    c.refusals.push(PRIMARY_GID_REFUSAL.to_string());
                }
                c.dims.push(dim(
                    "groups_absent",
                    format!("member of: {}", remove.join(",")),
                    format!("not a member of: {}", d.groups_absent.join(",")),
                ));
            }
        }
    }
    Ok(c)
}

/// v1.19.0 C: the `groups_absent` groups the user `u` is a member of, in
/// declaration order: a member entry of the local group (byte-exact name),
/// or the group's gid being the user's primary gid (refused by the caller).
pub(crate) fn memberships_to_remove(o: &UserObservation, u: &UserRec) -> Vec<String> {
    o.absent_groups
        .iter()
        .filter_map(|(name, l)| match l {
            Lookup::Local(g) if g.gid == u.gid || g.members.contains(&u.name) => Some(name.clone()),
            _ => None,
        })
        .collect()
}

/// v1.19.0 C: the argv of one membership removal, `gpasswd -d USER GROUP`.
/// No `--`: whether gpasswd accepts it is not verified (OD-4); both names
/// passed `valid_account_name`, so neither can begin with `-`.
pub(crate) fn gpasswd_remove_args(user: &str, group: &str) -> Vec<String> {
    vec!["-d".to_string(), user.to_string(), group.to_string()]
}

/// The note naming the groups a verified run removed the user from (names
/// withheld for a sensitive resource). Only after the re-observation
/// verified the result (M-03).
fn removed_note(removed: &[String], sensitive: bool) -> String {
    if sensitive {
        format!(
            "the user was removed from {} supplementary group(s) (names withheld)",
            removed.len()
        )
    } else {
        format!(
            "the user was removed from the supplementary group(s) {}",
            removed.join(",")
        )
    }
}

/// v1.19.0 C (M-03): the note naming the groups whose `gpasswd -d` exited
/// 0 when the run did not end verified. A command result, not the observed
/// membership (that is [`observation_note`]).
fn gpasswd_note(succeeded: &[String], sensitive: bool, after_failure: bool) -> String {
    let what = if after_failure {
        "before the failure, gpasswd -d succeeded for"
    } else {
        "gpasswd -d succeeded for"
    };
    if sensitive {
        format!(
            "{} {} supplementary group(s) (names withheld; command result, not the observed \
             membership)",
            what,
            succeeded.len()
        )
    } else {
        format!(
            "{} the supplementary group(s) {} (command result, not the observed membership)",
            what,
            succeeded.join(",")
        )
    }
}

/// v1.19.0 C (M-03): the membership of the user `u` in one re-observed
/// `groups_absent` group, decided like [`memberships_to_remove`]. A group
/// that no longer exists is not a membership; one that only another identity
/// source provides is not conclusive.
fn observed_membership(u: &UserRec, g: &Lookup<GroupRec>) -> ObservedMembership {
    match g {
        Lookup::Local(g) if g.gid == u.gid || g.members.contains(&u.name) => {
            ObservedMembership::Member
        }
        Lookup::Local(_) | Lookup::Absent => ObservedMembership::NotMember,
        Lookup::NssOnly => ObservedMembership::Unknown,
    }
}

/// v1.19.0 C (M-03): the note with the re-observed membership per group
/// (only counts for a sensitive resource).
fn observation_note(obs: &[MembershipRemoval], sensitive: bool, after_failure: bool) -> String {
    let when = if after_failure {
        "after the failure"
    } else {
        "after the commands"
    };
    let pick = |s: ObservedMembership| -> Vec<&str> {
        obs.iter()
            .filter(|m| m.observed == s)
            .map(|m| m.group.as_str())
            .collect()
    };
    let (gone, kept, unknown) = (
        pick(ObservedMembership::NotMember),
        pick(ObservedMembership::Member),
        pick(ObservedMembership::Unknown),
    );
    let mut text = format!("membership re-observed (read-only) {}: ", when);
    if sensitive {
        text.push_str(&format!(
            "{} not a member, {} still a member, {} unknown (names withheld)",
            gone.len(),
            kept.len(),
            unknown.len()
        ));
    } else {
        let mut parts = Vec::new();
        if !gone.is_empty() {
            parts.push(format!("not a member of {}", gone.join(",")));
        }
        if !kept.is_empty() {
            parts.push(format!("still a member of {}", kept.join(",")));
        }
        if !unknown.is_empty() {
            parts.push(format!("unknown for {}", unknown.join(",")));
        }
        text.push_str(&parts.join("; "));
    }
    if !unknown.is_empty() {
        text.push_str(
            "; the re-observation did not succeed for every group, so no removal is claimed \
             where the membership is unknown",
        );
    }
    text
}

/// Declared supplementary groups the user is not (yet) a member of, among
/// groups that exist.
pub(crate) fn missing_memberships(d: &UserDesired, o: &UserObservation, user: &str) -> Vec<String> {
    o.supplementary
        .iter()
        .filter_map(|(name, l)| match l {
            Lookup::Local(g) if !g.members.iter().any(|m| m == user) => Some(name.clone()),
            _ => None,
        })
        .filter(|n| d.groups.contains(n))
        .collect()
}

fn describe_group(d: &GroupDesired) -> String {
    if !d.present {
        return "absent".to_string();
    }
    let mut s = String::from("present");
    if let Some(g) = d.gid {
        s.push_str(&format!(" gid={}", g));
    }
    s
}

fn describe_user(d: &UserDesired) -> String {
    if !d.present {
        return "absent".to_string();
    }
    let mut s = String::from("present");
    if let Some(v) = d.uid {
        s.push_str(&format!(" uid={}", v));
    }
    if let Some(v) = &d.group {
        s.push_str(&format!(" group={}", v));
    }
    if !d.groups.is_empty() {
        s.push_str(&format!(" groups={}", d.groups.join(",")));
    }
    if let Some(v) = &d.shell {
        s.push_str(&format!(" shell={}", v));
    }
    if let Some(v) = &d.home {
        s.push_str(&format!(" home={}", v));
    }
    if let Some(v) = &d.comment {
        s.push_str(&format!(" comment={:?}", v));
    }
    if let Some(v) = d.expires {
        s.push_str(&format!(" expires={}", v.text()));
    }
    s
}

fn describe_dims(dims: &[Dim]) -> (String, String) {
    (
        dims.iter()
            .map(|d| format!("{}={}", d.dimension, d.observed))
            .collect::<Vec<_>>()
            .join(" "),
        dims.iter()
            .map(|d| format!("{}={}", d.dimension, d.desired))
            .collect::<Vec<_>>()
            .join(" "),
    )
}

// ---------------------------------------------------------------------------
// argv (pure)
// ---------------------------------------------------------------------------

pub(crate) fn groupadd_args(d: &GroupDesired) -> Vec<String> {
    let mut a = Vec::new();
    if d.system {
        a.push("--system".to_string());
    }
    if let Some(g) = d.gid {
        a.push("-g".to_string());
        a.push(g.to_string());
    }
    a.push(d.name.clone());
    a
}

pub(crate) fn useradd_args(d: &UserDesired) -> Vec<String> {
    let mut a = Vec::new();
    if d.system {
        a.push("--system".to_string());
    }
    if let Some(u) = d.uid {
        a.push("-u".to_string());
        a.push(u.to_string());
    }
    if let Some(g) = &d.group {
        a.push("-g".to_string());
        a.push(g.clone());
    }
    if !d.groups.is_empty() {
        a.push("-G".to_string());
        a.push(d.groups.join(","));
    }
    if let Some(s) = &d.shell {
        a.push("-s".to_string());
        a.push(s.clone());
    }
    if let Some(h) = &d.home {
        a.push("-d".to_string());
        a.push(h.clone());
    }
    if let Some(c) = &d.comment {
        a.push("-c".to_string());
        a.push(c.clone());
    }
    // Explicit either way: the distro default (login.defs CREATE_HOME)
    // differs between Debian and Red Hat families.
    a.push(if d.create_home { "-m" } else { "-M" }.to_string());
    a.push(d.name.clone());
    a
}

pub(crate) fn usermod_args(d: &UserDesired, o: &UserObservation, current: &UserRec) -> Vec<String> {
    let mut a = Vec::new();
    if let (Some(g), Some(Lookup::Local(rec))) = (&d.group, &o.primary) {
        if rec.gid != current.gid {
            a.push("-g".to_string());
            a.push(g.clone());
        }
    }
    if let Some(s) = &d.shell {
        if *s != current.shell {
            a.push("-s".to_string());
            a.push(s.clone());
        }
    }
    if let Some(h) = &d.home {
        // Record only: no `-m`, so nothing is moved.
        if *h != current.home {
            a.push("-d".to_string());
            a.push(h.clone());
        }
    }
    if let Some(c) = &d.comment {
        if *c != current.gecos {
            a.push("-c".to_string());
            a.push(c.clone());
        }
    }
    let missing = missing_memberships(d, o, &current.name);
    if !missing.is_empty() {
        a.push("-a".to_string());
        a.push("-G".to_string());
        a.push(missing.join(","));
    }
    a.push(current.name.clone());
    a
}

// ---------------------------------------------------------------------------
// engine integration
// ---------------------------------------------------------------------------

/// How sure plan has to be that a producer resource will have run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProducerReach {
    /// Only producers whose `when` is true (a refusal may rest on them).
    Certain,
    /// Also producers whose `when` plan cannot decide (a deferral may).
    Possible,
}

/// A resource that creates an account and runs before its consumer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AccountProducer {
    pub(crate) name: String,
    /// Listed directly in the consumer's `depends_on`.
    pub(crate) direct: bool,
}

impl Engine {
    fn account_err(&self, msg: String) -> SinterError {
        if self.opts.mode == Mode::Plan {
            SinterError::plan(msg)
        } else {
            SinterError::apply(msg)
        }
    }

    /// The identity of the session that runs Sinter (as opposed to the
    /// effective identity `--sudo` switches to). Never deleted.
    fn login_identity(&self) -> (Option<u32>, Option<String>) {
        if let Some(f) = &self.opts.fake_target {
            return match &f.accounts.ssh_login {
                Some(name) => (None, Some(name.clone())),
                None => (Some(f.uid), None),
            };
        }
        match &self.opts.target.ssh {
            Some(s) => (None, Some(s.user.clone())),
            None => (Some(unsafe { libc::getuid() }), None),
        }
    }

    fn protected_user(&self, u: &UserRec) -> Option<&'static str> {
        let (login_uid, login_name) = self.login_identity();
        if u.uid == 0 || u.name == "root" {
            Some("it is root")
        } else if u.uid == self.fs.target_uid() {
            Some("it is the account this run executes as")
        } else if login_uid == Some(u.uid) || login_name.as_deref() == Some(u.name.as_str()) {
            Some("it is the account running or connecting this session")
        } else if self.sudo_caller() == Some(u.uid) {
            Some(SUDO_CALLER)
        } else {
            None
        }
    }

    /// The resources of type `type_` that evaluate to `present`, declare an
    /// account name and will have been applied before `res` is (F-3):
    ///
    /// * the direct `depends_on` resources, as always;
    /// * every other resource that runs earlier in the execution order
    ///   (dependencies first, ties by declaration order). Apply looks an
    ///   account up for real after those resources ran, so plan must not
    ///   report as an error what apply will find. No dependency is added by
    ///   this: order, blocking and failure handling are unchanged.
    ///
    /// An earlier resource that is not a direct dependency counts only if its
    /// `when` is true, or (for [`ProducerReach::Possible`]) cannot be decided
    /// in plan, and it is not certainly blocked by a dependency of its own. A condition or state that cannot be evaluated leaves it out:
    /// that resource reports its own error.
    /// v1.18.0 W1: whether `dep`, an allow_skipped dependency of `res`, was
    /// skipped by its `when` in this run (it then produced nothing).
    pub(crate) fn skipped_in_this_run(&self, res: &FrozenResource, dep: &str) -> bool {
        res.allow_skipped.contains(dep)
            && self
                .resource_views
                .get(dep)
                .and_then(|m| m.get("status"))
                .is_some_and(
                    |v| matches!(&v.val, Some(crate::value::Value::Str(s)) if s == "skipped"),
                )
    }

    pub(crate) fn account_producers(
        &self,
        res: &FrozenResource,
        type_: &str,
        reach: ProducerReach,
    ) -> Result<Vec<AccountProducer>> {
        let mut found = Vec::new();
        for dep in &res.depends_on {
            let Some(d) = self.model.resources.iter().find(|r| &r.id == dep) else {
                continue;
            };
            if d.type_ != type_ {
                continue;
            }
            // v1.18.0 W1: an allow_skipped dependency that was skipped in
            // this run created nothing.
            if self.skipped_in_this_run(res, dep) {
                continue;
            }
            let Some(name) = &d.account_name else {
                continue;
            };
            if self.producer_is_present(d, res)? {
                found.push(AccountProducer {
                    name: name.clone(),
                    direct: true,
                });
            }
        }
        let Some(pos) = self.model.resources.iter().position(|r| r.id == res.id) else {
            return Ok(found);
        };
        // A cycle or an unknown dependency is a validation error reported
        // elsewhere; without an order only the direct producers count.
        let Ok(order) = crate::engine::execution_order(&self.model) else {
            return Ok(found);
        };
        let Some(at) = order.iter().position(|i| *i == pos) else {
            return Ok(found);
        };
        for &i in &order[..at] {
            let d = &self.model.resources[i];
            if d.type_ != type_ || res.depends_on.contains(&d.id) {
                continue;
            }
            let Some(name) = &d.account_name else {
                continue;
            };
            let item = d.loop_item.as_ref().map(|v| EvalVal::known(v.clone()));
            match self.eval_condition(d, item.as_ref()) {
                Ok(Some(true)) => {}
                Ok(None) if reach == ProducerReach::Possible => {}
                _ => continue,
            }
            if !self.producer_is_present(d, res).unwrap_or(false) || self.certainly_blocked(d) {
                continue;
            }
            found.push(AccountProducer {
                name: name.clone(),
                direct: false,
            });
        }
        Ok(found)
    }

    /// Whether `d` can never run: a resource it depends on, directly or
    /// through a chain, is skipped by a `when` that is false, so `d` is
    /// `blocked_by_dependency` (DESIGN §14) and creates nothing. Only what is
    /// certain counts: a dependency plan cannot decide, or that fails later,
    /// leaves `d` possible.
    fn certainly_blocked(&self, d: &FrozenResource) -> bool {
        let mut seen = std::collections::BTreeSet::new();
        let mut stack = vec![d];
        while let Some(cur) = stack.pop() {
            for dep in &cur.depends_on {
                // v1.18.0 W1: a skip of an allow_skipped dependency does not
                // block `cur` (and what blocks that dependency only skips or
                // blocks it, which decides nothing certain about `cur`).
                if cur.allow_skipped.contains(dep) {
                    continue;
                }
                if !seen.insert(dep.as_str()) {
                    continue;
                }
                let Some(r) = self.model.resources.iter().find(|x| &x.id == dep) else {
                    continue;
                };
                let item = r.loop_item.as_ref().map(|v| EvalVal::known(v.clone()));
                if matches!(self.eval_condition(r, item.as_ref()), Ok(Some(false))) {
                    return true;
                }
                stack.push(r);
            }
        }
        false
    }

    /// Whether the account resource `d` evaluates to `state: present` (the
    /// default), for the consumer `res`.
    fn producer_is_present(&self, d: &FrozenResource, res: &FrozenResource) -> Result<bool> {
        Ok(match d.with.get("state") {
            None | Some(crate::value::Value::Null) => true,
            Some(v) => {
                let item = d.loop_item.as_ref().map(|v| EvalVal::known(v.clone()));
                let dep_sensitive = d.sensitive || res.sensitive || res.derived_sensitive;
                let ev = crate::expressions::eval_value_interpolated(
                    v,
                    &self.scope(item.as_ref(), None, None),
                )
                .map_err(|e| {
                    if dep_sensitive {
                        SinterError::plan(format!(
                            "{}: could not evaluate account dependency state (value redacted): {}",
                            res.id,
                            e.category()
                        ))
                    } else {
                        SinterError::plan(format!(
                            "{}: could not evaluate account dependency state: {}",
                            res.id, e
                        ))
                    }
                })?;
                matches!(ev.val, Some(crate::value::Value::Str(s)) if s == "present")
            }
        })
    }

    /// Plan only: a file-like resource whose `owner`/`group` names an account
    /// that an explicit direct dependency creates cannot be resolved yet.
    /// Returns the Unknown (deferred) error in that case.
    pub(crate) fn defer_owner_for_dependency(
        &mut self,
        res: &FrozenResource,
        type_: &str,
        spec: &str,
        failed: &SinterError,
    ) -> Result<Option<SinterError>> {
        if self.opts.mode != Mode::Plan || failed.kind == ErrorKind::Indeterminate {
            return Ok(None);
        }
        let producers = self.account_producers(res, type_, ProducerReach::Possible)?;
        if producers.iter().any(|p| p.name == spec) {
            let direct = producers.iter().any(|p| p.direct && p.name == spec);
            let sensitive = res.sensitive || res.derived_sensitive;
            // Defer only on a confirmed absence: any other lookup problem
            // stays the plan error it is.
            let absent = if type_ == "user" {
                lookup_user(&mut self.fs, spec, sensitive).map(|l| l == Lookup::Absent)
            } else {
                lookup_group(&mut self.fs, spec, sensitive).map(|l| l == Lookup::Absent)
            };
            if !matches!(absent, Ok(true)) {
                return Ok(None);
            }
            return Ok(Some(SinterError::unknown(if direct {
                format!(
                    "{} {} is created by a dependency; deferred until dependency apply",
                    type_,
                    shown(spec, sensitive)
                )
            } else {
                format!(
                    "{} {} is created by a resource that runs earlier; deferred until it applies",
                    type_,
                    shown(spec, sensitive)
                )
            })));
        }
        // An account that a resource planned earlier creates: a package
        // planned to be installed that declares it in `creates_accounts`, or a
        // user/group resource of an earlier recipe of the bundle (DESIGN
        // §49.1, §49.2). Deferred only on a confirmed absence, like above.
        let planned = if type_ == "user" {
            self.planned.users.get(spec)
        } else {
            self.planned.groups.get(spec)
        };
        if let Some(by) = planned.cloned() {
            let sensitive = res.sensitive || res.derived_sensitive;
            let absent = if type_ == "user" {
                lookup_user(&mut self.fs, spec, sensitive).map(|l| l == Lookup::Absent)
            } else {
                lookup_group(&mut self.fs, spec, sensitive).map(|l| l == Lookup::Absent)
            };
            if matches!(absent, Ok(true)) {
                return Ok(Some(SinterError::unknown(format!(
                    "{} {} is created when {} applies; deferred until then",
                    type_,
                    shown(spec, sensitive),
                    if sensitive {
                        "an earlier resource"
                    } else {
                        by.as_str()
                    }
                ))));
            }
        }
        Ok(None)
    }

    // -----------------------------------------------------------------------
    // group
    // -----------------------------------------------------------------------

    pub(crate) fn run_group(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<ResourceResult> {
        let vals = self.eval_with(res, item)?;
        let sensitive = res.sensitive || res.derived_sensitive;
        let d = group_desired(res, &vals, sensitive)?;
        let obs = lookup_group(&mut self.fs, &d.name, sensitive)?;
        let c = compare_group(&d, &obs)?;
        if c.dims.is_empty() {
            return Ok(unchanged_account(
                res,
                "group already matches desired state",
            ));
        }
        if let Some(r) = c.refusals.first() {
            return Err(self.account_err(format!(
                "{}: refusing to change group {}: {}",
                res.id,
                shown(&d.name, sensitive),
                refusal_text(r, sensitive)
            )));
        }
        self.check_group_change(res, &d, &obs, sensitive)?;
        if self.opts.mode == Mode::Plan {
            return Ok(planned_account(res, sensitive, &c.dims, describe_group(&d)));
        }
        let (program, args) = match (&obs, d.present) {
            (Lookup::Absent, true) => (GROUPADD, groupadd_args(&d)),
            (_, false) => (GROUPDEL, vec![d.name.clone()]),
            _ => unreachable!("a changing present group that exists is refused above"),
        };
        if let Err(r) = self.account_exec(res, sensitive, program, args, None) {
            return Ok(*r);
        }
        // Its members had their rights from it when the run began.
        if let (Lookup::Local(g), false) = (&obs, d.present) {
            if ADMIN_GROUPS.contains(&g.name.as_str()) {
                self.removed_admin_groups.push(g.clone());
            }
        }
        let mut r = changed_account(res, sensitive);
        match lookup_group(&mut self.fs, &d.name, sensitive)
            .and_then(|after| compare_group(&d, &after))
        {
            Ok(after) if after.dims.is_empty() && after.refusals.is_empty() => {
                r.verification = Verification::Verified;
            }
            Ok(_) => {
                r.execution = Execution::Failed;
                r.verification = Verification::Failed;
                r.reason = Some("group did not reach the desired state after the mutation".into());
            }
            Err(e) => reobserve_failed(&mut r, &e),
        }
        if !d.present && r.verification == Verification::Verified {
            r.notes
                .push("group deleted; files owned by its gid are not touched".to_string());
        }
        Ok(r)
    }

    /// Pre-mutation checks shared by plan and apply.
    fn check_group_change(
        &mut self,
        res: &FrozenResource,
        d: &GroupDesired,
        obs: &Lookup<GroupRec>,
        sensitive: bool,
    ) -> Result<()> {
        match (obs, d.present) {
            (Lookup::Absent, true) => {
                if let Some(gid) = d.gid {
                    if lookup_group_gid(&mut self.fs, gid, sensitive)? != Lookup::Absent {
                        return Err(self.account_err(format!(
                            "{}: refusing to create group {}: gid {} is already in use",
                            res.id,
                            shown(&d.name, sensitive),
                            if sensitive {
                                "[redacted]".to_string()
                            } else {
                                gid.to_string()
                            }
                        )));
                    }
                }
            }
            (Lookup::Local(g), false) => {
                if g.gid == 0 || d.name == "root" {
                    return Err(
                        self.account_err(format!("{}: refusing to delete the root group", res.id))
                    );
                }
                if g.gid == self.fs.target_gid() {
                    return Err(self.account_err(format!(
                        "{}: refusing to delete the group this run executes as",
                        res.id
                    )));
                }
                let users: Vec<String> = local_users(&mut self.fs, sensitive)?
                    .into_iter()
                    .filter(|u| u.gid == g.gid)
                    .map(|u| u.name)
                    .collect();
                if !users.is_empty() {
                    return Err(self.account_err(format!(
                        "{}: refusing to delete group {}: it is the primary group of {}",
                        res.id,
                        shown(&d.name, sensitive),
                        if sensitive {
                            "[redacted]".to_string()
                        } else {
                            users.join(", ")
                        }
                    )));
                }
            }
            _ => {}
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // user
    // -----------------------------------------------------------------------

    pub(crate) fn observe_user(
        &mut self,
        d: &UserDesired,
        sensitive: bool,
    ) -> Result<UserObservation> {
        let user = lookup_user(&mut self.fs, &d.name, sensitive)?;
        let (primary, supplementary) = if d.present {
            let primary = match &d.group {
                Some(g) => Some(lookup_group(&mut self.fs, g, sensitive)?),
                None => None,
            };
            let mut supp = Vec::new();
            for g in &d.groups {
                supp.push((g.clone(), lookup_group(&mut self.fs, g, sensitive)?));
            }
            (primary, supp)
        } else {
            (None, Vec::new())
        };
        let mut absent_groups = Vec::new();
        if d.present {
            for g in &d.groups_absent {
                absent_groups.push((g.clone(), lookup_group(&mut self.fs, g, sensitive)?));
            }
        }
        Ok(UserObservation {
            user,
            primary,
            supplementary,
            absent_groups,
        })
    }

    /// v1.19.0 C (M-03): after a `groups_absent` removal that did not end
    /// verified, re-observe (read-only, the same `getent` lookups as
    /// [`Self::observe_user`]) the user's membership in each group of
    /// `removals`, and record per group the command result and the observed
    /// membership. A lookup that fails leaves the group `Unknown`: never
    /// read as removed. Nothing is retried and nothing is re-added. Returns
    /// whether a change by this run is observed: a membership seen gone
    /// from a group that still exists, after a `gpasswd -d` that succeeded.
    /// A membership seen gone otherwise (the group itself no longer exists,
    /// or the command failed or did not complete) is a change this run
    /// cannot claim: `possible`, never `changed` (v1.19.0 M-03 R3). The
    /// change is never lowered here; a result that says no change becomes
    /// `possible` when a removal ran (or may have run) without being
    /// observed.
    fn note_removal_observation(
        &mut self,
        r: &mut ResourceResult,
        user: &str,
        removals: &[String],
        commands: &[RemovalCommand],
        sensitive: bool,
        after_failure: bool,
    ) -> bool {
        let rec = match lookup_user(&mut self.fs, user, sensitive) {
            Ok(Lookup::Local(u)) => Some(u),
            _ => None,
        };
        let mut obs = Vec::with_capacity(removals.len());
        // Per group: whether the group itself is observed present (local).
        let mut present = Vec::with_capacity(removals.len());
        for (i, g) in removals.iter().enumerate() {
            let (observed, exists) = match &rec {
                Some(u) => match lookup_group(&mut self.fs, g, sensitive) {
                    Ok(l) => (observed_membership(u, &l), matches!(l, Lookup::Local(_))),
                    Err(_) => (ObservedMembership::Unknown, false),
                },
                None => (ObservedMembership::Unknown, false),
            };
            present.push(exists);
            // The name is withheld at the source for a sensitive resource
            // (as in the notes); renderers redact it as well.
            obs.push(MembershipRemoval {
                group: if sensitive {
                    "<redacted>".to_string()
                } else {
                    g.clone()
                },
                command: commands.get(i).copied().unwrap_or(RemovalCommand::NotRun),
                observed,
            });
        }
        // M-03 R3: a change is claimed only where it is attributable to this
        // run: the command succeeded and the group still exists without the
        // user. A group that vanished, or a membership gone after a failed
        // or incomplete command, is a change of unknown origin.
        let changed = obs.iter().zip(&present).any(|(m, &exists)| {
            m.command == RemovalCommand::Succeeded
                && m.observed == ObservedMembership::NotMember
                && exists
        });
        let unattributed = obs.iter().zip(&present).any(|(m, &exists)| {
            m.command != RemovalCommand::NotRun
                && m.observed == ObservedMembership::NotMember
                && !(m.command == RemovalCommand::Succeeded && exists)
        });
        if changed {
            r.change = Change::Changed;
        } else if r.change == Change::None
            && (unattributed
                || obs.iter().any(|m| {
                    matches!(
                        m.command,
                        RemovalCommand::Succeeded | RemovalCommand::Indeterminate
                    )
                }))
        {
            // A removal ran (or may have run) but no change by this run is
            // observed: no change is not proven either (M-03 R2/R3).
            r.change = Change::Possible;
        }
        let mut note = observation_note(&obs, sensitive, after_failure);
        let vanished = obs
            .iter()
            .zip(&present)
            .filter(|(m, &exists)| {
                m.command != RemovalCommand::NotRun
                    && m.observed == ObservedMembership::NotMember
                    && !exists
            })
            .count();
        if vanished > 0 {
            note.push_str(&format!(
                "; {} group(s) no longer exist, so their removal is not attributed to this run",
                vanished
            ));
        }
        r.notes.push(note);
        r.membership_removals = obs;
        changed
    }

    /// The desired user, with its password hash opened from the secret named
    /// by `password_hash` (if any). Everything that can fail does so before
    /// anything is observed or changed: no root privilege, an absent user, an
    /// unavailable key, a secret that is not an accepted hash, or yescrypt on
    /// an EL9 target.
    pub(crate) fn desired_user(
        &mut self,
        res: &FrozenResource,
        vals: &BTreeMap<String, EvalVal>,
        sensitive: bool,
    ) -> Result<(UserDesired, Option<PasswordSpec>)> {
        let d = user_desired(res, vals, sensitive)?;
        if res.secret.is_none() {
            // v1.22.0 P2A-04: lock and aging without a hash. The shadow
            // database is read and changed, so root is needed as for a hash.
            if !(res.with.contains_key("password_locked")
                || res.with.contains_key("password_aging"))
            {
                if d.expires.is_some() && !self.fs.runs_as_root() {
                    return Err(self.account_err(format!(
                        "{}: expires needs root: connect as root or use --sudo (the password \
                         database is readable and writable only by root)",
                        res.id
                    )));
                }
                return Ok((d, None));
            }
            if !d.present {
                return Err(self.account_err(format!(
                    "{}: password_locked/password_aging cannot be combined with state: absent",
                    res.id
                )));
            }
            if !self.fs.runs_as_root() {
                return Err(self.account_err(format!(
                    "{}: password_locked/password_aging need root: connect as root or use \
                     --sudo (the password database is readable and writable only by root)",
                    res.id
                )));
            }
            return Ok((
                d,
                Some(PasswordSpec {
                    hash: None,
                    locked: literal_lock(&res.with),
                    aging: literal_aging(&res.with),
                    aging_managed: literal_aging_managed(&res.with),
                }),
            ));
        }
        if !d.present {
            return Err(self.account_err(format!(
                "{}: password_hash cannot be combined with state: absent",
                res.id
            )));
        }
        // Root is a fact about the target, not about a flag: a root login
        // needs no --sudo, and with --sudo every command is sent as `sudo -n -u root`
        // (sudo runs it as root or refuses it; the uid is not measured).
        if !self.fs.runs_as_root() {
            return Err(self.account_err(format!(
                "{}: password_hash needs root: connect as root or use --sudo (the password \
                 database is readable and writable only by root)",
                res.id
            )));
        }
        let secret = self.resource_secret(res)?;
        let (kind, hash) = crate::passwd_hash::parse_secret(&secret[..]).map_err(|_| {
            redact_text(&res.id, "password_hash", crate::passwd_hash::Rejected::TEXT)
        })?;
        drop(secret);
        if kind == crate::passwd_hash::Format::Yescrypt && self.is_el9() {
            return Err(self.account_err(format!(
                "{}: yescrypt ($y$) hashes are not supported on this platform (RHEL-family 9); \
                 use a $6$ hash",
                res.id
            )));
        }
        Ok((
            d,
            Some(PasswordSpec {
                hash: Some(hash),
                locked: literal_lock(&res.with),
                aging: literal_aging(&res.with),
                aging_managed: literal_aging_managed(&res.with),
            }),
        ))
    }

    /// RHEL-family major version 9 (Rocky, Alma, RHEL): shadow-utils and
    /// libxcrypt there are built without yescrypt (Red Hat bz 2151145).
    fn is_el9(&self) -> bool {
        self.facts.os_family == "redhat" && self.facts.os_version.split('.').next() == Some("9")
    }

    /// The stored password field of a local user: `getent -s files shadow`
    /// under sudo, in memory only. A failed or denied read is an error, never
    /// "no change".
    fn observe_password(
        &mut self,
        name: &str,
        sensitive: bool,
    ) -> Result<(Zeroizing<String>, Option<Aging>)> {
        let what = shown(name, sensitive);
        let mut out = self
            .fs
            .account_getent(true, "shadow", Some(name), sensitive)?;
        let field = match out.completion {
            Completion::Exited(0) => {
                single_record(&out, "the password database").and_then(|line| {
                    let f: Vec<&str> = line.split(':').collect();
                    match (f.first(), f.get(1)) {
                        (Some(n), Some(h)) if *n == name => {
                            // Fields 3–8 (aging, expiry), when the record has
                            // the nine fields of shadow(5).
                            let aging = if f.len() == 9 {
                                Aging::from_fields(&f[2..8])
                            } else {
                                None
                            };
                            Ok((Zeroizing::new(h.to_string()), aging))
                        }
                        _ => Err(SinterError::apply(format!(
                            "the password database returned a malformed record for {}",
                            what
                        ))),
                    }
                })
            }
            // The passwd entry is local, so a missing or unreadable shadow
            // record is something this resource cannot manage.
            Completion::Exited(2) => Err(SinterError::apply(format!(
                "the password database has no readable record for local user {}",
                what
            ))),
            _ => Err(lookup_failure("the password database", &out)),
        };
        zeroize::Zeroize::zeroize(&mut out.stdout);
        field
    }

    /// The day on the host's clock (since 1970-01-01, UTC). A clock that
    /// cannot be read is an error.
    fn target_day(&mut self) -> Result<i64> {
        let out = self.fs.utc_seconds()?;
        let text = String::from_utf8_lossy(&out.stdout);
        match (&out.completion, text.trim().parse::<i64>()) {
            (Completion::Exited(0), Ok(s)) if s > 0 => Ok(s / 86_400),
            _ => Err(SinterError::apply(
                "the clock of the host could not be read (/usr/bin/date -u +%s), so whether the \
                 account expiry is past is not known",
            )),
        }
    }

    /// Field 8 of the shadow record of a local user (`None`: empty). The
    /// password field is dropped unread.
    fn observe_expiry(&mut self, name: &str, sensitive: bool) -> Result<Option<i64>> {
        let (_, aging) = self.observe_password(name, sensitive)?;
        aging.map(|a| a.expire_date()).ok_or_else(|| {
            SinterError::apply(format!(
                "the expiry of {} cannot be read (its password database record does not have the \
                 nine fields of shadow(5), or they are not numeric)",
                shown(name, sensitive)
            ))
        })
    }

    /// Add the `password_hash` dimension to `c`. The observed and desired
    /// values are never put into it.
    fn password_compare(
        &mut self,
        d: &UserDesired,
        o: &UserObservation,
        pw: &Option<PasswordSpec>,
        sensitive: bool,
        c: &mut Compare,
    ) -> Result<()> {
        if let (Some(want), Lookup::Local(_)) = (d.expires, &o.user) {
            let today = match want {
                Expiry::Expired => Some(self.target_day()?),
                _ => None,
            };
            let cur = self.observe_expiry(&d.name, sensitive)?;
            if !want.met(cur, today) {
                c.dims.push(dim(EXPIRES_DIM, show_expiry(cur), want.text()));
            }
        }
        let (Some(pw), Lookup::Local(_), true) = (pw, &o.user, d.present) else {
            return Ok(());
        };
        let (field, aging) = self.observe_password(&d.name, sensitive)?;
        let relation = pw
            .hash
            .as_ref()
            .map(|h| crate::passwd_hash::relate(&field, h));
        // Without a hash (v1.22.0 P2A-04) the lock is the `!` that
        // `usermod -L` puts in front of the field, whatever follows it (`!`,
        // `!!` and `!*` of an account without a password are locked too, so
        // a lock converges); with a hash it is the lock of that hash.
        let locked_now = match &relation {
            Some(_) => crate::passwd_hash::stored_lock(&field) == Some(true),
            None => field.starts_with('!'),
        };
        drop(field);
        c.observed_locked = locked_now;
        c.observed_aging = aging;
        match &relation {
            None | Some(crate::passwd_hash::Relation::Same) => {}
            Some(crate::passwd_hash::Relation::Differs) => {
                c.dims
                    .push(dim("password_hash", "(redacted)", "(redacted)"));
            }
            Some(crate::passwd_hash::Relation::DiffersLocked) => {
                c.dims
                    .push(dim("password_hash", "(redacted)", "(redacted)"));
                // Design §7.3: with `password_locked: true` the hash is set
                // under the fence and the account stays locked (step 3
                // re-locks); otherwise setting it would unlock the account.
                if pw.locked != Some(true) {
                    c.refusals.push(LOCKED_REFUSAL.to_string());
                }
            }
        }
        let hash_same = matches!(relation, None | Some(crate::passwd_hash::Relation::Same));
        match pw.locked {
            Some(true) if !locked_now => c.dims.push(dim("password_locked", "false", "true")),
            Some(false) if locked_now && hash_same => {
                // R2 RL-4: no change, no fence; audit reports the drift on
                // every run, so it is never shown as in sync.
                c.audit_dims.push(dim("password_locked", "true", "false"));
                c.notes.push(NEVER_UNLOCKS_NOTE.to_string());
            }
            _ => {}
        }
        if let Some(want) = pw.aging {
            let Some(cur) = aging else {
                return Err(SinterError::apply(format!(
                    "the aging fields of the password database record of {} cannot be read \
                     (not the nine fields of shadow(5), or not numeric)",
                    shown(&d.name, sensitive)
                )));
            };
            for (i, name) in AGING_DIMS.iter().enumerate() {
                if pw.aging_managed[i] && cur.0[i] != want.0[i] {
                    c.dims.push(dim(
                        name,
                        show_aging_value(cur.0[i]),
                        show_aging_value(want.0[i]),
                    ));
                }
            }
        }
        Ok(())
    }

    /// [`Self::password_compare`] for callers that own the comparison.
    pub(crate) fn compare_password(
        &mut self,
        d: &UserDesired,
        o: &UserObservation,
        pw: &Option<PasswordSpec>,
        sensitive: bool,
        mut c: Compare,
    ) -> Result<Compare> {
        self.password_compare(d, o, pw, sensitive, &mut c)?;
        // Audit reports what plan and apply never act on (R2 RL-4).
        let extra = std::mem::take(&mut c.audit_dims);
        c.dims.extend(extra);
        Ok(c)
    }

    pub(crate) fn run_user(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<ResourceResult> {
        let vals = self.eval_with(res, item)?;
        let sensitive = res.sensitive || res.derived_sensitive;
        let (d, pw) = self.desired_user(res, &vals, sensitive)?;
        let obs = self.observe_user(&d, sensitive)?;
        let mut c = compare_user(&d, &obs)?;
        self.password_compare(&d, &obs, &pw, sensitive, &mut c)?;
        if let Some(r) = c.refusals.first() {
            return Err(self.account_err(format!(
                "{}: refusing to change user {}: {}",
                res.id,
                shown(&d.name, sensitive),
                refusal_text(r, sensitive)
            )));
        }
        if !c.missing_groups.is_empty() {
            let producers = self.account_producers(res, "group", ProducerReach::Possible)?;
            let uncovered: Vec<&String> = c
                .missing_groups
                .iter()
                .filter(|g| !producers.iter().any(|p| &p.name == *g))
                // A group a package planned earlier declares in `creates_accounts`,
                // or a group resource of an earlier recipe of the bundle
                // (DESIGN §49.1, §49.2). `missing_groups` are confirmed
                // absent by the observation above.
                .filter(|g| !(self.opts.mode == Mode::Plan && self.planned.groups.contains_key(*g)))
                .collect();
            if self.opts.mode == Mode::Plan && uncovered.is_empty() {
                // Every missing group is created by a resource that applies
                // first: the outcome cannot be known before that resource
                // applies.
                let all_direct = c
                    .missing_groups
                    .iter()
                    .all(|g| producers.iter().any(|p| p.direct && &p.name == g));
                let mut r = unknown_result(res);
                r.reason = Some(if all_direct {
                    "deferred/unknown until dependency apply: a declared group is created by a dependency".into()
                } else {
                    "deferred/unknown until apply: a declared group is created by a resource that runs earlier".into()
                });
                r.verification = Verification::NotPerformed;
                return Ok(r);
            }
            return Err(self.account_err(format!(
                "{}: group {} does not exist; declare a group resource and list it in depends_on",
                res.id,
                if sensitive {
                    "[redacted]".to_string()
                } else {
                    uncovered
                        .first()
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| c.missing_groups[0].clone())
                }
            )));
        }
        if c.dims.is_empty() {
            let mut r = unchanged_account(res, "user already matches desired state");
            r.notes.extend(c.notes.iter().cloned());
            return Ok(r);
        }
        let created = matches!(obs.user, Lookup::Absent);
        // Design §7.3: a change of the hash, lock or aging dimension of a
        // user that declares `password_locked`/`password_aging` runs under
        // the expiry fence; a new account always does.
        let fence = match &pw {
            Some(p) if p.fenced() && d.present => {
                created || c.dims.iter().any(|x| is_password_dim(x.dimension))
            }
            _ => false,
        };
        // v1.22.0 P2A-04: lock and aging without a hash. No password is
        // set, so there is no window the fence would close; the accounts the
        // fence never touches and its measured-platform and tool
        // preconditions still apply, unchanged.
        let lock_aging = match &pw {
            Some(p) if p.hashless() && d.present => {
                created || c.dims.iter().any(|x| is_password_dim(x.dimension))
            }
            _ => false,
        };
        // v1.25.0: the expiry of the account. A new account always gets it
        // (useradd may set another default).
        let set_expiry = d.expires.filter(|_| {
            d.present && (created || c.dims.iter().any(|x| x.dimension == EXPIRES_DIM))
        });
        if fence || lock_aging {
            let target_uid = match &obs.user {
                Lookup::Local(u) => Some(u.uid),
                _ => d.uid,
            };
            if let Some(why) = self.fence_account_refusal(&d.name, target_uid, sensitive) {
                return Err(self.account_err(if lock_aging {
                    format!(
                        "{}: refusing to change the password lock or aging of user {} ({}): the \
                         lock and aging cannot be changed for the account used to connect or for \
                         uid 0 (it could lock the run out); nothing was changed. Connect with \
                         another administrative account, or use usermod -L and chage at the \
                         console",
                        res.id,
                        shown(&d.name, sensitive),
                        why
                    )
                } else {
                    format!(
                        "{}: refusing to change the password of user {} ({}): {}",
                        res.id,
                        shown(&d.name, sensitive),
                        why,
                        FENCE_ACCOUNT_REFUSAL
                    )
                }));
            }
            if let Some(why) = self.fence_precondition_refusal(
                "password_locked/password_aging are",
                pw.as_ref(),
                sensitive,
            )? {
                return Err(self.account_err(if lock_aging {
                    format!(
                        "{}: refusing to change the password lock or aging of user {}: {}",
                        res.id,
                        shown(&d.name, sensitive),
                        why
                    )
                } else {
                    format!(
                        "{}: refusing to change the password of user {}: {} (the hash is not \
                         applied either: a restore that dropped the expiry or the lock would \
                         widen login)",
                        res.id,
                        shown(&d.name, sensitive),
                        why
                    )
                }));
            }
        }
        // Either way to declare the expiry, and the aging fields that end in
        // one, pass the same check.
        let by_aging = pw.as_ref().filter(|p| d.present && p.aging_managed[5]);
        let new_expiry = set_expiry.map(|e| (e, false)).or_else(|| {
            by_aging
                .filter(|_| created || c.dims.iter().any(|x| x.dimension == AGING_DIMS[5]))
                .and_then(|p| p.aging)
                .map(|a| (Expiry::of_field(a.expire_date()), true))
        });
        let account = match &obs.user {
            Lookup::Local(u) => Some(u),
            _ => None,
        };
        let why = match new_expiry {
            Some((e, by_aging)) => self.expiry_refusal(&d, account, e, by_aging, sensitive)?,
            None => None,
        };
        let why = match (why, &pw, c.observed_aging, account) {
            (None, Some(p), Some(cur), Some(u)) => {
                self.inactivity_refusal(u, p, &cur, sensitive)?
            }
            (why, ..) => why,
        };
        if let Some(why) = why {
            return Err(self.account_err(format!(
                "{}: refusing to set the account expiry of user {}: {}; nothing was changed",
                res.id,
                shown(&d.name, sensitive),
                why
            )));
        }
        let primary_gid_before = match &obs.user {
            Lookup::Local(u) => Some(u.gid),
            _ => None,
        };
        let deleting = matches!(obs.user, Lookup::Local(_)) && !d.present;
        if created && d.group.is_none() {
            // Without `group`, useradd creates a same-named private group and
            // fails when one already exists. Say so before anything runs,
            // for a group that exists now or that a dependency creates.
            // Apply looks the group up for real (`exists` below): only a
            // direct dependency is asserted here, as before F-3. Plan also
            // counts a producer that certainly runs earlier. (In apply the
            // extra gate is defence in depth: a counted producer has run, as
            // `certainly_blocked` is exact there. Keep it exact.)
            let same_name_dependency = self
                .account_producers(res, "group", ProducerReach::Certain)?
                .iter()
                .any(|p| p.name == d.name && (p.direct || self.opts.mode == Mode::Plan));
            let exists = lookup_group(&mut self.fs, &d.name, sensitive)? != Lookup::Absent;
            if exists || same_name_dependency {
                return Err(self.account_err(format!(
                    "{}: refusing to create user {} without a primary group: a group of the same name exists; \
                     declare group: to use it",
                    res.id,
                    shown(&d.name, sensitive)
                )));
            }
        }
        if created {
            if let Some(uid) = d.uid {
                if lookup_user_uid(&mut self.fs, uid, sensitive)? != Lookup::Absent {
                    return Err(self.account_err(format!(
                        "{}: refusing to create user {}: uid {} is already in use",
                        res.id,
                        shown(&d.name, sensitive),
                        if sensitive {
                            "[redacted]".to_string()
                        } else {
                            uid.to_string()
                        }
                    )));
                }
            }
        }
        if let (true, Lookup::Local(u)) = (deleting, &obs.user) {
            if let Some(why) = self.protected_user(u) {
                return Err(self.account_err(format!(
                    "{}: refusing to delete user {}: {}",
                    res.id,
                    shown(&d.name, sensitive),
                    why
                )));
            }
        }
        // v1.19.0 C: the `groups_absent` memberships to remove (empty for a
        // user that does not exist yet). Never from a protected account, and
        // only with the fixed gpasswd present; decided before anything runs,
        // in plan as in apply.
        let removals = match &obs.user {
            Lookup::Local(u) if d.present => memberships_to_remove(&obs, u),
            _ => Vec::new(),
        };
        if let (false, Lookup::Local(u)) = (removals.is_empty(), &obs.user) {
            if let Some(why) = self.protected_user(u) {
                return Err(self.account_err(format!(
                    "{}: refusing to remove user {} from a supplementary group: {}",
                    res.id,
                    shown(&d.name, sensitive),
                    why
                )));
            }
            if !self.fs.executable_present(GPASSWD, sensitive)? {
                return Err(self.account_err(format!(
                    "{}: refusing to remove user {} from a supplementary group: {} is not present \
                     on the target",
                    res.id,
                    shown(&d.name, sensitive),
                    GPASSWD
                )));
            }
        }
        if self.opts.mode == Mode::Plan {
            let mut r = planned_account(res, sensitive, &c.dims, describe_user(&d));
            if deleting {
                r.notes
                    .push("home directory and mail spool are kept".to_string());
            }
            if !removals.is_empty() {
                r.notes.push(if sensitive {
                    format!(
                        "removes the user from {} supplementary group(s) with gpasswd -d, one \
                         command per group, before any usermod (names withheld)",
                        removals.len()
                    )
                } else {
                    format!(
                        "removes the user from {} with gpasswd -d, one command per group, before \
                         any usermod",
                        removals.join(",")
                    )
                });
            }
            r.notes.extend(c.notes.iter().cloned());
            if fence {
                // The lock and aging dimensions are not secret (design §7.3):
                // shown by name and value; the hash stays redacted.
                for x in c.dims.iter().filter(|x| {
                    x.dimension == "password_locked" || x.dimension.starts_with("password_aging.")
                }) {
                    r.notes
                        .push(format!("{}: {} -> {}", x.dimension, x.observed, x.desired));
                }
                r.notes.push(
                    "the password, lock and aging are set under an expiry fence (chage -E 1, \
                     chpasswd -e, usermod -L, chage, final chage -E)"
                        .to_string(),
                );
            }
            if lock_aging {
                for x in c.dims.iter().filter(|x| {
                    x.dimension == "password_locked" || x.dimension.starts_with("password_aging.")
                }) {
                    r.notes
                        .push(format!("{}: {} -> {}", x.dimension, x.observed, x.desired));
                }
                r.notes.push(
                    "the password is not managed: the lock and the declared aging fields are \
                     set with usermod -L and chage (no expiry fence: no password is set)"
                        .to_string(),
                );
            }
            if let Some(e) = set_expiry {
                let from = c
                    .dims
                    .iter()
                    .find(|x| x.dimension == EXPIRES_DIM)
                    .map(|x| format!("{} -> ", x.observed))
                    .unwrap_or_default();
                r.notes.push(format!(
                    "expires: {}{}{}",
                    from,
                    e.text(),
                    match e {
                        Expiry::Never => "",
                        Expiry::Expired =>
                            " (the account cannot be used from now on; its running sessions and \
                             processes stay)",
                        Expiry::On(_) =>
                            " (from this day, 00:00 UTC, the account cannot be used; its password \
                             has its own expiry)",
                    }
                ));
            }
            return Ok(r);
        }

        // Records needed to report the side effects of userdel.
        let private_group = match (deleting, primary_gid_before) {
            (true, Some(gid)) => match lookup_group_gid(&mut self.fs, gid, sensitive) {
                Ok(Lookup::Local(g)) if g.name == d.name => Some(g.name),
                _ => None,
            },
            _ => None,
        };
        let uid_before = match &obs.user {
            Lookup::Local(u) => Some(u.uid),
            _ => None,
        };

        // v1.19.0 C: membership removals first (they narrow access), one
        // `gpasswd -d` per group, stopping at the first failure. A partial
        // failure is a failure; nothing is rolled back (re-adding a group
        // would grant access again) and a re-run converges.
        // M-03: after any failure once a removal was attempted, the
        // membership is re-observed (read-only) and reported per group
        // beside the command result; a change is claimed only where it is
        // observed.
        let mut removed: Vec<String> = Vec::new();
        let mut commands: Vec<RemovalCommand> = Vec::new();
        for g in &removals {
            if let Err(mut r) = self.account_exec(
                res,
                sensitive,
                GPASSWD,
                gpasswd_remove_args(&d.name, g),
                None,
            ) {
                commands.push(if r.execution == Execution::Indeterminate {
                    RemovalCommand::Indeterminate
                } else {
                    RemovalCommand::Failed
                });
                if !removed.is_empty() {
                    r.notes.push(gpasswd_note(&removed, sensitive, true));
                }
                self.note_removal_observation(
                    &mut r, &d.name, &removals, &commands, sensitive, true,
                );
                return Ok(*r);
            }
            removed.push(g.clone());
            commands.push(RemovalCommand::Succeeded);
        }
        // Account attributes next (useradd/usermod/userdel), then the
        // password. A password-only drift runs chpasswd alone; a
        // `groups_absent`-only drift runs no usermod.
        let base_dims = c.dims.iter().any(|x| {
            !is_password_dim(x.dimension) && !matches!(x.dimension, "groups_absent" | EXPIRES_DIM)
        });
        let set_password = d.present
            && pw.as_ref().is_some_and(|p| p.hash.is_some())
            && (created || c.dims.iter().any(|x| x.dimension == "password_hash"));
        if base_dims {
            let (program, args) = match (&obs.user, d.present) {
                (Lookup::Absent, true) => (USERADD, useradd_args(&d)),
                (Lookup::Local(u), true) => (USERMOD, usermod_args(&d, &obs, u)),
                (Lookup::Local(_), false) => (USERDEL, vec![d.name.clone()]),
                _ => unreachable!("an absent user that should be absent has no drift"),
            };
            if let Err(mut r) = self.account_exec(res, sensitive, program, args, None) {
                if !removed.is_empty() {
                    r.notes.push(gpasswd_note(&removed, sensitive, true));
                    self.note_removal_observation(
                        &mut r, &d.name, &removals, &commands, sensitive, true,
                    );
                }
                return Ok(*r);
            }
        }
        if let (true, Some(pw)) = (fence, &pw) {
            if let Err(r) = self.run_fence(
                res,
                &d,
                pw,
                set_password,
                c.observed_locked,
                // M-03 R2: the removals are not counted here; they count as a
                // change only where re-observed (below).
                base_dims,
            ) {
                let mut r = r;
                if !removed.is_empty() {
                    r.notes.push(gpasswd_note(&removed, sensitive, true));
                    self.note_removal_observation(
                        &mut r, &d.name, &removals, &commands, sensitive, true,
                    );
                }
                return Ok(*r);
            }
        } else if let (true, Some(pw)) = (lock_aging, &pw) {
            if let Err(r) =
                self.run_lock_aging(res, &d, pw, c.observed_locked, &c.dims, created, base_dims)
            {
                let mut r = r;
                if !removed.is_empty() {
                    r.notes.push(gpasswd_note(&removed, sensitive, true));
                    self.note_removal_observation(
                        &mut r, &d.name, &removals, &commands, sensitive, true,
                    );
                }
                return Ok(*r);
            }
        } else if let (true, Some(Some(hash))) = (set_password, pw.as_ref().map(|p| &p.hash)) {
            let input = crate::passwd_hash::chpasswd_input(&d.name, hash);
            if let Err(mut r) =
                self.account_exec(res, true, CHPASSWD, vec!["-e".to_string()], Some(input))
            {
                // M-03: a removal counts as a change only where it is
                // re-observed, not by the exit code of gpasswd.
                let removal_observed = !removed.is_empty() && {
                    r.notes.push(gpasswd_note(&removed, sensitive, true));
                    self.note_removal_observation(
                        &mut r, &d.name, &removals, &commands, sensitive, true,
                    )
                };
                if base_dims || removal_observed {
                    // The account was already created or changed: say so, and
                    // that the password is what is missing. A re-run converges.
                    r.change = Change::Changed;
                    r.reason = Some(
                        "the account was changed but its password could not be set; \
                         run again to finish"
                            .to_string(),
                    );
                } else {
                    r.reason = Some("the password could not be set".to_string());
                }
                return Ok(*r);
            }
        }
        // The expiry comes last: a new account ends with it, and removing an
        // old date opens the account only after everything else is set. The
        // expiry fence has set it already.
        if let (Some(e), false) = (set_expiry, fence) {
            let args = vec![
                "-E".to_string(),
                chage_value(e.field()),
                "--".to_string(),
                d.name.clone(),
            ];
            if let Err(mut r) = self.account_exec(res, sensitive, CHAGE, args, None) {
                let removal_observed = !removed.is_empty() && {
                    r.notes.push(gpasswd_note(&removed, sensitive, true));
                    self.note_removal_observation(
                        &mut r, &d.name, &removals, &commands, sensitive, true,
                    )
                };
                let earlier = base_dims || lock_aging || set_password || removal_observed;
                if earlier {
                    r.change = Change::Changed;
                }
                r.reason = Some(format!(
                    "the account expiry could not be set{}: {}; run apply again to finish",
                    if earlier {
                        " after earlier steps changed the account"
                    } else {
                        ""
                    },
                    r.reason.take().unwrap_or_default()
                ));
                return Ok(*r);
            }
        }
        let mut r = changed_account(res, sensitive);
        r.notes.extend(c.notes.iter().cloned());
        let after = self.observe_user(&d, sensitive).and_then(|after| {
            let mut c = compare_user(&d, &after)?;
            self.password_compare(&d, &after, &pw, sensitive, &mut c)?;
            Ok(c)
        });
        match after {
            Ok(after)
                if after.dims.is_empty()
                    && after.refusals.is_empty()
                    && after.missing_groups.is_empty() =>
            {
                r.verification = Verification::Verified;
            }
            Ok(_) => {
                r.execution = Execution::Failed;
                r.verification = Verification::Failed;
                r.reason = Some("user did not reach the desired state after the mutation".into());
            }
            Err(e) => reobserve_failed(&mut r, &e),
        }
        // M-03: "removed" only when verified; otherwise the command result
        // and the re-observed membership per group.
        // R6 GA-M01: convergence (verified) and attribution are decided
        // apart. A verified run claims the removals as its change only when
        // every group it removed the user from is still observed as a local
        // group; a group that vanished (or cannot be looked up) after a
        // successful gpasswd -d goes through the same attribution as a
        // failed run, so a removal the run cannot prove is not claimed.
        if !removed.is_empty() {
            let attributable = r.verification == Verification::Verified
                && removed.iter().all(|g| {
                    matches!(
                        lookup_group(&mut self.fs, g, sensitive),
                        Ok(Lookup::Local(_))
                    )
                });
            if attributable {
                r.notes.push(removed_note(&removed, sensitive));
            } else {
                r.notes.push(gpasswd_note(&removed, sensitive, false));
                let observed = self.note_removal_observation(
                    &mut r, &d.name, &removals, &commands, sensitive, false,
                );
                // M-03 R2: when the removals were the only commands, a
                // change is claimed only where a removal is observed.
                if !observed
                    && !base_dims
                    && !fence
                    && !lock_aging
                    && !set_password
                    && set_expiry.is_none()
                {
                    r.change = Change::Possible;
                }
            }
        }
        if created && d.group.is_none() && r.verification == Verification::Verified {
            if let Ok(Lookup::Local(_)) = lookup_group(&mut self.fs, &d.name, sensitive) {
                r.notes.push(if sensitive {
                    "useradd created the user's private group (distribution default)".to_string()
                } else {
                    format!(
                        "useradd created the private group {} (distribution default; declare group: to choose)",
                        d.name
                    )
                });
            }
        }
        if deleting && r.verification == Verification::Verified {
            r.notes
                .push("home directory and mail spool were kept".to_string());
            if let Some(uid) = uid_before {
                r.notes.push(if sensitive {
                    "files owned by the removed uid remain; none were searched for or changed"
                        .to_string()
                } else {
                    format!(
                        "files owned by uid {} remain; none were searched for or changed",
                        uid
                    )
                });
            }
            if let Some(g) = private_group {
                if let Ok(Lookup::Absent) = lookup_group(&mut self.fs, &g, sensitive) {
                    r.notes.push(if sensitive {
                        "userdel also removed the user's private group (USERGROUPS_ENAB)"
                            .to_string()
                    } else {
                        format!(
                            "userdel also removed the user's private group {} (USERGROUPS_ENAB)",
                            g
                        )
                    });
                }
            }
        }
        Ok(r)
    }

    /// Design §7.3 (R2 RH-1): the accounts the expiry fence must never
    /// touch. A static decision before any change, with no override: (a)
    /// the connection account (by name or by uid), (b) the `--sudo` invoker
    /// (the connection account), (c) uid 0 or the account this run executes
    /// as, (d) a connection account that cannot be determined.
    fn fence_account_refusal(
        &mut self,
        name: &str,
        uid: Option<u32>,
        sensitive: bool,
    ) -> Option<&'static str> {
        let target_uid = self.fs.target_uid();
        let (login_uid, login_name) = self.login_identity();
        let caller = self.sudo_caller();
        let fs = &mut self.fs;
        let own = fence_decision(
            name,
            uid,
            target_uid,
            login_uid,
            login_name.as_deref(),
            &mut |n| match lookup_user(fs, n, sensitive) {
                Ok(Lookup::Local(r)) => Some(r.uid),
                _ => None,
            },
        );
        own.or_else(|| (uid.is_some() && uid == caller).then_some(SUDO_CALLER))
    }

    /// v1.25.0 (design §1.4): why the expiry `e` of the user must not be set
    /// now, whether `expires` or `password_aging.expire_date` (`by_aging`)
    /// declares it. Decided before any change, without an override; each
    /// reason names another way.
    fn expiry_refusal(
        &mut self,
        d: &UserDesired,
        account: Option<&UserRec>,
        e: Expiry,
        by_aging: bool,
        sensitive: bool,
    ) -> Result<Option<String>> {
        if let Some(why) = self.fence_precondition_refusal("expires is", None, sensitive)? {
            return Ok(Some(why));
        }
        // Without a date nobody is locked out.
        let Some(day) = e.field() else {
            return Ok(None);
        };
        let uid = account.map(|u| u.uid).or(d.uid);
        if let Some(why) = self.fence_account_refusal(&d.name, uid, sensitive) {
            return Ok(Some(format!(
                "root and the accounts this run uses must stay usable ({}). Run Sinter with \
                 another administrative account, or use chage at the console",
                why
            )));
        }
        let today = self.target_day()?;
        if let Expiry::On(day) = e {
            if day <= today {
                return Ok(Some(format!(
                    "{} is not in the future (the host's day is {} UTC), so the account would be \
                     unusable at once. Write expires: expired if you mean that{}",
                    if sensitive {
                        "the date".to_string()
                    } else if by_aging {
                        format!("password_aging.expire_date {} ({})", day, day_text(day))
                    } else {
                        day_text(day)
                    },
                    day_text(today),
                    if by_aging {
                        ", and leave expire_date out of password_aging"
                    } else {
                        ""
                    }
                )));
            }
        }
        let Some(user) = account else {
            return Ok(None);
        };
        Ok(self
            .last_administrator(user, day.max(today), today, sensitive)?
            .then(|| LAST_ADMINISTRATOR.to_string()))
    }

    /// The other way to end an account: with `max_days` and `inactive_days`
    /// PAM refuses it once its password is too old. For ordinary accounts
    /// that is the purpose of these fields; the last administrator must not
    /// become unusable at once by them.
    fn inactivity_refusal(
        &mut self,
        user: &UserRec,
        pw: &PasswordSpec,
        current: &Aging,
        sensitive: bool,
    ) -> Result<Option<String>> {
        let Some(want) = &pw.aging else {
            return Ok(None);
        };
        let after = current.with(want, &pw.aging_managed).inactive_from();
        if after.is_none() || after == current.inactive_from() {
            return Ok(None);
        }
        let today = self.target_day()?;
        if after.is_none_or(|x| x > today)
            || !self.last_administrator(user, today, today, sensitive)?
        {
            return Ok(None);
        }
        Ok(Some(format!(
            "its password was last changed longer ago than max_days and inactive_days allow \
             together, so the account would be unusable at once, and {}",
            LAST_ADMINISTRATOR
        )))
    }

    /// The account that called `sudo` for a local run (`SUDO_UID`). The
    /// variable can only add a protected account.
    fn sudo_caller(&self) -> Option<u32> {
        let said = match &self.opts.fake_target {
            Some(f) if f.accounts.ssh_login.is_none() => f.accounts.sudo_uid.clone(),
            None if self.opts.target.ssh.is_none() => std::env::var("SUDO_UID").ok(),
            _ => None,
        };
        said.and_then(|s| parse_id(&s))
    }

    /// Whether `user` administers the host by group membership and nobody
    /// else certainly does after the day `day`. Rights given to single
    /// accounts in sudoers files are not looked at.
    fn last_administrator(
        &mut self,
        user: &UserRec,
        day: i64,
        today: i64,
        sensitive: bool,
    ) -> Result<bool> {
        let mut groups = Vec::new();
        for g in ADMIN_GROUPS {
            if let Lookup::Local(g) = lookup_group(&mut self.fs, g, sensitive)? {
                groups.push(g);
            }
        }
        // Plan sees a group that apply has removed a moment ago; both judge
        // the same.
        for g in &self.removed_admin_groups {
            if groups.iter().all(|o| o.name != g.name) {
                groups.push(g.clone());
            }
        }
        let admin = |u: &UserRec, groups: &[GroupRec]| {
            groups
                .iter()
                .any(|g| g.gid == u.gid || g.members.contains(&u.name))
        };
        if !admin(user, &groups) {
            return Ok(false);
        }
        // A group this recipe removes gives nobody rights afterwards, the
        // account of the run included.
        let (groups, removed): (Vec<_>, Vec<_>) = groups.into_iter().partition(|g| {
            self.declared_accounts("group", &g.name)
                .all(|with| present(with) && keeps_gid(with, g.gid))
        });
        if self.run_account_stays(&groups, &removed, day, today, sensitive)? {
            return Ok(false);
        }
        for u in local_users(&mut self.fs, sensitive)? {
            let root = u.name == "root" && u.uid == 0;
            if u.uid == user.uid || !(root || admin(&u, &groups)) || !login_shell(&u.shell) {
                continue;
            }
            let (field, aging) = self.observe_password(&u.name, sensitive)?;
            // `!`, `*` and the empty field are no password.
            let password = field.starts_with('$');
            if password && self.stays_usable(&u.name, aging, &[], day, today) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether the account this run uses administers the host after `day`
    /// too. Over SSH, or through sudo, it has shown that it does now. An
    /// account of another source (LDAP, SSSD) is taken as staying: its expiry
    /// is not on this host. But when the recipe removes administrators' groups
    /// (`removed`; `groups` are the others), an account does not stay if its
    /// rights may come from one of them only: what sudoers gives to single
    /// accounts is not read, and the groups of another source are not known.
    fn run_account_stays(
        &mut self,
        groups: &[GroupRec],
        removed: &[GroupRec],
        day: i64,
        today: i64,
        sensitive: bool,
    ) -> Result<bool> {
        let (login_uid, login_name) = self.login_identity();
        let caller = self.sudo_caller().filter(|u| *u != 0);
        // SUDO_UID counts only for a run as root, which its account started. In
        // any other shell it can be left over from someone who became this
        // account, and shows nothing about the rights used here.
        let own = match (login_name, login_uid.filter(|u| *u != 0).or(caller)) {
            (Some(name), _) => lookup_user(&mut self.fs, &name, sensitive)?,
            (None, Some(uid)) => lookup_user_uid(&mut self.fs, uid, sensitive)?,
            // root on the host itself, without sudo: nothing is shown.
            (None, None) => return Ok(false),
        };
        let Lookup::Local(own) = own else {
            return Ok(removed.is_empty());
        };
        let member = |of: &[GroupRec]| {
            of.iter()
                .any(|g| g.gid == own.gid || g.members.contains(&own.name))
        };
        if own.uid != 0 && member(removed) && !member(groups) {
            return Ok(false);
        }
        let (_, aging) = self.observe_password(&own.name, sensitive)?;
        // Its way in and its rights are shown, so a new password or primary
        // group takes neither away, unless the present group gives the rights.
        let harmless: &[&str] = if groups.iter().any(|g| g.gid == own.gid) {
            &["password_hash"]
        } else {
            &["password_hash", "group"]
        };
        Ok(self.stays_usable(&own.name, aging, harmless, day, today))
    }

    /// Whether neither the host (`aging`) nor the recipe ends the account
    /// `name` until `day`, and no `user` resource changes what makes it an
    /// administrator who can log in: its password, its groups, or a shell that
    /// is no login shell. What cannot be told counts as "it does". The fields
    /// in `harmless` do not count.
    fn stays_usable(
        &self,
        name: &str,
        aging: Option<Aging>,
        harmless: &[&str],
        day: i64,
        today: i64,
    ) -> bool {
        let later = |x: Option<i64>, than: i64| x.is_none_or(|x| x > than);
        let Some(aging) = aging else {
            return false;
        };
        later(aging.expire_date(), day)
            && later(aging.inactive_from(), today)
            && self.declared_accounts("user", name).all(|with| {
                let aging = match literal_aging(with) {
                    Some(want) => aging.with(&want, &literal_aging_managed(with)),
                    None => aging,
                };
                later(aging.expire_date(), day)
                    && later(aging.inactive_from(), today)
                    && keeps_administrator(with, harmless, day)
            })
    }

    /// The fields of every `kind` (`user`, `group`) resource for `name` in
    /// this recipe, its includes, and (in plan) the changes earlier recipes of
    /// the bundle planned for the host.
    fn declared_accounts<'a>(
        &'a self,
        kind: &'a str,
        name: &'a str,
    ) -> impl Iterator<Item = &'a BTreeMap<String, crate::value::Value>> {
        let here = self.model.resources.iter();
        here.filter(move |r| r.type_ == kind && r.account_name.as_deref() == Some(name))
            .map(|r| &r.with)
            .chain(
                self.planned
                    .accounts
                    .iter()
                    .filter_map(move |(k, n, w)| (k == kind && n == name).then_some(w)),
            )
    }

    /// Design §7.3 plan-time refusals besides RH-1: an operating system on
    /// which the fence forms were not measured, `chage` absent, or
    /// `usermod` absent when `password_locked: true`.
    fn fence_precondition_refusal(
        &mut self,
        what: &str,
        pw: Option<&PasswordSpec>,
        sensitive: bool,
    ) -> Result<Option<String>> {
        // MIG-R1 F-03/F-36: the measured environment includes the
        // architecture; undeterminable facts refuse like an unmeasured one.
        if let Err(why) = crate::collect::measured_env(
            FENCE_MEASURED_OS,
            &self.facts.os_id,
            &self.facts.os_version,
            &self.facts.arch,
        ) {
            return Ok(Some(format!(
                "{} supported only where the chage and \
                 usermod -L forms were measured ({}); this platform is not measured: {}",
                what,
                crate::collect::measured_env_text(FENCE_MEASURED_OS),
                why
            )));
        }
        if !self.fs.executable_present(CHAGE, sensitive)? {
            return Ok(Some(format!("{} is not present on the target", CHAGE)));
        }
        if pw.and_then(|p| p.locked) == Some(true)
            && !self.fs.executable_present(USERMOD, sensitive)?
        {
            return Ok(Some(format!("{} is not present on the target", USERMOD)));
        }
        Ok(None)
    }

    /// The expiry fence (design §7.3), after `useradd`/`usermod`:
    ///
    /// 1. `chage -E 1 -- NAME` — expired: no login by any method;
    /// 2. `chpasswd -e` — only when the hash dimension differs (or the
    ///    account was just created);
    /// 3. `usermod -L -- NAME` — when `password_locked: true` and the
    ///    account is not locked, or after step 2;
    /// 4. `chage -d -m -M -W -I -- NAME` — the declared aging (`-1` empty);
    /// 5. `chage -E EXPIRE -- NAME` — the declared expiry, or the expiry
    ///    observed just before step 1 when no aging is declared.
    ///
    /// A failure at step 1 aborts before the hash is set; a failure at steps
    /// 2–5 leaves the account expired and the resource failed with the step.
    fn run_fence(
        &mut self,
        res: &FrozenResource,
        d: &UserDesired,
        pw: &PasswordSpec,
        set_hash: bool,
        locked_before: bool,
        base_done: bool,
    ) -> std::result::Result<(), Box<ResourceResult>> {
        let name = d.name.clone();
        let fail = |mut r: Box<ResourceResult>, step: u8, verb: &str, before_hash: bool| {
            r.change = Change::Changed;
            if step == 1 && !base_done {
                r.change = Change::Possible;
            }
            r.reason = Some(if before_hash {
                format!(
                    "fence step 1 ({}) failed: the expiry fence could not be set; the password, \
                     lock and aging were not changed{}",
                    verb,
                    if base_done {
                        " (the account itself was created or changed)"
                    } else {
                        ""
                    }
                )
            } else {
                format!(
                    "fence step {} ({}) failed: {}",
                    step,
                    verb,
                    if pw.aging.is_some() || d.expires.is_some() {
                        FENCE_LEFT_EXPIRED
                    } else {
                        FENCE_LEFT_EXPIRED_NO_AGING
                    }
                )
            });
            r
        };
        // The expiry to restore when no aging is declared: observed now,
        // before the fence goes up (a created account included).
        let final_expire = match (d.expires, pw.aging) {
            (Some(e), _) => e.field(),
            (None, Some(a)) => a.expire_date(),
            (None, None) => match self.observe_password(&name, true) {
                Ok((_, Some(a))) => a.expire_date(),
                _ => {
                    let mut r = changed_account(res, true);
                    r.execution = Execution::Failed;
                    r.change = if base_done {
                        Change::Changed
                    } else {
                        Change::None
                    };
                    r.verification = Verification::Unknown;
                    r.reason = Some(
                        "the current expiry of the account cannot be read; the expiry fence was \
                         not started and the password was not changed"
                            .to_string(),
                    );
                    return Err(Box::new(r));
                }
            },
        };
        let arg = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<String>>();
        // 1. fence up
        if let Err(r) = self.account_exec(res, true, CHAGE, arg(&["-E", "1", "--", &name]), None) {
            return Err(fail(r, 1, "chage -E 1", true));
        }
        // 2. hash
        if let (true, Some(hash)) = (set_hash, &pw.hash) {
            let input = crate::passwd_hash::chpasswd_input(&name, hash);
            if let Err(r) =
                self.account_exec(res, true, CHPASSWD, vec!["-e".to_string()], Some(input))
            {
                return Err(fail(r, 2, "chpasswd -e", false));
            }
        }
        // 3. lock (chpasswd writes an unlocked field)
        if pw.locked == Some(true) && (set_hash || !locked_before) {
            if let Err(r) = self.account_exec(res, true, USERMOD, arg(&["-L", "--", &name]), None) {
                return Err(fail(r, 3, "usermod -L", false));
            }
        }
        // 4. aging
        if let Some(a) = pw.aging {
            let v: Vec<String> = (0..5).map(|i| chage_value(a.0[i])).collect();
            let args = vec![
                "-d".to_string(),
                v[0].clone(),
                "-m".to_string(),
                v[1].clone(),
                "-M".to_string(),
                v[2].clone(),
                "-W".to_string(),
                v[3].clone(),
                "-I".to_string(),
                v[4].clone(),
                "--".to_string(),
                name.clone(),
            ];
            if let Err(r) = self.account_exec(res, true, CHAGE, args, None) {
                return Err(fail(r, 4, "chage -d -m -M -W -I", false));
            }
        }
        // 5. fence down to the recorded expiry
        let e = chage_value(final_expire);
        if let Err(r) = self.account_exec(res, true, CHAGE, arg(&["-E", &e, "--", &name]), None) {
            return Err(fail(r, 5, "chage -E", false));
        }
        Ok(())
    }

    /// v1.22.0 P2A-04: the lock and aging of a user whose password Sinter
    /// does not manage (no `password_hash`), after `useradd`/`usermod`:
    ///
    /// 1. `usermod -L -- NAME` — when `password_locked: true` and the
    ///    account is not locked (always after a `useradd`: idempotent);
    /// 2. `chage [-m MIN] [-M MAX] [-W WARN] [-I INACTIVE] -- NAME` — the
    ///    declared fields among these, when one of them drifts (or after a
    ///    `useradd`); the form of fence step 4 without `-d`;
    /// 3. `chage -E EXPIRE -- NAME` — when `expire_date` is declared and
    ///    drifts (or after a `useradd`); the form of fence step 5.
    ///
    /// The lock narrows login and runs first; nothing here ever unlocks.
    /// There is no expiry fence: no password is set, and every state between
    /// the steps is the observed one, the locked one or the declared one. A
    /// failure stops at that step; what ran before stays changed and a re-run
    /// converges (each step is decided from a fresh observation).
    #[allow(clippy::too_many_arguments)]
    fn run_lock_aging(
        &mut self,
        res: &FrozenResource,
        d: &UserDesired,
        pw: &PasswordSpec,
        locked_before: bool,
        dims: &[Dim],
        created: bool,
        base_done: bool,
    ) -> std::result::Result<(), Box<ResourceResult>> {
        let name = d.name.clone();
        let drifts = |dimension: &str| created || dims.iter().any(|x| x.dimension == dimension);
        let mut done = base_done;
        let fail = |mut r: Box<ResourceResult>, done: bool, step: &str| {
            if done {
                r.change = Change::Changed;
            }
            let why = r.reason.take().unwrap_or_default();
            r.reason = Some(format!(
                "{} failed{}: {}; run apply again to finish (nothing is rolled back)",
                step,
                if done {
                    " after earlier steps changed the account"
                } else {
                    ""
                },
                why
            ));
            r
        };
        if pw.locked == Some(true) && (created || !locked_before) {
            let args = vec!["-L".to_string(), "--".to_string(), name.clone()];
            if let Err(r) = self.account_exec(res, true, USERMOD, args, None) {
                return Err(fail(r, done, "usermod -L"));
            }
            done = true;
        }
        if let Some(a) = pw.aging {
            // Fields 4-7 (min, max, warn, inactive): indices 1..=4.
            const FLAGS: [(usize, &str); 4] = [(1, "-m"), (2, "-M"), (3, "-W"), (4, "-I")];
            let mut args = Vec::new();
            let mut changes = false;
            for (i, flag) in FLAGS {
                if pw.aging_managed[i] {
                    args.push(flag.to_string());
                    args.push(chage_value(a.0[i]));
                    changes |= drifts(AGING_DIMS[i]);
                }
            }
            if changes {
                args.push("--".to_string());
                args.push(name.clone());
                if let Err(r) = self.account_exec(res, true, CHAGE, args, None) {
                    return Err(fail(r, done, "chage -m/-M/-W/-I"));
                }
                done = true;
            }
            if pw.aging_managed[5] && drifts(AGING_DIMS[5]) {
                let e = chage_value(a.0[5]);
                let args = vec!["-E".to_string(), e, "--".to_string(), name.clone()];
                if let Err(r) = self.account_exec(res, true, CHAGE, args, None) {
                    return Err(fail(r, done, "chage -E"));
                }
            }
        }
        Ok(())
    }

    /// Dispatch one account-management command. `Err` carries the finished
    /// resource result for a command that failed or did not complete; a
    /// dispatch failure before the command started is an ordinary error.
    fn account_exec(
        &mut self,
        res: &FrozenResource,
        sensitive: bool,
        program: &str,
        args: Vec<String>,
        stdin: Option<Zeroizing<Vec<u8>>>,
    ) -> std::result::Result<(), Box<ResourceResult>> {
        let permit = self.fs.mutation_permit().map_err(|e| {
            let mut r = changed_account(res, sensitive);
            r.change = Change::None;
            r.execution = Execution::Failed;
            r.reason = Some(e.message);
            Box::new(r)
        })?;
        let mut req = ExecRequest::new(program);
        req.args = args;
        req.env = crate::resources::baseline_env(self.fs.home_env());
        req.sensitive = sensitive;
        req.timeout_secs = 60;
        // Standard input may carry a password hash: it is zeroized when the
        // request is dropped and never recorded.
        req.stdin = stdin.as_ref().map(|b| b.to_vec());
        let verb = program.rsplit('/').next().unwrap_or(program);
        let out = match self.fs.exec(&permit, &req) {
            Ok(o) => o,
            Err(e) => {
                // The failure may have come after the command started (for
                // example while waiting for it), so no change is not proven.
                let mut r = changed_account(res, sensitive);
                r.change = Change::Possible;
                r.execution = if e.kind == ErrorKind::Indeterminate {
                    Execution::Indeterminate
                } else {
                    Execution::Failed
                };
                r.verification = Verification::Unknown;
                r.reason = Some(format!(
                    "{} did not complete cleanly: {}",
                    verb,
                    if sensitive { "[redacted]" } else { &e.message }
                ));
                return Err(Box::new(r));
            }
        };
        match out.completion {
            Completion::Exited(0) => Ok(()),
            Completion::Exited(code) => {
                let mut r = changed_account(res, sensitive);
                r.execution = Execution::Failed;
                r.change = Change::Possible;
                r.verification = Verification::Unknown;
                let stderr = String::from_utf8_lossy(&out.stderr);
                let mut reason = if sensitive {
                    format!("{} failed with exit code {}", verb, code)
                } else {
                    format!("{} failed with exit code {}: {}", verb, code, stderr.trim())
                };
                if target_refused_the_name(verb, &stderr) {
                    reason.push_str(NAME_POLICY_REFUSAL);
                }
                r.reason = Some(reason);
                Err(Box::new(r))
            }
            Completion::Signaled(s) => {
                let mut r = changed_account(res, sensitive);
                r.execution = Execution::Failed;
                r.change = Change::Possible;
                r.verification = Verification::Unknown;
                r.reason = Some(format!("{} terminated by signal {}", verb, s));
                Err(Box::new(r))
            }
            Completion::Indeterminate { reason, .. } => {
                let mut r = changed_account(res, sensitive);
                r.execution = Execution::Indeterminate;
                r.change = Change::Possible;
                r.verification = Verification::Unknown;
                r.reason = Some(format!("{} did not complete: {}", verb, reason));
                Err(Box::new(r))
            }
        }
    }
}

/// Added to the reason when the target's account tools refused the name
/// itself (v1.19.0): the name is valid for Sinter but not for the target
/// OS's name policy. Fixed text, so it is safe for a sensitive resource.
const NAME_POLICY_REFUSAL: &str = " (the target's account tools refused this name: \
Sinter accepts it, the target OS name policy does not; Sinter never adds --badname \
or changes the OS policy)";

/// shadow-utils reports a name its policy rejects as `invalid user name`
/// or `invalid group name` (both families; Debian also suggests
/// `--badname`). Anything else is reported as before.
fn target_refused_the_name(verb: &str, stderr: &str) -> bool {
    matches!(verb, "useradd" | "usermod" | "groupadd")
        && (stderr.contains("invalid user name") || stderr.contains("invalid group name"))
}

fn unchanged_account(res: &FrozenResource, reason: &str) -> ResourceResult {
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

fn changed_account(res: &FrozenResource, sensitive: bool) -> ResourceResult {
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

/// The refusal for a locked account whose password hash differs (fixed text,
/// safe to show for a sensitive resource).
const LOCKED_REFUSAL: &str = "the account is locked with a different password hash; setting \
     the declared hash would unlock it, and this resource has no lock field";

/// A refusal reason, without the ids when the resource is sensitive.
fn refusal_text(r: &str, sensitive: bool) -> &str {
    if sensitive && r != LOCKED_REFUSAL && r != PRIMARY_GID_REFUSAL {
        "an existing account is never renumbered"
    } else {
        r
    }
}

fn planned_account(
    res: &FrozenResource,
    sensitive: bool,
    dims: &[Dim],
    desired: String,
) -> ResourceResult {
    let mut r = changed_account(res, sensitive);
    if sensitive {
        // No renderer or transport may show account attributes.
        r.diff = Some(Diff {
            body: DiffBody::Redacted,
        });
        return r;
    }
    let (current, dim_desired) = describe_dims(dims);
    let is_state = dims.iter().any(|d| d.dimension == "state");
    r.diff = Some(Diff {
        body: DiffBody::Summary {
            current: if is_state {
                dims.iter()
                    .find(|d| d.dimension == "state")
                    .map(|d| d.observed.clone())
                    .unwrap_or_default()
            } else {
                current
            },
            desired: if is_state { desired } else { dim_desired },
        },
    });
    r
}

fn redact_text(id: &str, what: &str, detail: &str) -> SinterError {
    SinterError::apply(format!("{}: {} (value redacted): {}", id, what, detail))
}

/// The mutation is known to have succeeded; only the verification failed.
fn reobserve_failed(r: &mut ResourceResult, e: &SinterError) {
    r.change = Change::Changed;
    r.execution = if e.kind == ErrorKind::Indeterminate {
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
        "the mutation succeeded but re-observation failed: {}",
        e.message
    ));
}

/// `state` is literally `present` or not declared.
fn present(with: &BTreeMap<String, crate::value::Value>) -> bool {
    use crate::value::Value;
    match with.get("state") {
        None | Some(Value::Null) => true,
        Some(Value::Str(s)) => s == "present",
        Some(_) => false,
    }
}

/// Whether a `group` with these fields has the gid `gid` for certain, so that
/// its members by primary group stay.
fn keeps_gid(with: &BTreeMap<String, crate::value::Value>, gid: u32) -> bool {
    use crate::value::Value;
    match with.get("gid") {
        None | Some(Value::Null) => true,
        Some(Value::Int(n)) => *n == i64::from(gid),
        Some(_) => false,
    }
}

/// Whether a `user` with these fields keeps an account usable for an
/// administrator after `day` ([`Engine::stays_usable`]; the aging is judged
/// there).
fn keeps_administrator(
    with: &BTreeMap<String, crate::value::Value>,
    harmless: &[&str],
    day: i64,
) -> bool {
    use crate::value::Value;
    let expiry = match with.get("expires") {
        None | Some(Value::Null) => true,
        Some(Value::Str(s)) => match parse_expiry(s) {
            Some(Expiry::Never) => true,
            Some(Expiry::On(d)) => d > day,
            _ => false,
        },
        Some(_) => false,
    };
    let shell = match with.get("shell") {
        None | Some(Value::Null) => true,
        Some(Value::Str(s)) => !crate::expressions::has_interpolation(s) && login_shell(s),
        Some(_) => false,
    };
    let rights = ["password_hash", "groups_absent", "group"]
        .iter()
        .all(|k| harmless.contains(k) || matches!(with.get(*k), None | Some(Value::Null)));
    let unlocked = matches!(
        with.get("password_locked"),
        None | Some(Value::Null | Value::Bool(false))
    );
    expiry && present(with) && shell && rights && unlocked
}

/// Why the last administrator is kept ([`Engine::last_administrator`]).
const LAST_ADMINISTRATOR: &str =
    "it is a member of an administrators' group (wheel, sudo, admin), \
     and no other administrator would stay usable for certain: neither the account this run uses, \
     nor root with a password, nor another member with a login shell, an unlocked password and a \
     later or no expiry, each unchanged by this recipe. Keep another administrator usable (give it \
     a password or a later expiry), or use chage at the console";

/// The account behind `sudo sinter …` ([`Engine::sudo_caller`]).
const SUDO_CALLER: &str = "the account that called sudo for this run";

/// The RH-1 decision of `fence_account_refusal` (design §7.3), separated
/// from the target so that every branch, including (d), is unit-tested.
/// `lookup` resolves the connection account's name to a local uid; it runs
/// only when the login uid is unknown and the name did not match.
fn fence_decision(
    name: &str,
    uid: Option<u32>,
    target_uid: u32,
    login_uid: Option<u32>,
    login_name: Option<&str>,
    lookup: &mut dyn FnMut(&str) -> Option<u32>,
) -> Option<&'static str> {
    if name == "root" || uid == Some(0) {
        return Some("uid 0");
    }
    if uid.is_some() && uid == Some(target_uid) {
        return Some("the account this run executes as");
    }
    if login_name == Some(name) {
        return Some("the connection account");
    }
    let login_uid = match (login_uid, login_name) {
        (Some(u), _) => Some(u),
        (None, Some(n)) => lookup(n),
        (None, None) => None,
    };
    let Some(login_uid) = login_uid else {
        return Some("the connection account cannot be determined");
    };
    if uid == Some(login_uid) {
        return Some("the uid of the connection account");
    }
    None
}

#[cfg(test)]
mod tests {
    /// R2 RH-1 (P0 audit NV-6): every refusal of the expiry fence,
    /// including (d) a connection account whose uid cannot be determined.
    #[test]
    fn rh1_fence_decision_refuses_an_undeterminable_connection_account() {
        let none = &mut |_: &str| -> Option<u32> { None };
        let ops = &mut |n: &str| (n == "ops").then_some(1500u32);
        let d = "the connection account cannot be determined";
        // (d) SSH login name that does not resolve to a local account.
        assert_eq!(
            fence_decision("app", Some(990), 1000, None, Some("ghost"), none),
            Some(d)
        );
        // (d) no login uid and no login name at all.
        assert_eq!(
            fence_decision("app", Some(990), 1000, None, None, none),
            Some(d)
        );
        // (d) also when the desired uid is unknown.
        assert_eq!(
            fence_decision("app", None, 1000, None, Some("ghost"), none),
            Some(d)
        );
        // Resolved: another uid passes, the same uid refuses.
        assert_eq!(
            fence_decision("app", Some(990), 1000, None, Some("ops"), ops),
            None
        );
        assert_eq!(
            fence_decision("app", Some(1500), 1000, None, Some("ops"), ops),
            Some("the uid of the connection account")
        );
        // (a)/(b) by name, before any lookup.
        let mut called = false;
        let mut spy = |_: &str| {
            called = true;
            None
        };
        assert_eq!(
            fence_decision("ops", Some(990), 1000, None, Some("ops"), &mut spy),
            Some("the connection account")
        );
        assert!(!called);
        // (c) uid 0 and the executing account.
        assert_eq!(
            fence_decision("root", Some(5), 1000, Some(7), None, none),
            Some("uid 0")
        );
        assert_eq!(
            fence_decision("x", Some(0), 1000, Some(7), None, none),
            Some("uid 0")
        );
        assert_eq!(
            fence_decision("x", Some(1000), 1000, Some(7), None, none),
            Some("the account this run executes as")
        );
        // A known login uid needs no lookup.
        assert_eq!(
            fence_decision("x", Some(8), 1000, Some(7), None, none),
            None
        );
    }

    use super::*;

    #[test]
    fn a_password_spec_never_prints_its_hash() {
        let spec = PasswordSpec {
            hash: Some(Zeroizing::new("$6$salt$CANARY-HASH-BODY".to_string())),
            locked: None,
            aging: None,
            aging_managed: [true; 6],
        };
        for text in [
            format!("{:?}", spec),
            format!("{:#?}", spec),
            format!("{:?}", Some(&spec)),
        ] {
            assert!(!text.contains("CANARY"), "{text}");
            assert!(!text.contains("$6$"), "{text}");
        }
    }

    #[test]
    fn names() {
        for ok in [
            "app",
            "_svc",
            "a-b_c9",
            "x",
            "a".repeat(32).as_str(),
            // ASCII upper case (v1.19.0): accepted and kept as written.
            "App",
            "OpsAdmin",
            "OPSADMIN",
            "OpsTeam",
            "_Svc",
            "A",
            "A".repeat(32).as_str(),
            "Root",
            "Wheel",
            // A dot inside a name (v1.22.0, GS-33).
            "first.last",
            "a.b",
            "App.x",
            "a..b",
            "a.",
            "_svc.web",
        ] {
            assert!(valid_account_name(ok), "{}", ok);
        }
        for bad in [
            "",
            "9app",
            "9App",
            "-App",
            "App:x",
            "App,x",
            "App x",
            "App\n",
            "App$",
            ".",
            "..",
            ".a",
            ".hidden",
            "a/b",
            "A".repeat(33).as_str(),
            "\u{c9}",
            "\u{ff21}",
            "Ops\u{200b}Admin",
            "$(id)",
            "a;b",
            "../x",
            "-G",
            "OpsAdmin:0",
            "-app",
            "a:b",
            "a,b",
            "a b",
            "a\nb",
            "a$",
            "root!",
            "a".repeat(33).as_str(),
            "1000",
            "é",
        ] {
            assert!(!valid_account_name(bad), "{:?}", bad);
        }
    }

    #[test]
    fn paths() {
        assert!(valid_account_path("/usr/sbin/nologin"));
        assert!(valid_account_path("/var/lib/app"));
        for bad in [
            "", "/", "rel/x", "/a:b", "/a,b", "/a\nb", "/a/../b", "/a/", "/a//b",
        ] {
            assert!(!valid_account_path(bad), "{:?}", bad);
        }
    }

    #[test]
    fn group_line() {
        let g = parse_group_line("app:x:990:alice,bob").unwrap();
        assert_eq!((g.gid, g.members.len()), (990, 2));
        assert!(parse_group_line("app:x:990").is_none());
        assert!(parse_group_line("app:x:nope:").is_none());
        assert!(parse_group_line(":x:1:").is_none());
        assert!(parse_group_line("app:x:1::extra").is_none());
    }

    #[test]
    fn user_line() {
        let u = parse_user_line("app:x:990:990::/var/lib/app:/usr/sbin/nologin").unwrap();
        assert_eq!(
            (u.uid, u.gid, u.shell.as_str()),
            (990, 990, "/usr/sbin/nologin")
        );
        assert!(parse_user_line("app:x:990:990::/var/lib/app").is_none());
        assert!(parse_user_line("app:x:a:990::/h:/s").is_none());
    }

    fn ud(name: &str) -> UserDesired {
        UserDesired {
            name: name.into(),
            present: true,
            uid: None,
            group: None,
            groups: vec![],
            groups_absent: vec![],
            shell: None,
            home: None,
            comment: None,
            expires: None,
            create_home: false,
            system: false,
        }
    }

    #[test]
    fn expiry_values_are_exact_days() {
        for (text, day) in [
            ("1970-01-02", 1),
            ("2000-02-29", 11_016),
            ("2025-12-08", 20_430),
            ("9999-12-31", 2_932_896),
        ] {
            assert_eq!(parse_expiry(text), Some(Expiry::On(day)), "{text}");
            assert_eq!(day_text(day), text);
        }
        for bad in [
            "",
            "Never",
            "2026-02-29",
            "2026-04-31",
            "2026-13-01",
            "2026-1-01",
            "26-01-01",
            "10000-01-01",
            "2026-01-01 ",
            "2026-01-01T00:00:00",
            "1970-01-01",
            "1969-12-31",
            "20000",
            "-1",
        ] {
            assert_eq!(parse_expiry(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn expired_is_met_by_any_past_day_and_never_by_an_unknown_one() {
        let t = Some(20_430);
        assert!(Expiry::Expired.met(Some(1), t));
        assert!(Expiry::Expired.met(Some(20_430), t));
        assert!(!Expiry::Expired.met(Some(20_431), t));
        assert!(!Expiry::Expired.met(None, t));
        // 0 is ambiguous (shadow(5)), and without a clock nothing is met.
        assert!(!Expiry::Expired.met(Some(0), t));
        assert!(!Expiry::Never.met(Some(0), t));
        assert!(!Expiry::Expired.met(Some(1), None));
        assert!(Expiry::Never.met(None, None));
        assert!(Expiry::On(5).met(Some(5), None));
        assert!(!Expiry::On(5).met(None, None));
    }

    #[test]
    fn useradd_argv_is_explicit() {
        let mut d = ud("app");
        assert_eq!(useradd_args(&d), ["-M", "app"]);
        d.system = true;
        d.uid = Some(990);
        d.group = Some("app".into());
        d.groups = vec!["a".into(), "b".into()];
        d.shell = Some("/usr/sbin/nologin".into());
        d.home = Some("/var/lib/app".into());
        d.create_home = true;
        assert_eq!(
            useradd_args(&d),
            [
                "--system",
                "-u",
                "990",
                "-g",
                "app",
                "-G",
                "a,b",
                "-s",
                "/usr/sbin/nologin",
                "-d",
                "/var/lib/app",
                "-m",
                "app"
            ]
        );
    }

    /// v1.19.0: an upper-case name, primary group and supplementary
    /// groups reach the argv byte for byte (no lowercasing, no case
    /// folding), the name still last, and no option is added to make the
    /// target accept the name.
    #[test]
    fn upper_case_names_reach_the_argv_unchanged() {
        let mut d = ud("OpsAdmin");
        d.group = Some("OpsTeam".into());
        d.groups = vec!["OpsTeam2".into(), "opsteam2".into()];
        let a = useradd_args(&d);
        assert_eq!(
            a,
            ["-g", "OpsTeam", "-G", "OpsTeam2,opsteam2", "-M", "OpsAdmin"]
        );
        assert!(!a
            .iter()
            .any(|x| x.contains("badname") || x.contains("bad-name")));
        let g = GroupDesired {
            name: "OPSADMIN".into(),
            present: true,
            gid: Some(2100),
            system: false,
        };
        assert_eq!(groupadd_args(&g), ["-g", "2100", "OPSADMIN"]);
        // usermod: the supplementary addition keeps the case as declared.
        let u = UserRec {
            name: "OpsAdmin".into(),
            uid: 2100,
            gid: 2100,
            home: "/home/OpsAdmin".into(),
            shell: "/bin/sh".into(),
            gecos: String::new(),
        };
        let mut d = ud("OpsAdmin");
        d.groups = vec!["OpsTeam".into()];
        let o = UserObservation {
            user: Lookup::Local(u.clone()),
            primary: None,
            supplementary: vec![(
                "OpsTeam".into(),
                Lookup::Local(GroupRec {
                    name: "OpsTeam".into(),
                    gid: 2200,
                    // A member that differs only in case is another account.
                    members: vec!["opsadmin".into()],
                }),
            )],
            absent_groups: vec![],
        };
        assert_eq!(missing_memberships(&d, &o, "OpsAdmin"), ["OpsTeam"]);
        assert_eq!(
            usermod_args(&d, &o, &u),
            ["-a", "-G", "OpsTeam", "OpsAdmin"]
        );
        // The exact member is a member.
        let o2 = UserObservation {
            user: Lookup::Local(u.clone()),
            primary: None,
            supplementary: vec![(
                "OpsTeam".into(),
                Lookup::Local(GroupRec {
                    name: "OpsTeam".into(),
                    gid: 2200,
                    members: vec!["OpsAdmin".into()],
                }),
            )],
            absent_groups: vec![],
        };
        assert!(missing_memberships(&d, &o2, "OpsAdmin").is_empty());
    }

    #[test]
    fn only_a_name_policy_refusal_gets_the_explanation() {
        assert!(target_refused_the_name(
            "useradd",
            "useradd: invalid user name 'OpsAdmin': use --badname to ignore"
        ));
        assert!(target_refused_the_name(
            "groupadd",
            "groupadd: 'OpsTeam' is not a valid group name\ngroupadd: invalid group name 'OpsTeam'"
        ));
        assert!(!target_refused_the_name(
            "useradd",
            "useradd: cannot lock /etc/passwd"
        ));
        assert!(!target_refused_the_name(
            "userdel",
            "userdel: invalid user name 'x'"
        ));
        assert!(!NAME_POLICY_REFUSAL.contains('\n'));
    }

    /// v1.19.0 OD-5: `Root` is a name like any other (exact comparison),
    /// while uid 0 stays refused whatever the name.
    #[test]
    fn root_by_name_is_exact_and_uid_0_is_refused_by_any_name() {
        let none = &mut |_: &str| -> Option<u32> { None };
        let ops = &mut |n: &str| (n == "ops").then_some(1500u32);
        assert_eq!(
            fence_decision("root", None, 1000, Some(7), None, none),
            Some("uid 0")
        );
        assert_eq!(
            fence_decision("Root", Some(0), 1000, Some(7), None, none),
            Some("uid 0")
        );
        assert_eq!(
            fence_decision("ROOT", Some(0), 1000, Some(7), None, none),
            Some("uid 0")
        );
        assert_eq!(
            fence_decision("Root", Some(990), 1000, None, Some("ops"), ops),
            None
        );
        // The connection account by exact name only.
        assert_eq!(
            fence_decision("Ops", Some(990), 1000, None, Some("ops"), ops),
            None
        );
        assert_eq!(
            fence_decision("ops", Some(990), 1000, None, Some("ops"), ops),
            Some("the connection account")
        );
    }

    #[test]
    fn usermod_never_moves_home_or_removes_groups() {
        let mut d = ud("app");
        d.home = Some("/srv/app".into());
        d.groups = vec!["extra".into()];
        let u = UserRec {
            name: "app".into(),
            uid: 990,
            gid: 990,
            home: "/var/lib/app".into(),
            shell: "/bin/sh".into(),
            gecos: String::new(),
        };
        let o = UserObservation {
            user: Lookup::Local(u.clone()),
            primary: None,
            supplementary: vec![(
                "extra".into(),
                Lookup::Local(GroupRec {
                    name: "extra".into(),
                    gid: 5,
                    members: vec![],
                }),
            )],
            absent_groups: vec![],
        };
        let a = usermod_args(&d, &o, &u);
        assert_eq!(a, ["-d", "/srv/app", "-a", "-G", "extra", "app"]);
        assert!(!a.iter().any(|x| x == "-m" || x == "-r" || x == "-f"));
    }

    #[test]
    fn compare_refuses_renumbering() {
        let mut d = ud("app");
        d.uid = Some(991);
        let u = UserRec {
            name: "app".into(),
            uid: 990,
            gid: 990,
            home: "/h".into(),
            shell: "/s".into(),
            gecos: String::new(),
        };
        let o = UserObservation {
            user: Lookup::Local(u),
            primary: None,
            supplementary: vec![],
            absent_groups: vec![],
        };
        let c = compare_user(&d, &o).unwrap();
        assert_eq!(c.refusals.len(), 1);
        assert_eq!(c.dims[0].dimension, "uid");
    }

    #[test]
    fn nss_only_is_an_error_not_a_create() {
        let d = ud("app");
        let o = UserObservation {
            user: Lookup::NssOnly,
            primary: None,
            supplementary: vec![],
            absent_groups: vec![],
        };
        assert!(compare_user(&d, &o).is_err());
        let g = GroupDesired {
            name: "app".into(),
            present: true,
            gid: None,
            system: false,
        };
        assert!(compare_group(&g, &Lookup::NssOnly).is_err());
    }

    fn grec(name: &str, gid: u32, members: &[&str]) -> Lookup<GroupRec> {
        Lookup::Local(GroupRec {
            name: name.into(),
            gid,
            members: members.iter().map(|m| m.to_string()).collect(),
        })
    }

    /// v1.19.0 C: `gpasswd -d USER GROUP` exactly; no `--` (OD-4, OD-7).
    #[test]
    fn gpasswd_argv_is_exact() {
        assert_eq!(
            gpasswd_remove_args("app", "legacy"),
            ["-d", "app", "legacy"]
        );
        assert_eq!(GPASSWD, "/usr/bin/gpasswd");
        // The names that reach it can never look like an option.
        assert!(!valid_account_name("-d"));
        assert!(!valid_account_name("--"));
    }

    /// v1.19.0 C: membership is a byte-exact member entry or the primary gid;
    /// a nonexistent group is not a membership; declaration order is kept.
    #[test]
    fn memberships_to_remove_are_byte_exact() {
        let u = UserRec {
            name: "app".into(),
            uid: 990,
            gid: 990,
            home: "/h".into(),
            shell: "/s".into(),
            gecos: String::new(),
        };
        let o = UserObservation {
            user: Lookup::Local(u.clone()),
            primary: None,
            supplementary: vec![],
            absent_groups: vec![
                ("zz".into(), grec("zz", 40, &["app"])),
                ("Wheel".into(), grec("Wheel", 11, &["App"])),
                ("ghost".into(), Lookup::Absent),
                ("aa".into(), grec("aa", 41, &["other", "app"])),
                ("prim".into(), grec("prim", 990, &[])),
            ],
        };
        assert_eq!(memberships_to_remove(&o, &u), ["zz", "aa", "prim"]);
    }

    #[test]
    fn compare_reports_the_groups_absent_dimension_and_refuses_the_primary_gid() {
        let u = UserRec {
            name: "app".into(),
            uid: 990,
            gid: 990,
            home: "/h".into(),
            shell: "/s".into(),
            gecos: String::new(),
        };
        let mut d = ud("app");
        d.groups_absent = vec!["legacy".into(), "ghost".into()];
        let o = UserObservation {
            user: Lookup::Local(u.clone()),
            primary: None,
            supplementary: vec![],
            absent_groups: vec![
                ("legacy".into(), grec("legacy", 30, &["app"])),
                ("ghost".into(), Lookup::Absent),
            ],
        };
        let c = compare_user(&d, &o).unwrap();
        assert!(c.refusals.is_empty());
        assert!(c.missing_groups.is_empty(), "a nonexistent group is fine");
        assert_eq!(
            c.dims,
            [Dim {
                dimension: "groups_absent",
                observed: "member of: legacy".into(),
                desired: "not a member of: legacy,ghost".into(),
            }]
        );
        // Not a member: no drift.
        let o = UserObservation {
            user: Lookup::Local(u.clone()),
            primary: None,
            supplementary: vec![],
            absent_groups: vec![("legacy".into(), grec("legacy", 30, &["other"]))],
        };
        assert!(compare_user(&d, &o).unwrap().dims.is_empty());
        // The user's primary gid: drift and a fixed-text refusal that a
        // sensitive resource may show.
        let o = UserObservation {
            user: Lookup::Local(u.clone()),
            primary: None,
            supplementary: vec![],
            absent_groups: vec![("legacy".into(), grec("legacy", 990, &[]))],
        };
        let c = compare_user(&d, &o).unwrap();
        assert_eq!(c.refusals, [PRIMARY_GID_REFUSAL]);
        assert_eq!(refusal_text(&c.refusals[0], true), PRIMARY_GID_REFUSAL);
        assert!(!PRIMARY_GID_REFUSAL.contains("legacy"));
        // NSS only: an error, never a no-op.
        let o = UserObservation {
            user: Lookup::Local(u),
            primary: None,
            supplementary: vec![],
            absent_groups: vec![("corp".into(), Lookup::NssOnly)],
        };
        let e = compare_user(&d, &o).err().unwrap();
        assert!(e.message.contains("groups_absent"), "{}", e.message);
    }

    #[test]
    fn removed_notes_withhold_names_when_sensitive() {
        let r = vec!["a".to_string(), "b".to_string()];
        assert!(removed_note(&r, false).contains("a,b"));
        let n = removed_note(&r, true);
        assert!(n.contains("2 supplementary group(s)"));
        assert!(!n.contains("a,b"));
        // M-03: the partial-failure note is a command result, never "removed".
        assert!(gpasswd_note(&r, false, true).contains("a,b"));
        let n = gpasswd_note(&r, true, true);
        assert!(n.contains("2 supplementary group(s)") && n.contains("before the failure"));
        assert!(n.contains("command result") && !n.contains("removed"));
        assert!(!n.contains("a,b"));
    }

    /// v1.19.0 C (M-03): the re-observed membership per group, decided like
    /// `memberships_to_remove`; an NSS-only answer is not conclusive.
    #[test]
    fn observed_membership_is_decided_like_the_removal() {
        let u = UserRec {
            name: "app".into(),
            uid: 990,
            gid: 990,
            home: "/h".into(),
            shell: "/bin/sh".into(),
            gecos: String::new(),
        };
        let g = |gid: u32, members: &[&str]| {
            Lookup::Local(GroupRec {
                name: "g".into(),
                gid,
                members: members.iter().map(|m| m.to_string()).collect(),
            })
        };
        assert_eq!(
            observed_membership(&u, &g(30, &["app"])),
            ObservedMembership::Member
        );
        assert_eq!(
            observed_membership(&u, &g(990, &[])),
            ObservedMembership::Member
        );
        assert_eq!(
            observed_membership(&u, &g(30, &["App", "other"])),
            ObservedMembership::NotMember
        );
        assert_eq!(
            observed_membership(&u, &Lookup::Absent),
            ObservedMembership::NotMember
        );
        assert_eq!(
            observed_membership(&u, &Lookup::NssOnly),
            ObservedMembership::Unknown
        );
    }

    /// v1.19.0 C (M-03 R2): the engine-level re-observation against the
    /// scripted target: a group that only another identity source provides
    /// is unknown (never removed), the user's primary group is still a
    /// membership, an absent group is not, a group whose command did not
    /// run is no change, and a user that is not local leaves every group
    /// unknown. A removal that ran unobserved turns "no change" into
    /// "possible"; an existing change is never lowered.
    #[test]
    fn reobservation_against_the_target_keeps_nss_only_and_primary_apart() {
        use crate::engine::{Engine, RunOptions, TargetSpec};
        use crate::executor::FakeTarget;
        let mut t = FakeTarget::ubuntu2404()
            .with_fake_fs()
            .with_group("prim", 990)
            .with_group("ga", 30)
            .with_user("app", 990, 990, "/h", "/bin/sh");
        t.accounts.nss_groups.push(crate::fakesys::FakeGroup {
            name: "nssg".into(),
            gid: 40,
            members: vec!["app".into()],
        });
        t.accounts.nss_users.push(crate::fakesys::FakeUser {
            name: "remote".into(),
            uid: 2000,
            gid: 990,
            home: "/h".into(),
            shell: "/bin/sh".into(),
        });
        let opts = RunOptions {
            mode: Mode::Apply,
            sudo: false,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(t),
        };
        let mut e = Engine::new(crate::discover::empty_model(), opts).unwrap();
        let groups: Vec<String> = ["prim", "nssg", "gone", "ga"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let cmds = [
            RemovalCommand::Succeeded,
            RemovalCommand::Succeeded,
            RemovalCommand::Failed,
            RemovalCommand::NotRun,
        ];
        let mut r = ResourceResult::skipped("u", "user", "r");
        r.change = Change::None;
        let changed = e.note_removal_observation(&mut r, "app", &groups, &cmds, false, true);
        let seen: Vec<ObservedMembership> =
            r.membership_removals.iter().map(|m| m.observed).collect();
        assert_eq!(
            seen,
            [
                ObservedMembership::Member,
                ObservedMembership::Unknown,
                ObservedMembership::NotMember,
                ObservedMembership::NotMember,
            ]
        );
        // M-03 R3: "gone" (failed command, group absent) is a change of
        // unknown origin: possible, never changed, and the note says so.
        assert!(!changed);
        assert_eq!(r.change, Change::Possible);
        assert!(
            r.notes
                .iter()
                .any(|n| n.contains("1 group(s) no longer exist")),
            "{:?}",
            r.notes
        );
        // Only a succeeded removal from a group that still exists is a change
        // by this run; the same observation after a failed or incomplete
        // command is possible.
        for (cmd, want, claimed) in [
            (RemovalCommand::Succeeded, Change::Changed, true),
            (RemovalCommand::Failed, Change::Possible, false),
            (RemovalCommand::Indeterminate, Change::Possible, false),
        ] {
            let mut r = ResourceResult::skipped("u", "user", "r");
            r.change = Change::None;
            assert_eq!(
                e.note_removal_observation(&mut r, "app", &groups[3..], &[cmd], false, true),
                claimed,
                "{cmd:?}"
            );
            assert_eq!(r.change, want, "{cmd:?}");
            assert_eq!(
                r.membership_removals[0].observed,
                ObservedMembership::NotMember
            );
            assert!(!r.notes.iter().any(|n| n.contains("no longer exist")));
        }
        // Without it: no removal observed, a removal ran, so possible.
        let mut r = ResourceResult::skipped("u", "user", "r");
        r.change = Change::None;
        let changed =
            e.note_removal_observation(&mut r, "app", &groups[..2], &cmds[..2], false, true);
        assert!(!changed);
        assert_eq!(r.change, Change::Possible);
        assert!(
            r.notes
                .iter()
                .any(|n| n.contains("still a member of prim") && n.contains("unknown for nssg")),
            "{:?}",
            r.notes
        );
        // A NotRun group observed absent is not a change; nothing ran.
        let mut r = ResourceResult::skipped("u", "user", "r");
        r.change = Change::None;
        let not_run = [RemovalCommand::NotRun];
        assert!(!e.note_removal_observation(&mut r, "app", &groups[3..], &not_run, false, true));
        assert_eq!(r.change, Change::None);
        // A user only another source provides: every group unknown, and an
        // existing change is kept, never lowered.
        let mut r = ResourceResult::skipped("u", "user", "r");
        r.change = Change::Changed;
        assert!(!e.note_removal_observation(
            &mut r,
            "remote",
            &groups[3..],
            &cmds[..1],
            true,
            false
        ));
        assert_eq!(r.change, Change::Changed);
        assert_eq!(
            r.membership_removals[0].observed,
            ObservedMembership::Unknown
        );
        assert_eq!(r.membership_removals[0].group, "<redacted>");
        assert!(!format!("{:?}", r.notes).contains("ga"), "{:?}", r.notes);
    }

    #[test]
    fn observation_notes_keep_command_and_observation_apart_and_withhold_names() {
        let m = |g: &str, command, observed| MembershipRemoval {
            group: g.into(),
            command,
            observed,
        };
        let obs = vec![
            m(
                "ga",
                RemovalCommand::Succeeded,
                ObservedMembership::NotMember,
            ),
            m("gb", RemovalCommand::Failed, ObservedMembership::Member),
            m("gc", RemovalCommand::NotRun, ObservedMembership::Unknown),
        ];
        let n = observation_note(&obs, false, true);
        assert!(n.contains("after the failure"), "{}", n);
        assert!(n.contains("not a member of ga"), "{}", n);
        assert!(n.contains("still a member of gb"), "{}", n);
        assert!(n.contains("unknown for gc"), "{}", n);
        assert!(n.contains("no removal is claimed"), "{}", n);
        let n = observation_note(&obs, true, false);
        assert!(
            n.contains("1 not a member, 1 still a member, 1 unknown"),
            "{}",
            n
        );
        assert!(
            !n.contains("ga") && !n.contains("gb") && !n.contains("gc"),
            "{}",
            n
        );
        let n = observation_note(&obs[..1], false, false);
        assert!(
            !n.contains("unknown") && n.contains("after the commands"),
            "{}",
            n
        );
    }

    #[test]
    fn validate_groups_absent_literals() {
        use crate::value::Value;
        let s = |v: &str| Value::Str(v.into());
        let l = |v: &[&str]| Value::List(v.iter().map(|x| Value::Str(x.to_string())).collect());
        let check = |pairs: Vec<(&str, Value)>| {
            let with: BTreeMap<String, Value> =
                pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
            validate_account_literals("user", &with, "r.yaml: u", false)
        };
        assert!(check(vec![("groups_absent", l(&["a", "B"]))]).is_ok());
        assert!(check(vec![("groups_absent", l(&[]))]).is_ok());
        assert!(check(vec![("groups_absent", Value::Null)]).is_ok());
        assert!(check(vec![("groups_absent", s("{{ vars.x }}"))]).is_ok());
        assert!(check(vec![
            ("groups", l(&["wheel"])),
            ("groups_absent", l(&["Wheel"]))
        ])
        .is_ok());
        for bad in [
            vec![("groups_absent", l(&["a", "a"]))],
            vec![("groups_absent", l(&["a,b"]))],
            vec![("groups_absent", s("a"))],
            vec![("groups_absent", Value::List(vec![Value::Int(1)]))],
            vec![("group", s("a")), ("groups_absent", l(&["a"]))],
            vec![("groups", l(&["a"])), ("groups_absent", l(&["a"]))],
            vec![("state", s("absent")), ("groups_absent", l(&[]))],
        ] {
            let shown = format!("{:?}", bad);
            assert!(check(bad).is_err(), "{}", shown);
        }
        // The `groups` wording is unchanged.
        let e = check(vec![("groups", l(&["a", "a"]))]).err().unwrap();
        assert!(
            e.message.contains("groups lists \"a\" more than once"),
            "{}",
            e.message
        );
        let e = check(vec![("groups", s("a"))]).err().unwrap();
        assert!(
            e.message.ends_with("groups must be a list of group names"),
            "{}",
            e.message
        );
    }
}
