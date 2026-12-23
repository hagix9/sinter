//! The limited administrator allowance (DESIGN §1.6, v1.22.0
//! `safe-system-config-edit` §4): `accept_risk: [<rule-id>, ...]` on a
//! resource and `--accept-risk <rule-id>` on `sinter plan` / `sinter apply`.
//!
//! A rule classified "B" (safe default plus a limited allowance) has a stable
//! identifier from the closed list [`RiskRule`]. The allowance takes effect
//! for one resource only when the resource declares the rule and the run
//! enables it ([`AllowState::Enabled`]); either half alone changes nothing and
//! the rule refuses as before, naming the missing half.
//!
//! Only the terminal CLI builds a run's set of enabled rules
//! ([`crate::engine::Engine::with_accept_risk`]). No MCP tool, tunnel request,
//! runner or `sinter serve` path constructs one, and MCP manifests and tunnel
//! requests that carry `accept_risk` are refused before load
//! ([`crate::mcp::check_mcp_manifest_authority`],
//! [`crate::operate::policy`]).

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, SinterError};
use crate::value::Value;

/// The resource-level key of the declaration.
pub const KEY: &str = "accept_risk";

/// The command-line option that enables a rule for one run.
pub const FLAG: &str = "--accept-risk";

/// One rule an administrator may accept the risk of (closed list in
/// v1.22.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RiskRule {
    /// Weakening package trust in DNF/YUM/RPM/APT configuration
    /// (`safe-system-config-edit` §3, [`crate::pkgtrust`]).
    PackageTrust,
    /// A `crypto_policy` that is LEGACY, uses a subpolicy Sinter cannot
    /// rank, or lowers the host's policy (DESIGN §44, formerly
    /// `allow_weaker: true`).
    CryptoPolicyWeaker,
    /// Publishing a whole file directly in a directory other accounts can
    /// write to (DESIGN §63, formerly the top-level
    /// `allow_writable_parents`).
    WritableParent,
}

impl RiskRule {
    /// Every rule, in the order they are listed in messages.
    pub const ALL: [RiskRule; 3] = [
        RiskRule::PackageTrust,
        RiskRule::CryptoPolicyWeaker,
        RiskRule::WritableParent,
    ];

    /// The stable identifier.
    pub fn id(self) -> &'static str {
        match self {
            RiskRule::PackageTrust => "package-trust",
            RiskRule::CryptoPolicyWeaker => "crypto-policy-weaker",
            RiskRule::WritableParent => "writable-parent",
        }
    }

    /// The rule of an identifier, `None` for any other text.
    pub fn parse(s: &str) -> Option<RiskRule> {
        RiskRule::ALL.iter().copied().find(|r| r.id() == s)
    }

    /// The resource types the rule applies to; a declaration on any other
    /// type is a load error.
    pub fn types(self) -> &'static [&'static str] {
        match self {
            RiskRule::PackageTrust => &[
                "file",
                "template",
                "file_merge",
                "ini_file",
                "dnf_repository",
            ],
            RiskRule::CryptoPolicyWeaker => &["crypto_policy"],
            RiskRule::WritableParent => &[
                "file",
                "template",
                "file_merge",
                "ini_file",
                "directory",
                "link",
            ],
        }
    }

    /// The valid identifiers, for messages.
    pub fn valid_ids() -> String {
        RiskRule::ALL
            .iter()
            .map(|r| r.id())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl std::fmt::Display for RiskRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.id())
    }
}

/// Parse a resource's `accept_risk` as written: a non-empty literal list of
/// distinct rule identifiers (no expressions), each applying to `type_`.
/// Nothing in the value is ever evaluated.
pub fn parse_declaration(v: &Value, type_: &str, ctx: &str) -> Result<BTreeSet<RiskRule>> {
    let bad = |why: String| SinterError::schema(format!("{}: {}: {}", ctx, KEY, why));
    let list = v.as_list().ok_or_else(|| {
        bad(format!(
            "must be a list of rule identifiers ({})",
            RiskRule::valid_ids()
        ))
    })?;
    if list.is_empty() {
        return Err(bad(format!(
            "must list at least one rule identifier ({})",
            RiskRule::valid_ids()
        )));
    }
    let mut out = BTreeSet::new();
    for item in list {
        let Value::Str(s) = item else {
            return Err(bad(format!(
                "entries must be rule identifiers written as plain strings ({})",
                RiskRule::valid_ids()
            )));
        };
        if s.contains("{{") || s.contains("}}") {
            return Err(bad(
                "entries must be literal rule identifiers; an expression is not allowed here"
                    .to_string(),
            ));
        }
        let Some(rule) = RiskRule::parse(s) else {
            return Err(bad(format!(
                "unknown rule {} (valid rules: {})",
                crate::diff::sanitize_line(s),
                RiskRule::valid_ids()
            )));
        };
        if !rule.types().contains(&type_) {
            return Err(bad(format!(
                "the rule {} does not apply to a {} resource (it applies to {})",
                rule,
                crate::diff::sanitize_line(type_),
                rule.types().join(", ")
            )));
        }
        if !out.insert(rule) {
            return Err(bad(format!("{} is listed more than once", rule)));
        }
    }
    Ok(out)
}

/// Parse the run flags (`--accept-risk <id>`, repeatable). A repeated id is
/// accepted once; an unknown one is a usage error listing the valid ids.
pub fn parse_flags(ids: &[String]) -> Result<BTreeSet<RiskRule>> {
    let mut out = BTreeSet::new();
    for id in ids {
        let rule = RiskRule::parse(id).ok_or_else(|| {
            SinterError::schema(format!(
                "{} {}: unknown rule (valid rules: {})",
                FLAG,
                crate::diff::sanitize_line(id),
                RiskRule::valid_ids()
            ))
        })?;
        out.insert(rule);
    }
    Ok(out)
}

/// How a rule stands for one resource in one run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowState {
    /// Declared by the resource and enabled by the run: the allowance takes
    /// effect.
    Enabled,
    /// Declared by the resource, not enabled by the run.
    DeclaredOnly,
    /// Enabled by the run, not declared by the resource.
    FlagOnly,
    /// Neither.
    Neither,
}

impl AllowState {
    pub fn of(declared: &BTreeSet<RiskRule>, enabled: &BTreeSet<RiskRule>, rule: RiskRule) -> Self {
        match (declared.contains(&rule), enabled.contains(&rule)) {
            (true, true) => AllowState::Enabled,
            (true, false) => AllowState::DeclaredOnly,
            (false, true) => AllowState::FlagOnly,
            (false, false) => AllowState::Neither,
        }
    }
}

/// The sentence a refusal ends with: how to allow the operation, and which
/// half is missing when one is present.
pub fn refusal_hint(rule: RiskRule, state: AllowState) -> String {
    match state {
        AllowState::DeclaredOnly => format!(
            "This resource declares accept_risk: [{r}], but this run does not enable it: run \
             with {FLAG} {r} if you mean it.",
            r = rule
        ),
        AllowState::FlagOnly => format!(
            "This run enables {FLAG} {r}, but this resource does not declare it: declare \
             accept_risk: [{r}] on this resource if you mean it.",
            r = rule
        ),
        AllowState::Neither | AllowState::Enabled => format!(
            "Declare accept_risk: [{r}] on this resource and run with {FLAG} {r} if you mean it.",
            r = rule
        ),
    }
}

/// One allowance a run used: the rule, the resource it was used for and the
/// reason the rule would otherwise have refused (names files, sections,
/// keys and rules only, never a value).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AllowanceUse {
    pub rule: RiskRule,
    pub resource: String,
    pub reason: String,
}

impl AllowanceUse {
    /// The text line of plan and apply.
    pub fn text(&self, host: &str) -> String {
        format!(
            "allowance {} on {} (host {}): {}",
            self.rule,
            crate::diff::sanitize_line(&self.resource),
            crate::diff::sanitize_line(host),
            crate::diff::sanitize_line(&self.reason)
        )
    }

    /// The JSON entry of plan and apply.
    pub fn to_json(&self, host: &str) -> serde_json::Value {
        serde_json::json!({
            "rule": self.rule.id(),
            "resource": self.resource,
            "host": host,
            "reason": crate::diff::sanitize_line(&self.reason),
        })
    }
}

/// The run-level notes about half-present allowances (§4.2): a rule a
/// resource declares that the run does not enable, and a rule the run
/// enables that no resource declares. `declared` maps each resource id to
/// its declaration, in model order.
pub fn run_notes<'a>(
    declared: impl IntoIterator<Item = (&'a str, &'a BTreeSet<RiskRule>)>,
    enabled: &BTreeSet<RiskRule>,
) -> Vec<String> {
    let mut by_rule: BTreeMap<RiskRule, Vec<&str>> = BTreeMap::new();
    for (id, rules) in declared {
        for r in rules {
            let ids = by_rule.entry(*r).or_default();
            // A loop declares once per item; name the resource once per id.
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    let mut out = Vec::new();
    for (rule, ids) in &by_rule {
        if !enabled.contains(rule) {
            out.push(format!(
                "accept_risk {} is declared but not enabled for this run (resources: {}): the \
                 rule refuses as without an allowance; run with {} {} to enable it",
                rule,
                ids.iter()
                    .map(|i| crate::diff::sanitize_line(i))
                    .collect::<Vec<_>>()
                    .join(", "),
                FLAG,
                rule
            ));
        }
    }
    for rule in enabled {
        if !by_rule.contains_key(rule) {
            out.push(format!(
                "{} {} is enabled but no resource declares it: it has no effect in this run",
                FLAG, rule
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(items: &[&str]) -> Value {
        Value::List(items.iter().map(|s| Value::Str(s.to_string())).collect())
    }

    #[test]
    fn ids_round_trip_and_the_list_is_closed() {
        for r in RiskRule::ALL {
            assert_eq!(RiskRule::parse(r.id()), Some(r));
        }
        assert_eq!(RiskRule::parse("package_trust"), None);
        assert_eq!(RiskRule::parse("PACKAGE-TRUST"), None);
        assert_eq!(
            RiskRule::valid_ids(),
            "package-trust, crypto-policy-weaker, writable-parent"
        );
    }

    #[test]
    fn declaration_is_a_literal_list_of_known_ids_for_the_type() {
        let ok = parse_declaration(&list(&["package-trust"]), "ini_file", "r").unwrap();
        assert!(ok.contains(&RiskRule::PackageTrust));
        let e = parse_declaration(&list(&["nope"]), "file", "r").unwrap_err();
        assert!(e.message.contains("unknown rule nope"), "{}", e.message);
        assert!(
            e.message
                .contains("package-trust, crypto-policy-weaker, writable-parent"),
            "{}",
            e.message
        );
        let e = parse_declaration(&list(&["crypto-policy-weaker"]), "file", "r").unwrap_err();
        assert!(
            e.message.contains("does not apply to a file"),
            "{}",
            e.message
        );
        let e = parse_declaration(&list(&["{{ vars.r }}"]), "file", "r").unwrap_err();
        assert!(e.message.contains("literal"), "{}", e.message);
        let e = parse_declaration(&Value::Str("package-trust".into()), "file", "r").unwrap_err();
        assert!(e.message.contains("must be a list"), "{}", e.message);
        let e = parse_declaration(&list(&[]), "file", "r").unwrap_err();
        assert!(e.message.contains("at least one"), "{}", e.message);
        let e =
            parse_declaration(&list(&["package-trust", "package-trust"]), "file", "r").unwrap_err();
        assert!(e.message.contains("more than once"), "{}", e.message);
        let e = parse_declaration(&Value::List(vec![Value::Bool(true)]), "file", "r").unwrap_err();
        assert!(e.message.contains("plain strings"), "{}", e.message);
        // Every applicable type of every rule.
        for r in RiskRule::ALL {
            for t in r.types() {
                parse_declaration(&list(&[r.id()]), t, "r").unwrap();
            }
        }
        for t in ["package", "command", "service", "user", "sysctl"] {
            for r in RiskRule::ALL {
                assert!(parse_declaration(&list(&[r.id()]), t, "r").is_err());
            }
        }
    }

    #[test]
    fn flags_are_known_ids() {
        let f = parse_flags(&["writable-parent".into(), "writable-parent".into()]).unwrap();
        assert_eq!(f.len(), 1);
        let e = parse_flags(&["all".into()]).unwrap_err();
        assert!(
            e.message.starts_with("--accept-risk all: unknown rule"),
            "{}",
            e.message
        );
    }

    #[test]
    fn state_and_hints_name_the_missing_half() {
        let d: BTreeSet<_> = [RiskRule::PackageTrust].into();
        let none = BTreeSet::new();
        let r = RiskRule::PackageTrust;
        assert_eq!(AllowState::of(&d, &d, r), AllowState::Enabled);
        assert_eq!(AllowState::of(&d, &none, r), AllowState::DeclaredOnly);
        assert_eq!(AllowState::of(&none, &d, r), AllowState::FlagOnly);
        assert_eq!(AllowState::of(&none, &none, r), AllowState::Neither);
        assert!(refusal_hint(r, AllowState::DeclaredOnly).contains("does not enable it"));
        assert!(refusal_hint(r, AllowState::FlagOnly).contains("does not declare it"));
        assert_eq!(
            refusal_hint(r, AllowState::Neither),
            "Declare accept_risk: [package-trust] on this resource and run with --accept-risk \
             package-trust if you mean it."
        );
    }

    #[test]
    fn run_notes_report_both_halves() {
        let d: BTreeSet<_> = [RiskRule::PackageTrust].into();
        let flags: BTreeSet<_> = [RiskRule::WritableParent].into();
        let n = run_notes([("a[0]", &d), ("a[0]", &d), ("b", &d)], &flags);
        assert_eq!(n.len(), 2, "{n:?}");
        assert!(
            n[0].contains("package-trust is declared but not enabled"),
            "{n:?}"
        );
        assert!(n[0].contains("(resources: a[0], b)"), "{n:?}");
        assert!(
            n[1].contains("--accept-risk writable-parent is enabled but no resource"),
            "{n:?}"
        );
        assert!(run_notes([("b", &d)], &d).is_empty());
    }

    /// DESIGN §1.6, safe-system-config-edit §4.4: only the terminal CLI
    /// enables a rule for a run. Outside test code, the builder is defined
    /// in `src/engine.rs` and called only from `src/main.rs` (`sinter plan`
    /// / `sinter apply`): no MCP tool, tunnel, runner or `sinter serve`
    /// source can construct an enabled set.
    #[test]
    fn only_the_terminal_cli_enables_a_rule() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk(&root, &mut files);
        let mut callers = Vec::new();
        for f in files {
            let rel = f
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if rel.contains("test") {
                continue;
            }
            let text = std::fs::read_to_string(&f).unwrap();
            // Test modules at the end of a source file are test code.
            let code = match text.find("#[cfg(test)]\nmod tests") {
                Some(i) => &text[..i],
                None => &text[..],
            };
            for name in [
                "with_accept_risk(",
                "self.accept_risk = ",
                ".accept_risk.insert(",
                ".accept_risk.extend(",
            ] {
                if code.contains(name) {
                    callers.push(format!("{rel}: {name}"));
                }
            }
        }
        callers.sort();
        assert_eq!(
            callers,
            [
                "engine.rs: self.accept_risk = ",
                "engine.rs: with_accept_risk(",
                "main.rs: with_accept_risk(",
            ],
            "{callers:?}"
        );
    }
}
