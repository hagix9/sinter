//! SELinux types of what Sinter makes (DESIGN §23.6,
//! `docs/design/v1.25.0/r2-files.md`).
//!
//! * A **new** object gets the type that the policy of the target, with its
//!   local rules, gives its final path, before it is at that path. An
//!   **existing** object keeps its context. The shell functions that do it
//!   (`fslabel.sh`) are a constant part of the fixed scripts that make files.
//! * Audit compares the type of every file-like resource with the policy
//!   ([`differences`]). A difference is a finding of its own: a type can be set
//!   on purpose, and a service that is kept from a file must not look fine.

use crate::checks::{CheckResult, CheckStatus};
use crate::diff::sanitize_line;
use crate::engine::Engine;
use crate::plugin::publish::{label_type, SelinuxMode};
use crate::targetfs::ObjKind;

/// The kind of the finding in the `checks` of an audit.
pub const CHECK: &str = "selinux_type";

/// What a script did about the label of an object it made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Label {
    /// Set, kept, or nothing to do.
    Done,
    /// The type is not known to be the one of the policy; why.
    Unknown(&'static str),
}

impl Label {
    pub fn parse(word: &str) -> Option<Self> {
        Some(match word {
            "-" | "set" | "none" | "kept" => Label::Done,
            "?tool" => Label::Unknown("matchpathcon (package libselinux-utils) is not there"),
            "?unknown" => Label::Unknown("the policy gave no answer"),
            "?refused" => Label::Unknown("the host refused to set it"),
            _ => return None,
        })
    }

    /// The note of an apply; it names no path.
    pub fn note(&self) -> Option<String> {
        match self {
            Label::Done => None,
            Label::Unknown(why) => Some(format!(
                "the SELinux type that the policy gives this path could not be set: {why}; a confined service may be refused (audit compares the type)"
            )),
        }
    }
}

/// One object of a resource with a path (every kind of file, link and directory) whose type audit compares.
struct Object {
    path: String,
    /// The path, or the resource when that is sensitive.
    shown: String,
}

fn objects(e: &Engine) -> Vec<Object> {
    let mut out: Vec<Object> = Vec::new();
    for r in &e.model.resources {
        // With `selinux_relabel: true` the resource itself declares the type
        // of the policy, and a difference is its drift.
        if crate::model::selinux_relabel_marked(&r.with) {
            continue;
        }
        let Some(path) = r.path.as_ref() else {
            continue;
        };
        let there =
            e.fs.audit_stats
                .get(path)
                .is_some_and(|s| matches!(s.kind, ObjKind::File | ObjKind::Dir | ObjKind::Symlink));
        if !there || out.iter().any(|o| o.path == *path) {
            continue;
        }
        let hidden = r.sensitive || r.derived_sensitive;
        out.push(Object {
            shown: if hidden {
                r.id.clone()
            } else {
                sanitize_line(path)
            },
            path: path.clone(),
        });
    }
    out
}

fn finding(shown: &str, expected: &str, observed: &str, reason: String) -> CheckResult {
    CheckResult {
        name: shown.to_string(),
        kind: CHECK,
        declared: false,
        status: CheckStatus::NotConfirmed,
        subject: shown.to_string(),
        expected: expected.to_string(),
        observed: observed.to_string(),
        reason: Some(reason),
        extra: Vec::new(),
    }
}

/// The findings of an audit. Nothing is asked on a host without labels.
pub(crate) fn differences(e: &mut Engine) -> Vec<CheckResult> {
    if !e.fs.labels_seen() {
        return Vec::new();
    }
    let all = objects(e);
    if all.is_empty() {
        return Vec::new();
    }
    e.fs.clear_identity();
    if e.fs.selinux_mode() == SelinuxMode::Disabled {
        return Vec::new();
    }
    let mut out = Vec::new();
    // A command line has a limit; a few hundred paths fit in one.
    let mut rest = &all[..];
    while !rest.is_empty() {
        let mut bytes = 0;
        let n = rest
            .iter()
            .take_while(|o| {
                bytes += o.path.len() + 1;
                bytes <= 48 * 1024
            })
            .count()
            .max(1);
        let (now, later) = rest.split_at(n);
        rest = later;
        let paths: Vec<&str> = now.iter().map(|o| o.path.as_str()).collect();
        let answers =
            e.fs.contexts(&paths)
                .and_then(|have| e.fs.policy_contexts(&paths).map(|want| (have, want)));
        let (have, want) = match answers {
            Ok(v) => v,
            Err(why) => {
                out.push(finding(
                    "files",
                    "the type of the policy",
                    "not known",
                    format!(
                        "the SELinux types of {} managed paths could not be compared with the policy ({why})",
                        now.len()
                    ),
                ));
                continue;
            }
        };
        for ((o, have), want) in now.iter().zip(&have).zip(&want) {
            if want == "<<none>>" {
                continue;
            }
            let (Some(have), Some(want)) = (label_type(have), label_type(want)) else {
                out.push(finding(
                    &o.shown,
                    "the type of the policy",
                    "not known",
                    "its SELinux type could not be compared with the policy".to_string(),
                ));
                continue;
            };
            // One type for a whole mount (nfs, a context= mount) is no
            // property of the file.
            if have == want || !e.fs.keeps_labels(&o.path) {
                continue;
            }
            out.push(finding(
                &o.shown,
                want,
                have,
                format!(
                    "the policy gives this path the SELinux type {want}, and the recipe declares no other: a confined service may be refused, which only a check under checks: shows; when it is on purpose declare it with selinux_fcontext, otherwise run restorecon on it"
                ),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_words_of_the_scripts_are_understood_and_nothing_else() {
        for w in ["-", "set", "none", "kept"] {
            assert_eq!(Label::parse(w), Some(Label::Done), "{w}");
        }
        for w in ["?tool", "?unknown", "?refused"] {
            let l = Label::parse(w).unwrap();
            assert!(l.note().unwrap().contains("could not be set"), "{w}");
        }
        for w in ["", "?", "ok", "set ", "SET"] {
            assert_eq!(Label::parse(w), None, "{w:?}");
        }
        assert_eq!(Label::Done.note(), None);
    }
}
