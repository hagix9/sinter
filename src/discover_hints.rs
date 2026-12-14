//! v1.19.0 batch 2 (V19-MIG-23, rest of S0): the exclusion report of plain
//! `sinter discover`.
//!
//! Plain discover already records every file it did not take in as an
//! `unsupported` entry (path and reason class). This adds, only when files
//! were excluded, a summary by reason class and a concrete next step per
//! path class: which encrypted-collection options take the file in
//! (`--secrets preview` first, which reads no content, then `--secrets
//! encrypt`), or that the file is never collected. The hints use the path
//! rules of encrypted collection (`collect_class`), so they name exactly the
//! options that collection would ask for. No content, fragment or digest of
//! any file is used; a path that itself looks secret-like is withheld.
//! Nothing here changes what is collected or how it is classified.

use std::collections::BTreeMap;

use super::{classify_content, Discovery};
use crate::collect_class as cc;

/// At most this many paths are named in one hint line (the rest are in the
/// unsupported list).
pub const MAX_NAMED_PATHS: usize = 8;

/// How encrypted collection would treat a path (its path rules only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HintClass {
    /// `--include-secret PATH` is enough.
    Plain,
    /// A private key: also `--allow-private-keys`.
    PrivateKey,
    /// A host identity: also `--allow-private-keys --allow-host-keys`,
    /// purpose restore.
    HostIdentity,
    /// A shadow-family file: never collected; password hashes go by account.
    Shadow,
    /// A password database or a pseudo filesystem path: never collected.
    Never,
}

/// The hint class of one excluded path (pure).
pub fn hint_class(path: &str) -> HintClass {
    if cc::forbidden_shadow_path(path) {
        HintClass::Shadow
    } else if cc::password_database_path(path) || cc::pseudo_filesystem_path(path) {
        HintClass::Never
    } else {
        match cc::path_class(path) {
            crate::collect_format::Class::HostIdentity => HintClass::HostIdentity,
            crate::collect_format::Class::PrivateKey => HintClass::PrivateKey,
            _ => HintClass::Plain,
        }
    }
}

/// Paths longer than this are not named in a hint (a hint line stays well
/// below the 8 KiB text limit of the snapshot reader).
pub const MAX_NAMED_PATH_LEN: usize = 256;

/// A path as it may be shown: withheld when it looks secret-like itself,
/// abbreviated when it is very long (it is in the unsupported list either
/// way).
fn shown(path: &str) -> &str {
    if path.len() > MAX_NAMED_PATH_LEN {
        "<long path>"
    } else if classify_content(path.as_bytes()).is_ok() {
        path
    } else {
        "<withheld path>"
    }
}

fn named(paths: &[&str]) -> String {
    let mut s: Vec<&str> = paths
        .iter()
        .take(MAX_NAMED_PATHS)
        .map(|p| shown(p))
        .collect();
    s.dedup();
    let mut out = s.join(", ");
    if paths.len() > MAX_NAMED_PATHS {
        out.push_str(&format!(
            " and {} more (see the unsupported list)",
            paths.len() - MAX_NAMED_PATHS
        ));
    }
    out
}

const ENCRYPT_THEN: &str =
    "(reads no content; repeat --include-secret per path), then run it again \
                            with --secrets encrypt --recipient AGE1 --secrets-output FILE.age";

fn hint_line(class: HintClass, paths: &[&str]) -> String {
    let p = named(paths);
    match class {
        HintClass::Plain => format!(
            "to carry {} over, collect encrypted (with --sudo when only root can read a file): \
             sinter discover with --secrets preview --secret-purpose restore (or deploy) \
             --include-secret PATH {}",
            p, ENCRYPT_THEN
        ),
        HintClass::PrivateKey => format!(
            "to carry the private keys {} over, collect encrypted with a root login or --sudo: \
             sinter discover with --secrets preview --secret-purpose restore (or deploy) \
             --include-secret PATH --allow-private-keys {}",
            p, ENCRYPT_THEN
        ),
        HintClass::HostIdentity => format!(
            "to carry the host identity {} over, collect encrypted with a root login or --sudo, \
             addressing the host by its inventory name: sinter discover with --secrets preview \
             --secret-purpose restore --include-secret PATH --allow-private-keys \
             --allow-host-keys {}",
            p, ENCRYPT_THEN
        ),
        HintClass::Shadow => format!(
            "{} are never collected, not even encrypted; to carry an account's password hash, \
             use --secrets preview --secret-purpose restore --include-password-hash NAME, then \
             --secrets encrypt",
            p
        ),
        HintClass::Never => format!(
            "{} are never collected, not even encrypted (password databases, /proc, /sys, /dev, \
             /run); recreate them on the new host",
            p
        ),
    }
}

/// The exclusion report of a plain discover run: empty when no file was
/// excluded, else one summary line and one hint line per path class.
pub fn exclusion_report(d: &Discovery) -> Vec<String> {
    let excluded: Vec<(&str, &str)> = d
        .unsupported
        .iter()
        .filter(|u| u.kind == "file")
        .filter_map(|u| {
            u.reason
                .strip_prefix("excluded: ")
                .map(|r| (u.key.as_str(), r))
        })
        .collect();
    if excluded.is_empty() {
        return Vec::new();
    }
    let mut by_reason: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_class: BTreeMap<HintClass, Vec<&str>> = BTreeMap::new();
    for (path, reason) in &excluded {
        *by_reason.entry(reason).or_default() += 1;
        let v = by_class.entry(hint_class(path)).or_default();
        if !v.contains(path) {
            v.push(path);
        }
    }
    let parts: Vec<String> = by_reason
        .iter()
        .map(|(r, n)| format!("{} {}", r, n))
        .collect();
    let mut out = vec![format!(
        "excluded {} file(s) from the plain recipe ({}); only their paths and reasons were \
         recorded, nothing of their content",
        excluded.len(),
        parts.join(", ")
    )];
    for (class, paths) in &by_class {
        out.push(hint_line(*class, paths));
    }
    out
}
