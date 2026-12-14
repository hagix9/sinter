//! `sinter snapshot diff OLD NEW` (V19-MIG-08, design D2 §8 of the discover
//! design `discover-enroll-and-secrets.md`; batch note `snapshot-batch2.md`
//! of the current design directory, §5 for the result rule).
//!
//! Compares two discover snapshots offline: observed state against observed
//! state, with no recipe and no host contact. Both files go through exactly
//! the read-time checks of `verify` (`super::load`). The comparison is by
//! identity key (package or unit name, account name, path) and by the fields
//! the snapshot stores. File content is compared but never printed. Every
//! value shown goes through the `explain` text rule (terminal-safe,
//! secret-like text withheld).
//!
//! The collections that are not resources are matched entry by entry, never
//! by count alone: items not taken in (kind, key, reason), warnings (text),
//! configuration associations (the fields the reader keeps) and encrypted
//! artifacts (never decrypted: equal only when the id and the ciphertext
//! SHA-256 are equal). An entry that is not matched could not be compared.
//! What a snapshot never stores (package versions, unit preset and runtime
//! state, file §5.2 state) is listed as not in scope every time; it is
//! observed in neither snapshot and does not by itself decide the result.
//!
//! Result (B2-A-M01, OD-DSC-3 settled by the Owner): `same` (exit 0) when no
//! compared field differs and every entry of those collections matched;
//! `different` (exit 7) when a compared field differs; `not_determined`
//! (exit 7) when nothing compared differs but an entry could not be
//! compared. Exit 2 invalid input, or two hosts / two platforms without
//! `--cross-host`; 5 a file could not be read. Text, JSON and `-q` give the
//! same exit code.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use serde_json::{json, Value as J};

use super::{out_err, shown, shown_text, str_of, Snapshot};
use crate::discover::IrResource;
use crate::error::{Result, SinterError};
use crate::value::Value;

/// Schema of the JSON document.
pub const DIFF_SCHEMA: &str = "sinter-discover-diff/1";

/// Exit code when the snapshots differ (the drift code of DESIGN §33).
pub const EXIT_DIFFERENT: u8 = 7;

/// The areas in output order, with the resource type each one holds.
const AREAS: &[(&str, &str)] = &[
    ("packages", "package"),
    ("units", "service"),
    ("groups", "group"),
    ("users", "user"),
    ("files", "file"),
    ("directories", "directory"),
    ("links", "link"),
];

/// Compared fields per resource type (the identity key excluded). `content`
/// is compared and never shown.
fn fields(t: &str) -> &'static [&'static str] {
    match t {
        "group" => &["gid"],
        "user" => &["uid", "group", "home", "shell"],
        "file" => &["owner", "group", "mode", "content"],
        "directory" => &["owner", "group", "mode"],
        "link" => &["target"],
        // package: `state` is always "present"; service: `enabled` always
        // true. Only presence differs.
        _ => &[],
    }
}

fn area_of(t: &str) -> &'static str {
    AREAS
        .iter()
        .find(|(_, ty)| *ty == t)
        .map(|(a, _)| *a)
        .unwrap_or("files")
}

/// Path-valued types share one key space, so a path that changed kind is one
/// change, not a removal and an addition.
fn is_path_type(t: &str) -> bool {
    matches!(t, "file" | "directory" | "link")
}

/// The identity key of a verified resource (name or path).
fn key_of(r: &IrResource) -> &str {
    if is_path_type(&r.type_) {
        str_of(&r.with, "path")
    } else {
        str_of(&r.with, "name")
    }
}

/// One difference.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub area: &'static str,
    /// Raw identity key (shown through `shown_text`).
    pub key: String,
    /// `added`, `removed` or `changed`.
    pub change: &'static str,
    /// The changed field (`kind` when a path changed its type); `None` for
    /// an addition or removal.
    pub field: Option<&'static str>,
    pub old: J,
    pub new: J,
}

/// One entry of a collection outside the compared fields that is not
/// matched on the other side. Values are already shown (`shown_text`).
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// `removed` (only in OLD), `added` (only in NEW) or `changed` (an
    /// artifact id in both with another ciphertext SHA-256).
    pub change: &'static str,
    /// One line of text, shown.
    pub text: String,
    pub old: J,
    pub new: J,
}

/// A collection that is not a compared field: matched entry by entry on a
/// stated basis; every entry that is not matched could not be compared.
#[derive(Debug, Clone, PartialEq)]
pub struct Uncompared {
    /// JSON key: `artifacts`, `not_taken_in`, `warnings` or `associations`.
    pub area: &'static str,
    /// Text label.
    pub label: &'static str,
    /// How two entries are matched.
    pub basis: &'static str,
    /// Why an entry that is not matched cannot be compared.
    pub reason: &'static str,
    pub old: usize,
    pub new: usize,
    /// Entries matched on both sides.
    pub same: usize,
    /// The entries that are not matched, in a fixed order.
    pub entries: Vec<Entry>,
    /// Matched entries that still hold stored fields the reader does not
    /// keep, so they are not known to be equal (associations only).
    pub unverified: usize,
    pub unverified_reason: Option<&'static str>,
}

impl Uncompared {
    /// Entries that could not be compared.
    pub fn count(&self) -> usize {
        self.entries.len() + self.unverified
    }
}

/// The result of a comparison (OD-DSC-3 as settled by the Owner).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// No compared field differs and every other entry matched.
    Same,
    /// At least one compared field differs.
    Different,
    /// Nothing compared differs, but an entry could not be compared.
    NotDetermined,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Same => "same",
            Outcome::Different => "different",
            Outcome::NotDetermined => "not_determined",
        }
    }

    /// 0 only for `same`: an undetermined comparison never exits 0.
    pub fn exit_code(self) -> u8 {
        match self {
            Outcome::Same => 0,
            Outcome::Different | Outcome::NotDetermined => EXIT_DIFFERENT,
        }
    }
}

/// What a snapshot never stores: listed every time, observed in neither
/// snapshot, so it does not by itself make the result `not_determined`.
pub const NOT_IN_SCOPE: &[&str] = &[
    "package versions",
    "unit preset",
    "unit runtime state",
    "file §5.2 state",
];

/// What the comparison found, before rendering.
#[derive(Debug, Clone, PartialEq)]
pub struct Comparison {
    pub items: Vec<Item>,
    /// Items present in both snapshots with no difference.
    pub unchanged: usize,
    pub artifacts_old: usize,
    pub artifacts_new: usize,
    /// Artifacts with the same id and ciphertext SHA-256 in both.
    pub artifacts_identical: usize,
    /// Artifacts, items not taken in, warnings, associations (this order).
    pub uncompared: Vec<Uncompared>,
}

impl Comparison {
    fn count(&self, change: &str) -> usize {
        self.items.iter().filter(|i| i.change == change).count()
    }

    /// Entries that could not be compared, over all collections.
    pub fn not_comparable(&self) -> usize {
        self.uncompared.iter().map(Uncompared::count).sum()
    }

    pub fn outcome(&self) -> Outcome {
        if !self.items.is_empty() {
            Outcome::Different
        } else if self.not_comparable() > 0 {
            Outcome::NotDetermined
        } else {
            Outcome::Same
        }
    }
}

/// Match two multisets: (matched, only in `old`, only in `new`), each side in
/// key order with its multiplicity.
fn match_entries<K: Ord + Clone>(old: Vec<K>, new: Vec<K>) -> (usize, Vec<K>, Vec<K>) {
    let tally = |v: Vec<K>| {
        let mut m: BTreeMap<K, usize> = BTreeMap::new();
        for k in v {
            *m.entry(k).or_insert(0) += 1;
        }
        m
    };
    let (o, n) = (tally(old), tally(new));
    let mut same = 0;
    let mut only_old = Vec::new();
    let mut only_new = Vec::new();
    for (k, &c) in &o {
        let d = n.get(k).copied().unwrap_or(0);
        same += c.min(d);
        only_old.extend(std::iter::repeat_n(k.clone(), c.saturating_sub(d)));
    }
    for (k, &d) in &n {
        let c = o.get(k).copied().unwrap_or(0);
        only_new.extend(std::iter::repeat_n(k.clone(), d.saturating_sub(c)));
    }
    (same, only_old, only_new)
}

/// Removed entries then added entries, built by `show` (`(text, json)`).
fn side_entries<K>(
    only_old: Vec<K>,
    only_new: Vec<K>,
    show: impl Fn(&K) -> (String, J),
) -> Vec<Entry> {
    let mut v = Vec::new();
    for k in &only_old {
        let (text, j) = show(k);
        v.push(Entry {
            change: "removed",
            text,
            old: j,
            new: J::Null,
        });
    }
    for k in &only_new {
        let (text, j) = show(k);
        v.push(Entry {
            change: "added",
            text,
            old: J::Null,
            new: j,
        });
    }
    v
}

fn artifacts_uncompared(old: &Snapshot, new: &Snapshot) -> (Uncompared, usize) {
    // `verify` keeps artifact ids unique within a snapshot.
    let o: BTreeMap<&str, &str> = old
        .artifacts
        .iter()
        .map(|a| (a.artifact_id.as_str(), a.ciphertext_sha256.as_str()))
        .collect();
    let n: BTreeMap<&str, &str> = new
        .artifacts
        .iter()
        .map(|a| (a.artifact_id.as_str(), a.ciphertext_sha256.as_str()))
        .collect();
    let mut ids: Vec<&str> = o.keys().chain(n.keys()).copied().collect();
    ids.sort_unstable();
    ids.dedup();
    let meta = |id: &str, sha: &str| json!({"artifact_id": id, "ciphertext_sha256": sha});
    let mut same = 0;
    let mut entries = Vec::new();
    for id in ids {
        match (o.get(id), n.get(id)) {
            (Some(a), Some(b)) if a == b => same += 1,
            (Some(a), Some(b)) => entries.push(Entry {
                change: "changed",
                text: format!(
                    "artifact {}: ciphertext SHA-256 differs (not decrypted)",
                    id
                ),
                old: meta(id, a),
                new: meta(id, b),
            }),
            (Some(a), None) => entries.push(Entry {
                change: "removed",
                text: format!("artifact {} (only in OLD; not decrypted)", id),
                old: meta(id, a),
                new: J::Null,
            }),
            (None, Some(b)) => entries.push(Entry {
                change: "added",
                text: format!("artifact {} (only in NEW; not decrypted)", id),
                old: J::Null,
                new: meta(id, b),
            }),
            (None, None) => {}
        }
    }
    // Ids are 32 hex digits and digests 64 hex digits (checked by `verify`).
    let u = Uncompared {
        area: "artifacts",
        label: "encrypted artifacts",
        basis: "by artifact id and ciphertext SHA-256; never decrypted",
        reason: "encrypted: the content is never decrypted, so an artifact is equal only \
                 with the same id and ciphertext SHA-256",
        old: o.len(),
        new: n.len(),
        same,
        entries,
        unverified: 0,
        unverified_reason: None,
    };
    (u, same)
}

/// The collections that are not compared fields, in output order.
fn uncompared(old: &Snapshot, new: &Snapshot) -> (Vec<Uncompared>, usize) {
    let (arts, identical) = artifacts_uncompared(old, new);

    let unsup = |s: &Snapshot| {
        s.unsupported
            .iter()
            .map(|u| (u.kind.clone(), u.key.clone(), u.reason.clone()))
            .collect::<Vec<_>>()
    };
    let (same, oo, on) = match_entries(unsup(old), unsup(new));
    let not_taken_in = Uncompared {
        area: "not_taken_in",
        label: "items not taken in",
        basis: "by kind, key and reason; their state is in neither snapshot",
        reason: "not taken in: the item's state is not in the snapshot, so a change of \
                 what was not taken in cannot be compared",
        old: old.unsupported.len(),
        new: new.unsupported.len(),
        same,
        entries: side_entries(oo, on, |(k, key, r)| {
            (
                format!("{} {}: {}", shown_text(k), shown_text(key), shown_text(r)),
                json!({"kind": shown_text(k), "key": shown_text(key), "reason": shown_text(r)}),
            )
        }),
        unverified: 0,
        unverified_reason: None,
    };

    let (same, oo, on) = match_entries(old.warnings.clone(), new.warnings.clone());
    let warnings = Uncompared {
        area: "warnings",
        label: "warnings",
        basis: "by text",
        reason: "a collection warning that is not on both sides means the collection \
                 itself differed",
        old: old.warnings.len(),
        new: new.warnings.len(),
        same,
        entries: side_entries(oo, on, |w| {
            let t = shown_text(w);
            (t.clone(), J::String(t))
        }),
        unverified: 0,
        unverified_reason: None,
    };

    let assoc = |s: &Snapshot| {
        s.associations
            .iter()
            .map(|a| {
                (
                    a.kind.clone(),
                    a.owner.clone(),
                    a.path.clone(),
                    a.role.clone(),
                    a.state.clone(),
                    a.candidate,
                )
            })
            .collect::<Vec<_>>()
    };
    let (same, oo, on) = match_entries(assoc(old), assoc(new));
    // The snapshot reader checks but does not keep `reason`,
    // `handler_candidate` and `source_key` of an association, so a matched
    // record is not known to be equal as stored: fail closed.
    let associations = Uncompared {
        area: "associations",
        label: "configuration associations",
        basis: "by kind, owner, path, role, state and candidate",
        reason: "an association is a record, not a resource; a record that is not on \
                 both sides cannot be compared",
        old: old.associations.len(),
        new: new.associations.len(),
        same,
        entries: side_entries(oo, on, |(k, o, p, r, st, c)| {
            let path = if p.is_empty() {
                "-".to_string()
            } else {
                shown_text(p)
            };
            (
                format!(
                    "{} {} -> {}: {}, {}{}",
                    shown_text(k),
                    shown_text(o),
                    path,
                    shown_text(r),
                    shown_text(st),
                    if *c { ", candidate" } else { "" }
                ),
                json!({
                    "kind": shown_text(k),
                    "owner": shown_text(o),
                    "path": shown_text(p),
                    "role": shown_text(r),
                    "state": shown_text(st),
                    "candidate": c,
                }),
            )
        }),
        unverified: same,
        unverified_reason: Some(
            "their stored reason, handler candidate and source key are not kept by the \
             snapshot reader, so they are not known to be equal",
        ),
    };
    (vec![arts, not_taken_in, warnings, associations], identical)
}

/// A shown scalar of a resource field (content is never shown).
fn shown_value(r: &IrResource, k: &str) -> J {
    match r.with.get(k) {
        Some(Value::Int(n)) => json!(n),
        Some(Value::Bool(b)) => json!(b),
        Some(Value::Str(s)) => J::String(shown_text(s)),
        _ => J::Null,
    }
}

/// The shown description of an added or removed item.
fn shown_item(r: &IrResource) -> J {
    let mut m = serde_json::Map::new();
    m.insert("kind".into(), J::String(r.type_.clone()));
    for k in fields(&r.type_) {
        if *k == "content" {
            m.insert(
                "content_bytes".into(),
                json!(str_of(&r.with, "content").len()),
            );
        } else {
            m.insert((*k).to_string(), shown_value(r, k));
        }
    }
    J::Object(m)
}

type Index = BTreeMap<(bool, String), IrResource>;

/// The resources of a snapshot by identity. Path types share one key space;
/// named types are keyed by their type too (a group and a user may share a
/// name). `verify` keeps `source_key` unique, which still allows one path as
/// two kinds; that would hide a difference, so it is refused here.
fn index(s: &Snapshot) -> std::result::Result<Index, String> {
    let mut m = Index::new();
    for r in &s.resources {
        let space = if is_path_type(&r.type_) {
            (true, key_of(r).to_string())
        } else {
            (false, format!("{}\u{0}{}", r.type_, key_of(r)))
        };
        if m.insert(space, r.clone()).is_some() {
            return Err(format!(
                "path {} is recorded as two kinds; discover never writes that",
                shown_text(key_of(r))
            ));
        }
    }
    Ok(m)
}

/// Compare two verified snapshots. Deterministic: items are ordered by area
/// (the order of [`AREAS`]), then key, then field. Fails only for a snapshot
/// that names one path as two kinds.
pub fn compare(old: &Snapshot, new: &Snapshot) -> std::result::Result<Comparison, String> {
    let o = index(old).map_err(|e| format!("OLD: {e}"))?;
    let n = index(new).map_err(|e| format!("NEW: {e}"))?;
    let mut items = Vec::new();
    let mut unchanged = 0;
    let mut keys: Vec<&(bool, String)> = o.keys().chain(n.keys()).collect();
    keys.sort();
    keys.dedup();
    for k in keys {
        match (o.get(k), n.get(k)) {
            (Some(a), None) => items.push(Item {
                area: area_of(&a.type_),
                key: key_of(a).to_string(),
                change: "removed",
                field: None,
                old: shown_item(a),
                new: J::Null,
            }),
            (None, Some(b)) => items.push(Item {
                area: area_of(&b.type_),
                key: key_of(b).to_string(),
                change: "added",
                field: None,
                old: J::Null,
                new: shown_item(b),
            }),
            (Some(a), Some(b)) if a.type_ != b.type_ => items.push(Item {
                area: area_of(&b.type_),
                key: key_of(b).to_string(),
                change: "changed",
                field: Some("kind"),
                old: J::String(a.type_.clone()),
                new: J::String(b.type_.clone()),
            }),
            (Some(a), Some(b)) => {
                let before = items.len();
                for f in fields(&a.type_) {
                    if a.with.get(*f) == b.with.get(*f) {
                        continue;
                    }
                    let (ov, nv) = if *f == "content" {
                        (J::Null, J::Null)
                    } else {
                        (shown_value(a, f), shown_value(b, f))
                    };
                    items.push(Item {
                        area: area_of(&a.type_),
                        key: key_of(a).to_string(),
                        change: "changed",
                        field: Some(f),
                        old: ov,
                        new: nv,
                    });
                }
                if items.len() == before {
                    unchanged += 1;
                }
            }
            (None, None) => {}
        }
    }
    let rank = |a: &str| AREAS.iter().position(|(x, _)| *x == a).unwrap_or(0);
    // Stable: within one key the field order of `fields()` is kept.
    items.sort_by(|x, y| (rank(x.area), &x.key).cmp(&(rank(y.area), &y.key)));
    let (uncompared, artifacts_identical) = uncompared(old, new);
    Ok(Comparison {
        items,
        unchanged,
        artifacts_old: old.artifacts.len(),
        artifacts_new: new.artifacts.len(),
        artifacts_identical,
        uncompared,
    })
}

/// Why two snapshots are not comparable without `--cross-host`, if they are
/// not: a different host label or a different OS id, version or
/// architecture.
pub fn cross_host_reason(old: &Snapshot, new: &Snapshot) -> Option<String> {
    let mut why = Vec::new();
    if old.host != new.host {
        why.push(format!(
            "different hosts ({} and {})",
            shown_text(&old.host),
            shown_text(&new.host)
        ));
    }
    let plat = |s: &Snapshot| {
        format!(
            "{} {} {}",
            shown_text(&s.facts.os_id),
            shown_text(&s.facts.os_version),
            shown_text(&s.facts.arch)
        )
    };
    if (&old.facts.os_id, &old.facts.os_version, &old.facts.arch)
        != (&new.facts.os_id, &new.facts.os_version, &new.facts.arch)
    {
        why.push(format!(
            "different platforms ({} and {})",
            plat(old),
            plat(new)
        ));
    }
    (!why.is_empty()).then(|| why.join(" and "))
}

/// How a diff is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffOutput {
    Text,
    Json,
    /// Nothing on stdout; the exit code is the answer.
    Quiet,
}

fn side_json(path: &Path, s: &Snapshot) -> J {
    json!({
        "file": shown(path),
        "sha256": s.sha256,
        "host": shown_text(&s.host),
        "collected_at": s.collected_at,
        "sinter_version": shown_text(&s.sinter_version),
        "os": {
            "id": shown_text(&s.facts.os_id),
            "family": shown_text(&s.facts.os_family),
            "version": shown_text(&s.facts.os_version),
            "arch": shown_text(&s.facts.arch),
        },
        "not_taken_in": s.unsupported.len(),
        "warnings": s.warnings.len(),
        "associations": s.associations.len(),
        "artifacts": s.artifacts.len(),
    })
}

/// A JSON scalar as one line of text.
fn scalar_text(v: &J) -> String {
    match v {
        J::String(s) => s.clone(),
        J::Null => "-".to_string(),
        other => other.to_string(),
    }
}

fn item_line(i: &Item) -> String {
    let key = shown_text(&i.key);
    match (i.change, i.field) {
        ("changed", Some("content")) => {
            format!("  ~ {}: content differs (content is not shown)", key)
        }
        ("changed", Some(f)) => format!(
            "  ~ {}: {} {} -> {}",
            key,
            f,
            scalar_text(&i.old),
            scalar_text(&i.new)
        ),
        (c, _) => {
            let v = if c == "added" { &i.new } else { &i.old };
            let sign = if c == "added" { '+' } else { '-' };
            let detail: Vec<String> = v
                .as_object()
                .map(|m| {
                    m.iter()
                        .filter(|(k, _)| *k != "kind")
                        .map(|(k, v)| {
                            if k == "content_bytes" {
                                format!("{} bytes of content", v)
                            } else {
                                format!("{} {}", k, scalar_text(v))
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            if detail.is_empty() {
                format!("  {} {}", sign, key)
            } else {
                format!("  {} {} ({})", sign, key, detail.join(", "))
            }
        }
    }
}

/// What is compared, per area (the identity key and presence always).
fn compared_scope(area: &str) -> &'static str {
    match area {
        "packages" => "presence",
        "units" => "presence",
        "groups" => "presence, gid",
        "users" => "presence, uid, group, home, shell",
        "files" => "presence, kind, mode, owner, group, whether the content differs",
        "directories" => "presence, kind, mode, owner, group",
        _ => "presence, kind, target",
    }
}

const NOT_IN_SCOPE_REASON: &str =
    "never stored in a snapshot, so observed in neither; does not decide the result";

/// The text block of one collection outside the compared fields.
fn uncompared_lines(u: &Uncompared, t: &mut String) {
    if u.old + u.new == 0 {
        t.push_str(&format!("{}: none in either snapshot\n", u.label));
        return;
    }
    if u.count() == 0 {
        t.push_str(&format!(
            "{}: {} in OLD, {} in NEW, all the same ({})\n",
            u.label, u.old, u.new, u.basis
        ));
        return;
    }
    t.push_str(&format!(
        "{}: {} in OLD, {} in NEW, {} the same ({}); {} not comparable\n",
        u.label,
        u.old,
        u.new,
        u.same,
        u.basis,
        u.count()
    ));
    if !u.entries.is_empty() {
        t.push_str(&format!("  reason: {}\n", u.reason));
    }
    for e in &u.entries {
        let sign = match e.change {
            "removed" => '-',
            "added" => '+',
            _ => '~',
        };
        t.push_str(&format!("  {} {}\n", sign, e.text));
    }
    if let (n @ 1.., Some(why)) = (u.unverified, u.unverified_reason) {
        t.push_str(&format!("  ? {} matched, but {}\n", n, why));
    }
}

/// Run `snapshot diff`. Both snapshots are verified first; nothing is
/// written and nothing is contacted.
pub fn diff(
    old_path: &Path,
    new_path: &Path,
    cross_host: bool,
    output: DiffOutput,
    out: &mut dyn Write,
) -> Result<u8> {
    let old = super::load(old_path)?;
    let new = super::load(new_path)?;
    if let (Some(why), false) = (cross_host_reason(&old, &new), cross_host) {
        return Err(SinterError::schema(format!(
            "snapshot diff: {} and {} are of {}; compare them only when that is intended, \
             with --cross-host",
            shown(old_path),
            shown(new_path),
            why
        )));
    }
    let c = compare(&old, &new).map_err(|e| {
        SinterError::schema(format!(
            "snapshot diff: {e}; the snapshot is invalid: write a new one with sinter discover --snapshot"
        ))
    })?;
    let outcome = c.outcome();
    let code = outcome.exit_code();
    match output {
        DiffOutput::Quiet => {}
        DiffOutput::Json => {
            let doc = json!({
                "schema": DIFF_SCHEMA,
                "old": side_json(old_path, &old),
                "new": side_json(new_path, &new),
                "cross_host": cross_host_reason(&old, &new).is_some(),
                "result": outcome.as_str(),
                "determined": outcome != Outcome::NotDetermined,
                "exit_code": code,
                "different": !c.items.is_empty(),
                "summary": {
                    "differences": c.items.len(),
                    "added": c.count("added"),
                    "removed": c.count("removed"),
                    "changed": c.count("changed"),
                    "unchanged": c.unchanged,
                    "not_comparable": c.not_comparable(),
                },
                "compared_scope": AREAS.iter().map(|(a, _)| json!({
                    "area": a,
                    "compared": compared_scope(a),
                })).collect::<Vec<_>>(),
                "items": c.items.iter().map(|i| json!({
                    "area": i.area,
                    "key": shown_text(&i.key),
                    "change": i.change,
                    "field": i.field,
                    "old": i.old,
                    "new": i.new,
                })).collect::<Vec<_>>(),
                "not_compared": {
                    "artifacts": {
                        "reason": "encrypted",
                        "old": c.artifacts_old,
                        "new": c.artifacts_new,
                        "identical_ciphertext": c.artifacts_identical,
                    },
                    "not_taken_in": "listed by sinter snapshot explain",
                    "warnings": "listed by sinter snapshot explain",
                    "associations": "listed by sinter snapshot explain",
                },
                "not_comparable": c.uncompared.iter().map(|u| json!({
                    "area": u.area,
                    "basis": u.basis,
                    "reason": u.reason,
                    "old": u.old,
                    "new": u.new,
                    "same": u.same,
                    "count": u.count(),
                    "entries": u.entries.iter().map(|e| json!({
                        "change": e.change,
                        "old": e.old,
                        "new": e.new,
                    })).collect::<Vec<_>>(),
                    "unverified": u.unverified,
                    "unverified_reason": u.unverified_reason,
                })).collect::<Vec<_>>(),
                "not_in_scope": {
                    "items": NOT_IN_SCOPE,
                    "reason": NOT_IN_SCOPE_REASON,
                    "affects_result": false,
                },
            });
            let text = serde_json::to_string_pretty(&doc)
                .map_err(|e| SinterError::apply(format!("snapshot diff: {}", e)))?;
            writeln!(out, "{}", text).map_err(out_err)?;
        }
        DiffOutput::Text => {
            let mut t = String::new();
            for (label, p, s) in [("OLD", old_path, &old), ("NEW", new_path, &new)] {
                t.push_str(&format!(
                    "{} {}: host {}, collected {}, {} {} {}, sinter {}, sha256 {}\n",
                    label,
                    shown(p),
                    shown_text(&s.host),
                    s.collected_at,
                    shown_text(&s.facts.os_id),
                    shown_text(&s.facts.os_version),
                    shown_text(&s.facts.arch),
                    shown_text(&s.sinter_version),
                    s.sha256
                ));
            }
            if let Some(why) = cross_host_reason(&old, &new) {
                t.push_str(&format!("compared across hosts (--cross-host): {}\n", why));
            }
            if new.collected_at < old.collected_at {
                t.push_str("note: NEW was collected before OLD\n");
            }
            for (area, _) in AREAS {
                let lines: Vec<String> = c
                    .items
                    .iter()
                    .filter(|i| i.area == *area)
                    .map(item_line)
                    .collect();
                if !lines.is_empty() {
                    t.push_str(&format!("\n{}:\n", area));
                    for l in lines {
                        t.push_str(&l);
                        t.push('\n');
                    }
                }
            }
            t.push('\n');
            t.push_str("compared:\n");
            for (area, _) in AREAS {
                t.push_str(&format!("  {}: {}\n", area, compared_scope(area)));
            }
            for u in &c.uncompared {
                uncompared_lines(u, &mut t);
            }
            t.push_str(&format!(
                "not in scope: {} ({})\n",
                NOT_IN_SCOPE.join(", "),
                NOT_IN_SCOPE_REASON
            ));
            match outcome {
                Outcome::Different => t.push_str(&format!(
                    "summary: {} differences ({} added, {} removed, {} changed), {} items unchanged\n",
                    c.items.len(),
                    c.count("added"),
                    c.count("removed"),
                    c.count("changed"),
                    c.unchanged
                )),
                Outcome::Same => t.push_str(&format!(
                    "summary: no differences ({} items unchanged)\n",
                    c.unchanged
                )),
                Outcome::NotDetermined => t.push_str(&format!(
                    "summary: nothing compared differs ({} items unchanged), but {} entries \
                     could not be compared\n",
                    c.unchanged,
                    c.not_comparable()
                )),
            }
            t.push_str(&format!(
                "result: {} (exit {}){}\n",
                outcome.as_str(),
                code,
                if outcome == Outcome::NotDetermined {
                    ": not reported as the same, because something could not be compared"
                } else {
                    ""
                }
            ));
            out.write_all(t.as_bytes()).map_err(out_err)?;
        }
    }
    Ok(code)
}
