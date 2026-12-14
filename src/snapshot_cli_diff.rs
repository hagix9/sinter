//! `sinter snapshot diff OLD NEW` (V19-MIG-08, design D2 §8 of the discover
//! design `discover-enroll-and-secrets.md`; batch note `snapshot-batch2.md`
//! of the current design directory).
//!
//! Compares two discover snapshots offline: observed state against observed
//! state, with no recipe and no host contact. Both files go through exactly
//! the read-time checks of `verify` (`super::load`). The comparison is by
//! identity key (package or unit name, account name, path) and by the fields
//! the snapshot stores; package versions are not stored and so never
//! compared. File content is compared but never printed; encrypted artifacts
//! are never decrypted: an artifact present in both snapshots with the same
//! id and ciphertext SHA-256 is unchanged, any other is "not compared
//! (encrypted)" and is not counted as a difference. Every value shown goes
//! through the `explain` text rule (terminal-safe, secret-like text
//! withheld).
//!
//! Exit: 0 no difference, 7 differences (the existing drift code, OD-DSC-3
//! proposal), 2 invalid input, or two hosts / two platforms without
//! `--cross-host`.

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
}

impl Comparison {
    fn count(&self, change: &str) -> usize {
        self.items.iter().filter(|i| i.change == change).count()
    }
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
    let old_arts: BTreeMap<&str, &str> = old
        .artifacts
        .iter()
        .map(|a| (a.artifact_id.as_str(), a.ciphertext_sha256.as_str()))
        .collect();
    let artifacts_identical = new
        .artifacts
        .iter()
        .filter(|a| old_arts.get(a.artifact_id.as_str()) == Some(&a.ciphertext_sha256.as_str()))
        .count();
    Ok(Comparison {
        items,
        unchanged,
        artifacts_old: old.artifacts.len(),
        artifacts_new: new.artifacts.len(),
        artifacts_identical,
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
    let code = if c.items.is_empty() {
        0
    } else {
        EXIT_DIFFERENT
    };
    match output {
        DiffOutput::Quiet => {}
        DiffOutput::Json => {
            let doc = json!({
                "schema": DIFF_SCHEMA,
                "old": side_json(old_path, &old),
                "new": side_json(new_path, &new),
                "cross_host": cross_host_reason(&old, &new).is_some(),
                "different": !c.items.is_empty(),
                "summary": {
                    "differences": c.items.len(),
                    "added": c.count("added"),
                    "removed": c.count("removed"),
                    "changed": c.count("changed"),
                    "unchanged": c.unchanged,
                },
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
            if c.artifacts_old + c.artifacts_new > 0 {
                t.push_str(&format!(
                    "encrypted artifacts: not compared (encrypted; {} in OLD, {} in NEW, {} with the \
                     same id and ciphertext SHA-256)\n",
                    c.artifacts_old, c.artifacts_new, c.artifacts_identical
                ));
            }
            t.push_str(&format!(
                "not compared: items not taken in ({} in OLD, {} in NEW), warnings and \
                 associations (sinter snapshot explain lists them)\n",
                old.unsupported.len(),
                new.unsupported.len()
            ));
            if c.items.is_empty() {
                t.push_str(&format!(
                    "summary: no differences ({} items unchanged)\n",
                    c.unchanged
                ));
            } else {
                t.push_str(&format!(
                    "summary: {} differences ({} added, {} removed, {} changed), {} items unchanged\n",
                    c.items.len(),
                    c.count("added"),
                    c.count("removed"),
                    c.count("changed"),
                    c.unchanged
                ));
            }
            out.write_all(t.as_bytes()).map_err(out_err)?;
        }
    }
    Ok(code)
}
