//! Package side effects of a `package` install (v1.22.0 Phase 2-D, OD-V0-1,
//! audit finding P2C-F02; design `docs/design/v1.22.0/package-side-effects.md`).
//!
//! Installing one package can make the package manager install other
//! packages, upgrade some and remove others (APT `Conflicts`, DNF obsoletes):
//! normal dependency resolution. Sinter never refuses an install for it and
//! never decides for the administrator; it shows what it can establish.
//!
//! This module is pure: callers hand it the captured text of
//!
//! * the read-only APT install simulation (`apt-get -s install`, the
//!   install's own resolution argv; [`parse_apt_simulation`]),
//! * the transaction table DNF already resolved for the install
//!   ([`from_dnf_table`]; no extra resolution), and
//! * the versioned installed-package list before and after the install
//!   ([`parse_inventory`], [`diff_inventories`]).
//!
//! Three moments are kept apart in every output: the plan's preview, the
//! prediction apply makes right before the change, and the actual changes.
//! The last two are compared package by package on kind, name, architecture,
//! version before and version after ([`compare_sets`]); a field one side does
//! not know is reported as not compared, never as equal.
//!
//! Nothing here guesses: an answer that is not complete and recognized is
//! [`Knowledge::NotDetermined`] with a fixed reason, never an empty set.
//! Reasons are fixed text; no command output is ever copied into one.

use crate::platform::PackageBackend;
use serde_json::{json, Value as J};
use std::collections::{BTreeMap, BTreeSet};

/// What happens to one package other than the requested one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EffectKind {
    Install,
    Remove,
    /// Its installed version changes (upgrade, downgrade, reinstall).
    Change,
}

impl EffectKind {
    pub fn label(self) -> &'static str {
        match self {
            EffectKind::Install => "install",
            EffectKind::Remove => "remove",
            EffectKind::Change => "change",
        }
    }
}

/// One package an install also changes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PackageEffect {
    pub kind: EffectKind,
    pub name: String,
    pub arch: Option<String>,
    /// The installed version(s) before (`None`: not known or not installed).
    pub from: Option<String>,
    /// The version(s) after (`None`: not known or removed).
    pub to: Option<String>,
}

impl PackageEffect {
    /// The fields that describe this kind of change, as `(JSON name, value)`.
    /// An install has no version before, a removal none after.
    fn compared_fields(&self) -> Vec<(&'static str, Option<&str>)> {
        let mut v = vec![("arch", self.arch.as_deref())];
        if self.kind != EffectKind::Install {
            v.push(("from", self.from.as_deref()));
        }
        if self.kind != EffectKind::Remove {
            v.push(("to", self.to.as_deref()));
        }
        v
    }

    /// Whether `other` can be the same change: `None` when the kind, the
    /// name or a field known on both sides differs; otherwise the fields not
    /// known on both sides (empty: every field is known and equal).
    fn unknown_fields(&self, other: &PackageEffect) -> Option<Vec<&'static str>> {
        if self.kind != other.kind || self.name != other.name {
            return None;
        }
        let mut unknown = Vec::new();
        for ((field, a), (_, b)) in self
            .compared_fields()
            .into_iter()
            .zip(other.compared_fields())
        {
            match (a, b) {
                (Some(a), Some(b)) if a == b => {}
                (Some(_), Some(_)) => return None,
                _ => unknown.push(field),
            }
        }
        Some(unknown)
    }

    fn text(&self, sensitive: bool) -> String {
        if sensitive {
            return format!("{} [redacted]", self.kind.label());
        }
        let mut s = format!("{} {}", self.kind.label(), self.name);
        match (self.kind, &self.from, &self.to) {
            (EffectKind::Change, Some(f), Some(t)) => s.push_str(&format!(" {} -> {}", f, t)),
            (EffectKind::Change, None, Some(t)) => s.push_str(&format!(" -> {}", t)),
            (EffectKind::Remove, Some(f), _) => s.push_str(&format!(" {}", f)),
            (EffectKind::Install, _, Some(t)) => s.push_str(&format!(" {}", t)),
            _ => {}
        }
        if let Some(a) = &self.arch {
            s.push_str(&format!(" [{}]", a));
        }
        s
    }

    fn to_json(&self, sensitive: bool) -> J {
        if sensitive {
            return json!({"name": "[redacted]"});
        }
        let mut v = json!({"name": self.name});
        if let Some(a) = &self.arch {
            v["arch"] = json!(a);
        }
        if let Some(f) = &self.from {
            v["from"] = json!(f);
        }
        if let Some(t) = &self.to {
            v["to"] = json!(t);
        }
        v
    }
}

/// The changes of one install: the requested package itself, and every other
/// package it also changes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EffectSet {
    /// The install of the requested package (`None`: it is not installed),
    /// with the package name and architecture the package manager reports
    /// (for DNF's `glibc.i686`: name `glibc`, architecture `i686`).
    pub requested: Option<PackageEffect>,
    /// Sorted by kind, then name.
    pub others: Vec<PackageEffect>,
}

impl EffectSet {
    fn of(requested: Option<PackageEffect>, mut others: Vec<PackageEffect>) -> EffectSet {
        others.sort();
        others.dedup();
        EffectSet { requested, others }
    }

    pub fn count(&self, kind: EffectKind) -> usize {
        self.others.iter().filter(|e| e.kind == kind).count()
    }

    pub fn of_kind(&self, kind: EffectKind) -> Vec<&PackageEffect> {
        self.others.iter().filter(|e| e.kind == kind).collect()
    }

    /// Every change, the requested package included.
    fn all(&self) -> Vec<&PackageEffect> {
        self.requested.iter().chain(&self.others).collect()
    }
}

/// Where a set came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectSource {
    /// `apt-get -s install` with the install's resolution argv.
    AptSimulation,
    /// The `dnf -C install --assumeno` table the install itself resolved.
    DnfResolution,
    /// The installed-package list before and after the install.
    Inventory,
}

impl EffectSource {
    pub fn label(self) -> &'static str {
        match self {
            EffectSource::AptSimulation => "apt_simulation",
            EffectSource::DnfResolution => "dnf_resolution",
            EffectSource::Inventory => "package_inventory",
        }
    }

    fn text(self) -> &'static str {
        match self {
            EffectSource::AptSimulation => "apt-get -s simulation",
            EffectSource::DnfResolution => "dnf transaction resolved for the install",
            EffectSource::Inventory => "installed-package list before and after",
        }
    }
}

/// What is known about one side of the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Knowledge {
    Determined {
        source: EffectSource,
        set: EffectSet,
    },
    /// Not established; the reason is fixed text (never command output).
    NotDetermined { reason: &'static str },
}

// Fixed reasons. Each says why, never what the host printed.
pub const REASON_DNF_AT_APPLY: &str =
    "dnf resolves the transaction only at apply (plan adds no metadata refresh and no resolution); apply shows the changes";
pub const REASON_PLAN_NO_SIMULATION: &str =
    "this plan (MCP, tunnel) runs no package-manager command; apply shows the changes";
pub const REASON_SIMULATION_FAILED: &str = "the apt simulation did not succeed";
pub const REASON_SIMULATION_UNRECOGNIZED: &str =
    "the apt simulation output was not complete or not recognized";
pub const REASON_SIMULATION_NOT_RUN: &str = "the apt simulation could not be run";
pub const REASON_INVENTORY_UNREADABLE: &str =
    "the installed-package list could not be read or was not recognized";
pub const REASON_DNF_TABLE_UNREAD: &str =
    "the dnf transaction table could not be read for its replaced packages";
pub const REASON_NOT_DISPATCHED: &str = "the install command could not be dispatched";
pub const REASON_MUTATION_UNFINISHED: &str =
    "the package manager did not finish; nothing more was sent to the target";

/// Plan or apply: what the preview is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Plan,
    Apply,
}

/// One change found on both sides of which some fields could not be compared.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NotCompared {
    pub kind: EffectKind,
    pub name: String,
    /// Known on one side at least, and only when it is certain which package
    /// is meant (one candidate).
    pub arch: Option<String>,
    /// `arch`, `from`, `to`.
    pub fields: Vec<&'static str>,
}

impl NotCompared {
    fn text(&self, sensitive: bool) -> String {
        let what = PackageEffect {
            kind: self.kind,
            name: self.name.clone(),
            arch: self.arch.clone(),
            from: None,
            to: None,
        };
        let fields: Vec<&str> = self
            .fields
            .iter()
            .map(|f| match *f {
                "arch" => "architecture",
                "from" => "version before",
                "to" => "version after",
                other => other,
            })
            .collect();
        format!("{}: {}", what.text(sensitive), fields.join(", "))
    }

    fn to_json(&self, sensitive: bool) -> J {
        let mut v = json!({
            "kind": self.kind.label(),
            "name": if sensitive { "[redacted]" } else { self.name.as_str() },
            "fields": self.fields,
        });
        if let (false, Some(a)) = (sensitive, &self.arch) {
            v["arch"] = json!(a);
        }
        v
    }
}

/// Comparison of the actual changes with the prediction made right before the
/// change. The requested package is part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Comparison {
    /// Every change is on both sides with every field known and equal.
    Match,
    /// No contradiction, but some fields are not known on both sides.
    Partial {
        not_compared: Vec<NotCompared>,
    },
    Differs {
        only_in_preview: Vec<PackageEffect>,
        only_in_actual: Vec<PackageEffect>,
        /// As in `Partial`, for the changes that are on both sides.
        not_compared: Vec<NotCompared>,
    },
    Unknown,
}

/// Compare a prediction with the actual changes.
///
/// Changes with every field known and equal are paired first. This never
/// costs another pair: whatever fits one of the two also fits the other. The
/// rest is paired where no known field contradicts (a maximum pairing, so the
/// order of the lists does not matter for the result), and the unknown fields
/// are recorded. Two forms of one change that the package managers and the
/// installed-package list tell differently are then recognized, never as
/// fully compared:
///
/// * a version change that also changes the architecture (`amd64` to `all`):
///   the list shows a removal and an install, the prediction does not name
///   the old architecture;
/// * a reinstall of the same version: the list cannot show it.
pub fn compare_sets(preview: &EffectSet, actual: &EffectSet) -> Comparison {
    let (p, a) = (preview.all(), actual.all());
    // For each actual change, the predicted change it is paired with.
    let mut of_actual: Vec<Option<usize>> = vec![None; a.len()];
    let mut p_done = vec![false; p.len()];
    for (i, e) in p.iter().enumerate() {
        let exact = (0..a.len()).find(|&j| {
            of_actual[j].is_none() && e.unknown_fields(a[j]).is_some_and(|u| u.is_empty())
        });
        if let Some(j) = exact {
            of_actual[j] = Some(i);
            p_done[i] = true;
        }
    }
    let exact: Vec<bool> = of_actual.iter().map(Option::is_some).collect();
    let candidates: Vec<Vec<usize>> = p
        .iter()
        .enumerate()
        .map(|(i, e)| {
            (0..a.len())
                .filter(|&j| !p_done[i] && !exact[j] && e.unknown_fields(a[j]).is_some())
                .collect()
        })
        .collect();
    for i in 0..p.len() {
        if !candidates[i].is_empty() {
            let mut seen = vec![false; a.len()];
            p_done[i] = pair_up(i, &candidates, &mut of_actual, &mut seen);
        }
    }
    let mut a_done: Vec<bool> = of_actual.iter().map(Option::is_some).collect();
    let mut not_compared = Vec::new();
    for (j, i) in of_actual.iter().enumerate() {
        let Some(i) = *i else { continue };
        if exact[j] {
            continue;
        }
        let rivals = candidates.iter().filter(|c| c.contains(&j)).count();
        let certain = candidates[i].len() == 1 && rivals == 1;
        not_compared.push(NotCompared {
            kind: p[i].kind,
            name: p[i].name.clone(),
            arch: match (&p[i].arch, &a[j].arch) {
                (Some(x), Some(_)) => Some(x.clone()),
                (x, y) if certain => x.clone().or_else(|| y.clone()),
                _ => None,
            },
            fields: p[i].unknown_fields(a[j]).unwrap_or_default(),
        });
    }
    for (i, e) in p.iter().enumerate() {
        if p_done[i] || e.kind != EffectKind::Change {
            continue;
        }
        let left = |kind: EffectKind| -> Vec<usize> {
            (0..a.len())
                .filter(|&j| !a_done[j] && a[j].kind == kind && a[j].name == e.name)
                .collect()
        };
        let (gone, new) = (left(EffectKind::Remove), left(EffectKind::Install));
        if let ([g], [n]) = (gone.as_slice(), new.as_slice()) {
            // The list's removal and install, read as one version change.
            let moved = PackageEffect {
                kind: EffectKind::Change,
                name: e.name.clone(),
                arch: a[*n].arch.clone(),
                from: a[*g].from.clone(),
                to: a[*n].to.clone(),
            };
            if let Some(mut fields) = e.unknown_fields(&moved) {
                if !fields.contains(&"arch") {
                    fields.insert(0, "arch");
                }
                not_compared.push(NotCompared {
                    kind: e.kind,
                    name: e.name.clone(),
                    arch: moved.arch,
                    fields,
                });
                p_done[i] = true;
                a_done[*g] = true;
                a_done[*n] = true;
                continue;
            }
        }
        let seen_changed = a.iter().any(|x| {
            x.name == e.name && (x.arch.is_none() || e.arch.is_none() || x.arch == e.arch)
        });
        if e.from.is_some() && e.from == e.to && !seen_changed {
            not_compared.push(NotCompared {
                kind: e.kind,
                name: e.name.clone(),
                arch: e.arch.clone(),
                fields: vec!["from", "to"],
            });
            p_done[i] = true;
        }
    }
    let rest = |v: &[&PackageEffect], done: &[bool]| -> Vec<PackageEffect> {
        let mut r: Vec<PackageEffect> = v
            .iter()
            .zip(done)
            .filter(|(_, d)| !**d)
            .map(|(e, _)| (*e).clone())
            .collect();
        r.sort();
        r
    };
    let only_in_preview = rest(&p, &p_done);
    let only_in_actual = rest(&a, &a_done);
    not_compared.sort();
    if !only_in_preview.is_empty() || !only_in_actual.is_empty() {
        Comparison::Differs {
            only_in_preview,
            only_in_actual,
            not_compared,
        }
    } else if !not_compared.is_empty() {
        Comparison::Partial { not_compared }
    } else {
        Comparison::Match
    }
}

/// One step of a maximum pairing (augmenting path): pair prediction `i`,
/// moving earlier pairs to another candidate where needed.
fn pair_up(
    i: usize,
    candidates: &[Vec<usize>],
    of_actual: &mut [Option<usize>],
    seen: &mut [bool],
) -> bool {
    for &j in &candidates[i] {
        if seen[j] {
            continue;
        }
        seen[j] = true;
        let free = match of_actual[j] {
            None => true,
            Some(other) => pair_up(other, candidates, of_actual, seen),
        };
        if free {
            of_actual[j] = Some(i);
            return true;
        }
    }
    false
}

/// The side-effect report of one package install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageSideEffects {
    pub requested: String,
    pub sensitive: bool,
    pub stage: Stage,
    /// Plan: the plan's preview. Apply: the prediction apply itself made
    /// right before the change; never the preview of an earlier (approved)
    /// plan, which no approval record keeps.
    pub preview: Knowledge,
    /// Apply only: what actually changed.
    pub actual: Option<Knowledge>,
}

impl PackageSideEffects {
    pub fn comparison(&self) -> Option<Comparison> {
        let actual = self.actual.as_ref()?;
        Some(match (&self.preview, actual) {
            (Knowledge::Determined { set: p, .. }, Knowledge::Determined { set: a, .. }) => {
                compare_sets(p, a)
            }
            _ => Comparison::Unknown,
        })
    }

    /// The text lines under the resource (without indentation).
    pub fn text_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        let preview_label = match self.stage {
            Stage::Plan => "plan preview",
            Stage::Apply => "predicted by apply right before the change",
        };
        knowledge_lines(&mut out, preview_label, &self.preview, self.sensitive);
        if let Some(a) = &self.actual {
            knowledge_lines(&mut out, "actual", a, self.sensitive);
        }
        let not_compared_lines = |out: &mut Vec<String>, v: &[NotCompared]| {
            for n in v {
                out.push(format!("  not compared: {}", n.text(self.sensitive)));
            }
        };
        match self.comparison() {
            None => {}
            Some(Comparison::Match) => out.push(
                "package side effects: the actual changes match the prediction made right before the change"
                    .into(),
            ),
            Some(Comparison::Partial { not_compared }) => {
                out.push(
                    "package side effects: no difference found from the prediction made right before the change, but not everything could be compared"
                        .into(),
                );
                not_compared_lines(&mut out, &not_compared);
            }
            Some(Comparison::Unknown) => out.push(
                "package side effects: the actual changes cannot be compared with the prediction made right before the change (one of them is not determined)"
                    .into(),
            ),
            Some(Comparison::Differs {
                only_in_preview,
                only_in_actual,
                not_compared,
            }) => {
                out.push(
                    "package side effects: the actual changes differ from the prediction made right before the change"
                        .into(),
                );
                for e in &only_in_preview {
                    out.push(format!("  predicted, not done: {}", e.text(self.sensitive)));
                }
                for e in &only_in_actual {
                    out.push(format!("  done, not predicted: {}", e.text(self.sensitive)));
                }
                not_compared_lines(&mut out, &not_compared);
            }
        }
        out
    }

    /// The lines of the normal output (v1.24.0 B2), all of them also in
    /// [`Self::text_lines`]: an install that removes other packages or
    /// changes their version, a change that differs from the prediction, a
    /// simulation without a usable answer, and an apply that could not
    /// establish what it changed.
    pub fn notable_lines(&self) -> Vec<String> {
        let notable = |k: &Knowledge| match k {
            Knowledge::Determined { set, .. } => {
                set.others.iter().any(|e| e.kind != EffectKind::Install)
            }
            // A plan that never asks says so with -d; one that asked and got
            // no usable answer says so always.
            Knowledge::NotDetermined { reason } => {
                self.stage == Stage::Apply
                    || (*reason != REASON_DNF_AT_APPLY && *reason != REASON_PLAN_NO_SIMULATION)
            }
        };
        let differs = matches!(self.comparison(), Some(Comparison::Differs { .. }));
        if differs {
            return self.text_lines();
        }
        // What really changed, else what is expected to.
        let known = |k: &&Knowledge| matches!(k, Knowledge::Determined { .. });
        let mut out = Vec::new();
        let label = match self.stage {
            Stage::Plan => "plan preview",
            Stage::Apply => "predicted by apply right before the change",
        };
        let sides = match &self.actual {
            Some(a) if known(&a) => vec![("actual", a)],
            Some(a) => vec![(label, &self.preview), ("actual", a)],
            None => vec![(label, &self.preview)],
        };
        for (label, k) in sides.into_iter().filter(|(_, k)| notable(k)) {
            knowledge_lines(&mut out, label, k, self.sensitive);
        }
        out
    }

    /// The `package_side_effects` member of a resource in the JSON report.
    pub fn to_json(&self) -> J {
        let mut v = json!({
            "requested": if self.sensitive { "[redacted]".to_string() } else { self.requested.clone() },
            "stage": match self.stage { Stage::Plan => "plan", Stage::Apply => "apply" },
            "preview": knowledge_json(&self.preview, self.sensitive),
        });
        if let Some(a) = &self.actual {
            v["actual"] = knowledge_json(a, self.sensitive);
            v["actual"]["moment"] = json!("after_change");
        }
        // Which of the three moments each side is (additive to `stage`).
        v["preview"]["moment"] = json!(match self.stage {
            Stage::Plan => "plan",
            Stage::Apply => "before_change",
        });
        if let Some(c) = self.comparison() {
            let effects = |l: &[PackageEffect]| -> Vec<J> {
                l.iter().map(|e| effect_json(e, self.sensitive)).collect()
            };
            let missing = |l: &[NotCompared]| -> Vec<J> {
                l.iter().map(|n| n.to_json(self.sensitive)).collect()
            };
            v["comparison"] = match c {
                Comparison::Match => json!({"result": "match"}),
                Comparison::Unknown => json!({"result": "unknown"}),
                Comparison::Partial { not_compared } => json!({
                    "result": "partial",
                    "not_compared": missing(&not_compared),
                }),
                Comparison::Differs {
                    only_in_preview,
                    only_in_actual,
                    not_compared,
                } => {
                    let mut d = json!({
                        "result": "differs",
                        "only_in_preview": effects(&only_in_preview),
                        "only_in_actual": effects(&only_in_actual),
                    });
                    if !not_compared.is_empty() {
                        d["not_compared"] = json!(missing(&not_compared));
                    }
                    d
                }
            };
        }
        v
    }
}

fn effect_json(e: &PackageEffect, sensitive: bool) -> J {
    let mut v = e.to_json(sensitive);
    v["kind"] = json!(e.kind.label());
    v
}

fn counts_text(set: &EffectSet) -> String {
    format!(
        "remove {}, install {} other, change version {}",
        set.count(EffectKind::Remove),
        set.count(EffectKind::Install),
        set.count(EffectKind::Change)
    )
}

fn knowledge_lines(out: &mut Vec<String>, label: &str, k: &Knowledge, sensitive: bool) {
    match k {
        Knowledge::Determined { source, set } => {
            out.push(format!(
                "package side effects ({}, {}): {}",
                label,
                source.text(),
                counts_text(set)
            ));
            for e in &set.others {
                out.push(format!("  {}", e.text(sensitive)));
            }
        }
        Knowledge::NotDetermined { reason } => {
            out.push(format!(
                "package side effects ({}): not determined: {}",
                label, reason
            ));
        }
    }
}

fn knowledge_json(k: &Knowledge, sensitive: bool) -> J {
    match k {
        Knowledge::Determined { source, set } => {
            let list = |kind: EffectKind| -> Vec<J> {
                set.of_kind(kind)
                    .into_iter()
                    .map(|e| e.to_json(sensitive))
                    .collect()
            };
            let mut v = json!({
                "status": "determined",
                "source": source.label(),
                "requested_installed": set.requested.is_some(),
                "installs": list(EffectKind::Install),
                "removals": list(EffectKind::Remove),
                "version_changes": list(EffectKind::Change),
                "counts": {
                    "installs": set.count(EffectKind::Install),
                    "removals": set.count(EffectKind::Remove),
                    "version_changes": set.count(EffectKind::Change),
                },
            });
            if let Some(r) = &set.requested {
                v["requested_package"] = r.to_json(sensitive);
            }
            v
        }
        Knowledge::NotDetermined { reason } => json!({
            "status": "not_determined",
            "reason": reason,
        }),
    }
}

// ------------------------------------------------------------- validation

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 256
        && n.as_bytes()[0].is_ascii_alphanumeric()
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-' | b'~'))
}

fn valid_arch(a: &str) -> bool {
    !a.is_empty() && a.len() <= 32 && a.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn valid_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'~' | b'^' | b':' | b'-')
        })
}

/// One spelling of an rpm `[epoch:]version-release`: rpm treats a missing
/// epoch (`(none)`) and epoch 0 as the same version. Nothing else is
/// equated: `1:1.2-3` is not `1.2-3`, and `1.0-1` is not `1.00-1`.
fn rpm_evr(evr: &str) -> &str {
    evr.strip_prefix("0:")
        .or_else(|| evr.strip_prefix("(none):"))
        .unwrap_or(evr)
}

/// `name` or `name:arch`.
fn split_qualified(t: &str) -> Option<(String, Option<String>)> {
    match t.split_once(':') {
        Some((n, a)) if valid_name(n) && valid_arch(a) => {
            Some((n.to_string(), Some(a.to_string())))
        }
        Some(_) => None,
        None if valid_name(t) => Some((t.to_string(), None)),
        None => None,
    }
}

fn parse_count(t: &str) -> Option<usize> {
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) || t.len() > 9 {
        return None;
    }
    t.parse().ok()
}

// ------------------------------------------------------ APT simulation

/// Parse the output of `apt-get -s install <requested>`.
///
/// The `Inst`, `Remv`, `Purg` and `Conf` records are authoritative; the
/// prose lists (`The following NEW packages ...`) are display only and are
/// not read. The record counts must equal the summary line, either the
/// APT 2 form `N upgraded, N newly installed, [N reinstalled, ][N
/// downgraded, ]N to remove and N not upgraded.` or the APT 3 form
/// `Upgrading: N, Installing: N, ..., Removing: N, ...`. Anything else that
/// looks like a record, a missing or repeated summary, a count mismatch, a
/// non-zero exit or a diagnostic other than an APT warning (`W:`/`N:`) is
/// not a complete answer.
pub fn parse_apt_simulation(
    requested: &str,
    exit_ok: bool,
    truncated: bool,
    stdout: &[u8],
    stderr: &[u8],
) -> Knowledge {
    let nd = |reason| Knowledge::NotDetermined { reason };
    if !exit_ok {
        return nd(REASON_SIMULATION_FAILED);
    }
    if truncated {
        return nd(REASON_SIMULATION_UNRECOGNIZED);
    }
    let (Ok(out), Ok(err)) = (std::str::from_utf8(stdout), std::str::from_utf8(stderr)) else {
        return nd(REASON_SIMULATION_UNRECOGNIZED);
    };
    if err
        .lines()
        .any(|l| !l.trim().is_empty() && !l.starts_with("W: ") && !l.starts_with("N: "))
    {
        return nd(REASON_SIMULATION_UNRECOGNIZED);
    }
    match parse_apt_records(requested, out) {
        Some(set) => Knowledge::Determined {
            source: EffectSource::AptSimulation,
            set,
        },
        None => nd(REASON_SIMULATION_UNRECOGNIZED),
    }
}

struct AptSummary {
    /// upgraded + reinstalled + downgraded
    changed: usize,
    newly: usize,
    remove: usize,
}

fn parse_apt_records(requested: &str, text: &str) -> Option<EffectSet> {
    let mut requested_effect = None;
    let mut others = Vec::new();
    let mut new_count = 0usize;
    let mut changed_count = 0usize;
    let mut remove_count = 0usize;
    let mut summary: Option<AptSummary> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Inst ") {
            let (name, arch, old, new) = parse_inst(rest)?;
            if old.is_some() {
                changed_count += 1;
            } else {
                new_count += 1;
            }
            let is_requested = name == requested && old.is_none();
            let effect = PackageEffect {
                kind: if old.is_some() {
                    EffectKind::Change
                } else {
                    EffectKind::Install
                },
                name,
                arch,
                from: old,
                to: Some(new),
            };
            // The requested name for several architectures: the second one is
            // shown as an ordinary install.
            if is_requested && requested_effect.is_none() {
                requested_effect = Some(effect);
            } else {
                others.push(effect);
            }
        } else if let Some(rest) = t.strip_prefix("Remv ").or_else(|| t.strip_prefix("Purg ")) {
            let (name, arch, version) = parse_remv(rest)?;
            remove_count += 1;
            others.push(PackageEffect {
                kind: EffectKind::Remove,
                name,
                arch,
                from: version,
                to: None,
            });
        } else if let Some(rest) = t.strip_prefix("Conf ") {
            let first = rest.split_whitespace().next()?;
            split_qualified(first)?;
        } else if let Some(s) = parse_apt2_summary(t).or_else(|| parse_apt3_summary(t)) {
            if summary.replace(s).is_some() {
                return None;
            }
        } else if ["Inst", "Remv", "Purg", "Conf"]
            .iter()
            .any(|w| t == *w || t.starts_with(&format!("{} ", w)))
        {
            return None;
        }
    }
    let s = summary?;
    if s.newly != new_count || s.changed != changed_count || s.remove != remove_count {
        return None;
    }
    Some(EffectSet::of(requested_effect, others))
}

/// `name[:arch] [[old]] (new <origin...> [arch]) [...]`
fn parse_inst(rest: &str) -> Option<(String, Option<String>, Option<String>, String)> {
    let (name_tok, mut r) = rest.split_once(' ')?;
    let (name, arch) = split_qualified(name_tok)?;
    let mut old = None;
    if let Some(after) = r.strip_prefix('[') {
        let (v, tail) = after.split_once(']')?;
        if !valid_version(v) {
            return None;
        }
        old = Some(v.to_string());
        r = tail.trim_start();
    }
    let inner = r.strip_prefix('(')?;
    let (inner, _tail) = inner.split_once(')')?;
    let new = inner.split_whitespace().next()?;
    if !valid_version(new) {
        return None;
    }
    // The architecture APT prints in the record (`[amd64]`), when the name
    // had no qualifier.
    let arch = arch.or_else(|| {
        let last = inner.split_whitespace().last()?;
        let a = last.strip_prefix('[')?.strip_suffix(']')?;
        valid_arch(a).then(|| a.to_string())
    });
    Some((name, arch, old, new.to_string()))
}

/// `name[:arch] [[version]] [[broken...]]`
///
/// APT ends the record with a second bracket when the removal leaves other
/// packages without a dependency until a later record of the same run
/// (`Remv chrony [4.8-2ubuntu1] [ubuntu-minimal:amd64 ]`). It lists names,
/// each followed by a space, `on` between two of them. The list describes no
/// change of its own; it must still have that form.
fn parse_remv(rest: &str) -> Option<(String, Option<String>, Option<String>)> {
    let (name_tok, version) = match rest.split_once(' ') {
        Some((n, r)) => {
            let (v, tail) = r.trim().strip_prefix('[')?.split_once(']')?;
            if !valid_version(v) || !valid_broken_list(tail) {
                return None;
            }
            (n, Some(v.to_string()))
        }
        None => (rest, None),
    };
    let (name, arch) = split_qualified(name_tok)?;
    Some((name, arch, version))
}

/// Nothing, or one ` [name[:arch] ... ]`.
fn valid_broken_list(tail: &str) -> bool {
    let tail = tail.trim();
    tail.is_empty()
        || tail
            .strip_prefix('[')
            .and_then(|t| t.strip_suffix(']'))
            .is_some_and(|t| t.split_whitespace().all(|w| split_qualified(w).is_some()))
}

/// `N upgraded, N newly installed, [N reinstalled, ][N downgraded, ]N to
/// remove and N not upgraded.`
fn parse_apt2_summary(t: &str) -> Option<AptSummary> {
    let body = t.strip_suffix(" not upgraded.")?;
    let (front, _not_upgraded) = body.rsplit_once(" and ")?;
    let parts: Vec<&str> = front.split(", ").collect();
    if parts.len() < 3 || parts.len() > 5 {
        return None;
    }
    let num = |p: &str, suffix: &str| p.strip_suffix(suffix).and_then(parse_count);
    let upgraded = num(parts[0], " upgraded")?;
    let newly = num(parts[1], " newly installed")?;
    let remove = num(parts[parts.len() - 1], " to remove")?;
    let mut changed = upgraded;
    for p in &parts[2..parts.len() - 1] {
        changed += num(p, " reinstalled").or_else(|| num(p, " downgraded"))?;
    }
    parse_count(_not_upgraded)?;
    Some(AptSummary {
        changed,
        newly,
        remove,
    })
}

/// `Upgrading: N, Installing: N, [Reinstalling: N, ][Downgrading: N, ]Removing: N, Not Upgrading: N`
/// (APT 3).
fn parse_apt3_summary(t: &str) -> Option<AptSummary> {
    let mut map: BTreeMap<&str, usize> = BTreeMap::new();
    for part in t.split(", ") {
        let (k, v) = part.split_once(": ")?;
        if map.insert(k, parse_count(v)?).is_some() {
            return None;
        }
    }
    let known = [
        "Upgrading",
        "Installing",
        "Reinstalling",
        "Downgrading",
        "Removing",
        "Not Upgrading",
    ];
    if map.keys().any(|k| !known.contains(k)) {
        return None;
    }
    let get = |k: &str| map.get(k).copied();
    Some(AptSummary {
        changed: get("Upgrading")?
            + get("Reinstalling").unwrap_or(0)
            + get("Downgrading").unwrap_or(0),
        newly: get("Installing")?,
        remove: get("Removing")?,
    })
}

// --------------------------------------------------------- DNF resolution

/// One row of the transaction table DNF resolved for the install:
/// `(section, name, version, arch)`.
pub struct DnfRow<'a> {
    pub section: &'a str,
    pub name: &'a str,
    pub version: String,
    pub arch: &'a str,
}

/// The side effects of the DNF transaction the install itself resolved
/// (no further resolution). `replaced` are the `replacing <name>.<arch>
/// <evr>` lines of the same table (packages an install obsoletes).
///
/// The requested package is the first top-level `Installing:` row that is
/// the request ([`crate::platform::rpm_request_matches`]): for DNF's
/// arch-qualified `NAME.ARCH` (v1.22.0 Phase 2-D) its name AND
/// architecture; a row of the same name for another architecture is another
/// package and is shown as one.
pub fn from_dnf_table(
    requested: &str,
    rows: &[DnfRow<'_>],
    replaced: &[(String, String, String)],
) -> EffectSet {
    let mut requested_effect = None;
    let mut others = Vec::new();
    for r in rows {
        let kind = match r.section {
            "Installing:" | "Installing dependencies:" | "Installing weak dependencies:" => {
                EffectKind::Install
            }
            "Upgrading:" | "Upgrading dependencies:" | "Downgrading:" | "Reinstalling:" => {
                EffectKind::Change
            }
            "Removing:" | "Removing dependencies:" => EffectKind::Remove,
            // The old versions an upgrade or downgrade replaces.
            _ => continue,
        };
        let version = Some(rpm_evr(&r.version).to_string());
        // The table names one version per row: for an upgrade or a downgrade
        // the new one (the version before stays unknown), for a reinstall the
        // version that stays.
        let (from, to) = match (kind, r.section) {
            (EffectKind::Remove, _) => (version, None),
            (_, "Reinstalling:") => (version.clone(), version),
            _ => (None, version),
        };
        let effect = PackageEffect {
            kind,
            name: r.name.to_string(),
            arch: Some(r.arch.to_string()),
            from,
            to,
        };
        if r.section == "Installing:"
            && requested_effect.is_none()
            && crate::platform::rpm_request_matches(requested, r.name, r.arch)
        {
            requested_effect = Some(effect);
        } else {
            others.push(effect);
        }
    }
    for (name, arch, evr) in replaced {
        // A package the table also lists as removed or changed is that one
        // change, not a second one; another architecture of its name is not.
        // For a change the line names the version before.
        if let Some(e) = others.iter_mut().find(|e| {
            &e.name == name && e.arch.as_ref() == Some(arch) && e.kind != EffectKind::Install
        }) {
            e.from.get_or_insert_with(|| rpm_evr(evr).to_string());
            continue;
        }
        others.push(PackageEffect {
            kind: EffectKind::Remove,
            name: name.clone(),
            arch: Some(arch.clone()),
            from: Some(rpm_evr(evr).to_string()),
            to: None,
        });
    }
    EffectSet::of(requested_effect, others)
}

/// The `replacing <name>.<arch> <evr>` lines of a DNF transaction table.
/// `None` when such a line cannot be read.
pub fn dnf_replaced(text: &str) -> Option<Vec<(String, String, String)>> {
    let mut v = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("replacing") else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        let f: Vec<&str> = rest.split_whitespace().collect();
        let [na, evr] = f.as_slice() else {
            return None;
        };
        let (n, a) = na.rsplit_once('.')?;
        if !valid_name(n) || !valid_arch(a) || !valid_version(evr) {
            return None;
        }
        v.push((n.to_string(), a.to_string(), evr.to_string()));
    }
    Some(v)
}

// ------------------------------------------------------------- inventory

/// Installed versions per `(name, arch)`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Inventory(BTreeMap<(String, String), BTreeSet<String>>);

/// Parse the [`PackageBackend::versioned_inventory_args`] listing. `None`
/// for anything incomplete, unrecognized, empty, or (APT) a package in a
/// state that is neither installed nor removed.
pub fn parse_inventory(backend: PackageBackend, text: &[u8]) -> Option<Inventory> {
    let text = std::str::from_utf8(text).ok()?;
    if !text.is_empty() && !text.ends_with('\n') {
        return None;
    }
    let mut map: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let (name, version, arch) = match backend {
            PackageBackend::Apt => {
                let [q, version, arch, status] = f.as_slice() else {
                    return None;
                };
                let s: Vec<&str> = status.split(' ').collect();
                let [_want, "ok", state] = s.as_slice() else {
                    return None;
                };
                match *state {
                    "installed" => {}
                    "not-installed" | "config-files" => continue,
                    _ => return None,
                }
                let (name, qual) = split_qualified(q)?;
                if qual.is_some_and(|a| a != *arch) {
                    return None;
                }
                (name, version.to_string(), arch.to_string())
            }
            PackageBackend::Dnf => {
                let [name, evr, arch] = f.as_slice() else {
                    return None;
                };
                if !valid_name(name) {
                    return None;
                }
                // rpm reports `(none)` for packages without an architecture
                // (gpg-pubkey).
                if *arch != "(none)" && !valid_arch(arch) {
                    return None;
                }
                (name.to_string(), rpm_evr(evr).to_string(), arch.to_string())
            }
        };
        if !valid_version(&version) {
            return None;
        }
        map.entry((name, arch)).or_default().insert(version);
    }
    if map.is_empty() {
        return None;
    }
    Some(Inventory(map))
}

/// What changed between two inventories. A `(name, arch)` whose installed
/// version(s) were replaced by one other version is a version change. Any
/// other difference is told per version, as the package managers do: each new
/// version is an install (a further installonly version, such as a kernel) and
/// each version that is gone a removal. The requested
/// name is matched verbatim (APT, and a DNF name without an architecture);
/// see [`diff_inventories_for`].
pub fn diff_inventories(requested: &str, before: &Inventory, after: &Inventory) -> EffectSet {
    diff_inventories_matching(|name, _| name == requested, before, after)
}

/// [`diff_inventories`] for the request as the backend reads it: on DNF the
/// arch-qualified `NAME.ARCH` (v1.22.0 Phase 2-D) is the `(NAME, ARCH)`
/// entry only, and an entry of the same name for another architecture is
/// another package; APT names are always matched verbatim.
pub fn diff_inventories_for(
    backend: PackageBackend,
    requested: &str,
    before: &Inventory,
    after: &Inventory,
) -> EffectSet {
    match backend {
        PackageBackend::Apt => diff_inventories(requested, before, after),
        PackageBackend::Dnf => diff_inventories_matching(
            |name, arch| crate::platform::rpm_request_matches(requested, name, arch),
            before,
            after,
        ),
    }
}

fn diff_inventories_matching(
    is_requested: impl Fn(&str, &str) -> bool,
    before: &Inventory,
    after: &Inventory,
) -> EffectSet {
    let keys: BTreeSet<&(String, String)> = before.0.keys().chain(after.0.keys()).collect();
    let join = |s: &BTreeSet<String>| s.iter().cloned().collect::<Vec<_>>().join(",");
    let mut requested_effect = None;
    let mut others = Vec::new();
    for k in keys {
        let empty = BTreeSet::new();
        let b = before.0.get(k).unwrap_or(&empty);
        let a = after.0.get(k).unwrap_or(&empty);
        if a == b {
            continue;
        }
        let arch = (k.1 != "(none)").then(|| k.1.clone());
        let added: Vec<&String> = a.difference(b).collect();
        let gone: Vec<&String> = b.difference(a).collect();
        let effect = |kind, from: Option<String>, to: Option<String>| PackageEffect {
            kind,
            name: k.0.clone(),
            arch: arch.clone(),
            from,
            to,
        };
        if a.len() == 1 && !added.is_empty() && !gone.is_empty() {
            others.push(effect(EffectKind::Change, Some(join(b)), Some(join(a))));
            continue;
        }
        for v in gone {
            others.push(effect(EffectKind::Remove, Some(v.clone()), None));
        }
        for v in added {
            let e = effect(EffectKind::Install, None, Some(v.clone()));
            if b.is_empty() && is_requested(&k.0, &k.1) && requested_effect.is_none() {
                requested_effect = Some(e);
            } else {
                others.push(e);
            }
        }
    }
    EffectSet::of(requested_effect, others)
}

#[cfg(test)]
#[path = "package_effects_tests.rs"]
mod tests;
