//! Target facts (DESIGN §11; design `vars-facts-when-register-template.md`
//! §8 F1 and §11 F4).
//!
//! * The five facts of v0.1 (`hostname`, `os.name`, `os.family`,
//!   `os.version`, `arch`) and `os.version_major` are **required**: they come
//!   from `/bin/hostname`, `/bin/cat /etc/os-release` and `/usr/bin/uname -m`
//!   exactly as before, and a failure to collect them is a connection error
//!   (exit 3).
//! * The facts F1 adds ([`FactName`]) are collected by the closed set of
//!   read-only queries [`FactQuery`]: fixed argv, no recipe value, no shell of
//!   their own (a read-only plan batches them with the constant observation
//!   batch script of DESIGN §69, which passes the last argument as a
//!   positional parameter only). One read is at most [`MAX_FACT_READ`] bytes.
//!   A failure makes **that fact** [`FactStatus::Unavailable`] and never stops
//!   the connection; an expression that reads it is Unknown
//!   (`fact_unavailable`), never `false`.
//! * Every fact has a [`FactRecord`] (F4 §11.2): where it came from, when
//!   (UTC milliseconds and the offset from the start of the collection), its
//!   generation (0: the snapshot) and its status. A change of a resource the
//!   invalidation table names ([`invalidated_by`]) makes the fact stale for
//!   the rest of the run; reading a stale fact is Unknown (`fact_stale`).
//! * [`FactSnapshot`] is the typed, cloneable snapshot of one collection (the
//!   facts as collected, generation 0, before any invalidation) that SR1 hands
//!   from the re-plan to the apply run. Probes (F3) are not implemented: the
//!   snapshot has no probe and [`ResourceInputs`] binds an empty probe list.
//! * [`ResourceInputs`] is what one resource read of the facts when it was
//!   evaluated; [`ResourceInputs::keyed_digest`] is its `inputs_digest`
//!   (§11.5), keyed with the controller key through [`crate::canonical`].

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, SinterError};
use crate::executor::{Completion, Output};
use crate::expressions::{EvalVal, ExprError, UnknownReason};
use crate::value::Value;

/// Most bytes one fact read may return. A longer answer makes the fact
/// unavailable (required facts: a connection error); it is never truncated.
/// The `stat -c` format of the firmware query: the one every managed path is
/// observed with (exact argv already on the observation allow-lists).
pub const FIRMWARE_STAT_FORMAT: &str = "%F|%a|%u|%g|%s|%d|%i|%y|%z";

pub const MAX_FACT_READ: usize = 64 * 1024;

/// Schema (and keyed-digest domain) of [`ResourceInputs`].
pub const INPUTS_SCHEMA: &str = "sinter-resource-inputs/1";

#[derive(Debug, Clone)]
pub struct Facts {
    pub hostname: String,
    pub os_name: String,
    pub os_family: String,
    pub os_version: String,
    pub arch: String,
    /// The `ID` of `/etc/os-release` exactly as printed (empty when absent).
    /// Read from the same os-release read as the other facts; also the
    /// recipe fact `os.id` (F1).
    pub os_id: String,
    /// The record of every fact of this collection (F4 §11.2), required facts
    /// included. Empty for facts built by hand (tests, the MCP's canned
    /// reports): a new fact without a record is Unavailable (`not_collected`).
    pub records: BTreeMap<FactName, FactRecord>,
    /// Facts invalidated during this run, with the resource that did it
    /// (F4 §11.3). Never part of a [`FactSnapshot`].
    pub stale: BTreeMap<FactName, String>,
    /// Facts collected only for the run itself, not for the recipe: the
    /// `boot.id` an approval re-plan reads to prove the host when the recipe
    /// does not reference it (SR1). Kept in the records (and the snapshot)
    /// but not listed in `fact_records` (v1.18.0 AB1, SR1 audit LOW-1).
    pub unlisted: std::collections::BTreeSet<FactName>,
    /// The probes of this run (v1.18.0 F3): taken with the facts (phase G)
    /// and kept here so that the snapshot and the expressions see them
    /// together. Empty for a recipe without `probes:`.
    pub probes: crate::probes::ProbeSet,
}

/// The facts a recipe may read (closed set). The first six are the facts of
/// v0.1 and `os.version_major`; the rest are F1's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FactName {
    Hostname,
    OsName,
    OsFamily,
    OsVersion,
    OsVersionMajor,
    Arch,
    OsId,
    OsIdLike,
    KernelRelease,
    KernelVersion,
    CpuCount,
    MemoryTotalBytes,
    SwapTotalBytes,
    SwapFreeBytes,
    VirtualizationType,
    VirtualizationContainer,
    BootFirmware,
    UptimeSeconds,
    BootId,
}

impl FactName {
    pub const ALL: [FactName; 19] = [
        FactName::Hostname,
        FactName::OsName,
        FactName::OsFamily,
        FactName::OsVersion,
        FactName::OsVersionMajor,
        FactName::Arch,
        FactName::OsId,
        FactName::OsIdLike,
        FactName::KernelRelease,
        FactName::KernelVersion,
        FactName::CpuCount,
        FactName::MemoryTotalBytes,
        FactName::SwapTotalBytes,
        FactName::SwapFreeBytes,
        FactName::VirtualizationType,
        FactName::VirtualizationContainer,
        FactName::BootFirmware,
        FactName::UptimeSeconds,
        FactName::BootId,
    ];

    /// The name after `facts.` in an expression.
    pub fn path(self) -> &'static str {
        match self {
            FactName::Hostname => "hostname",
            FactName::OsName => "os.name",
            FactName::OsFamily => "os.family",
            FactName::OsVersion => "os.version",
            FactName::OsVersionMajor => "os.version_major",
            FactName::Arch => "arch",
            FactName::OsId => "os.id",
            FactName::OsIdLike => "os.id_like",
            FactName::KernelRelease => "kernel.release",
            FactName::KernelVersion => "kernel.version",
            FactName::CpuCount => "cpu.count",
            FactName::MemoryTotalBytes => "memory.total_bytes",
            FactName::SwapTotalBytes => "swap.total_bytes",
            FactName::SwapFreeBytes => "swap.free_bytes",
            FactName::VirtualizationType => "virtualization.type",
            FactName::VirtualizationContainer => "virtualization.container",
            FactName::BootFirmware => "boot.firmware",
            FactName::UptimeSeconds => "uptime_seconds",
            FactName::BootId => "boot.id",
        }
    }

    pub fn from_path(p: &str) -> Option<FactName> {
        FactName::ALL.into_iter().find(|n| n.path() == p)
    }

    /// A fact of v0.1 (or `os.version_major`): required, collected as before,
    /// usable on an approval path (design §11.7).
    pub fn legacy(self) -> bool {
        matches!(
            self,
            FactName::Hostname
                | FactName::OsName
                | FactName::OsFamily
                | FactName::OsVersion
                | FactName::OsVersionMajor
                | FactName::Arch
        )
    }

    /// A value that changes all the time (design §11.7 3): never bound to an
    /// approval in `with`, a template body or `changed_when`.
    pub fn volatile(self) -> bool {
        matches!(self, FactName::UptimeSeconds | FactName::SwapFreeBytes)
    }

    /// Where the fact comes from (the record's `source`).
    pub fn source(self) -> &'static str {
        match self {
            FactName::Hostname => "/bin/hostname",
            FactName::OsName
            | FactName::OsFamily
            | FactName::OsVersion
            | FactName::OsVersionMajor
            | FactName::OsId
            | FactName::OsIdLike => "/etc/os-release",
            FactName::Arch => "/usr/bin/uname -m",
            other => other.query().map(FactQuery::source).unwrap_or(""),
        }
    }

    /// The query that collects a fact F1 adds (`None` for the facts read by
    /// the required collection).
    pub fn query(self) -> Option<FactQuery> {
        Some(match self {
            FactName::KernelRelease => FactQuery::KernelOsRelease,
            FactName::KernelVersion => FactQuery::KernelVersion,
            FactName::CpuCount => FactQuery::CpuCount,
            FactName::MemoryTotalBytes | FactName::SwapTotalBytes | FactName::SwapFreeBytes => {
                FactQuery::MemInfo
            }
            FactName::VirtualizationType => FactQuery::VirtVm,
            FactName::VirtualizationContainer => FactQuery::VirtContainer,
            FactName::BootFirmware => FactQuery::Firmware,
            FactName::UptimeSeconds => FactQuery::Uptime,
            FactName::BootId => FactQuery::BootId,
            _ => return None,
        })
    }
}

/// The facts a change of a resource type invalidates for the rest of the run
/// (design §11.3; the table is closed). Only `hostname` today: the kernel,
/// memory, firmware and virtualisation facts describe the running system,
/// which no resource changes before a reboot.
pub fn invalidated_by(resource_type: &str) -> &'static [FactName] {
    match resource_type {
        "hostname" => &[FactName::Hostname],
        _ => &[],
    }
}

/// The read-only queries that collect the facts F1 adds (closed set, like
/// `crate::targetfs::DiscoverQuery`). No recipe value is ever part of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FactQuery {
    KernelOsRelease,
    KernelVersion,
    MemInfo,
    Uptime,
    BootId,
    CpuCount,
    VirtVm,
    VirtContainer,
    Firmware,
}

/// `head -c` reads at most one byte more than a fact may have, so a longer
/// file is recognised without reading it all.
const HEAD_BYTES: &str = "65537";

impl FactQuery {
    pub const ALL: [FactQuery; 9] = [
        FactQuery::KernelOsRelease,
        FactQuery::KernelVersion,
        FactQuery::MemInfo,
        FactQuery::Uptime,
        FactQuery::BootId,
        FactQuery::CpuCount,
        FactQuery::VirtVm,
        FactQuery::VirtContainer,
        FactQuery::Firmware,
    ];

    /// The file a `head` query reads.
    fn file(self) -> Option<&'static str> {
        Some(match self {
            FactQuery::KernelOsRelease => "/proc/sys/kernel/osrelease",
            FactQuery::KernelVersion => "/proc/sys/kernel/version",
            FactQuery::MemInfo => "/proc/meminfo",
            FactQuery::Uptime => "/proc/uptime",
            FactQuery::BootId => "/proc/sys/kernel/random/boot_id",
            _ => return None,
        })
    }

    /// The exact argv. Files are read with `head -c 65537 -- <file>`; the
    /// virtualisation queries end with their option so the two share one
    /// batch shape; the firmware query is the fixed `stat` observation of
    /// every managed path (`stat` without `-L` does not follow a symbolic
    /// link; no `find`: it can delete and execute), read with the same
    /// contract ([`crate::targetfs::interpret_stat`]).
    pub fn argv(self) -> (&'static str, Vec<String>) {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        if let Some(f) = self.file() {
            return ("/usr/bin/head", v(&["-c", HEAD_BYTES, "--", f]));
        }
        match self {
            FactQuery::CpuCount => ("/usr/bin/nproc", v(&["--all"])),
            FactQuery::VirtVm => ("/usr/bin/systemd-detect-virt", v(&["--vm"])),
            FactQuery::VirtContainer => ("/usr/bin/systemd-detect-virt", v(&["--container"])),
            FactQuery::Firmware => (
                "/usr/bin/stat",
                v(&["-c", FIRMWARE_STAT_FORMAT, "--", "/sys/firmware/efi"]),
            ),
            _ => unreachable!("file queries returned above"),
        }
    }

    /// The query an exact argv is (`None` for anything else).
    pub fn from_argv(program: &str, args: &[String]) -> Option<FactQuery> {
        FactQuery::ALL.into_iter().find(|q| {
            let (p, a) = q.argv();
            p == program && a == args
        })
    }

    /// The record's `source` of the facts this query collects.
    pub fn source(self) -> &'static str {
        if let Some(f) = self.file() {
            return f;
        }
        match self {
            FactQuery::CpuCount => "/usr/bin/nproc --all",
            FactQuery::VirtVm => "/usr/bin/systemd-detect-virt --vm",
            FactQuery::VirtContainer => "/usr/bin/systemd-detect-virt --container",
            FactQuery::Firmware => "/usr/bin/stat /sys/firmware/efi (not followed)",
            _ => "",
        }
    }

    /// The facts this query collects.
    pub fn names(self) -> &'static [FactName] {
        match self {
            FactQuery::KernelOsRelease => &[FactName::KernelRelease],
            FactQuery::KernelVersion => &[FactName::KernelVersion],
            FactQuery::MemInfo => &[
                FactName::MemoryTotalBytes,
                FactName::SwapTotalBytes,
                FactName::SwapFreeBytes,
            ],
            FactQuery::Uptime => &[FactName::UptimeSeconds],
            FactQuery::BootId => &[FactName::BootId],
            FactQuery::CpuCount => &[FactName::CpuCount],
            FactQuery::VirtVm => &[FactName::VirtualizationType],
            FactQuery::VirtContainer => &[FactName::VirtualizationContainer],
            FactQuery::Firmware => &[FactName::BootFirmware],
        }
    }
}

/// Why a fact is unavailable (closed set of codes; never a value).
pub mod cause {
    /// The command could not be run or its completion is not known.
    pub const COMMAND_FAILED: &str = "command_failed";
    /// The command ended with an exit status the query does not accept.
    pub const EXIT_STATUS: &str = "exit_status";
    /// The command wrote a diagnostic.
    pub const DIAGNOSTIC: &str = "diagnostic";
    /// More than `MAX_FACT_READ` bytes, or a truncated capture.
    pub const TOO_LARGE: &str = "too_large";
    /// The answer is not UTF-8.
    pub const NOT_UTF8: &str = "not_utf8";
    /// The answer does not have the expected form.
    pub const MALFORMED: &str = "malformed";
    /// The answer does not hold this fact.
    pub const MISSING: &str = "missing";
    /// A value outside the closed set the query accepts.
    pub const UNKNOWN_VALUE: &str = "unknown_value";
    /// The program is not installed (exit status 127).
    pub const NOT_INSTALLED: &str = "not_installed";
    /// Nothing collected this fact (facts built by hand).
    pub const NOT_COLLECTED: &str = "not_collected";
}

/// The status of one fact (F4 §11.2). A stale fact is recorded in
/// [`Facts::stale`], not here: a status is what the collection saw.
#[derive(Debug, Clone, PartialEq)]
pub enum FactStatus {
    Ok(Value),
    Unavailable(&'static str),
}

/// When a fact was collected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CollectedAt {
    /// UTC, milliseconds since the Unix epoch.
    pub unix_ms: u64,
    /// Milliseconds since the start of the run's collection (monotonic).
    pub offset_ms: u64,
}

impl CollectedAt {
    /// Now, measured against `start` (the start of the collection).
    pub fn since(start: std::time::Instant) -> CollectedAt {
        let unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        CollectedAt {
            unix_ms,
            offset_ms: start.elapsed().as_millis() as u64,
        }
    }
}

/// The record of one fact (F4 §11.2).
#[derive(Debug, Clone, PartialEq)]
pub struct FactRecord {
    pub name: FactName,
    pub source: &'static str,
    pub collected_at: CollectedAt,
    /// 0: the snapshot taken when the run connected. Facts are never
    /// collected again within a run in this version.
    pub generation: u32,
    pub status: FactStatus,
}

impl Facts {
    pub fn lookup(&self, path: &[String]) -> std::result::Result<EvalVal, ExprError> {
        let joined = path.join(".");
        let Some(name) = FactName::from_path(&joined) else {
            return Err(ExprError(format!("unknown fact: facts.{}", joined)));
        };
        if let Some(by) = self.stale.get(&name) {
            return Ok(EvalVal::unknown_because(
                UnknownReason::FactStale {
                    fact: name.path().to_string(),
                    by: by.clone(),
                },
                Some(by.clone()),
            ));
        }
        let v = match name {
            FactName::Hostname => Value::Str(self.hostname.clone()),
            FactName::OsName => Value::Str(self.os_name.clone()),
            FactName::OsFamily => Value::Str(self.os_family.clone()),
            FactName::OsVersion => Value::Str(self.os_version.clone()),
            FactName::OsVersionMajor => match version_major(&self.os_version) {
                Some(major) => Value::Int(major),
                None => {
                    return Err(ExprError(format!(
                        "facts.os.version_major is not available: the target's VERSION_ID {:?} \
                         is not a numeric version (expected digits, optionally followed by \
                         .<digits> parts)",
                        crate::diff::sanitize_line(&self.os_version)
                    )));
                }
            },
            FactName::Arch => Value::Str(self.arch.clone()),
            other => match self.records.get(&other).map(|r| &r.status) {
                Some(FactStatus::Ok(v)) => v.clone(),
                Some(FactStatus::Unavailable(c)) => {
                    return Ok(unavailable(other, c));
                }
                None => return Ok(unavailable(other, cause::NOT_COLLECTED)),
            },
        };
        Ok(EvalVal::known(v))
    }

    /// Facts with no value and no record (test support).
    pub fn empty_for_tests() -> Facts {
        Facts {
            hostname: String::new(),
            os_name: String::new(),
            os_family: String::new(),
            os_version: String::new(),
            arch: String::new(),
            os_id: String::new(),
            records: BTreeMap::new(),
            stale: BTreeMap::new(),
            unlisted: Default::default(),
            probes: Default::default(),
        }
    }

    /// Mark `name` stale for the rest of the run: `by` (a resource id)
    /// changed what it describes (F4 §11.3).
    pub fn mark_stale(&mut self, name: FactName, by: &str) {
        self.stale.insert(name, by.to_string());
    }

    /// The state of one fact as an expression would see it now, for
    /// [`ResourceInputs`]: never a value of a fact that is not Known.
    fn input_entry(&self, path: &str) -> serde_json::Value {
        use serde_json::json;
        let Some(name) = FactName::from_path(path) else {
            return json!({"name": path, "status": "unknown_fact"});
        };
        if let Some(by) = self.stale.get(&name) {
            return json!({"name": path, "status": "stale", "by": by});
        }
        match self.lookup(&[path.to_string()]) {
            Ok(ev) => match (&ev.val, &ev.reason) {
                (Some(v), _) => match crate::canonical::typed_json(v) {
                    Ok(t) => json!({"name": path, "status": "ok", "value": t}),
                    Err(_) => json!({"name": path, "status": "error"}),
                },
                (None, Some(info)) => match &info.reason {
                    UnknownReason::FactUnavailable { cause, .. } => {
                        json!({"name": path, "status": "unavailable", "cause": cause})
                    }
                    other => json!({"name": path, "status": other.code()}),
                },
                (None, None) => json!({"name": path, "status": "unknown"}),
            },
            Err(_) => json!({"name": path, "status": "error"}),
        }
    }

    /// What a resource that references `refs` (fact paths) reads now.
    pub fn inputs(&self, refs: &BTreeSet<String>) -> ResourceInputs {
        ResourceInputs {
            facts: refs.iter().map(|p| self.input_entry(p)).collect(),
        }
    }

    /// The `fact_records` array of the plan, apply and audit documents and
    /// of the MCP plan (F4 §11.2): one entry per collected fact, in a fixed
    /// order, with its source, generation and status. Facts are not
    /// sensitive; a value is shown only for an `ok` fact that is not stale.
    /// The collection time stays in the record ([`FactRecord::collected_at`],
    /// the snapshot SR1 hands on) and is not printed: the documents of the
    /// same state are byte-identical (batched or not, audit policy modes,
    /// the two MCP eras), as they were before F4.
    pub fn records_json(&self) -> serde_json::Value {
        use serde_json::json;
        let entries: Vec<serde_json::Value> = FactName::ALL
            .into_iter()
            .filter(|n| !self.unlisted.contains(n))
            .filter_map(|n| self.records.get(&n))
            .map(|r| {
                let mut v = json!({
                    "name": r.name.path(),
                    "source": r.source,
                    "generation": r.generation,
                    "volatile": r.name.volatile(),
                });
                if let Some(by) = self.stale.get(&r.name) {
                    v["status"] = json!("stale");
                    v["by"] = json!(by);
                } else {
                    match &r.status {
                        FactStatus::Ok(val) => {
                            v["status"] = json!("ok");
                            v["value"] = crate::varsresolve::value_json(val);
                        }
                        FactStatus::Unavailable(c) => {
                            v["status"] = json!("unavailable");
                            v["cause"] = json!(c);
                        }
                    }
                }
                v
            })
            .collect();
        serde_json::Value::Array(entries)
    }

    /// The snapshot of this collection: the facts as collected, without the
    /// invalidations of the run (SR1 hands it to the apply run).
    pub fn snapshot(&self) -> FactSnapshot {
        let mut facts = self.clone();
        facts.stale.clear();
        facts.probes.stale.clear();
        FactSnapshot { facts }
    }
}

fn unavailable(name: FactName, cause: &str) -> EvalVal {
    EvalVal::unknown_because(
        UnknownReason::FactUnavailable {
            fact: name.path().to_string(),
            cause: cause.to_string(),
        },
        None,
    )
}

/// The facts (and, from F3 on, the probes) of one collection, as one typed
/// value (design §11.8, S2-5). Taken when a run connects; SR1 passes the
/// re-plan's snapshot to the apply run of an approval path instead of
/// collecting again. In this version there are no probes.
#[derive(Debug, Clone)]
pub struct FactSnapshot {
    facts: Facts,
}

impl FactSnapshot {
    /// The facts as collected (generation 0, nothing stale).
    pub fn facts(&self) -> &Facts {
        &self.facts
    }

    /// The `boot.id` and `hostname` the snapshot was taken on, for the
    /// same-host check of SR1 (`snapshot_host_changed`). `boot.id` is `None`
    /// when it was unavailable: such a snapshot cannot prove the host.
    pub fn host_identity(&self) -> (Option<&str>, &str) {
        let boot = match self.facts.records.get(&FactName::BootId).map(|r| &r.status) {
            Some(FactStatus::Ok(Value::Str(s))) => Some(s.as_str()),
            _ => None,
        };
        (boot, self.facts.hostname.as_str())
    }

    /// Probes of the snapshot (F3). An approval path refuses a recipe with
    /// probes before any contact, so the snapshot SR1 hands on has none.
    pub fn probe_count(&self) -> usize {
        self.facts.probes.records.len()
    }
}

/// What one resource read of the facts (and probes) when it was evaluated
/// (design §11.5). Facts are not sensitive; values are typed with
/// [`crate::canonical::typed_json`]. Probes are not implemented: the bound
/// probe list is always empty, so a version with probes binds a different
/// body and never matches a digest made without them.
#[derive(Debug, Clone, PartialEq)]
pub struct ResourceInputs {
    facts: Vec<serde_json::Value>,
}

impl ResourceInputs {
    /// The canonical body (no time and no source: only what the expressions
    /// saw, so the same state gives the same body in another run).
    pub fn body(&self) -> serde_json::Value {
        serde_json::json!({
            "schema": INPUTS_SCHEMA,
            "facts": self.facts,
            "probes": [],
        })
    }

    /// The `inputs_digest`: keyed with the controller key, domain
    /// [`INPUTS_SCHEMA`].
    pub fn keyed_digest(&self, key: &[u8]) -> String {
        crate::canonical::keyed_digest(key, INPUTS_SCHEMA, &self.body())
    }

    pub fn is_empty(&self) -> bool {
        self.facts.is_empty()
    }
}

/// The facts one resource references (F4), by where (design §11.7): in its
/// `when`, and anywhere else a value is bound (`with` values and their
/// interpolations, `changed_when`, the template body). Computed when the
/// model is frozen, from the recipe text alone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FactRefs {
    pub when: BTreeSet<String>,
    pub bound: BTreeSet<String>,
    /// The probes (`<name>.<field>`, v1.18.0 F3) read in the `when`.
    pub probes_when: BTreeSet<String>,
    /// The probes read anywhere else a value is bound.
    pub probes_bound: BTreeSet<String>,
}

impl FactRefs {
    /// Every referenced fact path.
    pub fn all(&self) -> BTreeSet<String> {
        self.when.union(&self.bound).cloned().collect()
    }

    pub fn is_empty(&self) -> bool {
        self.when.is_empty() && self.bound.is_empty()
    }

    /// Add the facts of one bare expression (`when`, `changed_when`).
    pub fn add_expr(out: &mut BTreeSet<String>, text: &str) {
        if let Ok(e) = crate::expressions::parse_expr(text) {
            e.fact_refs(out);
        }
    }

    /// Add the facts of every `{{ }}` in a value (strings at any depth).
    pub fn add_value(out: &mut BTreeSet<String>, v: &Value) {
        match v {
            Value::Str(s) => Self::add_text(out, s),
            Value::List(l) => l.iter().for_each(|x| Self::add_value(out, x)),
            Value::Map(m) => m.values().for_each(|x| Self::add_value(out, x)),
            _ => {}
        }
    }

    /// Add the facts of every `{{ }}` in a text (a template body).
    pub fn add_text(out: &mut BTreeSet<String>, s: &str) {
        if !s.contains("{{") {
            return;
        }
        for tok in crate::model::extract_interpolation_exprs(s) {
            Self::add_expr(out, &tok);
        }
    }
}

/// The queries a run makes (design §8.2): those of the facts the recipe's
/// resources reference, in [`FactQuery::ALL`] order, each once. A fact that
/// is referenced only where [`FactRefs`] does not look is not collected and
/// reads as Unknown (`fact_unavailable`, cause `not_collected`), never as a
/// value.
pub fn queries_for(model: &crate::model::Model) -> Vec<FactQuery> {
    let wanted: BTreeSet<FactQuery> = model
        .resources
        .iter()
        .flat_map(|r| r.fact_refs.all())
        .filter_map(|p| FactName::from_path(&p).and_then(FactName::query))
        .collect();
    FactQuery::ALL
        .into_iter()
        .filter(|q| wanted.contains(q))
        .collect()
}

/// Which approval path a refusal is for (v1.18.0 SR1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalPath {
    /// `plan --approval-request`, `sinter approve`, `apply --approval`:
    /// the request and the record bind each resource's `inputs_digest`, and
    /// the apply reuses the re-plan's snapshot (SR1), so every fact is
    /// usable except the volatile ones.
    Local,
    /// The tunnel request tool, the approver and the runner. Since v1.18.0
    /// AB1 (request `/3`, approval body `/4`) each record binds the
    /// resource's `inputs_digest` and the runner's apply reuses its
    /// re-plan's snapshot and checks it before each resource, so the same
    /// rules as [`ApprovalPath::Local`] apply (design §11.7: the interim
    /// `refused_until_snapshot_reuse` is lifted).
    Tunnel,
}

/// Why a recipe cannot be used on an approval path (design §11.7), one
/// message per (resource, fact), each starting with its reason code:
///
/// * `refused_volatile_fact`: a value that changes all the time
///   ([`FactName::volatile`]) — refused for good: in `with`, a template body
///   or `changed_when` on every approval path, and also in `when`,
///   because the request binds the value read (`inputs_digest`), so an
///   approval could never match its re-plan.
/// * `refused_unknown_fact`: a name that is not a fact.
///
/// * `refused_until_approved_plan_binding` (v1.18.0 F3, design §11.7,
///   Owner instruction 2026-12-06 #2 §4.3 option B): a recipe that declares
///   probes, on either path ([`crate::probes::approval_refusal`]). Probe
///   values are not bound to an approval in this version.
/// * `refused_until_approved_plan_binding` (v1.18.0 W1, design §11.7,
///   §12.4, Owner instruction 2026-12-06 #4 §3.5): a resource that reads
///   `resources.<id>.*` anywhere, or a `depends_on` entry with
///   `allow_skipped: true` ([`binding_refusals`]). A resource result exists
///   only once the run reaches it, and how a skip lets the resources after
///   it run is not bound to an approval in this version.
///
/// The tunnel's interim `refused_until_snapshot_reuse` was lifted by
/// v1.18.0 AB1 (both paths bind `inputs_digest` and reuse the snapshot).
///
/// The CLI apply without an approval, plan, audit and the MCP are not
/// approval paths and refuse nothing here.
pub fn approval_path_refusals(model: &crate::model::Model, path: ApprovalPath) -> Vec<String> {
    let mut out = binding_refusals(model);
    for r in &model.resources {
        out.extend(resource_refusals(&r.id, &r.fact_refs, path));
    }
    out
}

/// The reason code of what an approval cannot bind in this version (F3
/// probes, W1 resource results and `allow_skipped`).
pub const UNBOUND: &str = "refused_until_approved_plan_binding";

/// What no approval path accepts because its value is not bound to an
/// approval in this version, one message per cause, each starting with
/// [`UNBOUND`] (empty: nothing). The one rule shared by every approval
/// path: the local `plan --approval-request` and `apply --approval`
/// ([`approval_path_refusals`]), the tunnel request tool, approver, co-sign
/// and runner (`operate::policy::refusals`), and the engine of a plan that
/// writes or checks an approval binding and of an approval path's re-plan
/// and apply, before anything is contacted.
///
/// * v1.18.0 F3: a recipe that declares probes.
/// * v1.18.0 W1: a resource that reads `resources.<id>.*` (where it is
///   written does not matter: `when`, a `with` value, a template body), and
///   a `depends_on` entry with `allow_skipped: true`.
/// * v1.18.0 R1: a resource that reads `registers.<name>.*` (anywhere; any
///   producer type, any field): a register value is made during the run
///   (Owner instruction 2026-12-06 #4 §3.5; old OD-R2 revoked).
///
/// `sinter approve` cannot see the recipe: a request for such a recipe is
/// never written, and if one were, the markers [`binding_markers`] puts in
/// its `fact_refs` refuse it there too ([`binding_marker_refusal`]).
pub fn binding_refusals(model: &crate::model::Model) -> Vec<String> {
    let mut out = Vec::new();
    out.extend(crate::probes::approval_refusal(model));
    for r in &model.resources {
        if !r.resource_refs.is_empty() {
            out.push(format!(
                "{}: {}: it reads resources.{{{}}}.*; a resource result is known only when the run reaches it and is not bound to an approval in this version, so it cannot be used on an approval path (use plan and apply without an approval)",
                UNBOUND,
                crate::diff::sanitize_line(&r.id),
                r.resource_refs
                    .iter()
                    .map(|x| crate::diff::sanitize_line(x))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !r.register_refs.is_empty() {
            out.push(format!(
                "{}: {}: it reads registers.{{{}}}.*; a register value is made while the run goes on and is not bound to an approval in this version, so it cannot be used on an approval path (use plan and apply without an approval)",
                UNBOUND,
                crate::diff::sanitize_line(&r.id),
                r.register_refs
                    .iter()
                    .map(|x| crate::diff::sanitize_line(x))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !r.allow_skipped.is_empty() {
            out.push(format!(
                "{}: {}: depends_on lists {} with allow_skipped; which resources run after a skip is not bound to an approval in this version, so it cannot be used on an approval path (use plan and apply without an approval)",
                UNBOUND,
                crate::diff::sanitize_line(&r.id),
                r.allow_skipped
                    .iter()
                    .map(|x| crate::diff::sanitize_line(x))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    out
}

/// The prefix of a marker in a local approval request's `fact_refs`
/// (v1.18.0 W1). It can never be a fact path (fact paths are names joined
/// by `.`), so an approver that does not know it refuses it as an unknown
/// fact, and one that does refuses it as [`UNBOUND`].
pub const BINDING_MARKER: &str = "unbound:";

/// The markers a local approval request lists in a resource's `fact_refs`
/// for what [`binding_refusals`] refuses about it (v1.18.0 W1): one per
/// `resources.<id>` it reads and per `allow_skipped` dependency. A request
/// with a marker is never written (the request check refuses it), and
/// `sinter approve` refuses one, so the approver side refuses W1 values
/// although it never sees the recipe (no change of the request format).
pub fn binding_markers(r: &crate::model::FrozenResource) -> Vec<String> {
    let mut out: Vec<String> = r
        .resource_refs
        .iter()
        .map(|x| format!("{}resources.{}", BINDING_MARKER, x))
        .collect();
    out.extend(
        r.allow_skipped
            .iter()
            .map(|x| format!("{}allow_skipped.{}", BINDING_MARKER, x)),
    );
    // v1.18.0 R1: one per register it reads.
    out.extend(
        r.register_refs
            .iter()
            .map(|x| format!("{}registers.{}", BINDING_MARKER, x)),
    );
    out
}

/// The refusal of one `fact_refs` entry of a local approval request that is
/// a [`binding_markers`] marker (`None`: not a marker).
pub fn binding_marker_refusal(p: &str) -> Option<String> {
    let rest = p.strip_prefix(BINDING_MARKER)?;
    Some(format!(
        "refused ({}: a resource reads {}, which is not bound to an approval in this version)",
        UNBOUND,
        crate::diff::sanitize_line(rest)
    ))
}

/// [`approval_path_refusals`] for one resource.
pub fn resource_refusals(id: &str, refs: &FactRefs, path: ApprovalPath) -> Vec<String> {
    let mut out = Vec::new();
    for p in refs.all() {
        let name = FactName::from_path(&p);
        if name.is_some_and(|n| n.legacy()) {
            continue;
        }
        let volatile = name.is_some_and(|n| n.volatile());
        if volatile && refs.bound.contains(&p) {
            out.push(format!(
                "refused_volatile_fact: {}: facts.{} changes all the time and cannot be bound to an approval in with, a template body or changed_when",
                id, p
            ));
            continue;
        }
        match (path, name) {
            (_, Some(_)) if volatile => out.push(format!(
                "refused_volatile_fact: {}: facts.{} changes all the time; an approval binds the value each resource reads, so it could never match",
                id, p
            )),
            (_, Some(_)) => {}
            (_, None) => out.push(format!(
                "refused_unknown_fact: {}: facts.{} is not a fact",
                id,
                crate::diff::sanitize_line(&p)
            )),
        }
    }
    out
}

/// [`approval_path_refusals`] over fact paths alone (a local approval
/// request lists them per resource; `sinter approve` checks the list): a
/// volatile fact or a name that is not a fact, on either path.
pub fn path_refused(p: &str, path: ApprovalPath) -> bool {
    match (path, FactName::from_path(p)) {
        (_, None) => true,
        (_, Some(n)) if n.legacy() => false,
        (_, Some(n)) => n.volatile(),
    }
}

/// The major version of an os-release `VERSION_ID`: the integer before the
/// first `.` (`8.10` -> 8, `24.04` -> 24, `12` -> 12). Only a plain numeric
/// version is accepted — one or more `.`-separated runs of ASCII digits, the
/// major part at most four digits and without a leading zero — so a value the
/// target did not print as a version (`""`, `9-stream`, `rolling`, `08`,
/// `1.`, `٨`) is not silently mapped to a number a recipe would branch on.
pub fn version_major(version: &str) -> Option<i64> {
    let mut parts = version.split('.');
    let major = parts.next()?;
    let plain = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    if !plain(major) || major.len() > 4 || (major.len() > 1 && major.starts_with('0')) {
        return None;
    }
    if !parts.all(plain) {
        return None;
    }
    major.parse().ok()
}

/// Derive the os family from an os-release ID / ID_LIKE.
pub fn derive_family(id: &str, id_like: &str) -> String {
    let id = id.to_ascii_lowercase();
    let id_like = id_like.to_ascii_lowercase();
    let tokens: Vec<&str> = id_like.split_whitespace().collect();
    if id == "ubuntu" || id == "debian" || tokens.contains(&"debian") || tokens.contains(&"ubuntu")
    {
        "debian".to_string()
    } else if matches!(
        id.as_str(),
        "fedora" | "rhel" | "centos" | "rocky" | "almalinux" | "ol"
    ) || tokens.contains(&"fedora")
        || tokens.contains(&"rhel")
        || tokens.contains(&"centos")
    {
        "redhat".to_string()
    } else if id == "arch" || tokens.contains(&"arch") {
        "arch".to_string()
    } else {
        id
    }
}

/// Parse /etc/os-release content into (name, version).
pub fn parse_os_release(content: &str) -> (String, String, String) {
    let mut name = String::new();
    let mut id = String::new();
    let mut id_like = String::new();
    let mut version = String::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim().trim_matches('"').to_string();
            match k.trim() {
                "NAME" => name = v,
                "ID" => id = v,
                "ID_LIKE" => id_like = v,
                "VERSION_ID" => version = v,
                _ => {}
            }
        }
    }
    let _ = id_like;
    (name, id, version)
}

impl Facts {
    pub fn from_observed(hostname: String, os_release: &str, arch: String) -> Result<Facts> {
        if hostname.is_empty() {
            return Err(SinterError::connect("could not determine target hostname"));
        }
        let (name, id, version) = parse_os_release(os_release);
        if name.is_empty() && id.is_empty() {
            return Err(SinterError::connect(
                "could not determine target operating system from /etc/os-release",
            ));
        }
        let id_like = os_release
            .lines()
            .find_map(|l| l.trim().strip_prefix("ID_LIKE="))
            .unwrap_or("")
            .trim_matches('"')
            .to_string();
        let os_name = if !name.is_empty() { name } else { id.clone() };
        Ok(Facts {
            hostname,
            os_name,
            os_family: derive_family(&id, &id_like),
            os_version: version,
            arch,
            os_id: id,
            records: BTreeMap::new(),
            stale: BTreeMap::new(),
            unlisted: Default::default(),
            probes: Default::default(),
        })
    }

    /// The required collection (`/bin/hostname`, `/bin/cat /etc/os-release`,
    /// `/usr/bin/uname -m`), with the records of the facts it gives. Each
    /// answer is at most [`MAX_FACT_READ`] bytes; a longer one is the
    /// connection error a failed read of a required fact always was.
    pub fn from_required(
        hostname: &str,
        os_release: &str,
        arch_raw: &str,
        at: CollectedAt,
    ) -> Result<Facts> {
        for (what, text) in [
            ("hostname", hostname),
            ("/etc/os-release", os_release),
            ("uname -m", arch_raw),
        ] {
            if text.len() > MAX_FACT_READ {
                return Err(SinterError::connect(format!(
                    "target {} is longer than {} bytes; facts cannot be collected",
                    what, MAX_FACT_READ
                )));
            }
        }
        let mut f = Facts::from_observed(
            hostname.trim().to_string(),
            os_release,
            normalize_arch(arch_raw),
        )?;
        let id_like: Vec<Value> = os_release
            .lines()
            .find_map(|l| l.trim().strip_prefix("ID_LIKE="))
            .unwrap_or("")
            .trim_matches('"')
            .split_whitespace()
            .map(|t| Value::Str(t.to_string()))
            .collect();
        for name in FactName::ALL.into_iter().filter(|n| n.query().is_none()) {
            let status = match name {
                FactName::OsId if f.os_id.is_empty() => FactStatus::Unavailable(cause::MISSING),
                FactName::OsId => FactStatus::Ok(Value::Str(f.os_id.clone())),
                FactName::OsIdLike => FactStatus::Ok(Value::List(id_like.clone())),
                FactName::OsVersionMajor => match version_major(&f.os_version) {
                    Some(m) => FactStatus::Ok(Value::Int(m)),
                    None => FactStatus::Unavailable(cause::MALFORMED),
                },
                FactName::Hostname => FactStatus::Ok(Value::Str(f.hostname.clone())),
                FactName::OsName => FactStatus::Ok(Value::Str(f.os_name.clone())),
                FactName::OsFamily => FactStatus::Ok(Value::Str(f.os_family.clone())),
                FactName::OsVersion => FactStatus::Ok(Value::Str(f.os_version.clone())),
                FactName::Arch => FactStatus::Ok(Value::Str(f.arch.clone())),
                _ => continue,
            };
            f.records.insert(
                name,
                FactRecord {
                    name,
                    source: name.source(),
                    collected_at: at,
                    generation: 0,
                    status,
                },
            );
        }
        Ok(f)
    }

    /// Record what `q` answered (`Err` = the command could not be run).
    pub fn record_query(
        &mut self,
        q: FactQuery,
        answer: std::result::Result<&Output, &SinterError>,
        at: CollectedAt,
    ) {
        let statuses = match answer {
            Ok(out) => interpret(q, out),
            Err(_) => q
                .names()
                .iter()
                .map(|n| (*n, FactStatus::Unavailable(cause::COMMAND_FAILED)))
                .collect(),
        };
        for (name, status) in statuses {
            self.records.insert(
                name,
                FactRecord {
                    name,
                    source: q.source(),
                    collected_at: at,
                    generation: 0,
                    status,
                },
            );
        }
    }
}

/// The text of a file read (`head -c 65537 -- <file>`): exit 0, no
/// diagnostic, complete, at most [`MAX_FACT_READ`] bytes, UTF-8.
fn read_text(out: &Output) -> std::result::Result<&str, &'static str> {
    match out.completion {
        Completion::Exited(0) => {}
        Completion::Exited(127) => return Err(cause::NOT_INSTALLED),
        Completion::Exited(_) => return Err(cause::EXIT_STATUS),
        _ => return Err(cause::COMMAND_FAILED),
    }
    if out.stdout_truncated || out.stdout.len() > MAX_FACT_READ {
        return Err(cause::TOO_LARGE);
    }
    if !out.stderr.is_empty() || out.stderr_truncated {
        return Err(cause::DIAGNOSTIC);
    }
    std::str::from_utf8(&out.stdout).map_err(|_| cause::NOT_UTF8)
}

/// Exactly one line (a final line feed, no other), not empty, at most 512
/// bytes, no control character.
fn one_line(text: &str) -> std::result::Result<&str, &'static str> {
    let line = text.strip_suffix('\n').ok_or(cause::MALFORMED)?;
    if line.is_empty() || line.len() > 512 || line.chars().any(|c| c.is_control()) {
        return Err(cause::MALFORMED);
    }
    Ok(line)
}

/// A decimal integer without sign, leading zero or anything else.
fn plain_uint(s: &str) -> Option<i64> {
    if s.is_empty() || s.len() > 18 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

/// The identifiers `systemd-detect-virt --vm` prints (systemd's closed list).
pub const VM_TYPES: &[&str] = &[
    "qemu",
    "kvm",
    "amazon",
    "zvm",
    "vmware",
    "microsoft",
    "oracle",
    "powervm",
    "xen",
    "bochs",
    "uml",
    "parallels",
    "bhyve",
    "qnx",
    "acrn",
    "apple",
    "sre",
    "google",
];

/// The identifiers `systemd-detect-virt --container` prints.
pub const CONTAINER_TYPES: &[&str] = &[
    "openvz",
    "lxc",
    "lxc-libvirt",
    "systemd-nspawn",
    "docker",
    "podman",
    "rkt",
    "wsl",
    "proot",
    "pouch",
];

/// What one query's answer says about each of its facts. Strict: anything
/// but the documented form is Unavailable with a cause code, never a guess.
pub fn interpret(q: FactQuery, out: &Output) -> Vec<(FactName, FactStatus)> {
    let all = |c: &'static str| {
        q.names()
            .iter()
            .map(|n| (*n, FactStatus::Unavailable(c)))
            .collect::<Vec<_>>()
    };
    let one = |r: std::result::Result<Value, &'static str>| {
        vec![(
            q.names()[0],
            match r {
                Ok(v) => FactStatus::Ok(v),
                Err(c) => FactStatus::Unavailable(c),
            },
        )]
    };
    match q {
        FactQuery::KernelOsRelease | FactQuery::KernelVersion => one(read_text(out)
            .and_then(one_line)
            .map(|l| Value::Str(l.to_string()))),
        FactQuery::BootId => one(read_text(out).and_then(one_line).and_then(|l| {
            let groups: Vec<&str> = l.split('-').collect();
            let shape = [8usize, 4, 4, 4, 12];
            let ok = groups.len() == 5
                && groups.iter().zip(shape).all(|(g, n)| {
                    g.len() == n && g.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                });
            if ok {
                Ok(Value::Str(l.to_string()))
            } else {
                Err(cause::MALFORMED)
            }
        })),
        FactQuery::Uptime => one(read_text(out).and_then(one_line).and_then(|l| {
            // `<seconds>.<fraction> <idle>.<fraction>`, exactly: the whole
            // seconds of the first.
            let decimal = |f: &str| {
                let (whole, frac) = f.split_once('.')?;
                if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                plain_uint(whole)
            };
            match l.split(' ').collect::<Vec<_>>().as_slice() {
                [up, idle] if decimal(idle).is_some() => {
                    decimal(up).map(Value::Int).ok_or(cause::MALFORMED)
                }
                _ => Err(cause::MALFORMED),
            }
        })),
        FactQuery::MemInfo => {
            let text = match read_text(out) {
                Ok(t) => t,
                Err(c) => return all(c),
            };
            let mut seen: BTreeMap<&str, Option<i64>> = BTreeMap::new();
            for line in text.lines() {
                let Some((k, rest)) = line.split_once(':') else {
                    continue;
                };
                if !matches!(k, "MemTotal" | "SwapTotal" | "SwapFree") {
                    continue;
                }
                let words: Vec<&str> = rest.split_whitespace().collect();
                let bytes = match words.as_slice() {
                    [n, "kB"] => plain_uint(n).and_then(|kb| kb.checked_mul(1024)),
                    _ => None,
                };
                // A repeated key is not one value.
                if seen.insert(k, bytes).is_some() {
                    seen.insert(k, None);
                }
            }
            [
                (FactName::MemoryTotalBytes, "MemTotal"),
                (FactName::SwapTotalBytes, "SwapTotal"),
                (FactName::SwapFreeBytes, "SwapFree"),
            ]
            .into_iter()
            .map(|(n, k)| {
                (
                    n,
                    match seen.get(k) {
                        Some(Some(b)) => FactStatus::Ok(Value::Int(*b)),
                        Some(None) => FactStatus::Unavailable(cause::MALFORMED),
                        None => FactStatus::Unavailable(cause::MISSING),
                    },
                )
            })
            .collect()
        }
        FactQuery::CpuCount => one(read_text(out).and_then(one_line).and_then(|l| {
            plain_uint(l)
                .filter(|n| (1..=1_000_000).contains(n))
                .map(Value::Int)
                .ok_or(cause::MALFORMED)
        })),
        FactQuery::VirtVm | FactQuery::VirtContainer => {
            let known = if q == FactQuery::VirtVm {
                VM_TYPES
            } else {
                CONTAINER_TYPES
            };
            // Exit 0 with a detected type, exit 1 with `none`; anything else
            // (not installed, another status, a diagnostic) is unavailable.
            let status = match out.completion {
                Completion::Exited(s @ (0 | 1)) => s,
                Completion::Exited(127) => return all(cause::NOT_INSTALLED),
                Completion::Exited(_) => return all(cause::EXIT_STATUS),
                _ => return all(cause::COMMAND_FAILED),
            };
            let mut ok = out.clone();
            ok.completion = Completion::Exited(0);
            one(read_text(&ok)
                .and_then(one_line)
                .and_then(|l| match (status, l) {
                    (1, "none") => Ok(Value::Str("none".to_string())),
                    (0, t) if known.contains(&t) => Ok(Value::Str(t.to_string())),
                    (0, _) => Err(cause::UNKNOWN_VALUE),
                    _ => Err(cause::MALFORMED),
                }))
        }
        // A directory (not followed) is UEFI; a clean "no such file" is
        // BIOS; a symbolic link or anything else is not a firmware
        // directory, and an observation that does not prove either is
        // unavailable.
        FactQuery::Firmware => one(match out.completion {
            Completion::Exited(127) => Err(cause::NOT_INSTALLED),
            Completion::Exited(_) => {
                match crate::targetfs::interpret_stat(out, "/sys/firmware/efi") {
                    Ok(st) => match st.kind {
                        crate::targetfs::ObjKind::Dir => Ok(Value::Str("uefi".to_string())),
                        crate::targetfs::ObjKind::Absent => Ok(Value::Str("bios".to_string())),
                        _ => Err(cause::UNKNOWN_VALUE),
                    },
                    Err(_) if out.exit_code() == Some(0) => Err(cause::MALFORMED),
                    Err(_) => Err(cause::DIAGNOSTIC),
                }
            }
            _ => Err(cause::COMMAND_FAILED),
        }),
    }
}

pub fn normalize_arch(raw: &str) -> String {
    match raw.trim() {
        "x86_64" | "amd64" => "x86_64".to_string(),
        "aarch64" | "arm64" => "aarch64".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts_with_version(v: &str) -> Facts {
        Facts {
            hostname: "h".into(),
            os_name: "Rocky Linux".into(),
            os_family: "redhat".into(),
            os_version: v.into(),
            arch: "x86_64".into(),
            os_id: "rocky".into(),
            records: BTreeMap::new(),
            stale: BTreeMap::new(),
            unlisted: Default::default(),
            probes: Default::default(),
        }
    }

    #[test]
    fn version_major_of_real_version_ids() {
        // VERSION_ID values the supported platforms print.
        assert_eq!(version_major("8.10"), Some(8));
        assert_eq!(version_major("9.8"), Some(9));
        assert_eq!(version_major("10.2"), Some(10));
        assert_eq!(version_major("10"), Some(10));
        assert_eq!(version_major("24.04"), Some(24));
        assert_eq!(version_major("26.04"), Some(26));
        assert_eq!(version_major("12"), Some(12));
    }

    #[test]
    fn version_major_rejects_values_that_are_not_plain_versions() {
        for v in [
            "", ".", "8.", ".8", "8..1", "9-stream", "rolling", "08", "8.x", "+8", "-8", " 8",
            "8 ", "8,1", "١٠", "99999", "8.1a",
        ] {
            assert_eq!(version_major(v), None, "{:?}", v);
        }
        assert_eq!(version_major("0"), Some(0));
    }

    #[test]
    fn version_major_fact_is_an_integer() {
        let f = facts_with_version("8.10");
        let v = f
            .lookup(&["os".to_string(), "version_major".to_string()])
            .unwrap();
        assert!(matches!(v.val, Some(Value::Int(8))));
        assert!(!v.sensitive);
        // `os.version` keeps its string form.
        let s = f
            .lookup(&["os".to_string(), "version".to_string()])
            .unwrap();
        assert!(matches!(s.val, Some(Value::Str(ref x)) if x == "8.10"));
    }

    #[test]
    fn version_major_fact_fails_closed_for_an_unknown_version() {
        for v in ["", "rolling", "9-stream"] {
            let f = facts_with_version(v);
            let e = f
                .lookup(&["os".to_string(), "version_major".to_string()])
                .unwrap_err();
            assert!(
                e.0.contains("facts.os.version_major is not available"),
                "{}",
                e
            );
        }
    }

    #[test]
    fn family_ubuntu() {
        assert_eq!(derive_family("ubuntu", "debian"), "debian");
    }

    #[test]
    fn family_rhel_relatives() {
        // Rocky Linux 9: ID="rocky", ID_LIKE="rhel centos fedora"
        assert_eq!(derive_family("rocky", "rhel centos fedora"), "redhat");
        // RHEL-family detection must not depend on the exact ID spelling.
        assert_eq!(derive_family("rhel", "rhel fedora"), "redhat");
        assert_eq!(derive_family("centos", "rhel fedora"), "redhat");
        assert_eq!(derive_family("almalinux", "rhel centos fedora"), "redhat");
        // A derivative declaring only ID_LIKE=rhel still resolves.
        assert_eq!(derive_family("someel", "rhel"), "redhat");
        assert_eq!(derive_family("fedora", ""), "redhat");
        // Oracle Linux (ID=ol) classifies as RHEL-family: expected
        // compatible, not acceptance-tested.
        assert_eq!(derive_family("ol", "fedora"), "redhat");
    }

    #[test]
    fn family_unknown_does_not_match() {
        assert_eq!(derive_family("opensuse-leap", "suse"), "opensuse-leap");
        assert_eq!(derive_family("alpine", ""), "alpine");
    }

    #[test]
    fn parse_release() {
        let c = "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\nID_LIKE=debian\n";
        let (n, id, v) = parse_os_release(c);
        assert_eq!(n, "Ubuntu");
        assert_eq!(id, "ubuntu");
        assert_eq!(v, "24.04");
    }

    /// Real `/etc/os-release` of an Ubuntu 26.04.1 LTS target (verified
    /// on-target). Family derivation must resolve to `debian` exactly as it
    /// does for 24.04 — no version gate exists anywhere in detection.
    #[test]
    fn parse_ubuntu2604_release() {
        let c = "PRETTY_NAME=\"Ubuntu 26.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"26.04\"\n\
                 VERSION=\"26.04.1 LTS (Resolute Raccoon)\"\nVERSION_CODENAME=resolute\n\
                 ID=ubuntu\nID_LIKE=debian\nUBUNTU_CODENAME=resolute\nLOGO=ubuntu-logo\n";
        let (name, id, version) = parse_os_release(c);
        assert_eq!(name, "Ubuntu");
        assert_eq!(id, "ubuntu");
        assert_eq!(version, "26.04");
        assert_eq!(derive_family(&id, "debian"), "debian");
    }

    /// Real `/etc/os-release` of a Rocky Linux 10.2 target (verified
    /// on-target), including `PLATFORM_ID="platform:el10"` and the RHEL
    /// `ID_LIKE` chain. Family derivation must resolve to `redhat`.
    #[test]
    fn parse_rocky10_release() {
        let c = "NAME=\"Rocky Linux\"\nVERSION=\"10.2 (Red Quartz)\"\nRELEASE_TYPE=\"stable\"\n\
                 ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"10.2\"\n\
                 PLATFORM_ID=\"platform:el10\"\nCPE_NAME=\"cpe:/o:rocky:rocky:10::baseos\"\n";
        let (name, id, version) = parse_os_release(c);
        assert_eq!(name, "Rocky Linux");
        assert_eq!(id, "rocky");
        assert_eq!(version, "10.2");
        assert_eq!(derive_family(&id, "rhel centos fedora"), "redhat");
    }

    /// Real `/etc/os-release` of a RHEL 9.8 x86_64 GCE target (captured
    /// on-target, `rhel-9-v20260908`). Family derivation must resolve to
    /// `redhat` and select the Dnf backend.
    #[test]
    fn parse_rhel9_release() {
        let c = "NAME=\"Red Hat Enterprise Linux\"\nVERSION=\"9.8 (Plow)\"\nID=\"rhel\"\n\
                 ID_LIKE=\"fedora\"\nVERSION_ID=\"9.8\"\nPLATFORM_ID=\"platform:el9\"\n\
                 PRETTY_NAME=\"Red Hat Enterprise Linux 9.8 (Plow)\"\nANSI_COLOR=\"0;31\"\n\
                 LOGO=\"fedora-logo-icon\"\nCPE_NAME=\"cpe:/o:redhat:enterprise_linux:9::baseos\"\n\
                 HOME_URL=\"https://www.redhat.com/\"\n\
                 DOCUMENTATION_URL=\"https://access.redhat.com/documentation/en-us/red_hat_enterprise_linux/9\"\n\
                 BUG_REPORT_URL=\"https://issues.redhat.com/\"\n\n\
                 REDHAT_BUGZILLA_PRODUCT=\"Red Hat Enterprise Linux 9\"\n\
                 REDHAT_BUGZILLA_PRODUCT_VERSION=9.8\n\
                 REDHAT_SUPPORT_PRODUCT=\"Red Hat Enterprise Linux\"\n\
                 REDHAT_SUPPORT_PRODUCT_VERSION=\"9.8\"\n";
        let (name, id, version) = parse_os_release(c);
        assert_eq!(name, "Red Hat Enterprise Linux");
        assert_eq!(id, "rhel");
        assert_eq!(version, "9.8");
        let family = derive_family(&id, "fedora");
        assert_eq!(family, "redhat");
        assert_eq!(
            crate::platform::PackageBackend::for_os_family(&family),
            Some(crate::platform::PackageBackend::Dnf)
        );
    }

    /// Real `/etc/os-release` of a RHEL 10.2 x86_64 GCE target (captured
    /// on-target, `rhel-10-v20260908`). Family derivation must resolve to
    /// `redhat` and select the Dnf backend.
    #[test]
    fn parse_rhel10_release() {
        let c = "NAME=\"Red Hat Enterprise Linux\"\nVERSION=\"10.2 (Coughlan)\"\n\
                 RELEASE_TYPE=stable\nID=\"rhel\"\nID_LIKE=\"centos fedora\"\n\
                 VERSION_ID=\"10.2\"\nPLATFORM_ID=\"platform:el10\"\n\
                 PRETTY_NAME=\"Red Hat Enterprise Linux 10.2 (Coughlan)\"\n\
                 ANSI_COLOR=\"0;31\"\nLOGO=\"fedora-logo-icon\"\n\
                 CPE_NAME=\"cpe:/o:redhat:enterprise_linux:10.2\"\n\
                 HOME_URL=\"https://www.redhat.com/\"\nVENDOR_NAME=\"Red Hat\"\n\
                 VENDOR_URL=\"https://www.redhat.com/\"\n\
                 DOCUMENTATION_URL=\"https://access.redhat.com/documentation/en-us/red_hat_enterprise_linux/10\"\n\
                 BUG_REPORT_URL=\"https://issues.redhat.com/\"\n\n\
                 REDHAT_BUGZILLA_PRODUCT=\"Red Hat Enterprise Linux 10\"\n\
                 REDHAT_BUGZILLA_PRODUCT_VERSION=10.2\n\
                 REDHAT_SUPPORT_PRODUCT=\"Red Hat Enterprise Linux\"\n\
                 REDHAT_SUPPORT_PRODUCT_VERSION=\"10.2\"\n";
        let (name, id, version) = parse_os_release(c);
        assert_eq!(name, "Red Hat Enterprise Linux");
        assert_eq!(id, "rhel");
        assert_eq!(version, "10.2");
        let family = derive_family(&id, "centos fedora");
        assert_eq!(family, "redhat");
        assert_eq!(
            crate::platform::PackageBackend::for_os_family(&family),
            Some(crate::platform::PackageBackend::Dnf)
        );
    }

    /// Real `/etc/os-release` of an AlmaLinux 9.8 x86_64 GCE target
    /// (captured on-target, `almalinux-9-v20260811`). Family derivation
    /// must resolve to `redhat` and select the Dnf backend.
    #[test]
    fn parse_almalinux9_release() {
        let c = "NAME=\"AlmaLinux\"\nVERSION=\"9.8 (Olive Jaguar)\"\nID=\"almalinux\"\n\
                 ID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.8\"\n\
                 PLATFORM_ID=\"platform:el9\"\nPRETTY_NAME=\"AlmaLinux 9.8 (Olive Jaguar)\"\n\
                 ANSI_COLOR=\"0;34\"\nLOGO=\"fedora-logo-icon\"\n\
                 CPE_NAME=\"cpe:/o:almalinux:almalinux:9::baseos\"\n\
                 HOME_URL=\"https://almalinux.org/\"\n\
                 DOCUMENTATION_URL=\"https://wiki.almalinux.org/\"\n\
                 BUG_REPORT_URL=\"https://bugs.almalinux.org/\"\n\n\
                 ALMALINUX_MANTISBT_PROJECT=\"AlmaLinux-9\"\n\
                 ALMALINUX_MANTISBT_PROJECT_VERSION=\"9.8\"\n\
                 REDHAT_SUPPORT_PRODUCT=\"AlmaLinux\"\n\
                 REDHAT_SUPPORT_PRODUCT_VERSION=\"9.8\"\nSUPPORT_END=2032-06-01\n";
        let (name, id, version) = parse_os_release(c);
        assert_eq!(name, "AlmaLinux");
        assert_eq!(id, "almalinux");
        assert_eq!(version, "9.8");
        let family = derive_family(&id, "rhel centos fedora");
        assert_eq!(family, "redhat");
        assert_eq!(
            crate::platform::PackageBackend::for_os_family(&family),
            Some(crate::platform::PackageBackend::Dnf)
        );
    }

    /// Real `/etc/os-release` of an AlmaLinux 10.2 x86_64 GCE target
    /// (captured on-target, `almalinux-10-v20260811`). Family derivation
    /// must resolve to `redhat` and select the Dnf backend.
    #[test]
    fn parse_almalinux10_release() {
        let c = "NAME=\"AlmaLinux\"\nVERSION=\"10.2 (Lavender Lion)\"\n\
                 RELEASE_TYPE=stable\nID=\"almalinux\"\n\
                 ID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"10.2\"\n\
                 PLATFORM_ID=\"platform:el10\"\n\
                 PRETTY_NAME=\"AlmaLinux 10.2 (Lavender Lion)\"\n\
                 ANSI_COLOR=\"0;34\"\nLOGO=\"fedora-logo-icon\"\n\
                 CPE_NAME=\"cpe:/o:almalinux:almalinux:10.2\"\n\
                 HOME_URL=\"https://almalinux.org/\"\nVENDOR_NAME=\"AlmaLinux\"\n\
                 VENDOR_URL=\"https://almalinux.org/\"\n\
                 BUG_REPORT_URL=\"https://bugs.almalinux.org/\"\n\n\
                 ALMALINUX_MANTISBT_PROJECT=\"AlmaLinux-10\"\n\
                 ALMALINUX_MANTISBT_PROJECT_VERSION=\"10.2\"\n\
                 REDHAT_SUPPORT_PRODUCT=\"AlmaLinux\"\n\
                 REDHAT_SUPPORT_PRODUCT_VERSION=\"10.2\"\nSUPPORT_END=2035-06-01\n";
        let (name, id, version) = parse_os_release(c);
        assert_eq!(name, "AlmaLinux");
        assert_eq!(id, "almalinux");
        assert_eq!(version, "10.2");
        let family = derive_family(&id, "rhel centos fedora");
        assert_eq!(family, "redhat");
        assert_eq!(
            crate::platform::PackageBackend::for_os_family(&family),
            Some(crate::platform::PackageBackend::Dnf)
        );
    }

    // -- F1 + F4 -----------------------------------------------------------

    fn refs(when: &[&str], bound: &[&str]) -> FactRefs {
        FactRefs {
            when: when.iter().map(|s| s.to_string()).collect(),
            bound: bound.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn fact_refs_find_facts_in_expressions_values_and_templates() {
        let mut out = BTreeSet::new();
        FactRefs::add_expr(
            &mut out,
            "facts.cpu.count > 1 && (vars.x ?? facts.os.id) == \"a\" && length(facts.os.id_like) > 0",
        );
        let mut m = BTreeMap::new();
        m.insert(
            "k".to_string(),
            Value::List(vec![Value::Str("{{ facts.kernel.release }}".into())]),
        );
        FactRefs::add_value(&mut out, &Value::Map(m));
        FactRefs::add_text(
            &mut out,
            "a {{ facts.boot.id }} b {{ vars.y }} {{ facts.hostname }}",
        );
        // Not an expression context: plain text, a register, a variable.
        FactRefs::add_text(&mut out, "facts.memory.total_bytes");
        FactRefs::add_expr(&mut out, "registers.r.stdout == \"facts.uptime_seconds\"");
        let got: Vec<&str> = out.iter().map(String::as_str).collect();
        assert_eq!(
            got,
            vec![
                "boot.id",
                "cpu.count",
                "hostname",
                "kernel.release",
                "os.id",
                "os.id_like"
            ]
        );
    }

    #[test]
    fn refusals_follow_the_three_rules() {
        // v1.18.0 AB1 lifted the tunnel's `refused_until_snapshot_reuse`:
        // the tunnel follows the local rules (design §11.7).
        let t = ApprovalPath::Tunnel;
        // Legacy facts anywhere: nothing.
        assert!(resource_refusals("r", &refs(&["os.family"], &["hostname", "arch"]), t).is_empty());
        // A new fact in `when` or bound: usable through the tunnel now.
        let m = resource_refusals("r", &refs(&["cpu.count"], &["os.id"]), t);
        assert!(m.is_empty(), "{m:?}");
        // A volatile fact, bound or in `when`: refused for good.
        let m = resource_refusals("r", &refs(&[], &["uptime_seconds"]), t);
        assert!(m[0].starts_with("refused_volatile_fact: r: facts.uptime_seconds"));
        let m = resource_refusals("r", &refs(&["swap.free_bytes"], &[]), t);
        assert!(m[0].starts_with("refused_volatile_fact: r: facts.swap.free_bytes"));
        // A name that is not a fact (never collected): refused, sanitised.
        let m = resource_refusals("r", &refs(&["nope\u{1b}[31m"], &[]), t);
        assert!(m[0].starts_with("refused_unknown_fact: r: facts.nope"));
        assert!(!m[0].contains('\u{1b}'));
        for p in FactName::ALL {
            assert_eq!(path_refused(p.path(), t), p.volatile(), "{}", p.path());
            assert_eq!(
                path_refused(p.path(), t),
                path_refused(p.path(), ApprovalPath::Local),
                "{}",
                p.path()
            );
        }
        assert!(path_refused("nope", t));
        // Nothing on either path is refused as `refused_until_snapshot_reuse`.
        for p in FactName::ALL {
            for path in [t, ApprovalPath::Local] {
                assert!(
                    resource_refusals("r", &refs(&[p.path()], &[p.path()]), path)
                        .iter()
                        .all(|m| !m.starts_with("refused_until_snapshot_reuse"))
                );
            }
        }
    }

    #[test]
    fn sr1_lifts_the_snapshot_refusal_on_the_local_path_only() {
        let l = ApprovalPath::Local;
        // Every non-volatile fact, in `when` or bound: usable (SR1).
        let m = resource_refusals(
            "r",
            &refs(&["cpu.count", "boot.id"], &["os.id", "kernel.release"]),
            l,
        );
        assert!(m.is_empty(), "{m:?}");
        // Volatile: refused everywhere on the local path (the request binds
        // the value read, so `when` could never match either).
        for (w, b) in [
            (&["uptime_seconds"][..], &[][..]),
            (&[][..], &["swap.free_bytes"][..]),
        ] {
            let m = resource_refusals("r", &refs(w, b), l);
            assert_eq!(m.len(), 1, "{m:?}");
            assert!(
                m[0].starts_with("refused_volatile_fact: r: facts."),
                "{m:?}"
            );
        }
        // Not a fact: refused, sanitised.
        let m = resource_refusals("r", &refs(&["nope\u{1b}[31m"], &[]), l);
        assert!(m[0].starts_with("refused_unknown_fact: r: facts.nope"));
        assert!(!m[0].contains('\u{1b}'));
        for p in FactName::ALL {
            assert_eq!(path_refused(p.path(), l), p.volatile(), "{}", p.path());
        }
        assert!(path_refused("nope", l));
    }

    #[test]
    fn a_stale_fact_reads_unknown_and_its_record_has_no_value() {
        let at = CollectedAt::default();
        let mut f = Facts::from_required(
            "web01\n",
            "NAME=\"Rocky Linux\"\nID=rocky\nVERSION_ID=9.6\n",
            "x86_64\n",
            at,
        )
        .unwrap();
        let before = f.inputs(&["hostname".to_string()].into());
        f.mark_stale(FactName::Hostname, "h");
        let ev = f.lookup(&["hostname".to_string()]).unwrap();
        assert!(ev.val.is_none());
        assert_eq!(ev.reason.as_ref().unwrap().reason.code(), "fact_stale");
        let after = f.inputs(&["hostname".to_string()].into());
        assert_ne!(before, after);
        assert_eq!(
            after.body()["facts"][0],
            serde_json::json!({"name": "hostname", "status": "stale", "by": "h"})
        );
        let recs = f.records_json();
        let h = recs
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "hostname")
            .unwrap();
        assert_eq!(h["status"], "stale");
        assert!(h.get("value").is_none());
        // The snapshot is the collection, without the run's invalidations.
        let snap = f.snapshot();
        assert!(snap.facts().stale.is_empty());
        assert_eq!(snap.host_identity(), (None, "web01"));
        // A fact nothing collected is Unknown not_collected, never a value.
        let ev = f.lookup(&["cpu".to_string(), "count".to_string()]).unwrap();
        assert!(ev.val.is_none());
        assert_eq!(
            ev.reason.as_ref().unwrap().reason.code(),
            "fact_unavailable"
        );
        // os.version_major keeps its load-time error for a bad VERSION_ID.
        let g = Facts::from_required("h\n", "ID=x\nVERSION_ID=rolling\n", "x86_64\n", at).unwrap();
        assert!(g.lookup(&["os".into(), "version_major".into()]).is_err());
        assert_eq!(
            g.records[&FactName::OsVersionMajor].status,
            FactStatus::Unavailable(cause::MALFORMED)
        );
        assert_eq!(
            g.records[&FactName::OsIdLike].status,
            FactStatus::Ok(Value::List(Vec::new()))
        );
    }
}
