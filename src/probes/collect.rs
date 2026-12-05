//! Taking probes on the target (v1.18.0 F3): read-only, one probe after the
//! other, each command with [`super::COMMAND_TIMEOUT_SECS`], the whole
//! collection within [`super::COLLECTION_BUDGET_SECS`]. Nothing here obtains a
//! mutation permit; every observation is a fixed argv with the declared path
//! or name as its only recipe value.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use super::{cause, cause_of, FieldVal, ProbeRecord, ProbeSet, ProbeSpec, ProbeStatus, ProbeType};
use super::{SensitiveValue, MAX_DIGEST_BYTES, MAX_REFRESHES, MOUNTINFO_MAX_BYTES};
use crate::engine::Engine;
use crate::executor::{Completion, Output};
use crate::facts::CollectedAt;
use crate::model::FrozenResource;
use crate::targetfs::{ObjKind, Observed, ProbeQuery, Stat};
use crate::value::Value;

/// A complete answer: exit 0, nothing on stderr, nothing truncated.
fn clean(out: &Output) -> std::result::Result<(), &'static str> {
    match out.completion {
        Completion::Exited(0) => {}
        Completion::Exited(_) => {
            return Err(
                if String::from_utf8_lossy(&out.stderr).contains("Permission denied") {
                    cause::PERMISSION_DENIED
                } else {
                    cause::OBSERVATION_FAILED
                },
            )
        }
        _ => return Err(cause::INCOMPLETE),
    }
    if out.stdout_truncated || out.stderr_truncated {
        return Err(cause::TOO_LARGE);
    }
    if !out.stderr.is_empty() {
        return Err(cause::OBSERVATION_FAILED);
    }
    Ok(())
}

/// The same object, unchanged (the `lstat`s around a read).
pub(crate) fn same_object(a: &Stat, b: &Stat) -> bool {
    a.kind == b.kind
        && a.dev == b.dev
        && a.ino == b.ino
        && a.size == b.size
        && a.mtime == b.mtime
        && a.ctime == b.ctime
        && a.mode == b.mode
        && a.uid == b.uid
        && a.gid == b.gid
}

fn int(n: u64) -> Value {
    Value::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

impl Engine {
    /// Phase G (design §10.5): take every declared probe once, after the
    /// facts. The records go to `self.facts.probes`.
    pub(crate) fn collect_probes(&mut self) {
        if self.model.probes.is_empty() {
            return;
        }
        let specs = self.model.probes.clone();
        self.facts.probes = ProbeSet::new(specs.clone());
        let start = Instant::now();
        let budget = std::time::Duration::from_secs(super::COLLECTION_BUDGET_SECS);
        for s in &specs {
            let status = if start.elapsed() >= budget {
                ProbeStatus::Unavailable(cause::BUDGET)
            } else {
                self.take_probe(s)
            };
            let rec = ProbeRecord {
                name: s.name.clone(),
                ptype: s.ptype,
                source: s.source(),
                identity: self.probe_identity(),
                collected_at: CollectedAt::since(start),
                generation: 0,
                status,
            };
            self.facts.probes.record(rec);
        }
    }

    /// `refresh: on_use` (design §10.5, §11.3): in apply, read again the
    /// probes `res` references that ask for it, right before it is
    /// evaluated (its generation grows). Plan keeps the snapshot (a stale one
    /// reads Unknown, "known after apply").
    pub(crate) fn refresh_probes_for(&mut self, res: &FrozenResource) {
        let names: BTreeSet<String> = res
            .fact_refs
            .probes_when
            .iter()
            .chain(res.fact_refs.probes_bound.iter())
            .map(|r| r.split_once('.').map(|(n, _)| n).unwrap_or(r).to_string())
            .collect();
        for n in names {
            let Some(spec) = self.facts.probes.spec(&n).cloned() else {
                continue;
            };
            if !spec.refresh_on_use {
                continue;
            }
            let generation = self
                .facts
                .probes
                .records
                .get(&n)
                .map(|r| r.generation + 1)
                .unwrap_or(1);
            let start = Instant::now();
            let status = if self.facts.probes.refreshes >= MAX_REFRESHES {
                ProbeStatus::Unavailable(cause::BUDGET)
            } else {
                self.facts.probes.refreshes += 1;
                self.take_probe(&spec)
            };
            let rec = ProbeRecord {
                name: spec.name.clone(),
                ptype: spec.ptype,
                source: spec.source(),
                identity: self.probe_identity(),
                collected_at: CollectedAt::since(start),
                generation,
                status,
            };
            self.facts.probes.record(rec);
        }
    }

    /// Who observes (design §10.6): the connection's identity.
    fn probe_identity(&self) -> String {
        if self.fs.runs_as_root() {
            "root".to_string()
        } else {
            format!("uid {}", self.fs.target_uid())
        }
    }

    fn take_probe(&mut self, s: &ProbeSpec) -> ProbeStatus {
        self.fs
            .set_observation_timeout(Some(super::COMMAND_TIMEOUT_SECS));
        let st = match s.ptype {
            t if t.is_path_kind() => self.take_path(s),
            ProbeType::Package => self.take_package(s),
            ProbeType::Service => self.take_service(s),
            ProbeType::Mount => self.take_mount(s),
            ProbeType::FreeSpace => self.take_free_space(s),
            _ => ProbeStatus::Unavailable(cause::OBSERVATION_FAILED),
        };
        self.fs.set_observation_timeout(None);
        st
    }

    /// The `lstat` of `path` after the parent trust walk (DESIGN §23): a
    /// path below a missing parent is absent; a refused walk is unavailable.
    fn probe_lstat(&mut self, path: &str) -> std::result::Result<Stat, &'static str> {
        match self.fs.observed_stat(path) {
            Ok(Observed::Value(st)) => Ok(st),
            Ok(Observed::ParentAbsent) | Ok(Observed::Gone) => Ok(crate::targetfs::absent_stat()),
            Ok(Observed::Refused(e)) => Err(match cause_of(&e) {
                cause::PERMISSION_DENIED => cause::PERMISSION_DENIED,
                cause::INCOMPLETE => cause::INCOMPLETE,
                _ => cause::UNTRUSTED_PARENT,
            }),
            Err(e) => Err(cause_of(&e)),
        }
    }

    fn take_path(&mut self, s: &ProbeSpec) -> ProbeStatus {
        let path = s.path.clone().unwrap_or_default();
        let st = match self.probe_lstat(&path) {
            Ok(st) => st,
            Err(c) => return ProbeStatus::Unavailable(c),
        };
        let kind = super::EntryKind::of(st.kind);
        let mut f: BTreeMap<&'static str, FieldVal> = BTreeMap::new();
        let null = || FieldVal::Known(Value::Null);
        f.insert("kind", FieldVal::Known(Value::Str(kind.name().to_string())));
        let absent = st.kind == ObjKind::Absent;
        for (k, v) in [
            ("uid", int(st.uid as u64)),
            ("gid", int(st.gid as u64)),
            ("mode", Value::Str(crate::paths::mode_to_string(st.mode))),
            ("size", int(st.size)),
            ("mtime", Value::Str(st.mtime.clone())),
        ] {
            f.insert(k, if absent { null() } else { FieldVal::Known(v) });
        }
        f.insert(
            "empty",
            if st.kind == ObjKind::Dir {
                match self.first_entry(&path) {
                    Ok(has) => FieldVal::Known(Value::Bool(!has)),
                    Err(c) => FieldVal::Unavailable(c),
                }
            } else {
                null()
            },
        );
        f.insert(
            "target",
            if st.kind == ObjKind::Symlink {
                match self.fs.readlink(&path) {
                    Ok(t) => FieldVal::Known(Value::Str(t)),
                    Err(e) => FieldVal::Unavailable(cause_of(&e)),
                }
            } else {
                null()
            },
        );
        if s.read_max.is_some() || s.digest {
            let limit = if s.digest {
                MAX_DIGEST_BYTES
            } else {
                s.read_max.unwrap_or(0)
            };
            let read = if st.kind == ObjKind::File {
                Some(self.read_nofollow(&path, &st, limit))
            } else {
                None
            };
            if let Some(max) = s.read_max {
                f.insert(
                    "content",
                    match &read {
                        None => null(),
                        Some(Err(c)) => FieldVal::Unavailable(c),
                        Some(Ok(b)) if b.len() > max => FieldVal::Unavailable(cause::TOO_LARGE),
                        Some(Ok(b)) => match String::from_utf8(b.clone()) {
                            Ok(t) => FieldVal::Sensitive(SensitiveValue(Value::Str(t))),
                            Err(_) => FieldVal::Unavailable(cause::NOT_UTF8),
                        },
                    },
                );
            }
            if s.digest {
                f.insert(
                    "sha256",
                    match &read {
                        None => null(),
                        Some(Err(c)) => FieldVal::Unavailable(c),
                        Some(Ok(b)) => FieldVal::Sensitive(SensitiveValue(Value::Str(
                            crate::resources::sha256_hex(b),
                        ))),
                    },
                );
            }
        }
        ProbeStatus::Ok(f)
    }

    /// Whether a directory has at least one entry.
    pub(crate) fn first_entry(&mut self, dir: &str) -> std::result::Result<bool, &'static str> {
        let out = self
            .fs
            .f3_observe(ProbeQuery::FirstEntry(dir))
            .map_err(|e| cause_of(&e))?;
        clean(&out)?;
        Ok(!out.stdout.is_empty())
    }

    /// At most `limit` bytes of the regular file `path` seen as `before`,
    /// never through a link, between two `lstat`s that must agree (and agree
    /// with the number of bytes read). A longer file is `too_large` without
    /// being read.
    pub(crate) fn read_nofollow(
        &mut self,
        path: &str,
        before: &Stat,
        limit: usize,
    ) -> std::result::Result<Vec<u8>, &'static str> {
        if before.kind != ObjKind::File {
            return Err(cause::OBSERVATION_FAILED);
        }
        if before.size > limit as u64 {
            return Err(cause::TOO_LARGE);
        }
        let out = self
            .fs
            .f3_observe(ProbeQuery::ReadNoFollow(path, limit + 1))
            .map_err(|e| cause_of(&e))?;
        clean(&out)?;
        if out.stdout.len() > limit {
            return Err(cause::TOO_LARGE);
        }
        let after = self.fs.inspect(path).map_err(|e| cause_of(&e))?;
        if !same_object(before, &after) || out.stdout.len() as u64 != after.size {
            return Err(cause::CHANGED);
        }
        Ok(out.stdout)
    }

    fn take_package(&mut self, s: &ProbeSpec) -> ProbeStatus {
        let name = s.target.clone().unwrap_or_default();
        let Some(backend) = self.fs.pkg_backend else {
            return ProbeStatus::Unavailable(cause::UNSUPPORTED_PLATFORM);
        };
        match self.observe_package_detail(backend, &name, false) {
            Ok(o) => {
                let mut f = BTreeMap::new();
                f.insert(
                    "installed",
                    FieldVal::Known(Value::Bool(
                        o.state == crate::resources::PackageState::Installed,
                    )),
                );
                f.insert("instances", FieldVal::Known(int(o.instances as u64)));
                ProbeStatus::Ok(f)
            }
            Err(e) => ProbeStatus::Unavailable(cause_of(&e)),
        }
    }

    fn take_service(&mut self, s: &ProbeSpec) -> ProbeStatus {
        let name = s.target.clone().unwrap_or_default();
        match self.observe_service_sensitive(&name, false) {
            Ok(o) => {
                let mut f = BTreeMap::new();
                f.insert(
                    "exists",
                    FieldVal::Known(Value::Bool(o.load_state != "not-found")),
                );
                f.insert("load_state", FieldVal::Known(Value::Str(o.load_state)));
                f.insert("active_state", FieldVal::Known(Value::Str(o.active_state)));
                f.insert("enabled", FieldVal::Known(Value::Str(o.unit_file_state)));
                ProbeStatus::Ok(f)
            }
            Err(e) => ProbeStatus::Unavailable(cause_of(&e)),
        }
    }

    fn take_mount(&mut self, s: &ProbeSpec) -> ProbeStatus {
        let path = s.path.clone().unwrap_or_default();
        let out = match self
            .fs
            .f3_observe(ProbeQuery::MountInfo(MOUNTINFO_MAX_BYTES + 1))
        {
            Ok(o) => o,
            Err(e) => return ProbeStatus::Unavailable(cause_of(&e)),
        };
        if let Err(c) = clean(&out) {
            return ProbeStatus::Unavailable(c);
        }
        if out.stdout.len() > MOUNTINFO_MAX_BYTES {
            return ProbeStatus::Unavailable(cause::TOO_LARGE);
        }
        let Ok(text) = std::str::from_utf8(&out.stdout) else {
            return ProbeStatus::Unavailable(cause::NOT_UTF8);
        };
        match super::parse_mountinfo(text) {
            Ok(entries) => ProbeStatus::Ok(super::mount_fields(&entries, &path)),
            Err(c) => ProbeStatus::Unavailable(c),
        }
    }

    fn take_free_space(&mut self, s: &ProbeSpec) -> ProbeStatus {
        let path = s.path.clone().unwrap_or_default();
        let st = match self.probe_lstat(&path) {
            Ok(st) => st,
            Err(c) => return ProbeStatus::Unavailable(c),
        };
        match st.kind {
            ObjKind::Absent => return ProbeStatus::Unavailable(cause::ABSENT),
            // `stat -f` would follow it.
            ObjKind::Symlink => return ProbeStatus::Unavailable(cause::SYMLINK),
            _ => {}
        }
        let out = match self.fs.f3_observe(ProbeQuery::StatFs(&path)) {
            Ok(o) => o,
            Err(e) => return ProbeStatus::Unavailable(cause_of(&e)),
        };
        if let Err(c) = clean(&out) {
            return ProbeStatus::Unavailable(c);
        }
        // The object is still the one the lstat saw (not swapped for a link).
        match self.fs.inspect(&path) {
            Ok(after) if after.kind == st.kind && after.dev == st.dev && after.ino == st.ino => {}
            Ok(_) => return ProbeStatus::Unavailable(cause::CHANGED),
            Err(e) => return ProbeStatus::Unavailable(cause_of(&e)),
        }
        match super::parse_statfs(&out.stdout) {
            Ok(f) => ProbeStatus::Ok(f),
            Err(c) => ProbeStatus::Unavailable(c),
        }
    }
}
