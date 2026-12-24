//! Taking probes on the target (v1.18.0 F3): read-only, one probe after the
//! other, each command with [`super::COMMAND_TIMEOUT_SECS`], no probe of the
//! collection started after [`super::COLLECTION_BUDGET_SECS`] and no re-read
//! after [`super::REFRESH_BUDGET_SECS`] of re-reading. Nothing here obtains a
//! mutation permit; every observation is a fixed argv with the declared path
//! or name as its only recipe value.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use super::{cause, cause_of, FieldVal, ProbeRecord, ProbeSet, ProbeSpec, ProbeStatus, ProbeType};
use super::{EntryKind, PgObservation, PgVersionObs, PG_VERSION_MAX_BYTES};
use super::{SensitiveValue, MAX_DIGEST_BYTES, MOUNTINFO_MAX_BYTES};
use crate::engine::Engine;
use crate::executor::{Completion, Output};
use crate::facts::CollectedAt;
use crate::model::FrozenResource;
use crate::targetfs::{ObjKind, Observed, ProbeQuery, Stat, TargetFs};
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

/// Audit F3PG1A L-1: run the observations that follow a probe's `lstat`
/// through [`TargetFs::observed`], so they use the identity the parent walk
/// of DESIGN §23 settled for `path` (inside an unprivileged account's tree,
/// that account through `setpriv`, as FS-3 requires of every later file
/// operation) and never follow a component the walk did not accept. A path
/// that is gone or whose walk is refused by now changed while observed.
fn under_gate<T>(
    fs: &mut TargetFs,
    path: &str,
    observe: impl FnOnce(&mut TargetFs) -> T,
) -> std::result::Result<T, &'static str> {
    match fs.observed(path, |fs| Ok(observe(fs))) {
        Ok(Observed::Value(v)) => Ok(v),
        Ok(Observed::Gone) | Ok(Observed::ParentAbsent) => Err(cause::CHANGED),
        Ok(Observed::Refused(e)) => Err(match cause_of(&e) {
            cause::PERMISSION_DENIED => cause::PERMISSION_DENIED,
            cause::INCOMPLETE => cause::INCOMPLETE,
            _ => cause::UNTRUSTED_PARENT,
        }),
        Err(e) => Err(cause_of(&e)),
    }
}

/// Whether the directory `dir`, seen as `before`, has at least one entry.
/// It is looked at again afterwards: `find` started on a link prints
/// nothing, which would read as empty (audit F3PG1A L-1).
fn first_entry(
    fs: &mut TargetFs,
    dir: &str,
    before: &Stat,
) -> std::result::Result<bool, &'static str> {
    let out = fs
        .f3_observe(ProbeQuery::FirstEntry(dir))
        .map_err(|e| cause_of(&e))?;
    clean(&out)?;
    let after = fs.inspect(dir).map_err(|e| cause_of(&e))?;
    if after.kind != ObjKind::Dir || after.dev != before.dev || after.ino != before.ino {
        return Err(cause::CHANGED);
    }
    Ok(!out.stdout.is_empty())
}

/// At most `limit` bytes of the regular file `path` seen as `before`,
/// never through a link, between two `lstat`s that must agree (and agree
/// with the number of bytes read). A longer file is `too_large` without
/// being read.
fn read_nofollow(
    fs: &mut TargetFs,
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
    let out = fs
        .f3_observe(ProbeQuery::ReadNoFollow(path, limit + 1))
        .map_err(|e| cause_of(&e))?;
    clean(&out)?;
    if out.stdout.len() > limit {
        return Err(cause::TOO_LARGE);
    }
    let after = fs.inspect(path).map_err(|e| cause_of(&e))?;
    if !same_object(before, &after) || out.stdout.len() as u64 != after.size {
        return Err(cause::CHANGED);
    }
    Ok(out.stdout)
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
            let status = if let Some(c) =
                super::refresh_refusal(self.facts.probes.refreshes, self.facts.probes.refresh_spent)
            {
                ProbeStatus::Unavailable(c)
            } else {
                self.facts.probes.refreshes += 1;
                let st = self.take_probe(&spec);
                self.facts.probes.refresh_spent += start.elapsed();
                st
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
            ProbeType::PostgresqlDataDir => self.take_pg_data_dir(s),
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
        let wants_read = s.read_max.is_some() || s.digest;
        let limit = if s.digest {
            MAX_DIGEST_BYTES
        } else {
            s.read_max.unwrap_or(0)
        };
        // The observations after the lstat, as the identity of its walk.
        type FollowUps = (
            Option<std::result::Result<bool, &'static str>>,
            Option<std::result::Result<String, &'static str>>,
            Option<std::result::Result<Vec<u8>, &'static str>>,
        );
        let follow: std::result::Result<FollowUps, &'static str> = match st.kind {
            ObjKind::Dir => under_gate(&mut self.fs, &path, |fs| {
                (Some(first_entry(fs, &path, &st)), None, None)
            }),
            ObjKind::Symlink => under_gate(&mut self.fs, &path, |fs| {
                (
                    None,
                    Some(fs.readlink(&path).map_err(|e| cause_of(&e))),
                    None,
                )
            }),
            ObjKind::File if wants_read => under_gate(&mut self.fs, &path, |fs| {
                (None, None, Some(read_nofollow(fs, &path, &st, limit)))
            }),
            _ => Ok((None, None, None)),
        };
        let (empty, target, read) = match follow {
            Ok(v) => v,
            Err(c) => (Some(Err(c)), Some(Err(c)), Some(Err(c))),
        };
        f.insert(
            "empty",
            if st.kind == ObjKind::Dir {
                match empty.unwrap_or(Err(cause::OBSERVATION_FAILED)) {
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
                match target.unwrap_or(Err(cause::OBSERVATION_FAILED)) {
                    Ok(t) => FieldVal::Known(Value::Str(t)),
                    Err(c) => FieldVal::Unavailable(c),
                }
            } else {
                null()
            },
        );
        if wants_read {
            let read = if st.kind == ObjKind::File { read } else { None };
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
        match self.mount_table() {
            Ok(entries) => ProbeStatus::Ok(super::mount_fields(&entries, &path)),
            Err(c) => ProbeStatus::Unavailable(c),
        }
    }

    /// The mount table of the target, or why it is not known.
    pub(crate) fn mount_table(
        &mut self,
    ) -> std::result::Result<Vec<super::MountEntry>, &'static str> {
        let out = match self
            .fs
            .f3_observe(ProbeQuery::MountInfo(MOUNTINFO_MAX_BYTES + 1))
        {
            Ok(o) => o,
            Err(e) => return Err(cause_of(&e)),
        };
        clean(&out)?;
        if out.stdout.len() > MOUNTINFO_MAX_BYTES {
            return Err(cause::TOO_LARGE);
        }
        let text = std::str::from_utf8(&out.stdout).map_err(|_| cause::NOT_UTF8)?;
        super::parse_mountinfo(text)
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
        let taken = under_gate(&mut self.fs, &path, |fs| {
            let out = fs
                .f3_observe(ProbeQuery::StatFs(&path))
                .map_err(|e| cause_of(&e))?;
            clean(&out)?;
            // The object is still the one the lstat saw (not swapped for a link).
            match fs.inspect(&path) {
                Ok(after)
                    if after.kind == st.kind && after.dev == st.dev && after.ino == st.ino =>
                {
                    Ok(out)
                }
                Ok(_) => Err(cause::CHANGED),
                Err(e) => Err(cause_of(&e)),
            }
        });
        let out = match taken {
            Ok(Ok(o)) => o,
            Ok(Err(c)) | Err(c) => return ProbeStatus::Unavailable(c),
        };
        match super::parse_statfs(&out.stdout) {
            Ok(f) => ProbeStatus::Ok(f),
            Err(c) => ProbeStatus::Unavailable(c),
        }
    }

    /// v1.18.0 PG1a (design §15.3, §15.5): the state of a PostgreSQL data
    /// directory. Nothing is followed: the directory by the `lstat` of the
    /// parent walk, its entries by `lstat`s run as the identity that walk
    /// settled (the database owner inside its own tree, audit F3PG1A L-1),
    /// and `PG_VERSION` read without following between two `lstat`s. The contents
    /// of a directory whose owner, group or mode is not the expected one are
    /// not looked at (`bad_ownership`). Any observation that fails, and a
    /// directory or `global` that changed while observed, makes the probe
    /// unavailable: `state` is then Unknown, never a value (§15.5).
    fn take_pg_data_dir(&mut self, s: &ProbeSpec) -> ProbeStatus {
        let path = s.path.clone().unwrap_or_default();
        let major = s.major_version.unwrap_or(0);
        let st = match self.probe_lstat(&path) {
            Ok(st) => st,
            Err(c) => return ProbeStatus::Unavailable(c),
        };
        let mut obs = PgObservation {
            dir: EntryKind::of(st.kind),
            ownership_ok: false,
            empty: false,
            postmaster_pid: false,
            pg_version: PgVersionObs::Absent,
            global_dir: false,
            pg_control_file: false,
        };
        if st.kind == ObjKind::Dir {
            let owner = s.owner.clone().unwrap_or_default();
            let group = s.group.clone().unwrap_or_default();
            let (Ok(ou), Ok(og)) = (
                self.fs.resolve_uid_sensitive(&owner, false),
                self.fs.resolve_gid_sensitive(&group, false),
            ) else {
                return ProbeStatus::Unavailable(cause::OWNER_LOOKUP);
            };
            let mode = st.mode & 0o7777;
            obs.ownership_ok = st.uid == ou && st.gid == og && (mode == 0o700 || mode == 0o750);
            if obs.ownership_ok {
                // Everything inside, as the identity of the directory's walk.
                let inside = under_gate(&mut self.fs, &path, |fs| {
                    pg_inside(fs, &path, &st, &mut obs)?;
                    // The directory is still the one first seen, unchanged.
                    match fs.inspect(&path) {
                        Ok(after) if same_object(&st, &after) => Ok(()),
                        Ok(_) => Err(cause::CHANGED),
                        Err(e) => Err(cause_of(&e)),
                    }
                });
                if let Ok(Err(c)) | Err(c) = inside {
                    return ProbeStatus::Unavailable(c);
                }
            }
        }
        let (state, initialized) = super::classify_pg(&obs, major);
        let present = st.kind != ObjKind::Absent;
        let opt = |v: Value| FieldVal::Known(if present { v } else { Value::Null });
        let mut f = BTreeMap::new();
        f.insert("state", FieldVal::Known(Value::Str(state.to_string())));
        f.insert("initialized", FieldVal::Known(Value::Bool(initialized)));
        f.insert(
            "pg_version",
            FieldVal::Known(match &obs.pg_version {
                PgVersionObs::Content(Some(v)) => Value::Str(v.clone()),
                _ => Value::Null,
            }),
        );
        f.insert("uid", opt(int(st.uid as u64)));
        f.insert("gid", opt(int(st.gid as u64)));
        f.insert(
            "mode",
            opt(Value::Str(crate::paths::mode_to_string(st.mode))),
        );
        ProbeStatus::Ok(f)
    }
}

/// The entries of a data directory whose ownership is as expected (seen as
/// `before`).
fn pg_inside(
    fs: &mut TargetFs,
    dir: &str,
    before: &Stat,
    obs: &mut PgObservation,
) -> std::result::Result<(), &'static str> {
    let base = dir.trim_end_matches('/');
    let child = |n: &str| format!("{}/{}", base, n);
    obs.empty = !first_entry(fs, dir, before)?;
    if obs.empty {
        return Ok(());
    }
    let pid = fs
        .inspect(&child("postmaster.pid"))
        .map_err(|e| cause_of(&e))?;
    obs.postmaster_pid = pid.kind != ObjKind::Absent;
    let pv_path = child("PG_VERSION");
    let pv = fs.inspect(&pv_path).map_err(|e| cause_of(&e))?;
    obs.pg_version = match pv.kind {
        ObjKind::Absent => PgVersionObs::Absent,
        ObjKind::File => match read_nofollow(fs, &pv_path, &pv, PG_VERSION_MAX_BYTES) {
            Ok(b) => PgVersionObs::Content(super::parse_pg_version(&b)),
            // Longer than any version: not a PostgreSQL PG_VERSION.
            Err(c) if c == cause::TOO_LARGE => PgVersionObs::Content(None),
            // A read that failed is not "uninitialised".
            Err(c) => return Err(c),
        },
        _ => PgVersionObs::NotRegular,
    };
    let g_path = child("global");
    let g = fs.inspect(&g_path).map_err(|e| cause_of(&e))?;
    obs.global_dir = g.kind == ObjKind::Dir;
    if obs.global_dir {
        let c = fs
            .inspect(&child("global/pg_control"))
            .map_err(|e| cause_of(&e))?;
        obs.pg_control_file = c.kind == ObjKind::File;
        // `global` was not swapped (for a link) while pg_control was seen.
        let g2 = fs.inspect(&g_path).map_err(|e| cause_of(&e))?;
        if !same_object(&g, &g2) {
            return Err(cause::CHANGED);
        }
    }
    Ok(())
}
