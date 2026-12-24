//! `sinter runner`: claim, preflight, apply, result (ADR 0005 §4.3–§4.5,
//! §10, §11 H-1, H-3, M-1, M-3, M-4, M-6, L-1, L-3, L-8).
//!
//! The runner reads only `approvals/` (never `requests/`). For each
//! snapshot `<digest>.json` it:
//!
//! 1. parses the snapshot strictly and recomputes the digest from the body;
//!    checks that the body follows from the snapshot's request;
//! 2. verifies the signature(s) against the root-owned `allowed_signers`
//!    and the live policy (namespace, principal per target, `sk-*`, flags,
//!    two-person);
//! 3. checks expiry on its own clock (and a `created_at` not in the future
//!    beyond 2 minutes, and the policy maximum validity);
//! 4. claims single use before any contact, in this order (M-6): exclusive
//!    `used/<digest>` and `used/request/<request-id>` (fsync of file and
//!    directory) → ledger `claimed` (fsync; any error aborts before contact)
//!    → run directory and `state.json` (atomic) → contact;
//! 5. re-checks, immediately before contact, the live policy digest (any
//!    difference refuses, L-3), the runner id, the write key fingerprint and
//!    the executor configuration against the approved targets, and the
//!    signer against the live `allowed_signers` and policy; rebuilds every
//!    host's model from the snapshot texts and re-runs the policy;
//! 6. re-plans **every** host read-only with the write identity (the pinned
//!    host key is checked on the connection) and compares the full change
//!    records with the approved ones; any difference is `mismatch` and
//!    nothing is changed (all-or-nothing preflight, M-4);
//! 7. applies host by host; a failure stops the hosts not yet started
//!    (`cancelled_partial`); progress events are fsynced, and a failure to
//!    record stops the run before the next resource;
//! 8. writes the redacted public result, the full result and the ledger.
//!
//! At start the runner sweeps: a run without a final state becomes
//! `indeterminate` (it is never re-executed), a used marker without a run
//! becomes `claimed_no_run` (no contact happened). Signed cancellations
//! (namespace `sinter-cancel@1`) are the only way to stop approved work; a
//! cancel wish written through the tunnel is never read here.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::{json, Value as J};

use super::accounts::{self, Accounts, Role};
use super::approve;
use super::err;
use super::fsx::{Dir, Kind};
use super::layout::{self, Store};
use super::ledger::Ledger;
use super::policy::{Executor, Loaded};
use super::request::Request;
use super::runs::{self, RunWriter};
use super::sshsig;
use crate::engine::{Engine, Mode, RunOptions, StopControl, TargetSpec};
use crate::error::{ErrorKind, Result, SinterError};
use crate::progress::{ProgressEvent, ProgressSink, Stage};

/// How the runner reaches a target.
pub trait Connector: Send + Sync {
    /// Engine options for `target` in `mode` with the executor's identity.
    fn options(&self, exec: &Executor, target: &str, mode: Mode) -> Result<RunOptions>;
    /// Before the host lock and the claim: the connection will present
    /// exactly the pinned host key (ADR 0007, audit M-2). Test connectors
    /// keep the default.
    fn check_pin(&self, _exec: &Executor, _target: &str) -> Result<()> {
        Ok(())
    }
}

/// Production: SSH with the write identity of `executor.toml`, agent off.
pub struct SshConnector;

impl Connector for SshConnector {
    fn check_pin(&self, exec: &Executor, target: &str) -> Result<()> {
        super::hostlock::check_known_hosts_pin(exec, target)
    }
    fn options(&self, exec: &Executor, target: &str, mode: Mode) -> Result<RunOptions> {
        let t = exec.target(target)?;
        Ok(RunOptions {
            mode,
            sudo: t.sudo,
            target: TargetSpec {
                ssh: Some(crate::engine::SshSpec {
                    host: t.host.clone(),
                    port: t.port,
                    user: t.ssh_user.clone(),
                    known_hosts: PathBuf::from(&exec.known_hosts),
                    identity_files: vec![PathBuf::from(&exec.write_key)],
                    host_key_alias: None,
                    agent: crate::engine::AgentSource::Disabled,
                    identities_only: true,
                }),
            },
            verbose: false,
            fault: None,
            fake_target: None,
        })
    }
}

/// Test-only fault injection points (ADR 0005 §9).
#[cfg(test)]
#[derive(Debug, Default, Clone)]
pub struct Faults {
    /// The ledger `claimed` append fails (after the used markers).
    pub ledger_claimed: bool,
    /// The process "dies" right after the used markers and the ledger, before
    /// the run directory exists.
    pub crash_after_claim: bool,
    /// The process "dies" while applying, after this many resource events.
    pub crash_during_apply: Option<usize>,
    /// Recording progress events fails after this many events.
    pub events_fail_after: Option<usize>,
    /// Raise a cancellation after this many resource events (cancel timing).
    pub cancel_after: Option<usize>,
    /// Recording the end of the resource stage fails (the last progress
    /// record only; every resource event before it is recorded).
    pub stage_end_fail: bool,
    /// B-D1 storage failures of a signed cancellation (not running): the
    /// approval's `cancelled` used marker cannot be created ...
    pub cancel_spend_fail: bool,
    /// ... the cancelled run record cannot be written ...
    pub cancel_record_fail: bool,
    /// ... the ledger `cancelled` append fails ...
    pub cancel_ledger_fail: bool,
    /// ... the cancellation's single-use (nonce) marker cannot be created.
    pub cancel_nonce_fail: bool,
    /// ... the runner dies while spending the approval: the `cancelled`
    /// used marker's temporary file is written, the marker is not published.
    pub cancel_spend_crash: bool,
    /// ... a refusal's run record cannot be written after its marker.
    pub refusal_record_fail: bool,
}

/// Content of the used marker a cancellation writes (a claim writes none).
const CANCELLED_MARKER: &[u8] = b"cancelled";

/// Whether the used marker of `digest` was written by a cancellation. A
/// marker that cannot be read is an error (never taken as either).
fn used_marker_is_cancel(used: &Dir, digest: &str) -> Result<bool> {
    let (b, _) = used.read(digest, 64)?;
    Ok(b == CANCELLED_MARKER)
}

/// A live configuration read for one decision.
pub struct Live {
    pub policy: Loaded,
    pub exec: Executor,
    pub signers: sshsig::Signers,
}

pub struct Runner {
    pub store: Store,
    pub keygen: PathBuf,
    pub connector: Box<dyn Connector>,
    pub clock: Box<dyn Fn() -> u64 + Send + Sync>,
    pub ledger: Ledger,
    /// Checked at start that the write key's public half has the
    /// fingerprint of `executor.toml` (production; tests set it true).
    pub key_checked: bool,
    /// `used/runner.lock`, held (flock) for the runner's lifetime: one runner
    /// per store (audit M-1).
    _lock: std::fs::File,
    /// The cross-store host lock directory (ADR 0007 D5), checked at start.
    pub host_locks: super::hostlock::HostLockDir,
    #[cfg(test)]
    pub faults: Faults,
}

/// What processing one approval ended with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Not enough signatures yet (two-person, before expiry): looked at again.
    Pending,
    /// Already used or refused earlier: nothing to do.
    Done,
    /// A terminal state of a run.
    State(String),
    /// A target host is locked by another run (this or another store, ADR
    /// 0007 D5): nothing was claimed and no host contacted; looked at again
    /// at the next poll until the approval expires.
    HostBusy,
}

fn ensure_private_dir(parent: &Dir, name: &str, acc: &Accounts) -> Result<Dir> {
    match parent.stat(name)? {
        None => parent.mkdir(name, 0o700, Some(acc.runner_gid)),
        Some(_) => {
            layout::check_entry(
                parent,
                name,
                Kind::Dir,
                acc.runner_uid,
                acc.runner_gid,
                0o700,
            )?;
            parent.open_dir(name)
        }
    }
}

impl Runner {
    /// Production start: Linux with systemd only; identity, accounts,
    /// layout, configuration, write key and OpenSSH checks; fatal on any
    /// deviation.
    pub fn open(store_path: &Path) -> Result<Runner> {
        if !cfg!(target_os = "linux") {
            return Err(err(
                "sinter runner is supported on Linux with systemd only in v1.17.0 (ADR 0005 §11 M-5); on macOS it runs only against the fake target in tests",
            ));
        }
        let boot = approve::bootstrap_policy(store_path)?;
        if !boot.operate.enabled {
            return Err(err(
                "tunnel apply is disabled ([operate] enabled = false in policy.toml)",
            ));
        }
        let acc = Accounts::resolve(&boot.names())?;
        accounts::check_identity(Role::Runner, super::euid(), &acc)?;
        let store = layout::open(store_path, &acc)?;
        let v = sshsig::openssh_version()?;
        if v < sshsig::MIN_OPENSSH {
            return Err(err(format!(
                "OpenSSH {}.{} is older than the minimum {}.{} for ssh-keygen -Y verify",
                v.0,
                v.1,
                sshsig::MIN_OPENSSH.0,
                sshsig::MIN_OPENSSH.1
            )));
        }
        let mut r = Runner::with_store(store, Box::new(SshConnector), Box::new(super::now))?;
        let live = r.live()?;
        // ADR 0007 (audit M-2): neighbouring stores share the host lock
        // directory and pin each host name with one key.
        for n in super::hostlock::check_sibling_stores(store_path, &live.exec)? {
            eprintln!("sinter runner: note: {}", n);
        }
        // Re-check S-2: broad path allow-lists (the policy stays valid).
        for (name, tp) in &live.policy.policy.targets {
            for w in super::policy::path_warnings(name, tp) {
                eprintln!("sinter runner: warning: {}", w);
            }
        }
        for name in live.exec.targets.keys() {
            if let Err(e) = super::hostlock::check_known_hosts_pin(&live.exec, name) {
                eprintln!(
                    "sinter runner: warning: {} (approvals for it will be refused)",
                    e.message
                );
            }
        }
        let blob = sshsig::public_blob_of(&r.keygen, Path::new(&live.exec.write_key))?;
        if sshsig::fingerprint(&blob) != live.exec.write_key_sha256 {
            return Err(err(
                "the write key does not match write_key_sha256 of executor.toml",
            ));
        }
        r.key_checked = true;
        Ok(r)
    }

    /// A runner on an opened store (tests use this with a fake connector).
    pub fn with_store(
        store: Store,
        connector: Box<dyn Connector>,
        clock: Box<dyn Fn() -> u64 + Send + Sync>,
    ) -> Result<Runner> {
        let used = store.dir(layout::USED)?;
        for sub in ["request", "refused", "cancel"] {
            ensure_private_dir(&used, sub, &store.acc)?;
        }
        // One runner per store: a second one would sweep the first one's
        // run in progress to indeterminate (audit M-1).
        let (lock, _) = used.open_append("runner.lock", 0o600, None)?;
        // SAFETY: flock on a descriptor we own; held until `lock` is dropped.
        if unsafe {
            libc::flock(
                std::os::fd::AsRawFd::as_raw_fd(&lock),
                libc::LOCK_EX | libc::LOCK_NB,
            )
        } != 0
        {
            return Err(err(
                "another sinter runner is running on this store (used/runner.lock is held); only one runner may run",
            ));
        }
        let ledger = Ledger::new(
            store.dir(layout::LEDGER)?,
            "runner.jsonl",
            0o640,
            Some(store.acc.runview_gid),
        );
        // The host lock directory is checked at start (fail closed).
        let (_, exec, _) = approve::load_config(&store)?;
        let host_locks = super::hostlock::HostLockDir::open(&exec.host_lock_dir(), &store.acc)?;
        let r = Runner {
            store,
            keygen: PathBuf::from(super::SSH_KEYGEN),
            connector,
            clock,
            ledger,
            key_checked: false,
            _lock: lock,
            host_locks,
            #[cfg(test)]
            faults: Faults::default(),
        };
        // The configuration must be valid at start (fatal otherwise).
        r.live()?;
        Ok(r)
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    /// Read the live configuration (policy, executor, signers).
    pub fn live(&self) -> Result<Live> {
        let (policy, exec, signers) = approve::load_config(&self.store)?;
        if !policy.policy.operate.enabled {
            return Err(err("tunnel apply is disabled in policy.toml"));
        }
        if policy.policy.operate.runner_user != self.store.acc.names.runner {
            return Err(err(
                "policy.toml names another runner account than at start",
            ));
        }
        Ok(Live {
            policy,
            exec,
            signers,
        })
    }

    fn used(&self) -> Result<Dir> {
        self.store.dir(layout::USED)
    }

    // -----------------------------------------------------------------
    // Startup sweep
    // -----------------------------------------------------------------

    /// Runs without a final state → `indeterminate`; used markers without a
    /// run → `claimed_no_run`. Nothing is ever re-executed.
    pub fn sweep(&self) -> Result<Vec<(String, String)>> {
        let acc = &self.store.acc;
        let runs_dir = self.store.dir(layout::RUNS)?;
        let mut out = Vec::new();
        for n in runs_dir.list()? {
            if !super::is_hex(&n, 32) {
                continue;
            }
            let w = RunWriter::open(&runs_dir, &n, acc.runview_gid)?;
            let st = w.state()["state"].as_str().unwrap_or("").to_string();
            if runs::is_final(&st) {
                continue;
            }
            w.set(json!({
                "state": "indeterminate",
                "interrupted_in": st,
                "reason": "the runner stopped while this run was in progress; the outcome on the hosts is unknown and the run is never re-executed (re-plan, new request, new approval)",
            }))?;
            self.ledger.append(
                "indeterminate",
                json!({"run_id": n, "approval_digest": w.state()["approval_digest"], "interrupted_in": st, "by": "startup sweep"}),
            )?;
            out.push((n, "indeterminate".to_string()));
        }
        let used = self.used()?;
        for n in used.list()? {
            if !super::is_hex(&n, 64) {
                continue;
            }
            let id = runs::run_id_of(&n);
            if runs_dir.exists(&id)? {
                continue;
            }
            // B-D1: a marker a cancellation wrote is not a claim. Its pending
            // cancellation finishes the record (it is processed again);
            // nothing was claimed and nothing ran.
            if used_marker_is_cancel(&used, &n)? {
                continue;
            }
            RunWriter::create(
                &runs_dir,
                &id,
                acc.runview_gid,
                acc.runner_gid,
                json!({
                    "schema": "sinter-run-state/1",
                    "approval_digest": n,
                    "state": "claimed_no_run",
                    "reason": "the approval was claimed but no run was started; no host was contacted; it is never re-executed",
                }),
            )?;
            self.ledger.append(
                "claimed_no_run",
                json!({"run_id": id, "approval_digest": n, "by": "startup sweep"}),
            )?;
            out.push((id, "claimed_no_run".to_string()));
        }
        Ok(out)
    }

    // -----------------------------------------------------------------
    // Polling
    // -----------------------------------------------------------------

    /// One pass: cancellations first, then approvals.
    pub fn process_once(&self) -> Result<Vec<(String, Outcome)>> {
        let appr = self.store.dir(layout::APPROVALS)?;
        self.process_cancels(&appr, None);
        let names = appr.list()?;
        let mut out = Vec::new();
        for n in &names {
            let Some(d) = n.strip_suffix(".json") else {
                continue;
            };
            if !super::is_hex(d, 64) {
                continue;
            }
            // One approval's failure never stops the others: each failure
            // happens before any contact or is recorded on its run.
            match self.handle(&appr, d) {
                Ok(Outcome::Done) => {}
                Ok(o) => out.push((d.to_string(), o)),
                Err(e) => {
                    #[cfg(test)]
                    if e.message.contains("injected:") {
                        return Err(e);
                    }
                    eprintln!(
                        "sinter runner: approval {}: {}",
                        &d[..16],
                        redact_line(&e.message)
                    );
                    out.push((
                        d.to_string(),
                        Outcome::State(format!("error: {}", e.message)),
                    ));
                }
            }
        }
        Ok(out)
    }

    /// Mark an approval refused before any claim (it is never looked at
    /// again; no used marker: nothing ran and nothing was spent).
    fn refuse_unclaimed(
        &self,
        digest: &str,
        state: &str,
        why: &str,
        request_id: Option<&str>,
    ) -> Result<Outcome> {
        let used = self.used()?;
        let refused = used.open_dir("refused")?;
        refused.create_excl(digest, why.as_bytes(), 0o600, None)?;
        #[cfg(test)]
        if self.faults.refusal_record_fail {
            return Err(err("injected: the refusal record could not be written"));
        }
        let runs_dir = self.store.dir(layout::RUNS)?;
        let id = runs::run_id_of(digest);
        // The detail (it can name a principal) goes to the full view only;
        // the MCP-readable state and the ledger get a fixed text (audit M-2).
        let public = public_reason(state);
        if !runs_dir.exists(&id)? {
            let w = RunWriter::create(
                &runs_dir,
                &id,
                self.store.acc.runview_gid,
                self.store.acc.runner_gid,
                json!({"schema": "sinter-run-state/1", "approval_digest": digest, "request_id": request_id,
                       "state": state, "reason": public}),
            )?;
            w.results(
                &json!({"run_id": id, "state": state, "reason": public}),
                &json!({"run_id": id, "state": state, "reason": why}),
            )?;
        }
        self.ledger.append(
            state,
            json!({"run_id": id, "approval_digest": digest, "reason": public, "claimed": false}),
        )?;
        Ok(Outcome::State(state.to_string()))
    }

    /// #84 A1: a refusal whose marker is durable but whose run record was
    /// never written (a storage failure or a crash after the marker) gets
    /// its record now, so the approval is shown as refused instead of as
    /// approved or queued forever. The approval itself never runs either
    /// way (the marker is checked first).
    fn complete_refusal_record(&self, digest: &str) -> Result<()> {
        let runs_dir = self.store.dir(layout::RUNS)?;
        let id = runs::run_id_of(digest);
        if runs_dir.exists(&id)? {
            return Ok(());
        }
        let public = public_reason("refused");
        let w = RunWriter::create(
            &runs_dir,
            &id,
            self.store.acc.runview_gid,
            self.store.acc.runner_gid,
            json!({"schema": "sinter-run-state/1", "approval_digest": digest,
                   "state": "refused", "reason": public, "record_completed_later": true}),
        )?;
        w.results(
            &json!({"run_id": id, "state": "refused", "reason": public}),
            &json!({"run_id": id, "state": "refused", "reason": public, "record_completed_later": true}),
        )?;
        self.ledger.append(
            "refused",
            json!({"run_id": id, "approval_digest": digest, "reason": public, "claimed": false, "record_completed_later": true}),
        )?;
        Ok(())
    }

    fn read_approval_file(&self, appr: &Dir, name: &str, limit: u64) -> Result<Vec<u8>> {
        let (b, st) = appr.read(name, limit)?;
        let shown = format!("{}/{}", appr.shown, name);
        layout::expect(
            &shown,
            &st,
            Kind::File,
            self.store.acc.approver_uid,
            self.store.acc.runner_gid,
            0o640,
        )?;
        match super::fsx::has_acl(appr, Some(name)) {
            Ok(false) => {}
            Ok(true) => return Err(err(format!("{}: carries an ACL; refused", shown))),
            Err(e) => return Err(err(format!("{}: {}", shown, e))),
        }
        Ok(b)
    }

    /// Process one approval snapshot.
    pub fn handle(&self, appr: &Dir, digest: &str) -> Result<Outcome> {
        let used = self.used()?;
        if used.exists(digest)? {
            return Ok(Outcome::Done);
        }
        if used.open_dir("refused")?.exists(digest)? {
            self.complete_refusal_record(digest)?;
            return Ok(Outcome::Done);
        }
        // A signed cancellation published since the pass started wins over
        // the approval (audit H-1).
        if self.cancelled_before_claim(appr, digest)? {
            return Ok(Outcome::State("cancelled".into()));
        }
        let live = self.live()?;
        // 1. snapshot (the only input; never requests/).
        let snap = match self.read_approval_file(
            appr,
            &format!("{}.json", digest),
            super::MAX_SNAPSHOT_BYTES,
        ) {
            Ok(b) => b,
            Err(e) => return self.refuse_unclaimed(digest, "refused", &e.message, None),
        };
        let (body, req) = match approve::parse_snapshot(&snap, digest) {
            Ok(x) => x,
            Err(e) => return self.refuse_unclaimed(digest, "refused", &e.message, None),
        };
        let rid = req.request_id.clone();
        // 2. signatures.
        let mut sigs = Vec::new();
        for ext in ["sig", "sig2"] {
            let name = format!("{}.{}", digest, ext);
            if appr.exists(&name)? {
                match self.read_approval_file(appr, &name, 16 * 1024) {
                    Ok(b) => sigs.push(b),
                    Err(e) => {
                        return self.refuse_unclaimed(digest, "refused", &e.message, Some(&rid))
                    }
                }
            }
        }
        let msg = super::canonical(&body).into_bytes();
        let now = self.now();
        let expires = body["expires_at"].as_u64().unwrap_or(0);
        let created = body["created_at"].as_u64().unwrap_or(u64::MAX);
        let high = body["high_risk"].as_bool().unwrap_or(true);
        let verified = match sshsig::check(
            &self.keygen,
            &live.policy.policy,
            &live.signers,
            &sigs,
            super::NS_APPROVAL,
            &msg,
            &req.targets,
            high,
        ) {
            Ok(v) => v,
            Err(e) if e.message.contains("two_person") && sigs.len() == 1 && now < expires => {
                return Ok(Outcome::Pending)
            }
            Err(e) => return self.refuse_unclaimed(digest, "refused", &e.message, Some(&rid)),
        };
        // 3. expiry on this clock.
        if now >= expires {
            return self.refuse_unclaimed(
                digest,
                "expired",
                "the approval has expired (runner clock)",
                Some(&rid),
            );
        }
        if created > now + super::CLOCK_SKEW_SECS {
            return self.refuse_unclaimed(
                digest,
                "refused",
                "the approval was made in the future (clock skew over 2 minutes)",
                Some(&rid),
            );
        }
        if expires <= created || expires - created > live.policy.policy.max_expiry_secs(high) {
            return self.refuse_unclaimed(
                digest,
                "refused",
                "the approval's validity exceeds the policy maximum",
                Some(&rid),
            );
        }
        if body["sinter_version"] != env!("CARGO_PKG_VERSION") {
            return self.refuse_unclaimed(
                digest,
                "refused",
                "the approval was made for another Sinter version",
                Some(&rid),
            );
        }
        // ADR 0007 D5: every target host is locked across stores before the
        // claim and stays locked until this run has ended. Busy: nothing is
        // claimed or contacted; the approval is looked at again next poll.
        if live.exec.host_lock_dir() != self.host_locks.path {
            return Err(err(
                "executor.toml names another host_lock_dir than at start; restart the runner (nothing was claimed)",
            ));
        }
        let mut pins = super::hostlock::pins_of("this store", &live.exec);
        pins.dedup();
        if let Some(c) = super::hostlock::pin_conflicts(&pins).first() {
            return self.refuse_unclaimed(digest, "refused", c, Some(&rid));
        }
        for t in body["targets"].as_array().into_iter().flatten() {
            let name = t["name"].as_str().unwrap_or("");
            if let Err(e) = self.connector.check_pin(&live.exec, name) {
                return self.refuse_unclaimed(digest, "refused", &e.message, Some(&rid));
            }
        }
        let _host_guard = match self
            .host_locks
            .try_lock_all(&super::hostlock::keys_for(&body, &live.exec))?
        {
            Some(g) => g,
            None => return Ok(Outcome::HostBusy),
        };
        // Last look for a signed cancellation immediately before the claim:
        // a cancelled approval is never claimed and no host is contacted.
        if self.cancelled_before_claim(appr, digest)? {
            return Ok(Outcome::State("cancelled".into()));
        }
        // 4. claim (M-6 order).
        self.claim(digest, &req, &verified)?;
        let runs_dir = self.store.dir(layout::RUNS)?;
        let w = Arc::new(RunWriter::create(
            &runs_dir,
            &runs::run_id_of(digest),
            self.store.acc.runview_gid,
            self.store.acc.runner_gid,
            json!({
                "schema": "sinter-run-state/1",
                "approval_digest": digest,
                "request_id": rid,
                "state": "claimed",
                "targets": req.targets,
                "recipe": req.recipe.name,
                "claimed_at": now,
                "hosts": req.targets.iter().map(|t| json!({"name": t, "state": "pending"})).collect::<Vec<_>>(),
            }),
        )?);
        // From the claim on, signed cancellations are watched (this run's
        // raises its stop flag; others' are processed as usual).
        let stop = Arc::new(StopControl::default());
        let done = AtomicBool::new(false);
        let rid32 = runs::run_id_of(digest);
        let result = std::thread::scope(|scope| {
            let watcher = scope.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    if let Ok(a) = self.store.dir(layout::APPROVALS) {
                        self.process_cancels(&a, Some((&rid32, &stop)));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            });
            let r = self.run_claimed(&w, digest, &body, &req, &verified, &stop);
            done.store(true, Ordering::SeqCst);
            let _ = watcher.join();
            r
        });
        match result {
            Ok(state) => Ok(Outcome::State(state)),
            Err(e) => {
                #[cfg(test)]
                if e.message.starts_with("operate: injected: the runner died") {
                    return Err(e);
                }
                // A failure of the runner itself after the claim: the run is
                // recorded as indeterminate where possible (never re-run).
                let _ = w.set(json!({"state": "indeterminate", "reason": redact_line(&e.message)}));
                let _ = self.ledger.append(
                    "indeterminate",
                    json!({"run_id": w.run_id, "approval_digest": digest, "reason": "runner error"}),
                );
                Err(e)
            }
        }
    }

    /// Exclusive used markers (file and directory fsynced), then the ledger.
    fn claim(&self, digest: &str, req: &Request, verified: &[sshsig::Verified]) -> Result<()> {
        let used = self.used()?;
        if !used.create_excl(digest, b"", 0o600, None)? {
            return Err(err("this approval was claimed meanwhile"));
        }
        let by_req = used.open_dir("request")?;
        if !by_req.create_excl(&req.request_id, digest.as_bytes(), 0o600, None)? {
            // A second approval of the same request (§11 M-3): spent, refused.
            self.ledger.append(
                "refused",
                json!({"run_id": runs::run_id_of(digest), "approval_digest": digest, "request_id": req.request_id,
                       "reason": "another approval of this request was already claimed", "claimed": true}),
            )?;
            let runs_dir = self.store.dir(layout::RUNS)?;
            RunWriter::create(
                &runs_dir,
                &runs::run_id_of(digest),
                self.store.acc.runview_gid,
                self.store.acc.runner_gid,
                json!({"schema": "sinter-run-state/1", "approval_digest": digest, "request_id": req.request_id,
                       "state": "refused", "reason": "another approval of this request was already claimed (single use per request)"}),
            )?;
            return Err(err("refused: another approval of this request was already claimed (single use per request)"));
        }
        #[cfg(test)]
        if self.faults.ledger_claimed {
            return Err(err("injected: the ledger could not be written"));
        }
        self.ledger.append(
            "claimed",
            json!({
                "run_id": runs::run_id_of(digest),
                "approval_digest": digest,
                "request_id": req.request_id,
                // Key fingerprints only: the ledger is readable by
                // sinter-runview, sinter-mcp included (audit M-2).
                "keys": verified.iter().map(|v| v.fingerprint.clone()).collect::<Vec<_>>(),
            }),
        )?;
        #[cfg(test)]
        if self.faults.crash_after_claim {
            return Err(err("injected: the runner died after the claim"));
        }
        Ok(())
    }

    fn finish(&self, w: &RunWriter, digest: &str, state: &str, reason: &str) -> Result<String> {
        w.set(json!({"state": state, "reason": reason, "finished_at": self.now()}))?;
        self.ledger.append(
            state,
            json!({"run_id": w.run_id, "approval_digest": digest, "reason": reason}),
        )?;
        Ok(state.to_string())
    }

    /// Steps 5–8 for a claimed approval. Returns the final state.
    fn run_claimed(
        &self,
        w: &Arc<RunWriter>,
        digest: &str,
        body: &J,
        req: &Request,
        verified: &[sshsig::Verified],
        stop: &Arc<StopControl>,
    ) -> Result<String> {
        const CANCELLED_EARLY: &str =
            "cancelled by the Owner after the claim and before any change; nothing was changed";
        w.set(json!({"state": "preflight"}))?;
        self.ledger.append(
            "preflight",
            json!({"run_id": w.run_id, "approval_digest": digest}),
        )?;
        // 5. live re-checks immediately before contact.
        let live = self.live()?;
        if body["policy_digest"] != live.policy.digest.as_str() {
            return self.finish(
                w,
                digest,
                "refused",
                "the policy changed since the approval (any difference refuses, ADR 0005 §11 L-3)",
            );
        }
        let ex = &body["executor"];
        if ex["runner_id"] != live.exec.runner_id.as_str()
            || ex["write_identity_fingerprint"] != live.exec.write_key_sha256.as_str()
            || ex["account"] != self.store.acc.names.runner.as_str()
        {
            return self.finish(
                w,
                digest,
                "refused",
                "the approval names another runner, write key or account",
            );
        }
        if let Err(e) = live.exec.check_against(&live.policy.policy) {
            return self.finish(w, digest, "refused", &e.message);
        }
        for t in body["targets"].as_array().into_iter().flatten() {
            let name = t["name"].as_str().unwrap_or("");
            let Ok(e) = live.exec.target(name) else {
                return self.finish(
                    w,
                    digest,
                    "refused",
                    &format!("target {} is no longer in executor.toml", name),
                );
            };
            if t["host_key_sha256"] != e.host_key_sha256.as_str()
                || t["ssh_user"] != e.ssh_user.as_str()
                || t["sudo"] != e.sudo
            {
                return self.finish(
                    w,
                    digest,
                    "refused",
                    &format!(
                        "target {}: the live executor configuration differs from the approval",
                        name
                    ),
                );
            }
            if !live.policy.policy.targets.contains_key(name) {
                return self.finish(
                    w,
                    digest,
                    "refused",
                    &format!("target {} is no longer in the policy", name),
                );
            }
        }
        for v in verified {
            let still = live.signers.lines.iter().any(|s| {
                s.principal == v.principal && sshsig::fingerprint(&s.blob) == v.fingerprint
            });
            let allowed = req.targets.iter().all(|t| {
                live.policy
                    .policy
                    .targets
                    .get(t)
                    .is_some_and(|p| p.principals.contains(&v.principal))
            });
            if !still || !allowed {
                return self.finish(
                    w,
                    digest,
                    "refused",
                    "the approver's key or principal was revoked since the approval",
                );
            }
        }
        if req.targets.len() > live.policy.policy.operate.max_hosts {
            return self.finish(w, digest, "refused", "more hosts than the policy allows");
        }
        let models = match approve::verify_request_locally(req, &live.policy.policy, false) {
            Ok(m) => m,
            Err(e) => return self.finish(w, digest, "refused", &e.message),
        };
        // 6. all-or-nothing preflight: re-plan every host, compare full records.
        // SR1 (design §11.8): each re-plan keeps its snapshot (facts, boot.id,
        // controller files) for that host's apply.
        let mut snapshots: Vec<Option<crate::approval_snapshot::ApprovalSnapshot>> =
            Vec::with_capacity(models.len());
        for (h, model) in req.hosts.iter().zip(&models) {
            if stop.requested.load(Ordering::SeqCst) {
                return self.finish(w, digest, "cancelled", CANCELLED_EARLY);
            }
            let host_key = body["targets"]
                .as_array()
                .and_then(|a| a.iter().find(|t| t["name"] == h.host.as_str()))
                .and_then(|t| t["host_key_sha256"].as_str())
                .unwrap_or("")
                .to_string();
            let opts = self.connector.options(&live.exec, &h.host, Mode::Plan)?;
            // The approval re-observation stays per resource (DESIGN §69).
            let engine = match Engine::new_approval_replan(model.clone(), opts) {
                Ok(e) => e,
                Err(e) => {
                    let why = format!(
                        "host {}: the read-only re-plan failed: {}",
                        h.host,
                        redact(&e.message, &live.exec, &h.host)
                    );
                    return self.finish(w, digest, "mismatch", &why);
                }
            }
            .with_observation_batching(false)
            // v1.18.0 AB1: the re-plan makes the unkeyed applied digests
            // with the same function as the request tool, so the host plan
            // compared below covers them.
            .with_approval_binding(crate::approved_plan::Binding::Unkeyed)
            .with_risk(crate::risk::engine::RiskContext {
                host: h.host.clone(),
                expect_host_key: Some(host_key),
                ..Default::default()
            });
            let mut report = match engine.run() {
                Ok(r) => r,
                Err(e) => {
                    let why = format!(
                        "host {}: the read-only re-plan failed: {}",
                        h.host,
                        redact(&e.message, &live.exec, &h.host)
                    );
                    return self.finish(w, digest, "mismatch", &why);
                }
            };
            let refusals = super::policy::plan_refusals(&report);
            let fresh = super::plan::host_plan(
                &h.host,
                model,
                &report,
                &super::plan::resolved_vars_digest(
                    req.environment.as_deref(),
                    &req.recipe.name,
                    &h.host,
                    model,
                )?,
            )?;
            let approved =
                serde_json::to_value(h).map_err(|_| err("cannot serialize the approved plan"))?;
            if !refusals.is_empty() || super::canonical(&fresh) != super::canonical(&approved) {
                let changed: Vec<String> = h
                    .resources
                    .iter()
                    .filter(|r| {
                        fresh["resources"]
                            .as_array()
                            .and_then(|a| a.iter().find(|x| x["id"] == r.id.as_str()))
                            .map(|x| x["change_digest"] != r.change_digest.as_str())
                            .unwrap_or(true)
                    })
                    .map(|r| r.id.clone())
                    .collect();
                self.ledger.append(
                    "mismatch",
                    json!({"run_id": w.run_id, "approval_digest": digest, "host": h.host, "resources": changed}),
                )?;
                w.set(json!({"state": "mismatch", "mismatch": {"host": h.host, "resources": changed},
                             "reason": "the host changed since the plan was approved; nothing was changed on any host; re-plan and request again"}))?;
                return Ok("mismatch".into());
            }
            snapshots.push(report.approval_snapshot.take());
        }
        if stop.requested.load(Ordering::SeqCst) {
            return self.finish(w, digest, "cancelled", CANCELLED_EARLY);
        }
        // 7. apply host by host.
        w.set(json!({"state": "applying", "started_at": self.now()}))?;
        self.ledger.append(
            "applying",
            json!({"run_id": w.run_id, "approval_digest": digest}),
        )?;
        let result = self.apply_hosts(w, digest, req, &models, snapshots, &live, stop);
        let (state, public, full) = result?;
        // 8. results and ledger.
        let principal_note = verified
            .iter()
            .map(|v| v.principal.clone())
            .collect::<Vec<_>>();
        // Who approved is in the full view and the ledger, not in the
        // public (MCP-readable) view.
        let pubr = json!({"run_id": w.run_id, "request_id": req.request_id, "state": state, "hosts": public});
        let fullr = json!({"run_id": w.run_id, "request_id": req.request_id, "state": state, "hosts": full, "approved_by": principal_note});
        w.results(&pubr, &fullr)?;
        let event = state.clone();
        w.set(json!({"state": state, "finished_at": self.now()}))?;
        self.ledger.append(
            &event,
            json!({"run_id": w.run_id, "approval_digest": digest}),
        )?;
        Ok(event)
    }

    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    fn apply_hosts(
        &self,
        writer: &Arc<RunWriter>,
        digest: &str,
        req: &Request,
        models: &[crate::model::Model],
        mut snapshots: Vec<Option<crate::approval_snapshot::ApprovalSnapshot>>,
        live: &Live,
        stop: &Arc<StopControl>,
    ) -> Result<(String, Vec<J>, Vec<J>)> {
        let mut public = Vec::new();
        let mut full = Vec::new();
        let mut overall: Option<&'static str> = None;
        let mut host_states: Vec<J> = req
            .targets
            .iter()
            .map(|t| json!({"name": t, "state": "pending"}))
            .collect();
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for (i, (h, model)) in req.hosts.iter().zip(models).enumerate() {
            if overall.is_some() || stop.requested.load(Ordering::SeqCst) {
                host_states[i]["state"] = json!("not_started");
                public.push(json!({"host": h.host, "state": "not_started"}));
                full.push(json!({"host": h.host, "state": "not_started"}));
                if overall.is_none() {
                    overall = Some("cancelled_partial");
                }
                continue;
            }
            host_states[i]["state"] = json!("applying");
            writer.set(json!({"hosts": host_states}))?;
            let sink = Arc::new(RunSink {
                writer: writer.clone(),
                host: h.host.clone(),
                stop: stop.clone(),
                record_failed: AtomicBool::new(false),
                count: counter.clone(),
                total: std::sync::Mutex::new(None),
                #[cfg(test)]
                faults: self.faults.clone(),
            });
            let host_key = live.exec.target(&h.host)?.host_key_sha256.clone();
            let opts = self.connector.options(&live.exec, &h.host, Mode::Apply)?;
            // SR1: the apply reuses this host's re-plan snapshot (same facts,
            // same host and boot); there is no apply without one.
            let snapshot = snapshots.get_mut(i).and_then(Option::take).ok_or_else(|| {
                err(format!(
                    "host {}: {}: the re-plan left no snapshot for the apply; nothing was changed",
                    h.host,
                    crate::approval_snapshot::REQUIRED
                ))
            })?;
            // v1.18.0 AB1: the apply is checked, resource by resource right
            // before each change, against the host plan the approval body
            // binds (through the change digests of the verified request).
            let approved_plan = crate::approved_plan::ApprovedPlan::from_host_plan(
                &serde_json::to_value(h).map_err(|_| err("cannot serialize the approved plan"))?,
            )?;
            let engine = match Engine::new_approved_apply(
                model.clone(),
                opts,
                sink.clone(),
                snapshot,
                approved_plan,
            ) {
                Ok(e) => e,
                // Another host or boot than the re-plan's, or a boot id the
                // apply cannot read: this host fails before any change and
                // the hosts after it are not started (as a failed apply).
                Err(e)
                    if [
                        crate::approval_snapshot::HOST_CHANGED,
                        crate::approval_snapshot::HOST_UNPROVEN,
                        crate::approval_snapshot::MISMATCH,
                    ]
                    .iter()
                    .any(|c| e.message.starts_with(c)) =>
                {
                    let m = redact(&e.message, &live.exec, &h.host);
                    host_states[i]["state"] = json!("failed");
                    writer.set(json!({"hosts": host_states}))?;
                    public.push(json!({"host": h.host, "state": "failed", "report": {"error": m}}));
                    full.push(
                        json!({"host": h.host, "state": "failed", "report": {"error": e.message}}),
                    );
                    overall = Some("failed");
                    continue;
                }
                Err(e) => return Err(e),
            }
            .with_stop(stop.clone())
            .with_backup_run_id(runs::run_id_of(digest))
            .with_backup_host(h.host.clone())
            .with_risk(crate::risk::engine::RiskContext {
                host: h.host.clone(),
                expect_host_key: Some(host_key),
                ..Default::default()
            });
            #[cfg(test)]
            if self.faults.crash_during_apply.is_some() {
                let _ = engine.run();
                return Err(err("injected: the runner died during apply"));
            }
            let run = engine.run();
            let (st, pubrep, fullrep) = match &run {
                Ok(rep) => {
                    let cancelled = stop.requested.load(Ordering::SeqCst)
                        && rep.resources.iter().any(|r| {
                            r.disposition == crate::result::Disposition::BlockedByFailFast
                        });
                    let st = match rep.status {
                        _ if sink.record_failed.load(Ordering::SeqCst) => "failed",
                        crate::engine::AggregateStatus::Indeterminate => "indeterminate",
                        crate::engine::AggregateStatus::ApplyFailed => "failed",
                        _ if cancelled => "cancelled_partial",
                        _ => "succeeded",
                    };
                    let mut p = crate::mcp::plan_report_json(rep, true);
                    let mut f = crate::mcp::plan_report_json(rep, false);
                    // v1.18.0 AB1: a refusal before a change says what was
                    // changed before it and what was not run (ids only).
                    if let Some(m) = crate::approved_plan::mismatch_summary(rep) {
                        self.ledger.append(
                            "mismatch",
                            json!({"run_id": writer.run_id, "approval_digest": digest, "host": h.host, "approved_plan_mismatch": m}),
                        )?;
                        p[crate::approved_plan::MISMATCH] = m.clone();
                        f[crate::approved_plan::MISMATCH] = m;
                    }
                    if let Some(b) = &rep.backup {
                        p["backup"] = crate::output::backup_json(b);
                        f["backup"] = crate::output::backup_json(b);
                    }
                    (st, p, f)
                }
                Err(e) => {
                    let st = if e.kind == ErrorKind::Indeterminate {
                        "indeterminate"
                    } else {
                        "failed"
                    };
                    let m = redact(&e.message, &live.exec, &h.host);
                    (st, json!({"error": m}), json!({"error": e.message}))
                }
            };
            let pubrep = redact_json(pubrep, &live.exec, &h.host);
            host_states[i]["state"] = json!(st);
            writer.set(json!({"hosts": host_states}))?;
            public.push(json!({"host": h.host, "state": st, "report": pubrep}));
            full.push(json!({"host": h.host, "state": st, "report": fullrep}));
            if st != "succeeded" {
                overall = Some(match st {
                    "indeterminate" => "indeterminate",
                    "cancelled_partial" => "cancelled_partial",
                    _ => "failed",
                });
            }
            if sink.record_failed.load(Ordering::SeqCst) {
                return Err(err(
                    "progress could not be recorded; the run was stopped before the next resource",
                ));
            }
        }
        // A failure on one host with hosts left unstarted is cancelled_partial
        // (§11 M-4); the host states say which failed.
        let any_not_started = host_states.iter().any(|h| h["state"] == "not_started");
        let state = match overall {
            None => "succeeded",
            Some("indeterminate") => "indeterminate",
            Some("failed") if any_not_started => "cancelled_partial",
            Some(s) => s,
        };
        let _ = (digest, live);
        Ok((state.to_string(), public, full))
    }

    // -----------------------------------------------------------------
    // Signed cancellations (§4.5, §10 M-3)
    // -----------------------------------------------------------------

    /// Process `approvals/cancel-<nonce>.json`. With `running`, only a
    /// cancellation of that run is acted on (it raises the stop flag).
    pub fn handle_cancel(
        &self,
        appr: &Dir,
        nonce: &str,
        running: Option<(&str, &Arc<StopControl>)>,
    ) -> Result<()> {
        let used = self.used()?;
        let cdir = used.open_dir("cancel")?;
        if cdir.exists(nonce)? {
            return Ok(());
        }
        let body_bytes = self.read_approval_file(appr, &format!("cancel-{}.json", nonce), 4096)?;
        let b: J = serde_json::from_slice(&body_bytes)
            .map_err(|_| err("cancellation refused: not JSON"))?;
        let keys = [
            "schema",
            "run_id",
            "approval_digest",
            "action",
            "nonce",
            "issued_at",
            "expires_at",
            "skip_handlers",
        ];
        let ok_shape = b
            .as_object()
            .is_some_and(|o| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)))
            && b["schema"] == super::CANCEL_SCHEMA
            && b["action"] == "cancel"
            && b["nonce"] == nonce
            && super::canonical(&b).as_bytes() == body_bytes.as_slice();
        let run_id = b["run_id"].as_str().unwrap_or("").to_string();
        let digest = b["approval_digest"].as_str().unwrap_or("").to_string();
        if !ok_shape
            || !super::is_hex(&run_id, 32)
            || !super::is_hex(&digest, 64)
            || !digest.starts_with(&run_id)
        {
            cdir.create_excl(nonce, b"refused", 0o600, None)?;
            self.ledger.append(
                "cancel_refused",
                json!({"nonce": nonce, "reason": "malformed"}),
            )?;
            return Ok(());
        }
        // Only a cancellation of the running run raises its stop flag; any
        // other is processed as a cancellation of a run not in progress.
        let running = running.filter(|(rid, _)| *rid == run_id);
        let now = self.now();
        let issued = b["issued_at"].as_u64().unwrap_or(u64::MAX);
        let expires = b["expires_at"].as_u64().unwrap_or(0);
        if now >= expires
            || expires <= issued
            || issued > now + super::CLOCK_SKEW_SECS
            || expires - issued > 3600
        {
            cdir.create_excl(nonce, b"expired", 0o600, None)?;
            self.ledger.append(
                "cancel_refused",
                json!({"nonce": nonce, "run_id": run_id, "reason": "expired or invalid validity"}),
            )?;
            return Ok(());
        }
        // The targets of the approval decide who may cancel. A cancellation
        // whose approval or signature cannot be read is refused once (not
        // retried every pass).
        let read = self
            .read_approval_file(appr, &format!("{}.json", digest), super::MAX_SNAPSHOT_BYTES)
            .and_then(|snap| approve::parse_snapshot(&snap, &digest))
            .and_then(|(_, req)| {
                self.read_approval_file(appr, &format!("cancel-{}.sig", nonce), 16 * 1024)
                    .map(|sig| (req, sig))
            });
        let (req, sig) = match read {
            Ok(x) => x,
            Err(_) => {
                cdir.create_excl(nonce, b"refused", 0o600, None)?;
                self.ledger.append(
                    "cancel_refused",
                    json!({"nonce": nonce, "run_id": run_id, "reason": "the approval or the signature it names cannot be read"}),
                )?;
                return Ok(());
            }
        };
        let live = self.live()?;
        let checked: Result<Vec<sshsig::Verified>> = match sshsig::check(
            &self.keygen,
            &live.policy.policy,
            &live.signers,
            std::slice::from_ref(&sig),
            super::NS_CANCEL,
            &body_bytes,
            &req.targets,
            false,
        ) {
            Ok(v) => Ok(v),
            // One authorised signature is enough to stop work, also on a
            // two_person target.
            Err(e) if e.message.contains("two_person") => {
                self.one_cancel_signer(&live, &sig, &body_bytes, &req)
            }
            Err(e) => Err(e),
        };
        let v = match checked {
            Ok(v) => v,
            Err(_) => {
                // The reason can name a principal: the ledger gets a fixed text.
                cdir.create_excl(nonce, b"refused", 0o600, None)?;
                self.ledger.append(
                    "cancel_refused",
                    json!({"nonce": nonce, "run_id": run_id, "reason": "signature or policy check failed"}),
                )?;
                return Ok(());
            }
        };
        // B-D1 (Owner #83): the single-use (nonce) marker is written LAST,
        // after every effect of the cancellation is durable. A storage
        // failure or a crash before it leaves the cancellation pending: the
        // next pass processes it again, idempotently, and no approval is
        // claimed meanwhile (`cancelled_before_claim` fails closed).
        let skip = b["skip_handlers"].as_bool().unwrap_or(false);
        if let Some((_, stop)) = running {
            stop.skip_handlers.store(skip, Ordering::SeqCst);
            stop.requested.store(true, Ordering::SeqCst);
            self.ledger.append(
                "cancel_requested",
                json!({"run_id": run_id, "approval_digest": digest, "key_sha256": v[0].fingerprint, "skip_handlers": skip, "nonce": nonce}),
            )?;
        } else {
            self.cancel_unclaimed(&digest, &run_id, &req, &v[0], nonce)?;
        }
        #[cfg(test)]
        if self.faults.cancel_nonce_fail {
            return Err(err("cancel: simulated storage failure (nonce marker)"));
        }
        cdir.create_excl(nonce, digest.as_bytes(), 0o600, None)?;
        Ok(())
    }

    /// The effects of a verified cancellation of an approval that is not
    /// running in this process, each idempotent so that a pending
    /// cancellation can be processed again after a failure or a crash:
    ///
    /// 1. spend the approval: the `cancelled` used marker is published
    ///    exclusively (complete temporary file, then link; never replaced)
    ///    under the same name a claim creates with O_EXCL, so exactly one of
    ///    the two wins; a marker that already says `cancelled` is ours (an
    ///    earlier attempt);
    /// 2. the run record `cancelled`, `claimed: false` (created, or completed
    ///    when an earlier attempt left it);
    /// 3. the ledger event (at least once: a retry after a ledger failure
    ///    writes it again, with the same nonce).
    ///
    /// A marker of a claim (anything but `cancelled`) means the run was
    /// claimed first: the cancellation is ignored, as before.
    fn cancel_unclaimed(
        &self,
        digest: &str,
        run_id: &str,
        req: &Request,
        by: &sshsig::Verified,
        nonce: &str,
    ) -> Result<()> {
        let used = self.used()?;
        #[cfg(test)]
        if self.faults.cancel_spend_fail {
            return Err(err("cancel: simulated storage failure (used marker)"));
        }
        #[cfg(test)]
        if self.faults.cancel_spend_crash {
            used.create_excl(
                &format!(".{}.crashtest.tmp", digest),
                CANCELLED_MARKER,
                0o600,
                None,
            )?;
            return Err(err("injected: the runner died while spending the approval"));
        }
        // Published from a complete temporary file (#84): the marker is
        // either absent or says `cancelled`; a crash or a failed write can
        // never leave an empty or partial marker that reads as a claim.
        let ours = used.publish_excl(digest, CANCELLED_MARKER, 0o600, None)?
            || used_marker_is_cancel(&used, digest)?;
        if !ours {
            self.ledger.append(
                "cancel_ignored",
                json!({"run_id": run_id, "approval_digest": digest, "reason": "the run was already claimed and is not running in this process (finished or interrupted)", "nonce": nonce}),
            )?;
            return Ok(());
        }
        // Approved but not claimed: spent so that it can never run.
        let runs_dir = self.store.dir(layout::RUNS)?;
        let reason = "cancelled by the Owner before it was claimed; nothing ran";
        #[cfg(test)]
        if self.faults.cancel_record_fail {
            return Err(err("cancel: simulated storage failure (run record)"));
        }
        let state = json!({"schema": "sinter-run-state/1", "approval_digest": digest, "request_id": req.request_id,
                           "state": "cancelled", "claimed": false, "reason": reason});
        let w = if runs_dir.exists(run_id)? {
            let w = RunWriter::open(&runs_dir, run_id, self.store.acc.runview_gid)?;
            if w.state()["state"] != "cancelled" {
                w.set(state)?;
            }
            w
        } else {
            RunWriter::create(
                &runs_dir,
                run_id,
                self.store.acc.runview_gid,
                self.store.acc.runner_gid,
                state,
            )?
        };
        // Who cancelled: full view only (audit M-2).
        w.results(
            &json!({"run_id": run_id, "state": "cancelled", "reason": reason}),
            &json!({"run_id": run_id, "state": "cancelled", "reason": reason, "cancelled_by": by.principal}),
        )?;
        #[cfg(test)]
        if self.faults.cancel_ledger_fail {
            return Err(err("cancel: simulated storage failure (ledger)"));
        }
        self.ledger.append(
            "cancelled",
            json!({"run_id": run_id, "approval_digest": digest, "key_sha256": by.fingerprint, "nonce": nonce}),
        )?;
        Ok(())
    }

    /// Every pending signed cancellation in `approvals/`. Errors are
    /// reported and never stop the caller; the result says whether every
    /// pending cancellation was processed (false: at least one failed or
    /// `approvals/` could not be listed, and stays pending).
    pub fn process_cancels(&self, appr: &Dir, running: Option<(&str, &Arc<StopControl>)>) -> bool {
        let Ok(names) = appr.list() else { return false };
        let mut clean = true;
        for n in names {
            if let Some(nonce) = n
                .strip_prefix("cancel-")
                .and_then(|s| s.strip_suffix(".json"))
            {
                if super::is_hex(nonce, 32) {
                    if let Err(e) = self.handle_cancel(appr, nonce, running) {
                        clean = false;
                        eprintln!(
                            "sinter runner: cancellation {}: {}",
                            nonce,
                            redact_line(&e.message)
                        );
                    }
                }
            }
        }
        clean
    }

    /// Process the pending cancellations and say whether `digest` is now
    /// spent by one (it is then never claimed). Fails closed (B-D1): when a
    /// pending cancellation could not be processed, its target may be this
    /// approval, so nothing is claimed in this pass.
    fn cancelled_before_claim(&self, appr: &Dir, digest: &str) -> Result<bool> {
        if !self.process_cancels(appr, None) {
            return Err(err(
                "a signed cancellation could not be processed; no approval is claimed until it is (nothing was claimed; retried next pass)",
            ));
        }
        self.used()?.exists(digest)
    }

    fn one_cancel_signer(
        &self,
        live: &Live,
        sig: &[u8],
        msg: &[u8],
        req: &Request,
    ) -> Result<Vec<sshsig::Verified>> {
        let s = sshsig::parse(sig, super::NS_CANCEL)?;
        let signer = sshsig::principal_for(&live.signers, &s.pubkey, super::NS_CANCEL)?;
        for t in &req.targets {
            if !live
                .policy
                .policy
                .target(t)?
                .principals
                .contains(&signer.principal)
            {
                return Err(err("cancellation refused: principal not allowed"));
            }
        }
        sshsig::keygen_verify(
            &self.keygen,
            &live.signers,
            &signer.principal,
            super::NS_CANCEL,
            &s,
            msg,
        )?;
        Ok(vec![sshsig::Verified {
            principal: signer.principal.clone(),
            fingerprint: s.fingerprint(),
            key_type: s.key_type.clone(),
            up: false,
            uv: false,
        }])
    }

    /// The service loop: sweep once, then poll.
    pub fn serve(&self, poll_secs: u64, once: bool) -> Result<()> {
        for (id, st) in self.sweep()? {
            eprintln!("sinter runner: run {} recorded as {} at start", id, st);
        }
        loop {
            for (d, o) in self.process_once()? {
                eprintln!("sinter runner: approval {}…: {:?}", &d[..16], o);
            }
            if once {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_secs(poll_secs.max(1)));
        }
    }
}

/// The progress sink of one host: one fsynced event per resource and the
/// current resource in `state.json`. A recording failure raises the stop
/// flag (no mutation without the ability to record).
///
/// The end of the resource stage updates `current` once more (O-1): `done`
/// becomes the stage's final count (items that reached a terminal state, as
/// `StageTracker` counts them; not the number of successes) and `resource`
/// becomes null. It adds no line to `events.jsonl` (one line per resource).
struct RunSink {
    writer: Arc<RunWriter>,
    host: String,
    stop: Arc<StopControl>,
    record_failed: AtomicBool,
    count: Arc<std::sync::atomic::AtomicUsize>,
    /// This host's resource-stage total, from its `StageStarted`.
    total: std::sync::Mutex<Option<u32>>,
    #[cfg(test)]
    faults: Faults,
}

impl RunSink {
    fn fail_recording(&self) {
        self.record_failed.store(true, Ordering::SeqCst);
        self.stop.record_failure.store(true, Ordering::SeqCst);
        self.stop.requested.store(true, Ordering::SeqCst);
    }

    fn stage_total(&self) -> Option<u32> {
        *self.total.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl ProgressSink for RunSink {
    fn emit(&self, event: &ProgressEvent) {
        match event {
            ProgressEvent::StageStarted {
                stage: Stage::Resources,
                total,
            } => {
                *self.total.lock().unwrap_or_else(|p| p.into_inner()) = *total;
                return;
            }
            ProgressEvent::StageEnded {
                stage: Stage::Resources,
                done,
                ..
            } => {
                // A store that already failed is not written again; the run
                // is failed by the earlier failure.
                if self.record_failed.load(Ordering::SeqCst) {
                    return;
                }
                #[cfg(test)]
                if self.faults.stage_end_fail {
                    self.fail_recording();
                    return;
                }
                let r = self.writer.set(json!({"current": {
                    "host": self.host, "done": done, "total": self.stage_total(), "resource": null
                }}));
                if r.is_err() {
                    self.fail_recording();
                }
                return;
            }
            _ => {}
        }
        let ProgressEvent::Progress {
            stage: Stage::Resources,
            done,
            total,
            current,
        } = event
        else {
            return;
        };
        let n = self.count.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = n;
        #[cfg(test)]
        {
            if self.faults.cancel_after == Some(n) {
                self.stop.requested.store(true, Ordering::SeqCst);
            }
            if self.faults.events_fail_after.is_some_and(|k| n > k) {
                self.record_failed.store(true, Ordering::SeqCst);
                self.stop.record_failure.store(true, Ordering::SeqCst);
                self.stop.requested.store(true, Ordering::SeqCst);
                return;
            }
        }
        let id = current.as_ref().map(|c| c.id.clone());
        let r1 = self
            .writer
            .event(json!({"host": self.host, "done": done, "total": total, "current": id}));
        let r2 = self.writer.set(
            json!({"current": {"host": self.host, "done": done, "total": total, "resource": id}}),
        );
        if r1.is_err() || r2.is_err() {
            self.record_failed.store(true, Ordering::SeqCst);
            self.stop.record_failure.store(true, Ordering::SeqCst);
            self.stop.requested.store(true, Ordering::SeqCst);
        }
    }
}

/// Replace the executor's connection details with `[target]`.
fn redact(msg: &str, exec: &Executor, target: &str) -> String {
    let mut vals: Vec<String> = vec![exec.write_key.clone(), exec.known_hosts.clone()];
    if let Ok(t) = exec.target(target) {
        vals.push(t.host.clone());
        vals.push(t.ssh_user.clone());
    }
    vals.retain(|v| !v.is_empty());
    vals.sort_by_key(|v| std::cmp::Reverse(v.len()));
    vals.dedup();
    let mut out = msg.to_string();
    for v in &vals {
        out = if v.len() >= 4 {
            out.replace(v.as_str(), "[target]")
        } else {
            crate::mcp::redact_bounded(&out, v)
        };
    }
    redact_line(&out)
}

/// The MCP-readable reason of a refusal before the claim.
fn public_reason(state: &str) -> &'static str {
    match state {
        "expired" => "the approval has expired (runner clock); nothing ran",
        _ => "the approval was refused before any claim (signature, schema or validity check); nothing ran; the reason is in the full view",
    }
}

fn redact_line(m: &str) -> String {
    m.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn redact_json(v: J, exec: &Executor, target: &str) -> J {
    match v {
        J::String(s) => J::String(redact(&s, exec, target)),
        J::Array(a) => J::Array(
            a.into_iter()
                .map(|x| redact_json(x, exec, target))
                .collect(),
        ),
        J::Object(m) => J::Object(
            m.into_iter()
                .map(|(k, x)| (k, redact_json(x, exec, target)))
                .collect(),
        ),
        other => other,
    }
}

#[allow(dead_code)]
fn _assert_send_sync() {
    fn s<T: Send + Sync>() {}
    s::<Runner>();
}

impl From<SinterError> for Outcome {
    fn from(e: SinterError) -> Outcome {
        Outcome::State(format!("error: {}", e.message))
    }
}
