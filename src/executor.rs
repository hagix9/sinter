use crate::error::{Result, SinterError};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const MAX_CAPTURE: usize = 1024 * 1024;

/// Which stream a chunk came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    Stdout,
    Stderr,
}

/// An observation-only consumer of a running command's raw output chunks.
///
/// `stdout`/`stderr` are called synchronously from the executor's reader
/// thread (local pipes) or drain loop (SSH), *while the command runs*, and
/// never on the engine thread. The observer must therefore be cheap and must
/// not block: the executor reads the pipe as fast as it can, and a blocking
/// observer applies backpressure to the child's stdout/stderr, which can slow
/// a package manager and, in the worst case, make it hit its timeout. The
/// in-tree production observer
/// ([`crate::package_progress::PackageReporter`]) only copies the chunk into
/// an unbounded channel; the parsing and the sink calls happen on its own
/// thread.
///
/// A panic is caught here and ignored: a broken observer never unwinds into
/// the executor, never changes [`Output`], an exit code, a timeout or a
/// result. (The default panic hook may still print to the process's stderr;
/// an in-tree observer does not panic.)
pub trait ExecObserver: Send + Sync {
    fn stdout(&self, chunk: &[u8]);
    fn stderr(&self, chunk: &[u8]);
}

/// Deliver one chunk to the observer, isolating panics.
fn observe(observer: Option<&dyn ExecObserver>, stream: StreamKind, chunk: &[u8]) {
    let Some(observer) = observer else {
        return;
    };
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match stream {
        StreamKind::Stdout => observer.stdout(chunk),
        StreamKind::Stderr => observer.stderr(chunk),
    }));
}

#[derive(Clone)]
pub struct ExecRequest {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    /// Bytes sent to the command's standard input. They may be a decrypted
    /// secret: zeroized when the request is dropped and never printed.
    pub stdin: Option<Vec<u8>>,
    pub timeout_secs: u64,
    /// When true, the command line (program/args/cwd/env values) may contain
    /// sensitive material. Internal audit records must never store the raw form.
    pub sensitive: bool,
}

impl Drop for ExecRequest {
    fn drop(&mut self) {
        if let Some(b) = self.stdin.as_mut() {
            zeroize::Zeroize::zeroize(b);
        }
    }
}

impl std::fmt::Debug for ExecRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The command line is shown as the request carries it; standard input
        // is never shown, only whether it is present.
        f.debug_struct("ExecRequest")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("cwd", &self.cwd)
            .field("env", &self.env)
            .field("stdin", &self.stdin.as_ref().map(|_| "[redacted]"))
            .field("timeout_secs", &self.timeout_secs)
            .field("sensitive", &self.sensitive)
            .finish()
    }
}

impl ExecRequest {
    pub fn new(program: &str) -> Self {
        ExecRequest {
            program: program.to_string(),
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            stdin: None,
            timeout_secs: 300,
            sensitive: false,
        }
    }

    pub fn arg(mut self, a: impl Into<String>) -> Self {
        self.args.push(a.into());
        self
    }

    pub fn args<I, S>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for a in items {
            self.args.push(a.into());
        }
        self
    }

    pub fn cwd(mut self, c: impl Into<String>) -> Self {
        self.cwd = Some(c.into());
        self
    }

    pub fn env(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.env.insert(k.into(), v.into());
        self
    }

    pub fn stdin(mut self, b: Vec<u8>) -> Self {
        self.stdin = Some(b);
        self
    }

    pub fn timeout(mut self, secs: u64) -> Self {
        self.timeout_secs = secs;
        self
    }

    pub fn sensitive(mut self, sensitive: bool) -> Self {
        self.sensitive = sensitive;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Completion {
    Exited(i32),
    Signaled(i32),
    /// Completion cannot be established. `started` indicates whether dispatch
    /// was confirmed to have begun.
    Indeterminate {
        started: bool,
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub struct Output {
    pub completion: Completion,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

impl Output {
    pub fn exit_code(&self) -> Option<i32> {
        match self.completion {
            Completion::Exited(c) => Some(c),
            _ => None,
        }
    }

    pub fn is_success(&self) -> bool {
        matches!(self.completion, Completion::Exited(0))
    }

    pub fn stdout_string(&self) -> Option<String> {
        if self.stdout_truncated {
            return None;
        }
        std::str::from_utf8(&self.stdout)
            .ok()
            .map(|s| s.to_string())
    }

    pub fn stderr_string(&self) -> Option<String> {
        if self.stderr_truncated {
            return None;
        }
        std::str::from_utf8(&self.stderr)
            .ok()
            .map(|s| s.to_string())
    }
}

/// The destination of a secret read (v1.18.0 MIG-E1, design §5.3): a
/// zeroizing buffer pre-allocated for `expected + 1` bytes that never
/// reallocates. Reading more than `expected` bytes is detected
/// ([`SecretSink::grew`]); bytes beyond the capacity are counted
/// ([`SecretRun::overflow`]) and discarded. Not `Clone`; `Debug` shows
/// lengths only.
pub struct SecretSink {
    buf: zeroize::Zeroizing<Vec<u8>>,
    expected: usize,
}

impl std::fmt::Debug for SecretSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SecretSink({} of {} expected bytes)",
            self.buf.len(),
            self.expected
        )
    }
}

impl SecretSink {
    /// A sink for a read of `expected` bytes; refused above `cap`.
    pub fn new(expected: usize, cap: usize) -> Result<Self> {
        if expected > cap {
            return Err(SinterError::apply(
                "internal error: a secret read larger than its limit",
            ));
        }
        Ok(SecretSink {
            buf: zeroize::Zeroizing::new(Vec::with_capacity(expected + 1)),
            expected,
        })
    }

    /// The bytes read so far.
    pub fn bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// More than the expected number of bytes arrived.
    pub fn grew(&self) -> bool {
        self.buf.len() > self.expected
    }

    /// The expected size this sink was made for.
    pub fn expected(&self) -> usize {
        self.expected
    }

    /// Zeroize and forget the content (keeps the allocation).
    pub fn clear(&mut self) {
        zeroize::Zeroize::zeroize(&mut *self.buf);
        self.buf.clear();
    }

    /// Hand the bytes to another zeroizing owner without a copy.
    pub fn into_zeroizing(self) -> zeroize::Zeroizing<Vec<u8>> {
        self.buf
    }

    /// Append without ever reallocating: what does not fit is dropped and
    /// reported by the return value (`true` = something was dropped).
    fn push(&mut self, chunk: &[u8]) -> bool {
        let room = self.buf.capacity() - self.buf.len();
        let take = chunk.len().min(room);
        self.buf.extend_from_slice(&chunk[..take]);
        take < chunk.len()
    }
}

/// How a secret read ended. Not `Clone`; holds no content.
pub struct SecretRun {
    pub completion: Completion,
    /// Bytes arrived beyond the sink's capacity (discarded).
    pub overflow: bool,
    /// Bytes written on standard error (never shown).
    pub stderr_len: usize,
}

impl std::fmt::Debug for SecretRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SecretRun(exit {:?}, overflow {}, stderr {} bytes)",
            self.completion, self.overflow, self.stderr_len
        )
    }
}

impl SecretRun {
    pub fn is_success(&self) -> bool {
        matches!(self.completion, Completion::Exited(0)) && self.stderr_len == 0
    }
}

/// Largest standard error kept (and never shown) of a secret read.
const SECRET_STDERR_CAP: usize = 4096;

/// The name of an SSH host key type.
fn host_key_type_name(t: ssh2::HostKeyType) -> &'static str {
    match t {
        ssh2::HostKeyType::Rsa => "ssh-rsa",
        ssh2::HostKeyType::Dss => "ssh-dss",
        ssh2::HostKeyType::Ecdsa256 => "ecdsa-sha2-nistp256",
        ssh2::HostKeyType::Ecdsa384 => "ecdsa-sha2-nistp384",
        ssh2::HostKeyType::Ecdsa521 => "ecdsa-sha2-nistp521",
        ssh2::HostKeyType::Ed25519 => "ssh-ed25519",
        ssh2::HostKeyType::Unknown => "unknown",
    }
}

#[derive(Debug, Clone)]
pub struct CommandRecord {
    pub program: String,
    pub args: Vec<String>,
    /// Environment passed to the target process. Sensitive requests retain
    /// only a redacted marker, just like program and argv.
    pub env: BTreeMap<String, String>,
    /// True when this invocation was sent through the `sudo -n` wrapper. A
    /// target user that is already root runs everything directly, so the
    /// field is false there even when `--sudo` was given (FS-0).
    pub sudo: bool,
    /// True when the recorded invocation may carry sensitive values. The stored
    /// program/args are then a redacted placeholder, never the raw command line.
    pub sensitive: bool,
    /// The request's execution limit in seconds (not sensitive: a number the
    /// recipe or the code chose, kept even for a redacted record).
    pub timeout_secs: u64,
}

// ---------------------------------------------------------------------------
// Command statistics (performance measurement, WP-P0)
// ---------------------------------------------------------------------------
//
// Why this exists: every observation Sinter makes is one target command (one
// SSH exec channel when the target is remote), and those round trips dominate
// wall-clock time. These statistics let tests and later work answer "how many
// commands, caused by what, taking how long" without guessing.
//
// What one command is: one request submitted to a concrete executor's `run`
// (`SshExecutor` = one exec channel, `LocalExecutor` = one child process,
// `FakeExecutor` = one scripted request). That entry point is the only way a
// command reaches a target, so counting there is authoritative. It also sees
// the three target execs that never pass through `Executor::run` and are
// therefore absent from the `CommandRecord` log: the SSH `getent passwd`
// HOME lookup made while connecting, and `id -u` / `id -g`. Not counted: the
// local `ssh -G` subprocess, the local `getent` that finds the controller's
// own home for a *local* target, TCP connect/handshake/authentication (no
// exec), and anything that is not a target command. A command that fails or
// times out still counts (it was submitted); its outcome is recorded.
//
// Safety: a `CommandStat` holds only a coarse label (program basename, or
// "[redacted]" for a sensitive request, exactly like `CommandRecord`), the
// sudo flag, a fixed scope label, the elapsed time and a coarse outcome. It
// never holds argv, environment, standard input, output or any value derived
// from them, and it is diagnostic only: nothing reads it to decide anything.

/// Coarse result of one target command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandOutcome {
    /// Exited with status 0.
    Success,
    /// Exited with a non-zero status.
    NonZeroExit,
    /// Terminated by a signal.
    Signaled,
    /// Completion could not be established (for example a timeout).
    Indeterminate,
    /// The transport returned an error instead of a completion.
    TransportError,
}

/// One target command. See the module comment above for what is (not) held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandStat {
    /// What the run was doing: `setup`, `connect`, `backup`, a resource type
    /// (`file`, `directory`, `link`, `template`, `command`, `package`,
    /// `service`, `group`, `user`), `handler` or `manager`.
    pub scope: &'static str,
    /// Program basename, or `[redacted]` for a sensitive request.
    pub program: String,
    pub sudo: bool,
    pub elapsed: Duration,
    pub outcome: CommandOutcome,
}

/// A snapshot of the commands submitted to one target, in submission order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecStats {
    pub commands: Vec<CommandStat>,
}

impl ExecStats {
    /// Total commands submitted.
    pub fn total(&self) -> usize {
        self.commands.len()
    }

    /// Commands whose program basename is `program` (for example `getent`).
    pub fn count_program(&self, program: &str) -> usize {
        self.commands
            .iter()
            .filter(|c| c.program == program)
            .count()
    }

    /// Commands issued while `scope` was current.
    pub fn count_scope(&self, scope: &str) -> usize {
        self.commands.iter().filter(|c| c.scope == scope).count()
    }

    /// Commands per program basename.
    pub fn by_program(&self) -> BTreeMap<String, usize> {
        let mut m = BTreeMap::new();
        for c in &self.commands {
            *m.entry(c.program.clone()).or_insert(0) += 1;
        }
        m
    }

    /// Commands per scope.
    pub fn by_scope(&self) -> BTreeMap<&'static str, usize> {
        let mut m = BTreeMap::new();
        for c in &self.commands {
            *m.entry(c.scope).or_insert(0) += 1;
        }
        m
    }

    /// Commands that did not exit 0.
    pub fn not_successful(&self) -> usize {
        self.commands
            .iter()
            .filter(|c| c.outcome != CommandOutcome::Success)
            .count()
    }

    /// Commands run under sudo.
    pub fn sudo_commands(&self) -> usize {
        self.commands.iter().filter(|c| c.sudo).count()
    }

    /// Sum of the commands' elapsed times (time spent waiting on the target).
    pub fn elapsed(&self) -> Duration {
        self.commands.iter().map(|c| c.elapsed).sum()
    }
}

#[derive(Debug)]
struct StatsInner {
    scope: &'static str,
    commands: Vec<CommandStat>,
}

/// A shared handle to one executor's statistics. It stays valid after the
/// engine that owns the executor has been consumed by `run`, so callers take
/// it first (`Engine::exec_stats`) and read it afterwards.
#[derive(Debug, Clone)]
pub struct ExecStatsHandle(Arc<Mutex<StatsInner>>);

/// The scope before anything sets one: executor construction and the
/// capability/fact probes of `Engine::new`.
const SCOPE_SETUP: &str = "setup";

impl Default for ExecStatsHandle {
    fn default() -> Self {
        ExecStatsHandle(Arc::new(Mutex::new(StatsInner {
            scope: SCOPE_SETUP,
            commands: Vec::new(),
        })))
    }
}

impl ExecStatsHandle {
    fn lock(&self) -> std::sync::MutexGuard<'_, StatsInner> {
        // Diagnostic data only: a poisoned lock is still readable.
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Label the commands that follow. Only fixed labels are accepted.
    pub fn set_scope(&self, scope: &'static str) {
        self.lock().scope = scope;
    }

    /// A copy of the commands submitted so far.
    pub fn snapshot(&self) -> ExecStats {
        ExecStats {
            commands: self.lock().commands.clone(),
        }
    }

    /// Record one command that went through an executor's `run`.
    fn note(&self, req: &ExecRequest, sudo: bool, elapsed: Duration, out: Option<&Output>) {
        let outcome = match out.map(|o| &o.completion) {
            Some(Completion::Exited(0)) => CommandOutcome::Success,
            Some(Completion::Exited(_)) => CommandOutcome::NonZeroExit,
            Some(Completion::Signaled(_)) => CommandOutcome::Signaled,
            Some(Completion::Indeterminate { .. }) => CommandOutcome::Indeterminate,
            None => CommandOutcome::TransportError,
        };
        let program = if req.sensitive {
            "[redacted]".to_string()
        } else {
            req.program
                .rsplit('/')
                .next()
                .unwrap_or(&req.program)
                .to_string()
        };
        let mut g = self.lock();
        let scope = g.scope;
        g.commands.push(CommandStat {
            scope,
            program,
            sudo,
            elapsed,
            outcome,
        });
    }

    /// Record the SSH HOME lookup made while connecting (it is a target exec
    /// that has no `ExecRequest`).
    fn note_connect(&self, program: &'static str, elapsed: Duration, ok: bool) {
        self.lock().commands.push(CommandStat {
            scope: "connect",
            program: program.to_string(),
            sudo: false,
            elapsed,
            outcome: if ok {
                CommandOutcome::Success
            } else {
                CommandOutcome::TransportError
            },
        });
    }
}

#[derive(Clone)]
pub struct SshConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub known_hosts: PathBuf,
    pub identity_files: Vec<PathBuf>,
    pub host_key_alias: Option<String>,
    pub agent: crate::engine::AgentSource,
    pub identities_only: bool,
}

impl From<&crate::engine::SshSpec> for SshConfig {
    fn from(s: &crate::engine::SshSpec) -> Self {
        SshConfig {
            host: s.host.clone(),
            port: s.port,
            user: s.user.clone(),
            known_hosts: s.known_hosts.clone(),
            identity_files: s.identity_files.clone(),
            host_key_alias: s.host_key_alias.clone(),
            agent: s.agent.clone(),
            identities_only: s.identities_only,
        }
    }
}

pub enum Executor {
    Local(LocalExecutor),
    Ssh(SshExecutor),
    /// Deterministic in-process scripted target used by tests only. It is
    /// constructed exclusively through `RunOptions::fake_target`; the CLI
    /// never builds it. Everything above the transport boundary (engine,
    /// model, targetfs, result classification, command recording) still runs
    /// production code.
    Fake(Box<FakeExecutor>),
}

impl Executor {
    pub fn is_sudo(&self) -> bool {
        match self {
            Executor::Local(l) => l.sudo,
            Executor::Ssh(s) => s.sudo,
            Executor::Fake(f) => f.sudo,
        }
    }

    pub fn sudo(&self) -> bool {
        self.is_sudo()
    }

    /// Whether commands are really sent through `sudo -n`: `--sudo` was
    /// requested and the target user is not already root. `is_sudo` keeps its
    /// meaning (the invocation asked for root); this is only the transport.
    pub fn wraps_sudo(&self) -> bool {
        match self {
            Executor::Local(l) => l.wraps_sudo(),
            Executor::Ssh(s) => s.wraps_sudo(),
            Executor::Fake(f) => f.wraps_sudo(),
        }
    }

    /// The account whose `sudo` the commands go through (a name, or a uid for
    /// this machine); `None` when they need no `sudo`.
    pub fn sudo_account(&self) -> Option<String> {
        self.wraps_sudo().then(|| match self {
            Executor::Local(_) => unsafe { libc::getuid() }.to_string(),
            Executor::Ssh(s) => s.user.clone(),
            Executor::Fake(_) => "sinter".to_string(),
        })
    }

    /// Whether this executor takes part in observation batching (DESIGN
    /// §69): an SSH target does (round trips are what a batch saves); a local
    /// target does not (no round trips to save); a scripted target only when
    /// its test asks for it.
    pub fn observation_batching(&self) -> bool {
        match self {
            Executor::Local(_) => false,
            Executor::Ssh(_) => true,
            Executor::Fake(f) => f.target.batch.enabled,
        }
    }

    /// The exact remote command text `prefix` would be sent as, without the
    /// `sudo -n` wrapper: the item command of an observation batch, which
    /// runs inside the batch (itself wrapped as any command is). `None` for a
    /// local target.
    pub fn batch_item_command(&self, prefix: &ExecRequest) -> Option<String> {
        match self {
            Executor::Local(_) => None,
            Executor::Ssh(s) => Some(build_remote_command_with(prefix, s.sudo, false, &s.home)),
            Executor::Fake(f) => Some(build_remote_command_with(
                prefix,
                f.sudo,
                false,
                &f.target.home,
            )),
        }
    }

    pub fn run(&mut self, req: &ExecRequest) -> Result<Output> {
        self.run_with_observer(req, None)
    }

    /// `SSH_CONNECTION` of the connection (DESIGN §43.3); `None` for a local
    /// target or when it cannot be read.
    pub fn probe_ssh_connection(&mut self) -> Option<String> {
        match self {
            Executor::Local(_) => None,
            Executor::Ssh(s) => s.probe_ssh_connection(),
            Executor::Fake(f) => f.target.manager.net.ssh_connection.clone(),
        }
    }

    /// The runtime-first probe (DESIGN §43.6): can a new connection reach
    /// the target? Always false for a local target (there is no connection
    /// to test) and for a scripted target that does not model it.
    pub fn probe_new_connection(&mut self) -> bool {
        match self {
            Executor::Local(_) => false,
            Executor::Ssh(s) => s.probe_new_connection(),
            Executor::Fake(f) => {
                f.target.manager.net.probes += 1;
                if let Some(c) = &f.target.manager.net.shared_counts {
                    c.lock().unwrap_or_else(|e| e.into_inner()).0 += 1;
                }
                f.target.manager.net.reconnect.unwrap_or(false)
            }
        }
    }

    /// Whether the original connection still answers (NetworkManager
    /// checkpoint, DESIGN §45.7): `/usr/bin/true` with a 10-second budget.
    /// Always false for a local target.
    pub fn original_alive(&mut self) -> bool {
        match self {
            Executor::Local(_) => false,
            Executor::Ssh(s) => {
                let mut req = ExecRequest::new("/usr/bin/true");
                req.timeout_secs = 10;
                matches!(s.run(&req), Ok(o) if o.completion == Completion::Exited(0))
            }
            Executor::Fake(f) => f.target.manager.net.original_alive.unwrap_or(true),
        }
    }

    /// Wait `secs` seconds (the checkpoint rollback timeout plus a margin).
    /// The scripted target records the wait instead of sleeping, and its
    /// NetworkManager rolls an open checkpoint back as the real one does.
    pub fn wait_secs(&mut self, secs: u64) {
        match self {
            Executor::Local(_) | Executor::Ssh(_) => std::thread::sleep(Duration::from_secs(secs)),
            Executor::Fake(f) => {
                f.target.manager.net.waited += secs;
                if let Some(nm) = &f.target.nm {
                    nm.lock().unwrap_or_else(|e| e.into_inner()).expire();
                }
            }
        }
    }

    // --- the lock of an apply on the target (`crate::applylock`) ---------

    /// Take the lock of this run and hold it until
    /// [`Self::release_apply_lock`], or until this executor goes away.
    /// `Err`: not held, nothing was changed.
    pub(crate) fn take_apply_lock(
        &mut self,
        r: &crate::applylock::Request,
    ) -> Result<Option<crate::applylock::Previous>> {
        let deadline = Instant::now() + Duration::from_secs(60 + u64::from(r.wait_secs));
        let (home, root) = match self {
            Executor::Local(l) => (l.home.clone(), l.sudo || unsafe { libc::geteuid() } == 0),
            Executor::Ssh(s) => (s.home.clone(), s.sudo || s.user == "root"),
            Executor::Fake(f) => (f.home.clone(), f.sudo || f.target.uid == 0),
        };
        let req = r.command(&home);
        let line = match self {
            Executor::Local(l) => l.start_holder(&req, deadline)?,
            Executor::Ssh(s) => s.start_holder(&req, deadline)?,
            Executor::Fake(f) => f.target.host_lock.take(&r.run_id),
        };
        let answer = line
            .as_deref()
            .and_then(crate::applylock::answer_text)
            .and_then(crate::applylock::parse);
        let held = match answer {
            Some(a) => crate::applylock::decide(a, &crate::applylock::record_path(root, &home)),
            None => Err(crate::applylock::unavailable(
                "the lock script gave no answer that could be understood",
            )),
        };
        match (held, self) {
            (Ok(p), Executor::Local(l)) => {
                l.lock = LockState::Held;
                Ok(p)
            }
            (Ok(p), Executor::Ssh(s)) => {
                s.lock = LockState::Held;
                s.needs_second_channel()?;
                Ok(p)
            }
            (Ok(p), Executor::Fake(f)) => {
                f.lock = LockState::Held;
                Ok(p)
            }
            (Err(e), Executor::Local(l)) => {
                l.holder = None;
                Err(e)
            }
            (Err(e), Executor::Ssh(s)) => {
                s.drop_holder();
                Err(e)
            }
            (Err(e), Executor::Fake(_)) => Err(e),
        }
    }

    fn lock_state(&mut self) -> &mut LockState {
        match self {
            Executor::Local(l) => &mut l.lock,
            Executor::Ssh(s) => &mut s.lock,
            Executor::Fake(f) => &mut f.lock,
        }
    }

    /// How many commands that may change something were sent.
    pub(crate) fn mutations(&self) -> u64 {
        match self {
            Executor::Local(l) => l.mutations,
            Executor::Ssh(s) => s.mutations,
            Executor::Fake(f) => f.mutations,
        }
    }

    /// Whether this run had the lock and does not have it any more.
    pub(crate) fn apply_lock_lost(&self) -> bool {
        let s = match self {
            Executor::Local(l) => l.lock,
            Executor::Ssh(s) => s.lock,
            Executor::Fake(f) => f.lock,
        };
        s == LockState::Lost
    }

    /// Tell the lock process something. Nothing to do without a lock; when
    /// it cannot be told, the lock is lost for the rest of the run.
    fn lock_mark(&mut self, mark: &str) {
        if *self.lock_state() != LockState::Held {
            return;
        }
        let told = match self {
            Executor::Local(l) => l.holder.as_mut().is_some_and(|h| h.tell(mark)),
            Executor::Ssh(s) => s.tell_holder(mark, Duration::from_secs(10)),
            Executor::Fake(f) => f.target.host_lock.tell(mark),
        };
        if !told {
            *self.lock_state() = LockState::Lost;
        }
    }

    /// End the lock and wait for the answer, so that the next run finds it
    /// free. `None`: this run had none.
    pub(crate) fn release_apply_lock(&mut self) -> Option<crate::applylock::LockEnd> {
        use crate::applylock::LockEnd;
        let was = std::mem::replace(self.lock_state(), LockState::None);
        let budget = Duration::from_secs(10);
        let answer = match (was, &mut *self) {
            (LockState::None, _) => return None,
            (LockState::Lost, ex) => {
                match ex {
                    Executor::Local(l) => l.holder = None,
                    Executor::Ssh(s) => s.drop_holder(),
                    Executor::Fake(_) => {}
                }
                *ex.lock_state() = LockState::Lost;
                return Some(LockEnd::Lost);
            }
            (LockState::Held, Executor::Local(l)) => l.holder.take().and_then(|h| h.end(budget)),
            (LockState::Held, Executor::Ssh(s)) => s.end_holder(budget),
            (LockState::Held, Executor::Fake(f)) => f.target.host_lock.end(),
        };
        Some(
            match answer.as_deref().and_then(crate::applylock::answer_text) {
                Some("RELEASED") => LockEnd::Released,
                Some("KEPT") => LockEnd::Kept,
                _ => LockEnd::Lost,
            },
        )
    }

    /// Replace the connection with a new one (full host-key verification
    /// against known_hosts; the same host key is required). True when it
    /// connected. Always false for a local target.
    pub fn reconnect(&mut self) -> bool {
        match self {
            Executor::Local(_) => false,
            Executor::Ssh(s) => s.reconnect(),
            Executor::Fake(f) => {
                f.target.manager.net.reconnects += 1;
                if let Some(c) = &f.target.manager.net.shared_counts {
                    c.lock().unwrap_or_else(|e| e.into_inner()).1 += 1;
                }
                f.target.manager.net.reconnect_after_wait.unwrap_or(false)
            }
        }
    }

    /// SHA-256 of the verified host key (`None` for a local target).
    pub fn host_key_sha256(&self) -> Option<String> {
        match self {
            Executor::Local(_) => None,
            Executor::Ssh(s) => Some(s.host_key_sha256.clone()),
            Executor::Fake(f) => f.target.manager.net.host_key_sha256.clone(),
        }
    }

    /// The SSH user (`None` for a local target).
    pub fn ssh_user(&self) -> Option<String> {
        match self {
            Executor::Local(_) => None,
            Executor::Ssh(s) => Some(s.user.clone()),
            Executor::Fake(f) => f.target.manager.net.ssh_user.clone(),
        }
    }

    /// The type of the verified SSH host key (`ssh-ed25519`, ...); `None`
    /// for a local target or when unknown.
    pub fn host_key_algorithm(&self) -> Option<String> {
        match self {
            Executor::Local(_) => None,
            Executor::Ssh(s) => s.host_key_algorithm.clone(),
            Executor::Fake(f) => f
                .target
                .manager
                .net
                .host_key_sha256
                .as_ref()
                .map(|_| "ssh-ed25519".to_string()),
        }
    }

    /// Run a secret read (v1.18.0 MIG-E1, design §5.3): the command's
    /// standard output goes into `sink` and nowhere else (no observer, no
    /// [`Output`], no copy), its standard error into a bounded zeroizing
    /// buffer that is never shown. The request must be `sensitive` (so the
    /// command record and the statistics are redacted) and carry no standard
    /// input. Only an SSH target serves it: a local target refuses, and the
    /// scripted target refuses it except in this crate's own unit tests.
    pub fn run_secret(&mut self, req: &ExecRequest, sink: &mut SecretSink) -> Result<SecretRun> {
        if !req.sensitive || req.stdin.is_some() {
            return Err(SinterError::apply(
                "internal error: a secret read must be a sensitive request without input",
            ));
        }
        sink.clear();
        match self {
            Executor::Local(_) => Err(SinterError::apply(
                "secret collection reads only over SSH; a local target is refused",
            )),
            Executor::Ssh(_) => {
                self.record(req);
                let Executor::Ssh(s) = self else {
                    unreachable!("matched above")
                };
                let wrap = s.wraps_sudo();
                let started = Instant::now();
                let r = s.exec_ssh_secret(req, wrap, sink);
                let shadow = r.as_ref().ok().map(|run| Output {
                    completion: run.completion.clone(),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                });
                s.stats.note(req, wrap, started.elapsed(), shadow.as_ref());
                r
            }
            #[cfg(test)]
            Executor::Fake(_) => {
                self.record(req);
                let Executor::Fake(f) = self else {
                    unreachable!("matched above")
                };
                Ok(f.run_secret(req, sink))
            }
            #[cfg(not(test))]
            Executor::Fake(_) => Err(SinterError::apply(
                "secret collection reads only over SSH; the scripted target is refused",
            )),
        }
    }

    /// Read a file the controller encrypts for a backup (DESIGN §40.13): like
    /// [`run_secret`](Self::run_secret), on every kind of target, because the
    /// bytes only ever go back encrypted.
    pub(crate) fn read_private(
        &mut self,
        req: &ExecRequest,
        sink: &mut SecretSink,
    ) -> Result<SecretRun> {
        if matches!(self, Executor::Ssh(_)) {
            return self.run_secret(req, sink);
        }
        if !req.sensitive || req.stdin.is_some() {
            return Err(SinterError::apply(
                "internal error: a secret read must be a sensitive request without input",
            ));
        }
        sink.clear();
        self.record(req);
        match self {
            Executor::Local(l) => l.read_private(req, sink),
            Executor::Fake(f) => {
                let mut out = f.run(req);
                let overflow = sink.push(&out.stdout) || out.stdout_truncated;
                zeroize::Zeroize::zeroize(&mut out.stdout);
                Ok(SecretRun {
                    completion: out.completion,
                    overflow,
                    stderr_len: out.stderr.len(),
                })
            }
            Executor::Ssh(_) => unreachable!("answered above"),
        }
    }

    /// [`run`](Self::run) with an observation-only consumer of the raw output
    /// chunks. The observer cannot change the request, the capture, the
    /// timeout, the completion classification or the statistics.
    ///
    /// The fake executor has no byte stream: it replays its scripted stdout and
    /// stderr to the observer in one chunk each, after the command "ran", so a
    /// scripted target can exercise a parser end to end. Nothing is replayed
    /// when the observer is `None`.
    ///
    /// For a command that only reads. It is not announced to the lock process:
    /// one that outlives its connection changes nothing, so a run cut off
    /// there does not keep the next one out. Whatever may change something
    /// goes through `run_mutating`.
    pub fn run_with_observer(
        &mut self,
        req: &ExecRequest,
        observer: Option<Arc<dyn ExecObserver>>,
    ) -> Result<Output> {
        self.dispatch(req, observer)
    }

    /// [`Self::run_with_observer`] for a command that may change something:
    /// not sent when the lock of this run is gone.
    pub(crate) fn run_mutating(
        &mut self,
        req: &ExecRequest,
        observer: Option<Arc<dyn ExecObserver>>,
    ) -> Result<Output> {
        self.lock_mark("B");
        if self.apply_lock_lost() {
            return Err(crate::applylock::lost());
        }
        match self {
            Executor::Local(l) => l.mutations += 1,
            Executor::Ssh(s) => s.mutations += 1,
            Executor::Fake(f) => f.mutations += 1,
        }
        let out = self.dispatch(req, observer);
        self.mark_end(out.as_ref().map(|o| &o.completion));
        out
    }

    /// Tell the lock process that a command has ended, or that this is not
    /// known.
    fn mark_end(&mut self, ended: std::result::Result<&Completion, &SinterError>) {
        let unknown = match ended {
            Ok(c) => matches!(c, Completion::Indeterminate { started: true, .. }),
            Err(e) => e.kind == crate::error::ErrorKind::Indeterminate,
        };
        self.lock_mark(if unknown { "L" } else { "E" });
    }

    fn dispatch(
        &mut self,
        req: &ExecRequest,
        observer: Option<Arc<dyn ExecObserver>>,
    ) -> Result<Output> {
        self.record(req);
        match self {
            Executor::Local(l) => match observer {
                // The no-observer fast path: unchanged local execution.
                None => l.run(req),
                Some(observer) => {
                    let wrap = l.wraps_sudo();
                    l.run_with_observer(req, wrap, Some(observer))
                }
            },
            Executor::Ssh(s) => {
                let wrap = s.wraps_sudo();
                s.run_with_observer(req, wrap, observer)
            }
            Executor::Fake(f) => {
                let out = f.run(req);
                if let Some(observer) = observer.as_deref() {
                    observe(Some(observer), StreamKind::Stdout, &out.stdout);
                    observe(Some(observer), StreamKind::Stderr, &out.stderr);
                }
                Ok(out)
            }
        }
    }

    /// The statistics handle of the active executor (see [`ExecStatsHandle`]).
    pub fn stats_handle(&self) -> ExecStatsHandle {
        match self {
            Executor::Local(l) => l.stats.clone(),
            Executor::Ssh(s) => s.stats.clone(),
            Executor::Fake(f) => f.stats.clone(),
        }
    }

    /// The full audit log of raw command invocations performed by this executor.
    /// This is an internal facility used to verify that plan performs no
    /// mutation operations.
    pub fn log(&self) -> Vec<CommandRecord> {
        match self {
            Executor::Local(l) => l.log.clone(),
            Executor::Ssh(s) => s.log.clone(),
            Executor::Fake(f) => f.log.clone(),
        }
    }

    /// The seconds a scripted target has recorded as waited (its clock):
    /// `None` for a real target, whose waits really sleep.
    pub fn fake_clock_secs(&self) -> Option<u64> {
        match self {
            Executor::Fake(f) => Some(f.target.manager.net.waited),
            _ => None,
        }
    }

    /// The scripted filesystem as it is now (test support): `None` for a real
    /// target or a scripted target without a modeled filesystem.
    pub fn fake_fs(&self) -> Option<crate::fakesys::FakeFs> {
        match self {
            Executor::Fake(f) => f.target.fs.clone(),
            _ => None,
        }
    }

    /// The scripted PostgreSQL server as it is now (test support): `None` for
    /// a real target or when the scripted server is not running.
    pub fn fake_pg(&self) -> Option<crate::fakesys::FakePostgres> {
        match self {
            Executor::Fake(f) if f.target.pg.running => Some(f.target.pg.clone()),
            _ => None,
        }
    }

    /// Run a diagnostic command as the connected target user, never through
    /// `sudo`, even when `--sudo` was requested. Used only to settle why the
    /// first command through the wrapper failed (see
    /// [`diagnose_sudo_probe_failure`]); the log and statistics say it was not
    /// a sudo command.
    pub fn run_without_sudo(&mut self, req: &ExecRequest) -> Result<Output> {
        self.record_with(req, false);
        match self {
            Executor::Local(l) => l.run_with(req, false),
            Executor::Ssh(s) => s.run_with(req, false),
            Executor::Fake(f) => Ok(f.run_with(req, false)),
        }
    }

    fn record(&mut self, req: &ExecRequest) {
        let sudo = self.wraps_sudo();
        self.record_with(req, sudo);
    }

    fn record_with(&mut self, req: &ExecRequest, sudo: bool) {
        // DESIGN §31.4: no logger may receive raw sensitive values. When the
        // request is sensitive, store only a non-reconstructable placeholder.
        let rec = if req.sensitive {
            CommandRecord {
                program: "[redacted]".to_string(),
                args: vec!["[redacted]".to_string()],
                env: BTreeMap::from([("[redacted]".to_string(), "[redacted]".to_string())]),
                sudo,
                sensitive: true,
                timeout_secs: req.timeout_secs,
            }
        } else {
            CommandRecord {
                program: req.program.clone(),
                // The constant staging script is named by its digest (FS-2).
                args: crate::fsstage::loggable_args(&req.args),
                env: req.env.clone(),
                sudo,
                sensitive: false,
                timeout_secs: req.timeout_secs,
            }
        };
        match self {
            Executor::Local(l) => l.log.push(rec),
            Executor::Ssh(s) => s.log.push(rec),
            Executor::Fake(f) => f.log.push(rec),
        }
    }

    /// Run a command and require a zero exit status. Used for target-side
    /// helper operations where a non-zero status is an error.
    pub fn run_ok(&mut self, req: &ExecRequest) -> Result<Output> {
        let out = self.run(req)?;
        match out.completion {
            Completion::Exited(0) => Ok(out),
            Completion::Exited(c) => Err(SinterError::apply(format!(
                "target command {} failed with exit code {}",
                req.program, c
            ))),
            Completion::Signaled(s) => Err(SinterError::apply(format!(
                "target command {} terminated by signal {}",
                req.program, s
            ))),
            Completion::Indeterminate { reason, .. } => Err(SinterError::indeterminate(format!(
                "target command {} did not complete: {}",
                req.program, reason
            ))),
        }
    }

    /// The target execution identity the invocation is treated as having.
    /// With --sudo this is root: every command is sent as `sudo -n -u root`
    /// (see [`SUDO_WRAPPER_ARGS`]), so sudo runs it as root or refuses it.
    /// The uid of a wrapped command is not measured; it is whatever sudo was
    /// asked for. Otherwise it is the connected/local target user (measured).
    pub fn target_identity(&mut self) -> Result<(u32, u32, String)> {
        if self.is_sudo() {
            return Ok((0, 0, crate::paths::ROOT_HOME.to_string()));
        }
        match self {
            Executor::Local(l) => {
                let uid = unsafe { libc::getuid() };
                let gid = unsafe { libc::getgid() };
                // Resolve HOME from the account database using argv-only
                // operations; never trust the ambient controller environment.
                let home = resolve_local_home(uid)?;
                l.home = home.clone();
                Ok((uid, gid, home))
            }
            Executor::Fake(f) => Ok((f.target.uid, f.target.gid, f.target.home.clone())),
            Executor::Ssh(s) => {
                let uid = run_simple(s, "/usr/bin/id", &["-u"])?
                    .trim()
                    .parse::<u32>()
                    .map_err(|_| SinterError::connect("could not determine target uid"))?;
                let gid = run_simple(s, "/usr/bin/id", &["-g"])?
                    .trim()
                    .parse::<u32>()
                    .map_err(|_| SinterError::connect("could not determine target gid"))?;
                Ok((uid, gid, s.home.clone()))
            }
        }
    }
}

/// Resolve a local uid's home directory from the account database without
/// consulting `$HOME`. Uses `getent passwd <uid>`.
pub fn resolve_local_home(uid: u32) -> Result<String> {
    let out = std::process::Command::new("/usr/bin/getent")
        .args(["passwd", &uid.to_string()])
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .output()
        .map_err(|e| SinterError::connect(format!("cannot query account database: {}", e)))?;
    if !out.status.success() {
        return Err(SinterError::connect(format!(
            "could not resolve account record for uid {}",
            uid
        )));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let fields: Vec<&str> = text.trim().split(':').collect();
    if fields.len() >= 6 && !fields[5].is_empty() {
        Ok(fields[5].to_string())
    } else {
        Err(SinterError::connect(format!(
            "could not resolve home directory for uid {}",
            uid
        )))
    }
}

fn run_simple(s: &mut SshExecutor, program: &str, args: &[&str]) -> Result<String> {
    let mut req = ExecRequest::new(program);
    req.args = args.iter().map(|s| s.to_string()).collect();
    let out = s.run(&req)?;
    match out.completion {
        Completion::Exited(0) => Ok(String::from_utf8_lossy(&out.stdout).to_string()),
        _ => Err(SinterError::connect(format!(
            "target command {} did not complete successfully",
            program
        ))),
    }
}

// ---------------------------------------------------------------------------
// Local execution
// ---------------------------------------------------------------------------

pub struct LocalExecutor {
    pub sudo: bool,
    /// The controller process is root, so `--sudo` needs no wrapper.
    pub root_direct: bool,
    pub home: String,
    pub log: Vec<CommandRecord>,
    stats: ExecStatsHandle,
    holder: Option<LocalHolder>,
    lock: LockState,
    /// Commands sent that may change something.
    mutations: u64,
    /// Test seam: make the next `try_wait` after dispatch fail with this error.
    #[cfg(test)]
    wait_fault: Option<std::io::ErrorKind>,
}

impl LocalExecutor {
    pub fn new(sudo: bool) -> Result<Self> {
        // Resolve the default working directory before capability probes run.
        // The controller environment is never used for target execution.
        let home = if sudo {
            crate::paths::ROOT_HOME.to_string()
        } else {
            resolve_local_home(unsafe { libc::getuid() })?
        };
        Ok(LocalExecutor {
            sudo,
            // Effective uid of this very process, from the operating system.
            root_direct: sudo && unsafe { libc::geteuid() } == 0,
            home,
            log: Vec::new(),
            stats: ExecStatsHandle::default(),
            holder: None,
            lock: LockState::None,
            mutations: 0,
            #[cfg(test)]
            wait_fault: None,
        })
    }

    fn wraps_sudo(&self) -> bool {
        self.sudo && !self.root_direct
    }

    fn run(&mut self, req: &ExecRequest) -> Result<Output> {
        let wrap = self.wraps_sudo();
        self.run_with(req, wrap)
    }

    fn run_with(&mut self, req: &ExecRequest, wrap: bool) -> Result<Output> {
        self.run_with_observer(req, wrap, None)
    }

    fn run_with_observer(
        &mut self,
        req: &ExecRequest,
        wrap: bool,
        observer: Option<Arc<dyn ExecObserver>>,
    ) -> Result<Output> {
        let started = Instant::now();
        let result = self.exec_local(req, wrap, observer);
        self.stats
            .note(req, wrap, started.elapsed(), result.as_ref().ok());
        result
    }

    fn exec_local(
        &mut self,
        req: &ExecRequest,
        wrap: bool,
        observer: Option<Arc<dyn ExecObserver>>,
    ) -> Result<Output> {
        let deadline = Instant::now() + Duration::from_secs(req.timeout_secs.max(1));
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        let (program, args) = self.wrap(req, wrap);
        let mut cmd = Command::new(&program);
        cmd.args(&args);
        cmd.env_clear();
        for (k, v) in &req.env {
            cmd.env(k, v);
        }
        let cwd = req.cwd.clone().unwrap_or_else(|| {
            if self.sudo {
                crate::paths::ROOT_HOME.to_string()
            } else {
                self.home.clone()
            }
        });
        // The controller process must not be forced into a target-only cwd
        // (e.g. /root) that it cannot access; the target-side `env -i -C`
        // establishes the child working directory. When a recipe supplies an
        // explicit cwd the controller runs from a root directory it can access.
        if wrap {
            cmd.current_dir("/");
        } else {
            // An explicit cwd is part of the command contract. Do not silently
            // replace an unusable requested directory with a fallback.
            cmd.current_dir(&cwd);
        }
        cmd.stdin(if req.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        // Put the child in its own process group so a timeout can terminate the
        // entire descendant tree, not only the direct child.
        cmd.process_group(0);

        let mut child = cmd.spawn().map_err(|e| {
            if wrap && e.kind() == std::io::ErrorKind::NotFound {
                // The program that could not be started is the wrapper itself.
                SinterError::connect(SUDO_MISSING_MESSAGE)
            } else {
                SinterError::apply(format!("failed to start {}: {}", req.program, e))
            }
        })?;
        let pgid = child.id() as i32;
        self.tell_group(pgid);

        if let Some(input) = &req.stdin {
            if let Some(mut si) = child.stdin.take() {
                let data = zeroize::Zeroizing::new(input.clone());
                std::thread::spawn(move || {
                    let _ = si.write_all(&data);
                });
            }
        }

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let cap = MAX_CAPTURE;
        let out_observer = observer.clone();
        let err_observer = observer;
        let out_handle = std::thread::spawn(move || {
            read_capped(stdout_pipe, cap, out_observer, StreamKind::Stdout)
        });
        let err_handle = std::thread::spawn(move || {
            read_capped(stderr_pipe, cap, err_observer, StreamKind::Stderr)
        });

        // One bounded deadline covers spawn, execution, pipe drain, and wait.
        #[cfg(test)]
        let mut injected = self.wait_fault.take();
        let outcome = wait_for_child(
            &mut || {
                #[cfg(test)]
                if let Some(kind) = injected.take() {
                    return Err(std::io::Error::from(kind));
                }
                child.try_wait()
            },
            deadline,
            Duration::from_millis(10),
        );
        if matches!(outcome, WaitOutcome::TimedOut) {
            // Kill the whole process group; a direct-child kill may leave
            // grandchildren holding the pipes open.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        let (status, wait_failure) = match outcome {
            WaitOutcome::Exited(s) => (Some(s), None),
            WaitOutcome::TimedOut => (None, None),
            WaitOutcome::WaitFailed(e) => (None, Some(e.to_string())),
        };

        // Join the reader threads with a bounded grace period. If a descendant
        // escaped the process group and still holds a pipe, we must not block
        // past the deadline: detach the reader and report indeterminate.
        let mut join_budget = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::from_millis(200))
            .min(Duration::from_secs(2));
        if join_budget.is_zero() {
            join_budget = Duration::from_millis(200);
        }
        let (stdout, out_trunc) = join_with_budget(out_handle, join_budget);
        let (stderr, err_trunc) = join_with_budget(err_handle, join_budget);

        let completion = match (status, wait_failure) {
            (Some(s), _) => classify_status(&s),
            // The command was dispatched and the controller can no longer
            // learn how it ended (RW-068). This is not "failed, nothing
            // changed": the command may be running, finished, or half done.
            // Report it as a started-but-unknown completion, like a timeout,
            // so the resource layer records a possible change and never
            // retries the command. The process group is not killed: a failed
            // wait proves nothing about whether the group id still belongs to
            // this child.
            (None, Some(why)) => Completion::Indeterminate {
                started: true,
                reason: format!("failed to wait for child after dispatch: {}", why),
            },
            (None, None) => Completion::Indeterminate {
                started: true,
                reason: format!("timeout of {}s elapsed after dispatch", req.timeout_secs),
            },
        };

        Ok(Output {
            completion,
            stdout,
            stderr,
            stdout_truncated: out_trunc,
            stderr_truncated: err_trunc,
        })
    }
}

impl LocalExecutor {
    /// [`Executor::read_private`] on this machine: standard output goes into
    /// the sink and nowhere else, standard error nowhere.
    fn read_private(&mut self, req: &ExecRequest, sink: &mut SecretSink) -> Result<SecretRun> {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        let started = Instant::now();
        let deadline = started + Duration::from_secs(req.timeout_secs.max(1));
        let wrap = self.wraps_sudo();
        let (program, args) = self.wrap(req, wrap);
        let mut child = Command::new(&program)
            .args(&args)
            .env_clear()
            .envs(&req.env)
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|e| SinterError::apply(format!("failed to start {}: {e}", req.program)))?;
        self.tell_group(child.id() as i32);
        let mut pipe = child.stdout.take();
        let mut own = std::mem::replace(sink, SecretSink::new(0, 0)?);
        let reader = std::thread::spawn(move || {
            let mut chunk = zeroize::Zeroizing::new([0u8; 8192]);
            let mut bad = pipe.is_none();
            while let Some(p) = pipe.as_mut() {
                match p.read(&mut chunk[..]) {
                    Ok(0) => break,
                    Ok(n) => bad |= own.push(&chunk[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        bad = true;
                        break;
                    }
                }
            }
            (own, bad)
        });
        let outcome = wait_for_child(&mut || child.try_wait(), deadline, Duration::from_millis(5));
        let completion = match outcome {
            WaitOutcome::Exited(s) => classify_status(&s),
            _ => {
                // SAFETY: the child leads its own process group.
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
                let _ = child.kill();
                let _ = child.wait();
                Completion::Indeterminate {
                    started: true,
                    reason: "the read did not end in time".to_string(),
                }
            }
        };
        let (own, overflow) = reader
            .join()
            .map_err(|_| SinterError::apply("the file could not be read"))?;
        *sink = own;
        let shadow = Output {
            completion: completion.clone(),
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        };
        self.stats.note(req, wrap, started.elapsed(), Some(&shadow));
        Ok(SecretRun {
            completion,
            overflow,
            stderr_len: 0,
        })
    }
}

/// Whether an apply holds its lock on the target (`crate::applylock`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockState {
    /// None was asked for, or it has ended.
    None,
    Held,
    Lost,
}

/// The lock process of a local run: a child with a pipe. It ends when the
/// pipe does, whatever ends the controller.
struct LocalHolder {
    child: std::process::Child,
    stdin: Option<std::process::ChildStdin>,
    lines: std::sync::mpsc::Receiver<String>,
}

impl LocalHolder {
    fn tell(&mut self, mark: &str) -> bool {
        matches!(self.child.try_wait(), Ok(None))
            && self
                .stdin
                .as_mut()
                .is_some_and(|p| p.write_all(format!("{mark}\n").as_bytes()).is_ok())
    }

    fn answer(&self, deadline: Instant) -> Option<String> {
        loop {
            let left = deadline.checked_duration_since(Instant::now())?;
            let line = self.lines.recv_timeout(left).ok()?;
            if crate::applylock::answer_text(&line).is_some() {
                return Some(line);
            }
        }
    }

    fn end(mut self, budget: Duration) -> Option<String> {
        self.tell("Q").then_some(())?;
        self.answer(Instant::now() + budget)
    }
}

impl Drop for LocalHolder {
    /// Close the pipe and wait a moment, so that the lock is free when the
    /// caller goes on; never kill (the script still has to write its record).
    fn drop(&mut self) {
        self.stdin = None;
        let deadline = Instant::now() + Duration::from_secs(2);
        while matches!(self.child.try_wait(), Ok(None)) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl LocalExecutor {
    /// Tell the lock process the process group of the command that runs.
    fn tell_group(&mut self, pgid: i32) {
        if self.lock == LockState::Held
            && !self
                .holder
                .as_mut()
                .is_some_and(|h| h.tell(&format!("P {pgid}")))
        {
            self.lock = LockState::Lost;
        }
    }

    fn start_holder(&mut self, req: &ExecRequest, deadline: Instant) -> Result<Option<String>> {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        let (program, args) = self.wrap(req, self.wraps_sudo());
        let mut child = Command::new(&program)
            .args(&args)
            .env_clear()
            .envs(&req.env)
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            // Ctrl-C at the terminal ends the controller, not the lock.
            .process_group(0)
            .spawn()
            .map_err(|e| {
                crate::applylock::unavailable(&format!("{} did not start: {}", req.program, e))
            })?;
        let (tx, lines) = std::sync::mpsc::channel();
        if let Some(out) = child.stdout.take() {
            std::thread::spawn(move || {
                use std::io::BufRead;
                for l in std::io::BufReader::new(out.take(64 * 1024)).lines() {
                    if !l.is_ok_and(|l| tx.send(l).is_ok()) {
                        break;
                    }
                }
            });
        }
        let h = LocalHolder {
            stdin: child.stdin.take(),
            child,
            lines,
        };
        let answer = h.answer(deadline);
        self.holder = Some(h);
        Ok(answer)
    }
}

/// How waiting for a dispatched child ended.
enum WaitOutcome {
    Exited(std::process::ExitStatus),
    TimedOut,
    /// `try_wait` itself failed after the child had been started.
    WaitFailed(std::io::Error),
}

/// Poll `try_wait` until the child exits, the deadline passes (the caller
/// then kills and reaps it), or polling itself fails. Kept separate from
/// `exec_local` so the failure branch can be driven deterministically.
fn wait_for_child(
    try_wait: &mut dyn FnMut() -> std::io::Result<Option<std::process::ExitStatus>>,
    deadline: Instant,
    poll: Duration,
) -> WaitOutcome {
    loop {
        match try_wait() {
            Ok(Some(s)) => return WaitOutcome::Exited(s),
            Ok(None) => {
                if Instant::now() >= deadline {
                    return WaitOutcome::TimedOut;
                }
                std::thread::sleep(poll);
            }
            Err(e) => return WaitOutcome::WaitFailed(e),
        }
    }
}

/// Join a reader thread, but never block longer than `budget`. If the budget
/// elapses, the thread is detached and we return what was collected so far.
fn join_with_budget(
    handle: std::thread::JoinHandle<(Vec<u8>, bool)>,
    budget: Duration,
) -> (Vec<u8>, bool) {
    use std::sync::mpsc;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let result = handle.join().unwrap_or_default();
        let _ = tx.send(result);
    });
    match rx.recv_timeout(budget) {
        Ok(v) => v,
        Err(_) => (Vec::new(), true),
    }
}

fn classify_status(status: &std::process::ExitStatus) -> Completion {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = status.code() {
        Completion::Exited(code)
    } else if let Some(sig) = status.signal() {
        Completion::Signaled(sig)
    } else {
        Completion::Indeterminate {
            started: true,
            reason: "child exited without a status code".to_string(),
        }
    }
}

impl LocalExecutor {
    /// Build the argv actually invoked. When sudo is enabled the program is run
    /// through non-interactive sudo that is asked for root explicitly
    /// ([`SUDO_WRAPPER_ARGS`]) and a clean `env -i` baseline, so the
    /// environment contract is identical to SSH and sudo either runs the
    /// command as root or refuses it.
    fn wrap(&self, req: &ExecRequest, wrap: bool) -> (String, Vec<String>) {
        if wrap {
            let cwd = req
                .cwd
                .clone()
                .unwrap_or_else(|| crate::paths::ROOT_HOME.to_string());
            let mut args: Vec<String> = SUDO_WRAPPER_ARGS.iter().map(|a| a.to_string()).collect();
            args.push("/usr/bin/env".to_string());
            args.push("-i".to_string());
            args.push("-C".to_string());
            args.push(cwd);
            for (k, v) in &req.env {
                args.push(format!("{}={}", k, v));
            }
            args.push(req.program.clone());
            args.extend(req.args.clone());
            ("/usr/bin/sudo".to_string(), args)
        } else {
            (req.program.clone(), req.args.clone())
        }
    }
}

fn read_capped<R: Read + Send + 'static>(
    pipe: Option<R>,
    cap: usize,
    observer: Option<Arc<dyn ExecObserver>>,
    stream: StreamKind,
) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut truncated = false;
    if let Some(mut r) = pipe {
        let mut tmp = [0u8; 8192];
        loop {
            match r.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    // The observer sees every chunk, including bytes beyond the
                    // capture cap: detail must not stop at 1 MiB just because
                    // the capture did.
                    observe(observer.as_deref(), stream, &tmp[..n]);
                    if buf.len() >= cap {
                        truncated = true;
                        continue;
                    }
                    let room = cap - buf.len();
                    let take = n.min(room);
                    buf.extend_from_slice(&tmp[..take]);
                    if take < n {
                        truncated = true;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    // A read error is not a clean EOF: the capture is incomplete
                    // and must fail closed rather than be treated as complete.
                    truncated = true;
                    break;
                }
            }
        }
    }
    (buf, truncated)
}

// ---------------------------------------------------------------------------
// SSH execution
// ---------------------------------------------------------------------------

/// Finite setup budget covering TCP connect, handshake, auth, and HOME
/// resolution. DESIGN §22 requires every remote operation to be bounded; setup
/// is a separate finite budget from the per-command operation deadline.
const SSH_SETUP_BUDGET_SECS: u64 = 60;

/// The patch level of the bundled libssh2 (vendor/libssh2-sys/SINTER-PATCH.md)
/// that Sinter's exit classification relies on.
const LIBSSH2_SINTER_PATCH_LEVEL: std::os::raw::c_int = 3;

/// Refuse to use SSH unless the linked libssh2 is the bundled one carrying the
/// Sinter exit-status patches (A-D1, Owner #84 H-01). An unpatched libssh2
/// does not define the marker, so it cannot even be linked; a different level
/// stops the connection before any network traffic.
fn require_patched_libssh2() -> Result<()> {
    // SAFETY: a plain C function without arguments or side effects.
    let level = unsafe { libssh2_sys::libssh2_sinter_exit_patch_level() };
    if level == LIBSSH2_SINTER_PATCH_LEVEL {
        Ok(())
    } else {
        Err(SinterError::connect(format!(
            "the linked libssh2 carries Sinter exit-status patch level {}, but {} is required; refusing to use SSH",
            level, LIBSSH2_SINTER_PATCH_LEVEL
        )))
    }
}
/// Maximum captured bytes for HOME detection output.
const DETECT_HOME_MAX: usize = 4096;

pub struct SshExecutor {
    pub sudo: bool,
    /// The connected user is root (learned from the target at connect), so
    /// `--sudo` needs no wrapper.
    pub root_direct: bool,
    session: ssh2::Session,
    pub home: String,
    pub log: Vec<CommandRecord>,
    stats: ExecStatsHandle,
    /// SHA-256 (hex) of the verified host key blob (DESIGN §43.4).
    host_key_sha256: String,
    /// The type of the verified host key (`ssh-ed25519`, ...), if known.
    host_key_algorithm: Option<String>,
    user: String,
    /// The configuration this connection was made with, for the new
    /// connection of the runtime-first probe (DESIGN §43.6).
    cfg: Box<SshConfig>,
    /// The channel of the lock process, on this very connection.
    holder: Option<ssh2::Channel>,
    lock: LockState,
    /// Commands sent that may change something.
    mutations: u64,
}

impl Drop for SshExecutor {
    /// End the SSH session explicitly (SSH_MSG_DISCONNECT) instead of only
    /// closing the socket: behind a port forwarder that does not pass the TCP
    /// close on (Lima's host agent), the target's sshd otherwise keeps an idle
    /// session per run until the forwarder stops answering. Best effort and
    /// bounded: the result is ignored and a stalled peer cannot delay the
    /// process by more than the short timeout.
    fn drop(&mut self) {
        if self.holder.is_some() {
            // The run ended early: release, so that the next one finds the
            // lock free. Best effort; the script ends with the connection.
            let _ = self.end_holder(Duration::from_secs(2));
        }
        self.session.set_timeout(2000);
        let _ = self.session.disconnect(
            Some(ssh2::DisconnectCode::ByApplication),
            "sinter: done",
            None,
        );
    }
}

impl SshExecutor {
    pub fn connect(cfg: &SshConfig, sudo: bool) -> Result<Self> {
        require_patched_libssh2()?;
        let setup_deadline = Instant::now() + Duration::from_secs(SSH_SETUP_BUDGET_SECS);
        let tcp = connect_tcp_bounded(&cfg.host, cfg.port, setup_deadline)?;
        let remaining = setup_remaining(setup_deadline)?;
        let sock_timeout = Some(remaining.min(Duration::from_secs(30)));
        tcp.set_read_timeout(sock_timeout).map_err(|e| {
            SinterError::connect(format!("cannot set SSH socket read timeout: {}", e))
        })?;
        tcp.set_write_timeout(sock_timeout).map_err(|e| {
            SinterError::connect(format!("cannot set SSH socket write timeout: {}", e))
        })?;
        let mut session = ssh2::Session::new()
            .map_err(|e| SinterError::connect(format!("cannot create SSH session: {}", e)))?;
        session.set_tcp_stream(tcp);
        // Restrict every negotiated algorithm category to Sinter's SSH
        // policy before the handshake. Fails closed: if the policy cannot
        // be installed, no connection is attempted.
        apply_ssh_algorithm_policy(&session, cfg)?;
        // Configure the libssh2 timeout before any blocking handshake call so
        // the handshake itself cannot hang past the setup budget.
        let handshake_timeout = setup_remaining(setup_deadline)?;
        session.set_timeout(handshake_timeout.as_millis().clamp(1, u32::MAX as u128) as u32);
        session.handshake().map_err(|e| {
            SinterError::connect(format!(
                "SSH handshake with {}:{} failed: {}",
                cfg.host, cfg.port, e
            ))
        })?;

        // Host-key identity is the requested host string (or the OpenSSH
        // HostKeyAlias), never a resolved IP (SSH known_hosts semantics).
        verify_host_key(&session, cfg)?;

        let auth_timeout = setup_remaining(setup_deadline)?;
        session.set_timeout(auth_timeout.as_millis().clamp(1, u32::MAX as u128) as u32);
        let identities = identity_candidates(cfg);
        let mut attempts = AuthAttempts::default();
        let mut authed = try_agent_auth(&session, cfg, &identities, &mut attempts);
        if !authed {
            for id in &identities {
                let auth_timeout = setup_remaining(setup_deadline)?;
                session.set_timeout(auth_timeout.as_millis().clamp(1, u32::MAX as u128) as u32);
                if !id.exists() {
                    continue;
                }
                attempts.files.push(id.display().to_string());
                // No passphrase is ever supplied: Sinter is non-interactive.
                // An encrypted key is usable only through ssh-agent.
                if session
                    .userauth_pubkey_file(&cfg.user, None, id, None)
                    .is_ok()
                    && session.authenticated()
                {
                    authed = true;
                    break;
                }
            }
        }
        if !authed {
            return Err(SinterError::connect(format!(
                "SSH authentication failed for {}@{} ({})",
                cfg.user,
                cfg.host,
                attempts.describe()
            )));
        }

        let stats = ExecStatsHandle::default();
        let home = if sudo {
            crate::paths::ROOT_HOME.to_string()
        } else {
            let started = Instant::now();
            let looked_up = detect_home(&session, &cfg.user, setup_deadline);
            stats.note_connect("getent", started.elapsed(), looked_up.is_ok());
            looked_up?
        };

        // `--sudo`: ask the target who the connected user is, without sudo. A
        // root login needs no wrapper (and no sudo binary). Learned from the
        // target, never from the controller; costs one connect-phase command,
        // as the HOME lookup does for a login without `--sudo`.
        let root_direct = if sudo {
            let started = Instant::now();
            let uid = detect_uid(&session, setup_deadline);
            stats.note_connect("id", started.elapsed(), uid.is_ok());
            uid? == 0
        } else {
            false
        };

        let host_key_algorithm = session
            .host_key()
            .map(|(_, t)| host_key_type_name(t).to_string());
        let host_key_sha256 = session
            .host_key()
            .map(|(k, _)| {
                use sha2::Digest;
                sha2::Sha256::digest(k)
                    .iter()
                    .map(|b| format!("{:02x}", b))
                    .collect::<String>()
            })
            .unwrap_or_default();
        Ok(SshExecutor {
            sudo,
            root_direct,
            session,
            home,
            log: Vec::new(),
            stats,
            host_key_sha256,
            host_key_algorithm,
            user: cfg.user.clone(),
            cfg: Box::new(cfg.clone()),
            holder: None,
            lock: LockState::None,
            mutations: 0,
        })
    }

    /// Start the lock script on a channel of its own and read its answer.
    fn start_holder(&mut self, req: &ExecRequest, deadline: Instant) -> Result<Option<String>> {
        let line = build_remote_command_with(req, self.sudo, self.wraps_sudo(), &self.home);
        let blocking = self.session.is_blocking();
        self.session.set_blocking(false);
        let started = channel_session_until(&mut self.session, deadline).and_then(|mut ch| {
            let r = exec_until(&mut ch, &line, deadline);
            self.holder = Some(ch);
            r
        });
        let answer = started.map(|()| self.holder_answer(deadline));
        self.session.set_blocking(blocking);
        answer.map_err(|e| crate::applylock::unavailable(&e.message))
    }

    /// The next answer line of the lock script (non-blocking session).
    fn holder_answer(&mut self, deadline: Instant) -> Option<String> {
        let fd = self.session.as_raw_fd();
        let ch = self.holder.as_mut()?;
        let (mut seen, mut tmp) = (Vec::new(), [0u8; 512]);
        while Instant::now() < deadline && seen.len() < 64 * 1024 {
            match ch.read(&mut tmp) {
                Ok(0) => return None,
                Ok(n) => seen.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    wait_readable_until(fd, deadline);
                    continue;
                }
                Err(_) => return None,
            }
            let text = String::from_utf8_lossy(&seen);
            let complete = text.rfind('\n').map_or("", |i| &text[..i]);
            if let Some(l) = complete
                .lines()
                .find(|l| crate::applylock::answer_text(l).is_some())
            {
                return Some(l.to_string());
            }
        }
        None
    }

    /// Every command needs a channel while the lock keeps one.
    fn needs_second_channel(&mut self) -> Result<()> {
        let blocking = self.session.is_blocking();
        self.session.set_blocking(false);
        let opened =
            channel_session_until(&mut self.session, Instant::now() + Duration::from_secs(20));
        let opened = opened.map(|ch| self.close_channel(ch, 5_000));
        self.session.set_blocking(blocking);
        opened.map_err(|_| {
            let _ = self.end_holder(Duration::from_secs(10));
            self.lock = LockState::None;
            self.session_free(Duration::from_secs(10));
            crate::applylock::unavailable(
                "its SSH server does not allow a second session on one connection, see MaxSessions",
            )
        })
    }

    /// Wait until the server gives a session again: it counts the one of the
    /// lock process until it has reaped it, a moment after the channel ended.
    fn session_free(&mut self, budget: Duration) {
        let deadline = Instant::now() + budget;
        let blocking = self.session.is_blocking();
        self.session.set_blocking(false);
        while Instant::now() < deadline {
            if let Ok(ch) = channel_session_until(&mut self.session, deadline) {
                self.close_channel(ch, 5_000);
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        self.session.set_blocking(blocking);
    }

    fn tell_holder(&mut self, mark: &str, budget: Duration) -> bool {
        let deadline = Instant::now() + budget;
        let fd = self.session.as_raw_fd();
        let blocking = self.session.is_blocking();
        self.session.set_blocking(false);
        let told = self.holder.as_mut().is_some_and(|ch| {
            // The script says nothing while it holds the lock: anything but
            // "nothing to read" means that it has ended.
            let quiet = matches!(ch.read(&mut [0u8; 16]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock);
            let line = format!("{mark}\n");
            let mut rest = line.as_bytes();
            while quiet && !rest.is_empty() {
                match ch.write(rest) {
                    Ok(0) => return false,
                    Ok(n) => rest = &rest[n..],
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        wait_readable_until(fd, deadline)
                    }
                    Err(_) => return false,
                }
            }
            quiet
        });
        self.session.set_blocking(blocking);
        told
    }

    fn end_holder(&mut self, budget: Duration) -> Option<String> {
        let deadline = Instant::now() + budget;
        let answer = if self.tell_holder("Q", budget) {
            let blocking = self.session.is_blocking();
            self.session.set_blocking(false);
            let a = self.holder_answer(deadline);
            self.session.set_blocking(blocking);
            a
        } else {
            None
        };
        self.drop_holder();
        answer
    }

    /// Close the lock channel; the script ends with it.
    fn drop_holder(&mut self) {
        if let Some(ch) = self.holder.take() {
            self.close_channel(ch, 2_000);
        }
    }

    /// Close a channel completely (libssh2 waits for the other side), with a
    /// time limit: one closed halfway would disturb the next command.
    fn close_channel(&self, mut ch: ssh2::Channel, millis: u32) {
        let (blocking, timeout) = (self.session.is_blocking(), self.session.timeout());
        self.session.set_blocking(true);
        self.session.set_timeout(millis);
        let _ = ch.close();
        drop(ch);
        self.session.set_timeout(timeout);
        self.session.set_blocking(blocking);
    }

    /// A new SSH connection with the same configuration (full host-key
    /// verification against known_hosts), running `/usr/bin/true` without
    /// sudo. True only when it connected and the command exited 0.
    fn probe_new_connection(&self) -> bool {
        match SshExecutor::connect(&self.cfg, false) {
            Ok(mut e) => {
                let req = ExecRequest::new("/usr/bin/true");
                matches!(e.run(&req), Ok(o) if o.completion == Completion::Exited(0))
            }
            Err(_) => false,
        }
    }

    /// Replace this session with a new connection made with the same
    /// configuration; the host key must be the one verified before.
    fn reconnect(&mut self) -> bool {
        match SshExecutor::connect(&self.cfg, self.sudo) {
            Ok(mut e) if e.host_key_sha256 == self.host_key_sha256 => {
                // The old session goes to `e` and is disconnected when it drops.
                // So does the lock channel. The lock is not taken again:
                // another run may have been there in between.
                if self.lock == LockState::Held {
                    self.lock = LockState::Lost;
                }
                std::mem::swap(&mut self.holder, &mut e.holder);
                std::mem::swap(&mut self.session, &mut e.session);
                true
            }
            _ => false,
        }
    }

    /// `SSH_CONNECTION` of this session (DESIGN §43.3): the one command
    /// Sinter runs without `env -i` after setup, fixed text, no sudo, a
    /// 10-second budget and a 512-byte bound. `None` when the variable is
    /// unset, the command fails or anything is unexpected.
    fn probe_ssh_connection(&mut self) -> Option<String> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let previous = self.session.timeout();
        self.session.set_timeout(10_000);
        let out = self.probe_ssh_connection_inner(deadline);
        self.session.set_timeout(previous);
        out
    }

    fn probe_ssh_connection_inner(&mut self, deadline: Instant) -> Option<String> {
        let mut ch = open_session(&self.session).ok()?;
        ch.exec("/usr/bin/printenv SSH_CONNECTION").ok()?;
        let mut s = Vec::new();
        let mut tmp = [0u8; 256];
        loop {
            if Instant::now() >= deadline {
                let _ = ch.close();
                return None;
            }
            match ch.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    if s.len() + n > 512 {
                        let _ = ch.close();
                        return None;
                    }
                    s.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    wait_readable_until(self.session.as_raw_fd(), deadline);
                }
                Err(_) => {
                    let _ = ch.close();
                    return None;
                }
            }
        }
        ch.wait_close().ok()?;
        if closed_channel_completion(&ch) != Completion::Exited(0) {
            return None;
        }
        let text = String::from_utf8(s).ok()?;
        let line = text.strip_suffix('\n').unwrap_or(&text);
        if line.contains('\n') || line.is_empty() {
            return None;
        }
        Some(line.to_string())
    }

    fn wraps_sudo(&self) -> bool {
        self.sudo && !self.root_direct
    }

    fn run(&mut self, req: &ExecRequest) -> Result<Output> {
        let wrap = self.wraps_sudo();
        self.run_with(req, wrap)
    }

    fn run_with(&mut self, req: &ExecRequest, wrap: bool) -> Result<Output> {
        self.run_with_observer(req, wrap, None)
    }

    fn run_with_observer(
        &mut self,
        req: &ExecRequest,
        wrap: bool,
        observer: Option<Arc<dyn ExecObserver>>,
    ) -> Result<Output> {
        let started = Instant::now();
        let result = self.exec_ssh(req, wrap, observer);
        self.stats
            .note(req, wrap, started.elapsed(), result.as_ref().ok());
        result
    }

    fn exec_ssh(
        &mut self,
        req: &ExecRequest,
        wrap: bool,
        observer: Option<Arc<dyn ExecObserver>>,
    ) -> Result<Output> {
        let deadline = Instant::now() + Duration::from_secs(req.timeout_secs.max(1));
        let line = build_remote_command_with(req, self.sudo, wrap, &self.home);
        self.session.set_blocking(false);
        let mut channel = match channel_session_until(&mut self.session, deadline) {
            Ok(ch) => ch,
            Err(e) => {
                // Channel open failed before exec dispatch. The remote command
                // was never started: this is a definite non-mutation, not
                // indeterminate completion.
                self.session.set_blocking(true);
                return Err(e);
            }
        };
        channel
            .handle_extended_data(ssh2::ExtendedData::Normal)
            .ok();
        if let Err(e) = exec_until(&mut channel, &line, deadline) {
            // Bound teardown by the residual deadline before any close/Drop
            // that could re-enter a blocking wait with a stale timeout.
            let residual = deadline
                .checked_duration_since(Instant::now())
                .unwrap_or(Duration::from_millis(100))
                .min(Duration::from_millis(500));
            self.session
                .set_timeout(residual.as_millis().clamp(1, u32::MAX as u128) as u32);
            let _ = channel.close();
            drop(channel);
            return Err(e);
        }

        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut out_trunc = false;
        let mut err_trunc = false;
        let mut stdout_eof = false;
        let mut stderr_eof = false;
        // Incremental stdin state for full-duplex progress. Writing all stdin
        // before draining can deadlock once the SSH channel window fills
        // (e.g. large payload to /bin/cat).
        // Borrowed, not copied: `ExecRequest` zeroizes its stdin when it is
        // dropped, and a per-call copy (with its zeroizing drop) put the cost
        // of copying and wiping the whole payload inside the operation
        // deadline (x86_64 gate T-8, 4 MiB payload).
        let stdin_data: Option<&[u8]> = req.stdin.as_deref();
        let mut stdin_off = 0usize;
        let mut stdin_eof_sent = false;

        let result: Result<()> = (|| {
            while !(stdout_eof && stderr_eof) {
                if Instant::now() >= deadline {
                    return Err(timed_out_after_dispatch(req.timeout_secs));
                }
                // Defensive: keep the session timeout at most one short slice
                // after dispatch. libssh2 consults it only for blocking waits,
                // which this non-blocking loop does not make; it bounds any
                // blocking path a future change might add. (The T-8 overshoot
                // on the emulated x86_64 gate came from a per-call zeroizing
                // stdin copy, removed separately.)
                bound_session_timeout(&self.session, deadline);
                let mut progressed = false;

                // Drain stdout/stderr while writing so backpressure cannot stall
                // a full-duplex command.
                if !stdout_eof {
                    match drain_stream(
                        &mut channel,
                        &mut out,
                        &mut out_trunc,
                        MAX_CAPTURE,
                        deadline,
                        observer.as_deref(),
                        StreamKind::Stdout,
                    ) {
                        Ok(0) => {
                            stdout_eof = true;
                            progressed = true;
                        }
                        Ok(_) => progressed = true,
                        Err(StreamErr::WouldBlock) => {}
                        Err(e) => {
                            return Err(stream_failure_after_dispatch(
                                e,
                                "stdout",
                                req.timeout_secs,
                            ));
                        }
                    }
                }
                #[cfg(test)]
                ssh_seam::before_stderr_pass(stdin_eof_sent, out.len());
                if !stderr_eof {
                    let mut st = channel.stderr();
                    match drain_stream(
                        &mut st,
                        &mut err,
                        &mut err_trunc,
                        MAX_CAPTURE,
                        deadline,
                        observer.as_deref(),
                        StreamKind::Stderr,
                    ) {
                        Ok(0) => {
                            stderr_eof = true;
                            progressed = true;
                        }
                        Ok(_) => progressed = true,
                        Err(StreamErr::WouldBlock) => {}
                        Err(e) => {
                            return Err(stream_failure_after_dispatch(
                                e,
                                "stderr",
                                req.timeout_secs,
                            ))
                        }
                    }
                }

                // Incremental stdin write / EOF under the same deadline.
                if !stdin_eof_sent {
                    match stdin_data {
                        Some(data) if stdin_off < data.len() => {
                            if Instant::now() >= deadline {
                                return Err(timed_out_after_dispatch(req.timeout_secs));
                            }
                            match channel.write(&data[stdin_off..]) {
                                Ok(0) => {
                                    return Err(SinterError::indeterminate(
                                        "SSH stdin write returned zero bytes after dispatch",
                                    ))
                                }
                                Ok(n) => {
                                    stdin_off += n;
                                    progressed = true;
                                    if stdin_off >= data.len() {
                                        send_stdin_eof(&mut channel, deadline).map_err(|e| {
                                            stdin_eof_failure_after_dispatch(e, req.timeout_secs)
                                        })?;
                                        stdin_eof_sent = true;
                                    }
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    // Channel window full: drain first, then retry.
                                }
                                Err(e) => {
                                    return Err(SinterError::indeterminate(format!(
                                        "SSH stdin write failed after dispatch: {}",
                                        e
                                    )))
                                }
                            }
                        }
                        _ => {
                            // No stdin payload (or already fully written path
                            // handled above): send EOF so commands like /bin/cat
                            // can terminate, matching local /dev/null semantics.
                            send_stdin_eof(&mut channel, deadline).map_err(|e| {
                                stdin_eof_failure_after_dispatch(e, req.timeout_secs)
                            })?;
                            stdin_eof_sent = true;
                            progressed = true;
                        }
                    }
                }

                if stdout_eof && stderr_eof {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(timed_out_after_dispatch(req.timeout_secs));
                }
                if !progressed {
                    wait_readable_until(self.session.as_raw_fd(), deadline);
                }
            }
            Ok(())
        })();

        if let Err(e) = result {
            if e.kind == crate::error::ErrorKind::Indeterminate {
                let _ = channel.close();
                // Keep non-blocking so Channel Drop cannot re-enter an
                // unbounded blocking wait past the operation deadline.
                return Ok(Output {
                    completion: Completion::Indeterminate {
                        started: true,
                        reason: e.message,
                    },
                    stdout: out,
                    stderr: err,
                    stdout_truncated: out_trunc,
                    stderr_truncated: err_trunc,
                });
            }
            let _ = channel.close();
            self.session.set_blocking(true);
            return Err(e);
        }

        // Bound channel close and exit-status collection by the same deadline.
        self.session.set_blocking(false);
        let mut close_confirmed = false;
        while Instant::now() < deadline {
            match channel.wait_close() {
                Ok(()) => {
                    close_confirmed = true;
                    break;
                }
                Err(e) if e.code() == ssh2::ErrorCode::Session(-37) => {
                    wait_readable_until(self.session.as_raw_fd(), deadline);
                }
                Err(_) => break,
            }
        }
        let (completion, _close_note) = if !close_confirmed {
            (
                close_unconfirmed(deadline, req.timeout_secs),
                Some("close unconfirmed".to_string()),
            )
        } else {
            let c = remote_completion_until(
                &mut channel,
                self.session.as_raw_fd(),
                deadline,
                req.timeout_secs,
            );
            (c, None)
        };
        // Restore a short residual timeout for Drop/teardown rather than an
        // unbounded blocking wait that could outlive the operation deadline.
        let residual = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::from_millis(100))
            .min(Duration::from_millis(500));
        self.session
            .set_timeout(residual.as_millis().clamp(1, u32::MAX as u128) as u32);
        self.session.set_blocking(true);
        drop(channel);

        Ok(Output {
            completion,
            stdout: out,
            stderr: err,
            stdout_truncated: out_trunc,
            stderr_truncated: err_trunc,
        })
    }
}

impl SshExecutor {
    /// The secret-read variant of `exec_ssh` (design §5.3): the same channel
    /// handling, deadline and completion rules; standard output goes only
    /// into `sink`, standard error only into a bounded zeroizing buffer that
    /// is dropped. No observer, no standard input (EOF is sent at once).
    fn exec_ssh_secret(
        &mut self,
        req: &ExecRequest,
        wrap: bool,
        sink: &mut SecretSink,
    ) -> Result<SecretRun> {
        let deadline = Instant::now() + Duration::from_secs(req.timeout_secs.max(1));
        let line = build_remote_command_with(req, self.sudo, wrap, &self.home);
        self.session.set_blocking(false);
        let mut channel = match channel_session_until(&mut self.session, deadline) {
            Ok(ch) => ch,
            Err(e) => {
                self.session.set_blocking(true);
                return Err(e);
            }
        };
        channel
            .handle_extended_data(ssh2::ExtendedData::Normal)
            .ok();
        if let Err(e) = exec_until(&mut channel, &line, deadline) {
            let residual = deadline
                .checked_duration_since(Instant::now())
                .unwrap_or(Duration::from_millis(100))
                .min(Duration::from_millis(500));
            self.session
                .set_timeout(residual.as_millis().clamp(1, u32::MAX as u128) as u32);
            let _ = channel.close();
            drop(channel);
            return Err(e);
        }
        let mut err = zeroize::Zeroizing::new(Vec::with_capacity(SECRET_STDERR_CAP));
        let mut err_len = 0usize;
        let mut overflow = false;
        let mut stdout_eof = false;
        let mut stderr_eof = false;
        let mut stdin_eof_sent = false;
        let result: Result<()> = (|| {
            while !(stdout_eof && stderr_eof) {
                if Instant::now() >= deadline {
                    return Err(timed_out_after_dispatch(req.timeout_secs));
                }
                bound_session_timeout(&self.session, deadline);
                let mut progressed = false;
                if !stdout_eof {
                    match drain_secret(
                        &mut channel,
                        Some(&mut *sink),
                        None,
                        &mut overflow,
                        deadline,
                    ) {
                        Ok(0) => {
                            stdout_eof = true;
                            progressed = true;
                        }
                        Ok(_) => progressed = true,
                        Err(StreamErr::WouldBlock) => {}
                        Err(StreamErr::Deadline) => {
                            return Err(timed_out_after_dispatch(req.timeout_secs));
                        }
                        Err(StreamErr::Other(_)) => {
                            return Err(SinterError::indeterminate(
                                "SSH read failed after dispatch",
                            ));
                        }
                    }
                }
                if !stderr_eof {
                    let mut st = channel.stderr();
                    let mut dummy = false;
                    match drain_secret(&mut st, None, Some(&mut err), &mut dummy, deadline) {
                        Ok(0) => {
                            stderr_eof = true;
                            progressed = true;
                        }
                        Ok(n) => {
                            err_len += n;
                            progressed = true;
                        }
                        Err(StreamErr::WouldBlock) => {}
                        Err(StreamErr::Deadline) => {
                            return Err(timed_out_after_dispatch(req.timeout_secs));
                        }
                        Err(StreamErr::Other(_)) => {
                            return Err(SinterError::indeterminate(
                                "SSH read failed after dispatch",
                            ));
                        }
                    }
                }
                if !stdin_eof_sent {
                    send_stdin_eof(&mut channel, deadline).map_err(|e| {
                        if e.kind() == std::io::ErrorKind::TimedOut {
                            timed_out_after_dispatch(req.timeout_secs)
                        } else {
                            SinterError::indeterminate("SSH stdin EOF failed after dispatch")
                        }
                    })?;
                    stdin_eof_sent = true;
                    progressed = true;
                }
                if stdout_eof && stderr_eof {
                    break;
                }
                if !progressed {
                    wait_readable_until(self.session.as_raw_fd(), deadline);
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            let _ = channel.close();
            if e.kind == crate::error::ErrorKind::Indeterminate {
                return Ok(SecretRun {
                    completion: Completion::Indeterminate {
                        started: true,
                        reason: e.message,
                    },
                    overflow,
                    stderr_len: err_len,
                });
            }
            self.session.set_blocking(true);
            return Err(e);
        }
        self.session.set_blocking(false);
        let mut close_confirmed = false;
        while Instant::now() < deadline {
            match channel.wait_close() {
                Ok(()) => {
                    close_confirmed = true;
                    break;
                }
                Err(e) if e.code() == ssh2::ErrorCode::Session(-37) => {
                    wait_readable_until(self.session.as_raw_fd(), deadline);
                }
                Err(_) => break,
            }
        }
        let completion = if !close_confirmed {
            close_unconfirmed(deadline, req.timeout_secs)
        } else {
            remote_completion_until(
                &mut channel,
                self.session.as_raw_fd(),
                deadline,
                req.timeout_secs,
            )
        };
        let residual = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::from_millis(100))
            .min(Duration::from_millis(500));
        self.session
            .set_timeout(residual.as_millis().clamp(1, u32::MAX as u128) as u32);
        self.session.set_blocking(true);
        drop(channel);
        Ok(SecretRun {
            completion,
            overflow,
            stderr_len: err_len,
        })
    }
}

fn setup_remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| SinterError::connect("SSH setup budget exceeded before operation completed"))
}

/// Send small packets at once (TCP_NODELAY), as OpenSSH does for a session.
///
/// Each remote command is a few small SSH messages in a row. Without this the
/// second one waits for the acknowledgement of the first, which the target
/// may hold back for about 40 ms. Only the timing of packets changes: a
/// system that refuses the option still gives a correct connection, so a
/// refusal is not an error.
fn send_without_delay(tcp: std::net::TcpStream) -> std::net::TcpStream {
    let _ = tcp.set_nodelay(true);
    tcp
}

/// Connect to host:port with a finite remaining setup budget. Supports IPv4
/// literals, IPv6 literals, `localhost`, and DNS hostnames. Multiple resolved
/// addresses share ONE budget; the budget is not reset per address.
fn connect_tcp_bounded(
    host: &str,
    port: u16,
    setup_deadline: Instant,
) -> Result<std::net::TcpStream> {
    use std::net::ToSocketAddrs;
    let addr = format!("{}:{}", host, port);
    // Fast path: literal socket address (IPv4/IPv6).
    if let Ok(sock) = addr.parse::<std::net::SocketAddr>() {
        let remaining = setup_remaining(setup_deadline)?;
        return std::net::TcpStream::connect_timeout(&sock, remaining)
            .map(send_without_delay)
            .map_err(|e| SinterError::connect(format!("cannot connect to {}: {}", addr, e)));
    }
    // Hostname path: resolve then try each address under the same budget.
    let addrs: Vec<std::net::SocketAddr> = addr
        .to_socket_addrs()
        .map_err(|e| SinterError::connect(format!("cannot resolve SSH address {}: {}", addr, e)))?
        .collect();
    if addrs.is_empty() {
        return Err(SinterError::connect(format!(
            "SSH address {} resolved to no endpoints",
            addr
        )));
    }
    let mut last_err: Option<std::io::Error> = None;
    for sock in addrs {
        let remaining = setup_remaining(setup_deadline)?;
        match std::net::TcpStream::connect_timeout(&sock, remaining) {
            Ok(tcp) => return Ok(send_without_delay(tcp)),
            Err(e) => last_err = Some(e),
        }
    }
    Err(SinterError::connect(format!(
        "cannot connect to {}: {}",
        addr,
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "all resolved addresses failed".to_string())
    )))
}

/// The completion of a channel whose close was not confirmed: the one
/// timeout message when the operation deadline has passed (N-1), else the
/// close failure itself.
fn close_unconfirmed(deadline: Instant, timeout_secs: u64) -> Completion {
    let reason = if Instant::now() >= deadline {
        timed_out_after_dispatch(timeout_secs).message
    } else {
        format!(
            "SSH channel close was not confirmed within {}s after dispatch",
            timeout_secs
        )
    };
    Completion::Indeterminate {
        started: true,
        reason,
    }
}

fn remote_completion_until(
    channel: &mut ssh2::Channel,
    fd: std::os::raw::c_int,
    deadline: Instant,
    timeout_secs: u64,
) -> Completion {
    loop {
        if Instant::now() >= deadline {
            return Completion::Indeterminate {
                started: true,
                reason: timed_out_after_dispatch(timeout_secs).message,
            };
        }
        match channel.exit_signal() {
            Err(e) if e.code() == ssh2::ErrorCode::Session(-37) => {
                wait_readable_until(fd, deadline);
            }
            reported => {
                let signal = reported
                    .map(|sig| sig.exit_signal)
                    .map_err(|e| e.to_string());
                // `ssh2::Channel::exit_status` never fails; it returns the
                // field libssh2 keeps (patched to start at -1).
                let status = channel.exit_status().unwrap_or(-1);
                return classify_remote_exit(signal, status);
            }
        }
    }
}

/// The completion of a closed channel, read in blocking mode (setup probes).
fn closed_channel_completion(ch: &ssh2::Channel) -> Completion {
    let signal = ch
        .exit_signal()
        .map(|s| s.exit_signal)
        .map_err(|e| e.to_string());
    classify_remote_exit(signal, ch.exit_status().unwrap_or(-1))
}

/// A short description of a setup probe's completion for error messages.
fn completion_summary(c: &Completion) -> String {
    match c {
        Completion::Exited(code) => format!("exit {}", code),
        Completion::Signaled(sig) => format!("terminated by signal {}", sig),
        Completion::Indeterminate { reason, .. } => format!("outcome unknown: {}", reason),
    }
}

/// The completion of a remote command from what the closed SSH channel
/// reported (A-D1, Owner #83). `signal` is the exit-signal name, `None` when
/// none was reported, or the error met while reading it; `status` is the exit
/// status libssh2 holds, -1 when no exit-status arrived.
///
/// - Any reported signal ends the command abnormally; a signal wins over a
///   status reported alongside it (contradictory reports are never success).
/// - A signal that cannot be read leaves the outcome unknown.
/// - Only a status in 0..=255 with no signal is an exit.
fn classify_remote_exit(
    signal: std::result::Result<Option<String>, String>,
    status: i32,
) -> Completion {
    match signal {
        Ok(Some(name)) => completion_from_exit_signal(&name),
        Ok(None) => completion_from_exit_status(status),
        Err(e) => Completion::Indeterminate {
            started: true,
            reason: format!("remote exit signal unavailable: {}", e),
        },
    }
}

/// The completion for an exit-signal the SSH server reported. A known name
/// is `Signaled`; any other name (unknown, empty, vendor-specific such as
/// OpenSSH's "SIG@openssh.com") still means the command was terminated
/// abnormally, but which signal is not known, so the completion is never
/// success: it is `Indeterminate` (started).
fn completion_from_exit_signal(name: &str) -> Completion {
    match parse_signal(name) {
        Some(signal) => Completion::Signaled(signal),
        None => {
            let shown: String = name.chars().take(64).flat_map(char::escape_debug).collect();
            Completion::Indeterminate {
                started: true,
                reason: format!(
                    "the remote command was terminated by a signal the SSH server reported as \"{}\", which Sinter does not recognise; it did not exit normally",
                    shown
                ),
            }
        }
    }
}

/// The completion for the exit status libssh2 holds for a closed channel
/// that reported no signal. The bundled libssh2 is patched to start the field
/// at -1 (vendor/libssh2-sys/SINTER-PATCH.md), so -1 means that no
/// exit-status arrived; any value outside 0..=255 cannot come from a process
/// exit. Neither is ever success.
fn completion_from_exit_status(code: i32) -> Completion {
    if (0..=255).contains(&code) {
        Completion::Exited(code)
    } else if code == -1 {
        Completion::Indeterminate {
            started: true,
            reason: "the SSH channel closed without an exit status or exit signal".to_string(),
        }
    } else if code == -2 {
        Completion::Indeterminate {
            started: true,
            reason: "the SSH server reported contradictory exit statuses".to_string(),
        }
    } else {
        Completion::Indeterminate {
            started: true,
            reason: format!(
                "the SSH server reported exit status {}, which is outside 0-255",
                code
            ),
        }
    }
}

fn detect_home(session: &ssh2::Session, user: &str, setup_deadline: Instant) -> Result<String> {
    // Resolve via the account database without relying on inherited HOME.
    // Bounded by the remaining setup budget and a finite capture size.
    let remaining = setup_remaining(setup_deadline)?;
    session.set_timeout(remaining.as_millis().clamp(1, u32::MAX as u128) as u32);
    let mut ch = open_session(session)
        .map_err(|e| SinterError::connect(format!("cannot open SSH channel: {}", e)))?;
    let cmd = format!("getent passwd {}", shell_quote(user));
    ch.exec(&cmd)
        .map_err(|e| SinterError::connect(format!("cannot query account database: {}", e)))?;
    let mut s = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        if Instant::now() >= setup_deadline {
            let _ = ch.close();
            return Err(SinterError::connect(
                "SSH setup budget exceeded while resolving HOME",
            ));
        }
        match ch.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                if s.len() + n > DETECT_HOME_MAX {
                    let _ = ch.close();
                    return Err(SinterError::connect(
                        "HOME detection output exceeded the capture bound",
                    ));
                }
                s.extend_from_slice(&tmp[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let remaining = setup_remaining(setup_deadline)?;
                wait_readable_until(session.as_raw_fd(), setup_deadline);
                let _ = remaining;
            }
            Err(e) => {
                let _ = ch.close();
                return Err(SinterError::connect(format!(
                    "HOME detection read failed: {}",
                    e
                )));
            }
        }
    }
    ch.wait_close()
        .map_err(|e| SinterError::connect(format!("HOME detection channel close failed: {}", e)))?;
    match closed_channel_completion(&ch) {
        Completion::Exited(0) => {}
        other => {
            return Err(SinterError::connect(format!(
                "could not resolve home directory for target user {} ({})",
                user,
                completion_summary(&other)
            )))
        }
    }
    let text = String::from_utf8(s)
        .map_err(|_| SinterError::connect("HOME detection output was not valid UTF-8"))?;
    let fields: Vec<&str> = text.trim().split(':').collect();
    if fields.len() >= 6 && !fields[5].is_empty() {
        Ok(fields[5].to_string())
    } else {
        Err(SinterError::connect(format!(
            "could not resolve home directory for target user {}",
            user
        )))
    }
}

/// The effective uid of the connected SSH user, asked of the target with
/// `id -u` and no sudo, bounded by the setup budget like the HOME lookup.
fn detect_uid(session: &ssh2::Session, setup_deadline: Instant) -> Result<u32> {
    let remaining = setup_remaining(setup_deadline)?;
    session.set_timeout(remaining.as_millis().clamp(1, u32::MAX as u128) as u32);
    let mut ch = open_session(session)
        .map_err(|e| SinterError::connect(format!("cannot open SSH channel: {}", e)))?;
    ch.exec("/usr/bin/id -u")
        .map_err(|e| SinterError::connect(format!("cannot determine the target user id: {}", e)))?;
    let mut s = Vec::new();
    let mut tmp = [0u8; 64];
    loop {
        if Instant::now() >= setup_deadline {
            let _ = ch.close();
            return Err(SinterError::connect(
                "SSH setup budget exceeded while determining the target user id",
            ));
        }
        match ch.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                if s.len() + n > 64 {
                    let _ = ch.close();
                    return Err(SinterError::connect(
                        "user id detection output exceeded the capture bound",
                    ));
                }
                s.extend_from_slice(&tmp[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                wait_readable_until(session.as_raw_fd(), setup_deadline);
            }
            Err(e) => {
                let _ = ch.close();
                return Err(SinterError::connect(format!(
                    "user id detection read failed: {}",
                    e
                )));
            }
        }
    }
    ch.wait_close().map_err(|e| {
        SinterError::connect(format!("user id detection channel close failed: {}", e))
    })?;
    match closed_channel_completion(&ch) {
        Completion::Exited(0) => {}
        other => {
            return Err(SinterError::connect(format!(
                "could not determine the target user id (id -u {})",
                completion_summary(&other)
            )))
        }
    }
    String::from_utf8_lossy(&s)
        .trim()
        .parse::<u32>()
        .map_err(|_| {
            SinterError::connect("could not determine the target user id (id -u printed no number)")
        })
}

enum StreamErr {
    WouldBlock,
    /// The operation deadline passed before the read (reported by the
    /// caller with [`timed_out_after_dispatch`], like every other check of
    /// the same deadline).
    Deadline,
    Other(String),
}

/// The one message of a remote command whose operation deadline passed after
/// dispatch (v1.21.0 report 19 N-1). The deadline is checked in several
/// places (top and bottom of the read loop, before each read, stdin write and
/// EOF, channel close, exit status); whichever notices first reports this.
fn timed_out_after_dispatch(timeout_secs: u64) -> SinterError {
    SinterError::indeterminate(format!(
        "remote command timed out after {}s after dispatch",
        timeout_secs
    ))
}

/// A stream read error after dispatch, as `exec_ssh` reports it.
fn stream_failure_after_dispatch(e: StreamErr, stream: &str, timeout_secs: u64) -> SinterError {
    match e {
        StreamErr::Deadline => timed_out_after_dispatch(timeout_secs),
        StreamErr::Other(m) => {
            SinterError::indeterminate(format!("SSH {} read failed after dispatch: {}", stream, m))
        }
        // Never an error: the caller handles it before coming here.
        StreamErr::WouldBlock => {
            SinterError::indeterminate(format!("SSH {} read would block after dispatch", stream))
        }
    }
}

/// A stdin EOF error after dispatch: the deadline gives the one timeout
/// message, anything else keeps its own.
fn stdin_eof_failure_after_dispatch(e: std::io::Error, timeout_secs: u64) -> SinterError {
    if e.kind() == std::io::ErrorKind::TimedOut {
        timed_out_after_dispatch(timeout_secs)
    } else {
        SinterError::indeterminate(format!("SSH stdin EOF failed after dispatch: {}", e))
    }
}

fn drain_stream<R: Read>(
    r: &mut R,
    sink: &mut Vec<u8>,
    truncated: &mut bool,
    cap: usize,
    deadline: Instant,
    observer: Option<&dyn ExecObserver>,
    stream: StreamKind,
) -> std::result::Result<usize, StreamErr> {
    let mut total = 0;
    let mut tmp = [0u8; 8192];
    loop {
        // A successful-progress read loop must still honor the operation
        // deadline; continuous output must not extend the bound.
        if Instant::now() >= deadline {
            return Err(StreamErr::Deadline);
        }
        match r.read(&mut tmp) {
            Ok(0) => return Ok(total),
            Ok(n) => {
                total += n;
                // Observed before the cap check: the observer must see the
                // whole stream, not only the part kept for the capture.
                observe(observer, stream, &tmp[..n]);
                if sink.len() >= cap {
                    *truncated = true;
                } else {
                    let room = cap - sink.len();
                    let take = n.min(room);
                    sink.extend_from_slice(&tmp[..take]);
                    if take < n {
                        *truncated = true;
                    }
                }
            }
            Err(e) => {
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    if total == 0 {
                        return Err(StreamErr::WouldBlock);
                    }
                    return Ok(total);
                }
                return Err(StreamErr::Other(e.to_string()));
            }
        }
    }
}

/// [`drain_stream`] for a secret read: into the sink (or a bounded discarded
/// buffer for standard error) through a zeroizing staging buffer, with no
/// observer. The staging buffer is zeroized on every exit (its `Drop`).
fn drain_secret<R: Read>(
    r: &mut R,
    sink: Option<&mut SecretSink>,
    stderr: Option<&mut zeroize::Zeroizing<Vec<u8>>>,
    overflow: &mut bool,
    deadline: Instant,
) -> std::result::Result<usize, StreamErr> {
    let mut total = 0;
    let mut tmp = zeroize::Zeroizing::new([0u8; 8192]);
    let mut sink = sink;
    let mut stderr = stderr;
    loop {
        if Instant::now() >= deadline {
            return Err(StreamErr::Deadline);
        }
        match r.read(&mut tmp[..]) {
            Ok(0) => return Ok(total),
            Ok(n) => {
                total += n;
                if let Some(s) = sink.as_deref_mut() {
                    if s.push(&tmp[..n]) {
                        *overflow = true;
                    }
                } else if let Some(e) = stderr.as_deref_mut() {
                    let room = SECRET_STDERR_CAP.saturating_sub(e.len());
                    let take = n.min(room).min(e.capacity() - e.len());
                    e.extend_from_slice(&tmp[..take]);
                }
            }
            Err(e) => {
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    if total == 0 {
                        return Err(StreamErr::WouldBlock);
                    }
                    return Ok(total);
                }
                return Err(StreamErr::Other("SSH read failed".into()));
            }
        }
    }
}

/// Send stdin EOF under the operation deadline. EAGAIN retries; other
/// failures are reported, never silently ignored.
///
/// Never call `Channel::flush()` here or before this call. In ssh2 0.9 it maps
/// to `libssh2_channel_flush_ex(channel, 0)`, which does not flush outgoing
/// stdin: it DISCARDS stdout that was already received but not yet read, so a
/// command could report exit 0 with empty or head-truncated stdout. libssh2
/// has no channel-level send buffer: a `write()` that returned `Ok(n)` has
/// already handed its whole packet to the socket, and EOF follows it on the
/// same ordered stream.
fn send_stdin_eof(channel: &mut ssh2::Channel, deadline: Instant) -> std::io::Result<()> {
    #[cfg(test)]
    ssh_seam::before_stdin_eof(channel.read_window().available);
    loop {
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "SSH stdin EOF deadline exceeded",
            ));
        }
        match channel.send_eof() {
            Ok(()) => return Ok(()),
            Err(e) if e.code() == ssh2::ErrorCode::Session(-37) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                return Err(std::io::Error::other(format!(
                    "SSH stdin EOF failed: {}",
                    e
                )))
            }
        }
    }
}

/// Test-only SSH timing seam (design option S1).
///
/// The whole module, and every call into it, exists only under `cfg(test)`:
/// a normal or release build contains no pause, no state and no hook call.
/// A test arms the seam for its own thread with [`ssh_seam::arm`]; the
/// returned guard disarms it and clears the recorded events on drop, including
/// when the test panics. Nothing happens unless a test armed it.
#[cfg(test)]
pub(crate) mod ssh_seam {
    use std::cell::{Cell, RefCell};
    use std::time::Duration;

    /// What the seam observed, in order, while armed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Event {
        /// Paused before a stderr pass while stdin EOF was not yet sent.
        /// `stdout_captured` is the stdout byte count read so far.
        PausedBeforeStderrPass { stdout_captured: usize },
        /// About to send stdin EOF. `queued_stdout` is the number of received
        /// but unread stdout bytes queued in the channel at that moment.
        BeforeStdinEof { queued_stdout: u32 },
    }

    thread_local! {
        static PAUSE: Cell<Option<Duration>> = const { Cell::new(None) };
        static EVENTS: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) };
    }

    /// Disarms the seam for this thread when dropped.
    pub(crate) struct Armed(());

    impl Drop for Armed {
        fn drop(&mut self) {
            PAUSE.with(|p| p.set(None));
            EVENTS.with(|e| e.borrow_mut().clear());
        }
    }

    /// Arm the seam on the current thread: pause `pause` before each stderr
    /// pass made while stdin EOF has not been sent, and record events.
    pub(crate) fn arm(pause: Duration) -> Armed {
        EVENTS.with(|e| e.borrow_mut().clear());
        PAUSE.with(|p| p.set(Some(pause)));
        Armed(())
    }

    /// Events recorded on this thread since it was armed.
    pub(crate) fn events() -> Vec<Event> {
        EVENTS.with(|e| e.borrow().clone())
    }

    pub(crate) fn before_stderr_pass(stdin_eof_sent: bool, stdout_captured: usize) {
        if stdin_eof_sent {
            return;
        }
        if let Some(d) = PAUSE.with(|p| p.get()) {
            EVENTS.with(|e| {
                e.borrow_mut()
                    .push(Event::PausedBeforeStderrPass { stdout_captured })
            });
            std::thread::sleep(d);
        }
    }

    pub(crate) fn before_stdin_eof(queued_stdout: u32) {
        if PAUSE.with(|p| p.get()).is_some() {
            EVENTS.with(|e| e.borrow_mut().push(Event::BeforeStdinEof { queued_stdout }));
        }
    }
}

fn wait_readable(fd: std::os::raw::c_int, timeout: Duration) {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = timeout.as_millis() as i32;
    unsafe {
        libc::poll(&mut pfd, 1, ms);
    }
}

fn wait_readable_until(fd: std::os::raw::c_int, deadline: Instant) {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or_default();
    if !remaining.is_zero() {
        wait_readable(fd, remaining.min(Duration::from_millis(200)));
    }
}

/// Longest single libssh2 wait after dispatch (see `exec_ssh`).
const IO_SLICE: Duration = Duration::from_millis(200);

/// Set the session timeout to the remaining budget, at most [`IO_SLICE`]
/// (at least 1 ms), so one call cannot outlast the operation deadline.
fn bound_session_timeout(session: &ssh2::Session, deadline: Instant) {
    let slice = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or_default()
        .min(IO_SLICE);
    session.set_timeout(slice.as_millis().clamp(1, u32::MAX as u128) as u32);
}

fn refresh_session_timeout(session: &ssh2::Session, deadline: Instant) -> Result<()> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| {
            // Callers distinguish pre-dispatch (apply/none) from post-dispatch
            // (indeterminate). Channel-open helpers use apply errors.
            SinterError::apply("SSH operation deadline exceeded before command dispatch")
        })?;
    let millis = remaining.as_millis().clamp(1, u32::MAX as u128) as u32;
    session.set_timeout(millis);
    Ok(())
}

/// How long a refused session is asked for again. A server counts a session
/// until it has reaped it, a moment after its channel ended, so with
/// `MaxSessions 1` the next command can come too early. Nothing was started on
/// a refused channel: asking again repeats no command.
const REOPEN: Duration = Duration::from_secs(2);

fn session_refused(e: &ssh2::Error) -> bool {
    // LIBSSH2_ERROR_CHANNEL_FAILURE
    e.code() == ssh2::ErrorCode::Session(-21)
}

/// Open a session on a blocking connection (connection setup).
fn open_session(session: &ssh2::Session) -> std::result::Result<ssh2::Channel, ssh2::Error> {
    let until = Instant::now() + REOPEN;
    loop {
        match session.channel_session() {
            Err(e) if session_refused(&e) && Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(50));
            }
            opened => return opened,
        }
    }
}

fn channel_session_until(session: &mut ssh2::Session, deadline: Instant) -> Result<ssh2::Channel> {
    let reopen_until = (Instant::now() + REOPEN).min(deadline);
    loop {
        if Instant::now() >= deadline {
            return Err(SinterError::apply(
                "SSH channel open timed out before command dispatch",
            ));
        }
        refresh_session_timeout(session, deadline)?;
        match session.channel_session() {
            Ok(channel) => return Ok(channel),
            Err(e) if e.code() == ssh2::ErrorCode::Session(-37) => {
                wait_readable_until(session.as_raw_fd(), deadline);
            }
            Err(e) if session_refused(&e) && Instant::now() < reopen_until => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                return Err(SinterError::apply(format!(
                    "cannot open SSH channel: {}",
                    e
                )))
            }
        }
    }
}

fn exec_until(channel: &mut ssh2::Channel, command: &str, deadline: Instant) -> Result<()> {
    loop {
        if Instant::now() >= deadline {
            return Err(SinterError::indeterminate(
                "SSH command dispatch deadline exceeded after channel open",
            ));
        }
        match channel.exec(command) {
            Ok(()) => return Ok(()),
            Err(e) if e.code() == ssh2::ErrorCode::Session(-37) => {
                if deadline <= Instant::now() {
                    return Err(SinterError::indeterminate(
                        "SSH command dispatch deadline exceeded",
                    ));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => {
                return Err(SinterError::indeterminate(format!(
                    "SSH command dispatch failed after connection: {}",
                    e
                )))
            }
        }
    }
}

fn parse_signal(name: &str) -> Option<i32> {
    let n = name.trim().to_ascii_uppercase();
    let n = n.strip_prefix("SIG").unwrap_or(&n);
    let table: &[(&str, i32)] = &[
        ("HUP", 1),
        ("INT", 2),
        ("QUIT", 3),
        ("ILL", 4),
        ("TRAP", 5),
        ("ABRT", 6),
        ("BUS", 7),
        ("FPE", 8),
        ("KILL", 9),
        ("USR1", 10),
        ("SEGV", 11),
        ("USR2", 12),
        ("PIPE", 13),
        ("ALRM", 14),
        ("TERM", 15),
        ("STKFLT", 16),
        ("CHLD", 17),
        ("CONT", 18),
        ("STOP", 19),
        ("TSTP", 20),
        ("TTIN", 21),
        ("TTOU", 22),
        ("URG", 23),
        ("XCPU", 24),
        ("XFSZ", 25),
        ("VTALRM", 26),
        ("PROF", 27),
        ("WINCH", 28),
        ("IO", 29),
        ("PWR", 30),
        ("SYS", 31),
    ];
    table.iter().find(|(k, _)| *k == n).map(|(_, v)| *v)
}

/// Load the selected known_hosts file into a libssh2 collection.
fn load_known_hosts(session: &ssh2::Session, cfg: &SshConfig) -> Result<ssh2::KnownHosts> {
    let mut known = session
        .known_hosts()
        .map_err(|e| SinterError::connect(format!("cannot read known hosts: {}", e)))?;
    known
        .read_file(&cfg.known_hosts, ssh2::KnownHostFileKind::OpenSSH)
        .map_err(|e| {
            SinterError::connect(format!(
                "cannot read known_hosts file {}: {}",
                cfg.known_hosts.display(),
                e
            ))
        })?;
    Ok(known)
}

/// The exact known_hosts identity for a connection (DESIGN §19): default
/// port uses `host`; a non-default port uses `[host]:port` only. `host` is the
/// OpenSSH `HostKeyAlias` when one is configured.
pub fn known_hosts_identity(host: &str, port: u16, alias: Option<&str>) -> String {
    let name = alias.unwrap_or(host);
    if port == 22 {
        name.to_string()
    } else {
        format!("[{}]:{}", name, port)
    }
}

fn cfg_identity(cfg: &SshConfig) -> String {
    known_hosts_identity(&cfg.host, cfg.port, cfg.host_key_alias.as_deref())
}

/// The distinct keys a known_hosts file holds for the connection identity of
/// `host`/`port` (hashed entries included, matched by libssh2): each as
/// (wire key type, SHA-256 hex of the key blob). Reads the file only; no
/// connection is made. Used by the tunnel-apply runner to require that the
/// key it will negotiate is exactly the pinned one (ADR 0007, audit M-2).
pub fn known_host_keys(known_hosts: &Path, host: &str, port: u16) -> Result<Vec<(String, String)>> {
    use sha2::Digest;
    let session = ssh2::Session::new()
        .map_err(|e| SinterError::connect(format!("cannot create an SSH session: {}", e)))?;
    let mut known = session
        .known_hosts()
        .map_err(|e| SinterError::connect(format!("cannot read known hosts: {}", e)))?;
    known
        .read_file(known_hosts, ssh2::KnownHostFileKind::OpenSSH)
        .map_err(|e| {
            SinterError::connect(format!(
                "cannot read known_hosts file {}: {}",
                known_hosts.display(),
                e
            ))
        })?;
    let identity = known_hosts_identity(host, port, None);
    let entries = known
        .iter()
        .map_err(|e| SinterError::connect(format!("cannot enumerate known hosts: {}", e)))?;
    let mut out: Vec<(String, String)> = Vec::new();
    for h in &entries {
        let Some(blob) = crate::targetfs::b64_decode(h.key()) else {
            continue;
        };
        let Some(t) = ssh_key_type(&blob) else {
            continue;
        };
        if !matches!(known.check(&identity, &blob), ssh2::CheckResult::Match) {
            continue;
        }
        let sha = sha2::Sha256::digest(&blob)
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>();
        if !out.iter().any(|(_, x)| *x == sha) {
            out.push((t.to_string(), sha));
        }
    }
    Ok(out)
}

/// SSH wire key type (`ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa`, ...)
/// from a public key blob.
pub fn ssh_key_type(blob: &[u8]) -> Option<&str> {
    let len = u32::from_be_bytes(blob.get(0..4)?.try_into().ok()?) as usize;
    std::str::from_utf8(blob.get(4..4 + len)?).ok()
}

/// Host-key algorithm names that can present a key of `key_type`.
fn hostkey_algorithms_for(key_type: &str) -> Vec<&str> {
    match key_type {
        "ssh-rsa" => vec!["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"],
        other => vec![other],
    }
}

/// Order the allowed host-key algorithms so those for already-known key
/// types come first (OpenSSH behavior), keeping the policy order within
/// each group. Without this, libssh2 negotiates ECDSA first and a host
/// enrolled only with its Ed25519 or RSA key is reported as a key mismatch.
/// Ordering never widens trust: the presented key must still match
/// known_hosts exactly, and nothing outside `allowed` is ever offered.
pub fn hostkey_preference(known_types: &[String], allowed: &[&str]) -> String {
    let mut first: Vec<&str> = Vec::new();
    for t in known_types {
        for alg in hostkey_algorithms_for(t) {
            if allowed.contains(&alg) && !first.contains(&alg) {
                first.push(alg);
            }
        }
    }
    let rest = allowed.iter().copied().filter(|a| !first.contains(a));
    first
        .iter()
        .copied()
        .chain(rest)
        .collect::<Vec<_>>()
        .join(",")
}

// SSH algorithm policy. This is security policy, not tuning.
//
// Each negotiated category gets a positive allowlist, so the legacy
// algorithms that the bundled libssh2 still offers by default (1024-bit
// and SHA-1 key exchange, SHA-1 `ssh-rsa` host-key signatures, CBC, RC4,
// Blowfish, CAST and 3DES ciphers, MD5, SHA-1 and RIPEMD-160 MACs) can
// never be negotiated. There is deliberately no option to re-enable them.
//
// Every name must be supported by the linked libssh2 (a unit test checks
// this): libssh2 silently drops names it does not know. The supported
// targets run OpenSSH 8.7 or later, whose default configurations offer
// algorithms from every list. Changing a list needs a security and
// interoperability review.
//
// libssh2 adds its own KEX extensions (`ext-info-c` and the Terrapin
// countermeasure `kex-strict-c-v00@openssh.com`) to any KEX preference, so
// they are not listed here. Compression is not configured: the build
// supports only `none`.

/// Key exchange. Group exchange requests at least 2048-bit groups.
pub const SSH_KEX_ALGORITHMS: &[&str] = &[
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256",
];

/// Host-key signature algorithms. RSA host keys use rsa-sha2-*, never the
/// SHA-1 `ssh-rsa` signature. Certificate types are omitted: known_hosts
/// verification cannot validate host certificates.
pub const SSH_HOSTKEY_ALGORITHMS: &[&str] = &[
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-ed25519",
    "rsa-sha2-512",
    "rsa-sha2-256",
];

/// Ciphers (both directions): AEAD first, then CTR. No CBC or stream ciphers.
pub const SSH_CIPHERS: &[&str] = &[
    "chacha20-poly1305@openssh.com",
    "aes256-gcm@openssh.com",
    "aes128-gcm@openssh.com",
    "aes256-ctr",
    "aes192-ctr",
    "aes128-ctr",
];

/// MACs (both directions), used with the CTR ciphers: encrypt-then-MAC
/// first, SHA-2 only.
pub const SSH_MACS: &[&str] = &[
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha2-256",
    "hmac-sha2-512",
];

/// Install one category's preference list. Any failure is an error; the
/// session must then not be used.
fn set_algorithm_pref(
    session: &ssh2::Session,
    method: ssh2::MethodType,
    category: &str,
    prefs: &str,
) -> Result<()> {
    session.method_pref(method, prefs).map_err(|e| {
        SinterError::connect(format!(
            "cannot apply the SSH {} algorithm policy: {}",
            category, e
        ))
    })
}

/// Restrict key exchange, host key, cipher and MAC negotiation to the
/// allowlists above, with host-key types already in known_hosts first.
fn apply_ssh_algorithm_policy(session: &ssh2::Session, cfg: &SshConfig) -> Result<()> {
    let known = load_known_hosts(session, cfg)?;
    let types = known_key_types(&known, &cfg_identity(cfg))?;
    let hostkeys = hostkey_preference(&types, SSH_HOSTKEY_ALGORITHMS);
    set_algorithm_pref(session, ssh2::MethodType::HostKey, "host key", &hostkeys)?;
    apply_fixed_algorithm_policy(session)
}

/// The categories whose lists do not depend on known_hosts.
fn apply_fixed_algorithm_policy(session: &ssh2::Session) -> Result<()> {
    let ciphers = SSH_CIPHERS.join(",");
    let macs = SSH_MACS.join(",");
    set_algorithm_pref(
        session,
        ssh2::MethodType::Kex,
        "key exchange",
        &SSH_KEX_ALGORITHMS.join(","),
    )?;
    set_algorithm_pref(session, ssh2::MethodType::CryptCs, "cipher", &ciphers)?;
    set_algorithm_pref(session, ssh2::MethodType::CryptSc, "cipher", &ciphers)?;
    set_algorithm_pref(session, ssh2::MethodType::MacCs, "MAC", &macs)?;
    set_algorithm_pref(session, ssh2::MethodType::MacSc, "MAC", &macs)
}

/// Key types recorded in known_hosts for the connection identity, including
/// hashed (`|1|...`) entries: each distinct stored key is tested against the
/// exact identity through libssh2's own matcher.
fn known_key_types(known: &ssh2::KnownHosts, identity: &str) -> Result<Vec<String>> {
    let entries = known
        .iter()
        .map_err(|e| SinterError::connect(format!("cannot enumerate known hosts: {}", e)))?;
    let mut seen_keys: Vec<String> = Vec::new();
    let mut types: Vec<String> = Vec::new();
    for h in &entries {
        let k = h.key().to_string();
        if seen_keys.contains(&k) {
            continue;
        }
        seen_keys.push(k.clone());
        let Some(blob) = crate::targetfs::b64_decode(&k) else {
            continue;
        };
        let Some(t) = ssh_key_type(&blob) else {
            continue;
        };
        if types.iter().any(|x| x == t) {
            continue;
        }
        if matches!(known.check(identity, &blob), ssh2::CheckResult::Match) {
            types.push(t.to_string());
        }
    }
    Ok(types)
}

/// Base64 keys listed on `@revoked` marker lines. libssh2 has no marker
/// support, so revocation is enforced here: a presented key that appears on
/// any `@revoked` line is refused regardless of its host pattern (stricter
/// than, never weaker than, OpenSSH).
pub fn revoked_keys(known_hosts_text: &str) -> Vec<String> {
    known_hosts_text
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            if f.next()? != "@revoked" {
                return None;
            }
            let _hosts = f.next()?;
            let _type = f.next()?;
            Some(f.next()?.to_string())
        })
        .collect()
}

fn verify_host_key(session: &ssh2::Session, cfg: &SshConfig) -> Result<()> {
    let known = load_known_hosts(session, cfg)?;
    let (key, _key_type) = session
        .host_key()
        .ok_or_else(|| SinterError::connect("server did not present a host key"))?;
    let identity = cfg_identity(cfg);
    let presented = crate::targetfs::b64_encode(key);

    let raw = std::fs::read(&cfg.known_hosts).map_err(|e| {
        SinterError::connect(format!(
            "cannot read known_hosts file {}: {}",
            cfg.known_hosts.display(),
            e
        ))
    })?;
    let text = String::from_utf8_lossy(&raw);
    if revoked_keys(&text).contains(&presented) {
        return Err(SinterError::connect(format!(
            "SSH host key for {} is marked @revoked in {}",
            identity,
            cfg.known_hosts.display()
        )));
    }

    // Exact-identity lookup (libssh2 `check` without a port performs no
    // portless fallback), covering plain and hashed entries alike. A
    // portless `host` entry therefore never authorizes a non-default port,
    // and an explicit matching-identity mismatch is never bypassed by
    // another host form (DESIGN §19).
    match known.check(&identity, key) {
        ssh2::CheckResult::Match => Ok(()),
        ssh2::CheckResult::Mismatch => {
            let presented_type = ssh_key_type(key).unwrap_or("unknown");
            let known_types = known_key_types(&known, &identity).unwrap_or_default();
            let detail = if known_types.iter().any(|t| t == presented_type) {
                String::new()
            } else {
                format!(
                    "; the server presented a {} key and known_hosts only records {} for this host",
                    presented_type,
                    known_types.join(", ")
                )
            };
            Err(SinterError::connect(format!(
                "SSH host key mismatch for {} (possible man-in-the-middle){}",
                identity, detail
            )))
        }
        ssh2::CheckResult::NotFound => Err(SinterError::connect(format!(
            "SSH host key for {} is not present in {}; enrollment is not automatic",
            identity,
            cfg.known_hosts.display()
        ))),
        ssh2::CheckResult::Failure => Err(SinterError::connect(format!(
            "cannot check SSH host key for {} against {}",
            identity,
            cfg.known_hosts.display()
        ))),
    }
}

/// Private key files to try: the configured list, or the built-in defaults.
fn identity_candidates(cfg: &SshConfig) -> Vec<PathBuf> {
    if !cfg.identity_files.is_empty() {
        return cfg.identity_files.clone();
    }
    match std::env::var_os("HOME") {
        Some(home) => {
            let h = PathBuf::from(home);
            DEFAULT_IDENTITY_FILES
                .iter()
                .map(|n| h.join(".ssh").join(n))
                .collect()
        }
        None => Vec::new(),
    }
}

/// Built-in default key files when neither the CLI, a targets file, nor the
/// OpenSSH client configuration names any.
pub const DEFAULT_IDENTITY_FILES: &[&str] = &["id_ed25519", "id_ecdsa", "id_rsa"];

/// What authentication tried, for a truthful failure message. Never holds
/// key material or the agent socket path.
#[derive(Default)]
struct AuthAttempts {
    agent: Option<String>,
    files: Vec<String>,
}

impl AuthAttempts {
    fn describe(&self) -> String {
        let agent = self
            .agent
            .clone()
            .unwrap_or_else(|| "agent: not used".to_string());
        let files = if self.files.is_empty() {
            "no key file found".to_string()
        } else {
            format!("key files tried: {}", self.files.join(", "))
        };
        format!(
            "{}; {}; encrypted private keys are usable only through ssh-agent (ssh-add)",
            agent, files
        )
    }
}

/// Public key blob of `<identity>.pub`, when present and well-formed.
fn identity_public_blob(identity: &Path) -> Option<Vec<u8>> {
    let mut p = identity.as_os_str().to_owned();
    p.push(".pub");
    let text = std::fs::read_to_string(PathBuf::from(p)).ok()?;
    let b64 = text.split_whitespace().nth(1)?;
    crate::targetfs::b64_decode(b64)
}

/// ssh-agent authentication. Agent keys matching a configured identity file
/// are offered first (OpenSSH order); with `identities_only`, only those.
fn try_agent_auth(
    session: &ssh2::Session,
    cfg: &SshConfig,
    identities: &[PathBuf],
    attempts: &mut AuthAttempts,
) -> bool {
    use crate::engine::AgentSource;
    if cfg.agent == AgentSource::Disabled {
        attempts.agent = Some("agent: disabled by IdentityAgent none".to_string());
        return false;
    }
    let Ok(mut agent) = session.agent() else {
        attempts.agent = Some("agent: unavailable".to_string());
        return false;
    };
    if let AgentSource::Socket(p) = &cfg.agent {
        if agent.set_identity_path(p).is_err() {
            attempts.agent = Some("agent: unavailable".to_string());
            return false;
        }
    }
    if agent.connect().is_err() {
        attempts.agent = Some("agent: unavailable".to_string());
        return false;
    }
    let keys = match agent.list_identities().and_then(|_| agent.identities()) {
        Ok(k) => k,
        Err(_) => {
            let _ = agent.disconnect();
            attempts.agent = Some("agent: unavailable".to_string());
            return false;
        }
    };
    let wanted: Vec<Vec<u8>> = identities
        .iter()
        .filter_map(|p| identity_public_blob(p))
        .collect();
    let (preferred, others): (Vec<_>, Vec<_>) = keys
        .into_iter()
        .partition(|k| wanted.iter().any(|w| w.as_slice() == k.blob()));
    let order: Vec<_> = if cfg.identities_only {
        preferred
    } else {
        preferred.into_iter().chain(others).collect()
    };
    let mut offered = 0usize;
    let mut authed = false;
    for key in &order {
        offered += 1;
        if agent.userauth(&cfg.user, key).is_ok() && session.authenticated() {
            authed = true;
            break;
        }
    }
    let _ = agent.disconnect();
    attempts.agent = Some(format!(
        "agent: {} key(s) offered{}",
        offered,
        if cfg.identities_only {
            " (IdentitiesOnly)"
        } else {
            ""
        }
    ));
    authed
}

/// The arguments Sinter gives `/usr/bin/sudo` for every wrapped command, over
/// SSH and locally alike: non-interactive (`-n`), the target user named
/// explicitly (`-u root`) and an end of options (`--`). Without `-u root`,
/// sudo runs the command as the sudoers `runas_default` user, which is root
/// only by default; a site that sets another user would make `--sudo` run
/// every command as that user while Sinter treats the run as root. With it,
/// sudo runs the command as root or refuses (a refusal is named at connect,
/// see [`classify_sudo_failure`]). Sinter does not measure the uid of a
/// wrapped command: it relies on sudo honouring `-u root`.
pub const SUDO_WRAPPER_ARGS: [&str; 4] = ["-n", "-u", "root", "--"];

pub fn build_remote_command(req: &ExecRequest, sudo: bool, home: &str) -> String {
    build_remote_command_with(req, sudo, sudo, home)
}

/// `root_defaults`: `--sudo` was requested, so the default working directory
/// is root's. `wrap`: the command really goes through `sudo -n`; a target
/// user that is already root needs no wrapper, with the same environment and
/// working directory contract.
pub fn build_remote_command_with(
    req: &ExecRequest,
    root_defaults: bool,
    wrap: bool,
    home: &str,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    let cwd = req.cwd.clone().unwrap_or_else(|| {
        if root_defaults {
            crate::paths::ROOT_HOME.to_string()
        } else {
            home.to_string()
        }
    });
    parts.push(shell_quote("/usr/bin/env"));
    parts.push("-i".to_string());
    parts.push("-C".to_string());
    parts.push(shell_quote(&cwd));
    for (k, v) in &req.env {
        parts.push(shell_quote(&format!("{}={}", k, v)));
    }
    parts.push(shell_quote(&req.program));
    for a in &req.args {
        parts.push(shell_quote(a));
    }
    let env_cmd = parts.join(" ");
    if wrap {
        format!("/usr/bin/sudo {} {}", SUDO_WRAPPER_ARGS.join(" "), env_cmd)
    } else {
        env_cmd
    }
}

/// What `sudo -n` was seen to do when it did not run the wrapped command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SudoFailure {
    /// The sudo binary is not there.
    Missing,
    /// `sudo -n` reported that authentication would need a password (sudo-rs:
    /// interactive authentication). Seen on sudo 1.9.15p5 and 1.9.17p2: under
    /// `-n` sudo 1.9 says this for a rule that needs a password, and also for
    /// a user without a rule, for a rule that allows only another user or
    /// other commands, and for a rule without Runas_Spec under a non-root
    /// `runas_default`. Seen on sudo-rs 0.2.13: it said this for a rule that
    /// needs a password, and worded no rule, a rule for another user only and
    /// a rule for other commands only as a refusal (`NotAuthorized`). The
    /// sentences "a terminal is required to read the password" and "no tty
    /// present" are matched too but were not seen on the tested hosts. Other
    /// sudo versions were not checked.
    PasswordRequired,
    /// sudoers (or sudo-rs) refused the user.
    NotAuthorized,
    /// Any other failure, including output Sinter has no pattern for.
    Unrecognized,
}

/// Message of a missing sudo binary when it is learned from a failed start.
pub const SUDO_MISSING_MESSAGE: &str = "--sudo was requested, but sudo is not installed on the target (/usr/bin/sudo was not found): install sudo, or connect as root, which needs no sudo";

/// Classify the output of a command that ran through `sudo -n` and failed,
/// by sudo's own English sentences. Only a sentence that names the cause
/// counts: a message in general, an unknown sentence, a locale Sinter has no
/// pattern for, or an empty stderr is `Unrecognized` and is never guessed at.
pub fn classify_sudo_failure(out: &Output) -> SudoFailure {
    let code = match out.completion {
        Completion::Exited(c) => c,
        _ => return SudoFailure::Unrecognized,
    };
    let stderr = String::from_utf8_lossy(&out.stderr).to_lowercase();
    if (code == 127 || code == 126)
        && stderr.contains("/usr/bin/sudo")
        && (stderr.contains("not found") || stderr.contains("no such file"))
    {
        return SudoFailure::Missing;
    }
    const PASSWORD: [&str; 4] = [
        "a password is required",
        "interactive authentication is required",
        "a terminal is required to read the password",
        "no tty present and no askpass program specified",
    ];
    const REFUSED: [&str; 5] = [
        "is not in the sudoers file",
        "is not allowed to run sudo",
        "is not allowed to execute",
        "may not run sudo",
        "i'm afraid i can't do that",
    ];
    if PASSWORD.iter().any(|p| stderr.contains(p)) {
        return SudoFailure::PasswordRequired;
    }
    if REFUSED.iter().any(|p| stderr.contains(p)) {
        return SudoFailure::NotAuthorized;
    }
    SudoFailure::Unrecognized
}

/// The error for a failure that [`classify_sudo_failure`] names, or `None`.
/// Fixed texts only; nothing sudo printed is copied into them.
pub fn recognized_sudo_failure(out: &Output) -> Option<SinterError> {
    let text = match classify_sudo_failure(out) {
        SudoFailure::Missing => SUDO_MISSING_MESSAGE,
        SudoFailure::PasswordRequired => "--sudo was requested, but `sudo -n` reported that a password is required. Sinter runs sudo non-interactively and never asks for a password. This means that the sudoers rule for this user needs a password or, with sudo 1.9, that no rule lets this user run the command as root (no rule at all, a rule for another user only, or a rule for other commands only); the sentence does not say which. Allow this user to run commands as root without a password (a NOPASSWD rule that includes root), or connect as root",
        SudoFailure::NotAuthorized => "--sudo was requested, but sudoers does not allow this user to run commands as root: grant it in sudoers, or connect as root",
        SudoFailure::Unrecognized => return None,
    };
    Some(SinterError::connect(text))
}

/// A safe description of how a command ended: the exit status or signal only.
/// What the command wrote is never part of it.
fn describe_completion(out: &Output) -> String {
    match &out.completion {
        Completion::Exited(c) => format!("exit {}", c),
        Completion::Signaled(s) => format!("terminated by signal {}", s),
        Completion::Indeterminate { .. } => "did not complete".to_string(),
    }
}

/// The message of a real Linux-probe failure. It carries the exit status only
/// (an unreadable `/etc/os-release` makes `test` fail silently); the failing
/// command's stderr is deliberately not copied.
pub const LINUX_PROBE_MESSAGE: &str = "target does not appear to be a supported Linux system";

/// Why did the first command through `sudo -n` (the Linux probe, `test -r
/// /etc/os-release`) fail? It failed; that alone does not say whether sudo or
/// the command did, and `test`'s own failure looks exactly like a silent sudo
/// failure. This settles what can be settled and says "not identified" for the
/// rest.
///
/// 1. A sentence sudo is known to print (see [`classify_sudo_failure`]) names
///    the cause: sudo missing, a password needed, sudoers refusing.
/// 2. A command that did not complete (timeout, signal) is reported as that.
/// 3. Otherwise one diagnostic runs **without sudo**: the same `test -r` as
///    the plain target user, from `/`. It is not a retry through sudo, uses no
///    privilege and asks for no password. `/etc/os-release` is world-readable
///    on a Linux system, so:
///    * it succeeds: the user can read the file, so the first command failed
///      for a reason that lies in running through sudo (or as root). The
///      reason is not identified, and nothing is said about the operating
///      system;
///    * it fails with exit 1: the file is not readable by the user either, and
///      the Linux verdict stands (sudo is not blamed);
///    * anything else: not settled; reported as such.
///
/// The diagnostic runs only on this failure path, so a working `--sudo` run
/// costs nothing extra. `Err` is a transport error of the diagnostic itself.
pub fn diagnose_sudo_probe_failure(
    ex: &mut Executor,
    probe: &ExecRequest,
    failed: &Output,
) -> Result<SinterError> {
    if let Some(e) = recognized_sudo_failure(failed) {
        return Ok(e);
    }
    if !matches!(failed.completion, Completion::Exited(_)) {
        return Ok(SinterError::connect(format!(
            "--sudo was requested, but the first command run through sudo did not finish normally ({}). The cause was not identified",
            describe_completion(failed)
        )));
    }
    let mut diag = ExecRequest::new(&probe.program);
    diag.args = probe.args.clone();
    diag.env = probe.env.clone();
    diag.cwd = Some("/".to_string());
    let plain = ex.run_without_sudo(&diag)?;
    Ok(SinterError::connect(match plain.completion {
        Completion::Exited(0) => format!(
            "--sudo was requested, but the first command run through sudo failed ({}) although /etc/os-release is readable without sudo. The cause was not identified; this is not a statement that the target is not Linux",
            describe_completion(failed)
        ),
        Completion::Exited(1) => format!(
            "{} (/etc/os-release is not readable by the target user, checked with and without sudo)",
            LINUX_PROBE_MESSAGE
        ),
        _ => format!(
            "--sudo was requested, but the first command run through sudo failed ({}), and the check without sudo could not settle why ({}). The cause was not identified",
            describe_completion(failed),
            describe_completion(&plain)
        ),
    }))
}

/// POSIX single-quote escaping: exact argv preservation, no shell evaluation.
pub fn shell_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    let mut out = String::from("'");
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

// ---------------------------------------------------------------------------
// Scripted fake target (test support only)
// ---------------------------------------------------------------------------

/// Home directory of the scripted user of every [`FakeTarget`] preset (also
/// the canned targets of the MCP `sinter_plan` tool). A synthetic path below
/// `/var/empty` (the conventional empty, root-owned, non-account directory):
/// it names no real account and does not look like a user home path. Keep it
/// short: a non-sudo command carries the home twice (working directory and
/// `HOME`), and tests rely on the sudo wrapper still making a command longer.
pub const FAKE_HOME: &str = "/var/empty/fake";

/// A scripted in-process target used by tests. Selected through
/// `RunOptions::fake_target`; the CLI never constructs it.
///
/// The fake sits below the real execution boundary: platform detection,
/// backend selection, resource logic, result classification, sensitivity
/// redaction, and command recording all run production code. It answers only
/// the fixed command vocabulary the engine needs; filesystem helpers are not
/// modeled and fail honestly rather than fabricating state.
#[derive(Debug, Clone)]
pub struct FakeTarget {
    /// Content served for `/bin/cat /etc/os-release`.
    pub os_release: String,
    pub hostname: String,
    pub arch: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    /// Executables reported present by `test -x` capability probes.
    pub executables: std::collections::BTreeSet<String>,
    /// Executables a successful dnf/apt-get install of a package puts in
    /// place (package name -> paths). By default `attr` brings
    /// `/usr/bin/getfattr`; a test clears it for a package whose program
    /// stays missing.
    pub package_executables: BTreeMap<String, Vec<String>>,
    /// Installed package set as reported by `rpm -q`/`dpkg-query`; mutated
    /// by `dnf`/`apt-get` install/remove operations.
    pub packages: std::collections::BTreeSet<String>,
    /// unit name -> (LoadState, ActiveState, UnitFileState)
    pub services: BTreeMap<String, (String, String, String)>,
    /// Forced dnf/apt-get mutation completion, overriding the state
    /// transition. Does not apply to the dnf metadata-cache probe.
    pub manager_completion: Option<Completion>,
    /// Forced dnf/apt-get mutation output as a whole (completion, stdout,
    /// stderr). Wins over `manager_completion`.
    pub manager_output: Option<Output>,
    /// Forced completion for the `dnf -C repoquery` metadata-snapshot
    /// usability check; `None` derives the outcome from `dnf_repos`
    /// (DESIGN §27 fail-closed path tests).
    pub probe_completion: Option<Completion>,
    /// Overrides the complete output of the `dnf -C repoquery`
    /// metadata-snapshot usability check, so tests can model benign or
    /// unexpected stderr content on a successful check (R5-F04). Wins over
    /// `probe_completion`.
    pub dnf_probe_output: Option<Output>,
    /// Forced answer for a user program (an absolute path run by a `command`
    /// resource), instead of the default "success if declared present".
    /// Lets a test make a dispatched command end in any completion, for
    /// example the started-but-unknown one a failed wait produces.
    pub program_outputs: BTreeMap<String, Output>,
    /// Forced package-query completion.
    pub query_completion: Option<Completion>,
    /// Ordered complete package-query results (stdout, stderr, truncation
    /// flags included). Each query pops the front entry; when the queue is
    /// empty the configured `query_completion` or the package state applies.
    pub query_results: std::collections::VecDeque<Output>,
    /// Marker files (`with_marker_files`): `/usr/bin/touch -- PATH` creates
    /// one and `/usr/bin/stat -- PATH` reports it (exit 0) or its absence
    /// (exit 1). `None`: not modeled (the sample third-party plugin
    /// `example_marker`, v1.19.0 G-1 S7).
    pub marker_files: Option<std::collections::BTreeSet<String>>,
    /// Enabled dnf repositories as the fake models them — whether each
    /// repo's repodata and resolved mirror list are present in the local
    /// metadata cache snapshot.
    pub dnf_repos: Vec<DnfRepo>,
    /// Overrides the `dnf repolist -v` output, so tests can model truncated or
    /// malformed repository enumeration (R2-03).
    pub dnf_repolist_output: Option<Output>,
    /// Overrides the `dnf makecache` answer — the metadata-cache refresh
    /// Sinter runs when the private snapshot proves the host's cache
    /// incomplete. When unset the invocation populates every modeled
    /// repository's repodata and mirror list (a successful `dnf makecache`),
    /// so the rebuilt snapshot verifies; an override models a refresh that
    /// fails or does not change the cache.
    pub dnf_makecache_output: Option<Output>,
    /// Overrides the cache-only `dnf install --assumeno` transaction table,
    /// so tests can model truncated, malformed, or ambiguous transactions
    /// (R2-03/R2-04).
    pub dnf_dry_run_output: Option<Output>,
    /// Overrides the `dnf install --downloadonly` payload-transport answer
    /// as a whole, so tests can model a failed download — the payload set
    /// the run leaves behind is then whatever `snap_rpm_listing` reports.
    pub dnf_downloadonly_output: Option<Output>,
    /// Extra `(stdout, stderr)` the fake `dnf install --downloadonly`
    /// payload transport prints while still registering the payloads it
    /// delivered. Models DNF's non-TTY download meter lines for progress
    /// tests without changing the payload bookkeeping.
    pub dnf_downloadonly_progress: Option<(String, String)>,
    /// Extra `(stdout, stderr)` the fake `dnf -y install/remove` mutation
    /// prints. Models DNF's non-TTY transaction display for progress tests;
    /// the state transition and completion are unchanged.
    pub dnf_mutation_progress: Option<(String, String)>,
    /// Overrides the `dnf --version` answer. `None` models DNF4 (`4.14.0`)
    /// so existing DNF4 tests keep their behavior; R2 tests set a DNF5
    /// `dnf5 version ...` answer.
    pub dnf_version_output: Option<Output>,
    /// Overrides the `dnf remove --assumeno` preview answer. `None` leaves
    /// preview unsupported (existing tests do not run it).
    pub dnf_remove_preview_results: std::collections::VecDeque<Output>,
    /// Ordered `rpm -qa` answers used by the R2 removal gate (A/B/C/D).
    pub rpm_qa_results: std::collections::VecDeque<Output>,
    /// Scripted `dpkg` / `rpm` answers for the exact-target removal path:
    /// versions, requirements between installed packages, package-script
    /// failures and a concurrent installer. Defaults model a healthy host.
    pub pkgdb: crate::fakepkg::FakePkgDb,
    /// Overrides the `find <snap> -name '*.rpm'` payload listing, so tests
    /// can model a missing, unexpected or misplaced payload file. When
    /// unset, the listing is the payloads the fake's download-only
    /// invocation placed in the snapshot.
    pub snap_rpm_listing: Option<String>,
    /// Ordered `rpm -qp` answers (payload identity queries). Each query
    /// pops the front entry; when the queue is empty the identity is
    /// derived from the queried file's own name.
    pub rpm_qp_results: std::collections::VecDeque<Output>,
    /// Overrides the `find <snap> -mindepth 1 -maxdepth 2` listing, so tests
    /// can model similar repository IDs or multiple cached hash directories
    /// (R2-04).
    pub snapshot_listing: Option<String>,
    /// Overrides the `find /var/cache/dnf -mindepth 1 -maxdepth 1 -print0`
    /// answer — the raw stdout bytes the live-cache enumeration yields, so
    /// tests can model NUL-framing defects, invalid UTF-8, duplicate entries
    /// and non-child paths through the production control path (R4-F01).
    pub live_cache_find_output: Option<Output>,
    /// RPM file names the live metadata cache already holds, per repository
    /// cache directory. The snapshot copy is verbatim, so these land inside
    /// the private snapshot exactly as a real `cp -a` of `/var/cache/dnf`
    /// brings them over — the case a host with an earlier dnf transaction
    /// (or an unattended update) is in. The copy stays a no-op for every
    /// other kind of file: repodata, mirror lists and the repository
    /// directory layout are what the metadata completeness check reads, and
    /// they remain modeled by `dnf_repos` as before.
    pub live_cache_rpms: Vec<String>,
    /// Overrides the `find <snap> -type f -name '*.rpm' -print0` listing used
    /// to decide which copied payloads are discarded before the download, so
    /// tests can model a path outside the snapshot, an unnormalized path, a
    /// NUL-framing defect or an empty cache through the production control
    /// path. When unset, the listing is the payloads the copy modeled.
    pub snap_prune_rpm_listing: Option<String>,
    /// When true, removing the copied payloads inside the private snapshot
    /// fails, so the run must block without mutating anything and without
    /// touching the live cache.
    pub copied_payload_rm_fails: bool,
    /// Script non-success results for individual copied-payload removals.
    /// An Exited(0) entry performs the modeled deletion as usual.
    pub copied_payload_rm_results: std::collections::VecDeque<Output>,
    /// Overrides the `mktemp -d` answer — the raw output the snapshot helper
    /// yields, so tests can model a path outside the private snapshot
    /// namespace, an extra line, or malformed output (R4-F01).
    pub mktemp_output: Option<Output>,
    /// Mode reported for the private dnf snapshot root by `stat -c %a`
    /// before the metadata cache is copied into it (snapshot-permission
    /// hardening).
    pub snapshot_mode: String,
    /// Mode reported for the snapshot root by `stat -c %a` AFTER the
    /// metadata cache copy, modeling a root that is not 0700 once content
    /// has been placed in it (snapshot-permission hardening). `None` keeps
    /// the copy honest: the copy brings each child of the live cache root
    /// into the existing directory and never makes the root itself a copy
    /// target, so the root's own mode survives the copy unchanged (R4-A04).
    pub snapshot_mode_after_copy: Option<String>,
    /// When true, the snapshot-root `chmod 700` fails (permission hardening
    /// fail-closed tests).
    pub snapshot_chmod_fails: bool,
    /// When true, the snapshot-root `stat -c %a %u` verification fails
    /// (permission hardening fail-closed tests).
    pub snapshot_stat_fails: bool,
    /// When true, the snapshot-root `rm -rf` fails (R2-05 cleanup-truth
    /// tests).
    pub snapshot_rm_fails: bool,
    /// Adversarial observation overrides, keyed by program basename
    /// (`stat`, `readlink`, `sha256sum`, ...). Each invocation pops the front
    /// queued result for that program, so a test can feed a truncated,
    /// malformed, or contradictory capture straight into the production
    /// observation contract (IA-01 false-PASS regression suite).
    pub observation_overrides:
        std::collections::BTreeMap<String, std::collections::VecDeque<Output>>,
    /// The same, keyed by program basename and the path operand (the last
    /// argument): it answers only the observation of that very path, so the
    /// parent walk of an observed path (which asks about its ancestors) is
    /// served by the modeled filesystem and never consumes the queue.
    pub path_observation_overrides:
        std::collections::BTreeMap<(String, String), std::collections::VecDeque<Output>>,
    /// v1.18.0 P4-R1: scripted `systemctl show --property=<the plugin's
    /// fixed list> -- <unit>` answers per unit; each read takes the front,
    /// the last one stays (a steady state).
    pub unit_shows: std::collections::BTreeMap<String, std::collections::VecDeque<Output>>,
    /// Scripted systemd manager state (disk / loaded / NeedDaemonReload /
    /// reload behavior). Inert unless a test drives it.
    pub manager: crate::fakesys::FakeManager,
    /// Scripted local account databases and the shadow-utils commands that
    /// change them (`user`/`group` resources).
    pub accounts: crate::fakesys::FakeAccounts,
    /// Opt-in scripted filesystem. `None` keeps the historical behavior:
    /// filesystem helpers are not modeled and fail honestly.
    pub fs: Option<crate::fakesys::FakeFs>,
    /// When set, every command sent through the `sudo -n` wrapper fails the
    /// way the named real failure does (see [`FakeSudoFailure`]). A target
    /// whose user is root never reaches the wrapper.
    pub sudo_failure: Option<FakeSudoFailure>,
    /// `/usr/bin/setpriv` is missing: a tree-identity operation fails with 127.
    pub setpriv_missing: bool,
    /// Observation batching (DESIGN §69): whether this scripted target
    /// takes part (off by default, so every other test sees the per-resource
    /// commands), and an optional tampering of its responses.
    pub batch: FakeBatch,
    /// The lock of an apply on this target (`crate::applylock`), shared by
    /// every clone: two runs on clones of one target are on one host.
    pub host_lock: FakeHostLock,
    /// The record of owed handlers on this target, shared the same way.
    pub owed: crate::owed::FakeOwed,
    /// Scripted changes of the modeled filesystem that happen *between* two
    /// commands (another account acting concurrently), see [`FsEvent`].
    pub fs_events: Vec<FsEvent>,
    /// Scripted local PostgreSQL server reached through `psql` (the
    /// `postgresql_role` resource). Not running unless a test sets it up.
    pub pg: crate::fakesys::FakePostgres,
    /// Scripted firewalld reached through `/usr/bin/firewall-cmd` (Resource
    /// Plugin tests, DESIGN §38). Absent unless a test sets it up; clones of
    /// the target share it, so a test can read the state a run left.
    pub firewalld: Option<std::sync::Arc<std::sync::Mutex<crate::fakesys::FakeFirewalld>>>,
    /// Scripted NetworkManager reached through `/usr/bin/nmcli` and
    /// `/usr/bin/busctl` (`nm_connection`, DESIGN §45).
    pub nm: Option<std::sync::Arc<std::sync::Mutex<crate::fakesys::FakeNm>>>,
    /// Scripted Red Hat family tools (`dnf module`), see [`crate::fake_el`].
    pub el: crate::fake_el::FakeElHandle,
    /// Answers to the read-only fact queries of F1
    /// ([`crate::facts::FactQuery`]), by query. A query without an entry is
    /// answered `127` (not modeled), which makes its facts unavailable.
    pub facts: BTreeMap<crate::facts::FactQuery, Output>,
}

/// One change of the scripted filesystem, applied by [`FsEvent`].
#[derive(Debug, Clone)]
pub enum FsEventAction {
    PutFile {
        path: String,
        data: Vec<u8>,
        mode: u32,
        uid: u32,
        gid: u32,
    },
    PutSymlink {
        path: String,
        target: String,
        uid: u32,
        gid: u32,
    },
    MkDir {
        path: String,
        mode: u32,
        uid: u32,
        gid: u32,
    },
    Remove {
        path: String,
    },
    PutHardlink {
        src: String,
        dst: String,
    },
    /// The regular file at `path` is rewritten in place: the same inode,
    /// new content and new timestamps (which `freeze_mtime` hides, as a
    /// coarse clock would).
    WriteInPlace {
        path: String,
        data: Vec<u8>,
    },
    /// The owner of the object at `path` changes (the object stays the same).
    Chown {
        path: String,
        uid: u32,
        gid: u32,
    },
    /// The command this event fires before does not run: it exits with `code`
    /// and prints `stderr` (a read that fails for a reason the target cannot
    /// be asked about, such as an I/O error).
    FailCommand {
        code: i32,
        stderr: String,
    },
}

/// A concurrent actor of the scripted target: the `actions` happen immediately
/// before the `nth` (0-based) command whose program is `program` (basename)
/// and whose arguments contain `arg` as an element. It fires once.
#[derive(Debug, Clone)]
pub struct FsEvent {
    pub program: String,
    pub arg: String,
    pub nth: usize,
    pub seen: usize,
    pub fired: bool,
    pub actions: Vec<FsEventAction>,
}

/// How a scripted `sudo -n` wrapper fails. The texts are sentences sudo 1.9 or
/// sudo-rs can print. What a real host prints under `-n` was checked on
/// sudo 1.9.15p5, 1.9.17p2 and sudo-rs 0.2.13: see the notes on each variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeSudoFailure {
    /// `/usr/bin/sudo` does not exist (the remote shell says so, exit 127).
    Missing,
    /// `sudo -n` needs a password. sudo 1.9 prints this also for a user without
    /// a sudo rule, and for a rule that does not let the user run the command as
    /// root: a rule for another user only, or for other commands only.
    PasswordRequired,
    /// sudoers says the user may not run the command. This scripted text is
    /// classic sudo wording, which sudo 1.9 was not seen to print under `-n`;
    /// sudo-rs words its refusals `I'm sorry <user>. I'm afraid I can't do that`.
    NotAuthorized,
    /// A failure Sinter has no pattern for.
    Unrecognized,
}

impl FakeSudoFailure {
    fn output(self) -> Output {
        let (code, text) = match self {
            FakeSudoFailure::Missing => (127, "sh: 1: /usr/bin/sudo: not found"),
            FakeSudoFailure::PasswordRequired => (1, "sudo: a password is required"),
            FakeSudoFailure::NotAuthorized => (
                1,
                "Sorry, user fake is not allowed to execute '/usr/bin/env -i -C /root /usr/bin/id -u' as root on fake.test.",
            ),
            FakeSudoFailure::Unrecognized => (1, "sudo: unable to initialize policy plugin"),
        };
        Output {
            completion: Completion::Exited(code),
            stdout: Vec::new(),
            stderr: text.as_bytes().to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }
}

/// One enabled dnf repository in the fake model.
/// How a scripted target answers observation batches (DESIGN §69).
#[derive(Debug, Clone, Default)]
pub struct FakeBatch {
    /// The scripted target takes part in batching (an SSH target always
    /// does; a scripted one only when a test asks for it).
    pub enabled: bool,
    /// A deliberate corruption of every batch response (negative tests).
    pub tamper: Option<BatchTamper>,
    /// Batches answered so far (shared by clones of the target).
    pub answered: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

/// A corruption of a batch response, for the negative tests of the
/// observation batch path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchTamper {
    /// The records of the last item are left out.
    DropLast,
    /// The records of the first item are sent twice.
    DuplicateFirst,
    /// The records of the first two items are swapped.
    SwapFirstTwo,
    /// The response is cut after this many bytes.
    Truncate(usize),
    /// The batch exits with this status (its records are kept).
    Exit(i32),
    /// The batch writes this text to standard error (its records are kept).
    Stderr(String),
    /// One byte of the first `O` record's base64 becomes `*`.
    Garble,
    /// The item at this index (0-based) reports this exit status instead of
    /// its own (the rest of its output is kept).
    ItemStatus(usize, i32),
    /// The response is marked truncated by the capture.
    CaptureTruncated,
}

#[derive(Debug, Clone)]
pub struct DnfRepo {
    pub id: String,
    /// The repo resolves via a mirror list (`Repo-mirrors` in repolist -v).
    pub mirrors: bool,
    /// repodata is present in the local metadata cache.
    pub repodata_cached: bool,
    /// The resolved mirror list is present in the local cache (when
    /// `mirrors` is set).
    pub mirrorlist_cached: bool,
}

/// The boot id every scripted target answers unless a test scripts the
/// query ([`FakeTarget::with_fact_answers`]).
pub const FAKE_BOOT_ID: &str = "00000000-0000-4000-8000-00000000b007";

/// See [`FakeTarget::package_executables`].
fn default_package_executables() -> BTreeMap<String, Vec<String>> {
    BTreeMap::from([(
        "attr".to_string(),
        vec![crate::target_deps::GETFATTR.to_string()],
    )])
}

impl FakeTarget {
    /// Answer the F1 fact queries with `answers` (test support; a query left
    /// out stays unmodeled and its facts unavailable).
    pub fn with_fact_answers(
        mut self,
        answers: impl IntoIterator<Item = (crate::facts::FactQuery, Output)>,
    ) -> Self {
        self.facts.extend(answers);
        self
    }

    /// A target without the `boot.id` source (test support): the query
    /// answers as a missing tool does, so `facts.boot.id` is unavailable and
    /// an approval re-plan on it fails closed.
    pub fn without_boot_id(self) -> Self {
        self.with_fact_answers([(
            crate::facts::FactQuery::BootId,
            Output {
                completion: Completion::Exited(127),
                stdout: Vec::new(),
                stderr: b"fake target: unmodeled program".to_vec(),
                stdout_truncated: false,
                stderr_truncated: false,
            },
        )])
    }

    /// A Rocky Linux 9 x86_64 target: dnf backend, rpm query, systemd.
    pub fn rocky9() -> Self {
        FakeTarget {
            os_release: "NAME=\"Rocky Linux\"\nVERSION=\"9.4 (Blue Onyx)\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\nPLATFORM_ID=\"platform:el9\"\n".to_string(),
            hostname: "rocky9.test".to_string(),
            arch: "x86_64".to_string(),
            uid: 1000,
            gid: 1000,
            home: FAKE_HOME.to_string(),
            package_executables: default_package_executables(),
            executables: [
                "/usr/bin/dnf",
                "/usr/bin/rpm",
                "/usr/bin/systemctl",
                "/usr/bin/curl",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            packages: std::collections::BTreeSet::new(),
            services: BTreeMap::new(),
            manager_completion: None,
            manager_output: None,
            probe_completion: None,
            dnf_probe_output: None,
            program_outputs: BTreeMap::new(),
            query_completion: None,
            query_results: std::collections::VecDeque::new(),
            marker_files: None,
            dnf_repos: vec![DnfRepo {
                id: "baseos".to_string(),
                mirrors: true,
                repodata_cached: true,
                mirrorlist_cached: true,
            }],
            dnf_repolist_output: None,
            dnf_makecache_output: None,
            dnf_dry_run_output: None,
            dnf_downloadonly_output: None,
            dnf_downloadonly_progress: None,
            dnf_mutation_progress: None,
            dnf_version_output: None,
            dnf_remove_preview_results: std::collections::VecDeque::new(),
            rpm_qa_results: std::collections::VecDeque::new(),
            pkgdb: crate::fakepkg::FakePkgDb::default(),
            snap_rpm_listing: None,
            rpm_qp_results: std::collections::VecDeque::new(),
            snapshot_listing: None,
            live_cache_find_output: None,
            live_cache_rpms: Vec::new(),
            snap_prune_rpm_listing: None,
            copied_payload_rm_fails: false,
            copied_payload_rm_results: std::collections::VecDeque::new(),
            mktemp_output: None,
            snapshot_mode: "700".to_string(),
            snapshot_mode_after_copy: None,
            snapshot_chmod_fails: false,
            snapshot_stat_fails: false,
            snapshot_rm_fails: false,
            observation_overrides: Default::default(),
            path_observation_overrides: Default::default(),
            unit_shows: Default::default(),
            manager: Default::default(),
            accounts: Default::default(),
            fs: None,
            sudo_failure: None,
            setpriv_missing: false,
            batch: FakeBatch::default(),
            host_lock: FakeHostLock::default(),
            owed: Default::default(),
            fs_events: Vec::new(),
            pg: crate::fakesys::FakePostgres::default(),
            firewalld: None,
            nm: None,
            el: Default::default(),
            facts: BTreeMap::new(),
        }
    }

    /// A Rocky Linux 10 x86_64 target: dnf 4.20 backend, rpm 4.19 query,
    /// systemd 257. Ships no `acl` package (`getfacl` absent), which is
    /// safe: `getfattr` still reports `system.posix_acl_*` itself, so an
    /// ACL-bearing object is disqualified rather than silently copied over.
    pub fn rocky10() -> Self {
        FakeTarget {
            os_release: "NAME=\"Rocky Linux\"\nVERSION=\"10.2 (Red Quartz)\"\nRELEASE_TYPE=\"stable\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"10.2\"\nPLATFORM_ID=\"platform:el10\"\n".to_string(),
            hostname: "rocky10.test".to_string(),
            arch: "x86_64".to_string(),
            uid: 1000,
            gid: 1000,
            home: FAKE_HOME.to_string(),
            package_executables: default_package_executables(),
            executables: [
                "/usr/bin/dnf",
                "/usr/bin/rpm",
                "/usr/bin/systemctl",
                "/usr/bin/curl",
                "/usr/bin/getfattr",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            packages: std::collections::BTreeSet::new(),
            services: BTreeMap::new(),
            manager_completion: None,
            manager_output: None,
            probe_completion: None,
            dnf_probe_output: None,
            program_outputs: BTreeMap::new(),
            query_completion: None,
            query_results: std::collections::VecDeque::new(),
            marker_files: None,
            dnf_repos: vec![DnfRepo {
                id: "baseos".to_string(),
                mirrors: true,
                repodata_cached: true,
                mirrorlist_cached: true,
            }],
            dnf_repolist_output: None,
            dnf_makecache_output: None,
            dnf_dry_run_output: None,
            dnf_downloadonly_output: None,
            dnf_downloadonly_progress: None,
            dnf_mutation_progress: None,
            dnf_version_output: None,
            dnf_remove_preview_results: std::collections::VecDeque::new(),
            rpm_qa_results: std::collections::VecDeque::new(),
            pkgdb: crate::fakepkg::FakePkgDb::default(),
            snap_rpm_listing: None,
            rpm_qp_results: std::collections::VecDeque::new(),
            snapshot_listing: None,
            live_cache_find_output: None,
            live_cache_rpms: Vec::new(),
            snap_prune_rpm_listing: None,
            copied_payload_rm_fails: false,
            copied_payload_rm_results: std::collections::VecDeque::new(),
            mktemp_output: None,
            snapshot_mode: "700".to_string(),
            snapshot_mode_after_copy: None,
            snapshot_chmod_fails: false,
            snapshot_stat_fails: false,
            snapshot_rm_fails: false,
            observation_overrides: Default::default(),
            path_observation_overrides: Default::default(),
            unit_shows: Default::default(),
            manager: Default::default(),
            accounts: Default::default(),
            fs: None,
            sudo_failure: None,
            setpriv_missing: false,
            batch: FakeBatch::default(),
            host_lock: FakeHostLock::default(),
            owed: Default::default(),
            fs_events: Vec::new(),
            pg: crate::fakesys::FakePostgres::default(),
            firewalld: None,
            nm: None,
            el: Default::default(),
            facts: BTreeMap::new(),
        }
    }

    /// An Ubuntu 24.04 amd64 target: apt backend, dpkg-query, systemd.
    pub fn ubuntu2404() -> Self {
        FakeTarget {
            os_release: "NAME=\"Ubuntu\"\nVERSION=\"24.04 LTS\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n".to_string(),
            hostname: "ubuntu2404.test".to_string(),
            arch: "x86_64".to_string(),
            uid: 1000,
            gid: 1000,
            home: FAKE_HOME.to_string(),
            package_executables: default_package_executables(),
            executables: ["/usr/bin/apt-get", "/usr/bin/dpkg-query", "/usr/bin/systemctl"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            packages: std::collections::BTreeSet::new(),
            services: BTreeMap::new(),
            manager_completion: None,
            manager_output: None,
            probe_completion: None,
            dnf_probe_output: None,
            program_outputs: BTreeMap::new(),
            query_completion: None,
            query_results: std::collections::VecDeque::new(),
            marker_files: None,
            dnf_repos: Vec::new(),
            dnf_repolist_output: None,
            dnf_makecache_output: None,
            dnf_dry_run_output: None,
            dnf_downloadonly_output: None,
            dnf_downloadonly_progress: None,
            dnf_mutation_progress: None,
            dnf_version_output: None,
            dnf_remove_preview_results: std::collections::VecDeque::new(),
            rpm_qa_results: std::collections::VecDeque::new(),
            pkgdb: crate::fakepkg::FakePkgDb::default(),
            snap_rpm_listing: None,
            rpm_qp_results: std::collections::VecDeque::new(),
            snapshot_listing: None,
            live_cache_find_output: None,
            live_cache_rpms: Vec::new(),
            snap_prune_rpm_listing: None,
            copied_payload_rm_fails: false,
            copied_payload_rm_results: std::collections::VecDeque::new(),
            mktemp_output: None,
            snapshot_mode: "700".to_string(),
            snapshot_mode_after_copy: None,
            snapshot_chmod_fails: false,
            snapshot_stat_fails: false,
            snapshot_rm_fails: false,
            observation_overrides: Default::default(),
            path_observation_overrides: Default::default(),
            unit_shows: Default::default(),
            manager: Default::default(),
            accounts: Default::default(),
            fs: None,
            sudo_failure: None,
            setpriv_missing: false,
            batch: FakeBatch::default(),
            host_lock: FakeHostLock::default(),
            owed: Default::default(),
            fs_events: Vec::new(),
            pg: crate::fakesys::FakePostgres::default(),
            firewalld: None,
            nm: None,
            el: Default::default(),
            facts: BTreeMap::new(),
        }
    }

    /// An Ubuntu 26.04 amd64 target: apt backend, dpkg-query, systemd.
    /// `attr`/`acl` are absent from the default install (the stock Ubuntu
    /// cloud image ships neither), so a stock target cannot inspect xattrs
    /// and filesystem resources must fail closed — modeled exactly.
    pub fn ubuntu2604() -> Self {
        FakeTarget {
            os_release: "NAME=\"Ubuntu\"\nVERSION=\"26.04.1 LTS (Resolute Raccoon)\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"26.04\"\nVERSION_CODENAME=resolute\nUBUNTU_CODENAME=resolute\n".to_string(),
            hostname: "ubuntu2604.test".to_string(),
            arch: "x86_64".to_string(),
            uid: 1000,
            gid: 1000,
            home: FAKE_HOME.to_string(),
            package_executables: default_package_executables(),
            executables: ["/usr/bin/apt-get", "/usr/bin/dpkg-query", "/usr/bin/systemctl"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            packages: std::collections::BTreeSet::new(),
            services: BTreeMap::new(),
            manager_completion: None,
            manager_output: None,
            probe_completion: None,
            dnf_probe_output: None,
            program_outputs: BTreeMap::new(),
            query_completion: None,
            query_results: std::collections::VecDeque::new(),
            marker_files: None,
            dnf_repos: Vec::new(),
            dnf_repolist_output: None,
            dnf_makecache_output: None,
            dnf_dry_run_output: None,
            dnf_downloadonly_output: None,
            dnf_downloadonly_progress: None,
            dnf_mutation_progress: None,
            dnf_version_output: None,
            dnf_remove_preview_results: std::collections::VecDeque::new(),
            rpm_qa_results: std::collections::VecDeque::new(),
            pkgdb: crate::fakepkg::FakePkgDb::default(),
            snap_rpm_listing: None,
            rpm_qp_results: std::collections::VecDeque::new(),
            snapshot_listing: None,
            live_cache_find_output: None,
            live_cache_rpms: Vec::new(),
            snap_prune_rpm_listing: None,
            copied_payload_rm_fails: false,
            copied_payload_rm_results: std::collections::VecDeque::new(),
            mktemp_output: None,
            snapshot_mode: "700".to_string(),
            snapshot_mode_after_copy: None,
            snapshot_chmod_fails: false,
            snapshot_stat_fails: false,
            snapshot_rm_fails: false,
            observation_overrides: Default::default(),
            path_observation_overrides: Default::default(),
            unit_shows: Default::default(),
            manager: Default::default(),
            accounts: Default::default(),
            fs: None,
            sudo_failure: None,
            setpriv_missing: false,
            batch: FakeBatch::default(),
            host_lock: FakeHostLock::default(),
            owed: Default::default(),
            fs_events: Vec::new(),
            pg: crate::fakesys::FakePostgres::default(),
            firewalld: None,
            nm: None,
            el: Default::default(),
            facts: BTreeMap::new(),
        }
    }

    /// A target whose /etc/os-release declares an unsupported OS.
    pub fn unsupported() -> Self {
        FakeTarget {
            os_release: "NAME=\"Mystery Linux\"\nID=mysteryos\nVERSION_ID=\"1\"\n".to_string(),
            hostname: "mystery.test".to_string(),
            arch: "x86_64".to_string(),
            uid: 1000,
            gid: 1000,
            home: FAKE_HOME.to_string(),
            package_executables: default_package_executables(),
            executables: std::collections::BTreeSet::new(),
            packages: std::collections::BTreeSet::new(),
            services: BTreeMap::new(),
            manager_completion: None,
            manager_output: None,
            probe_completion: None,
            dnf_probe_output: None,
            program_outputs: BTreeMap::new(),
            query_completion: None,
            query_results: std::collections::VecDeque::new(),
            marker_files: None,
            dnf_repos: Vec::new(),
            dnf_repolist_output: None,
            dnf_makecache_output: None,
            dnf_dry_run_output: None,
            dnf_downloadonly_output: None,
            dnf_downloadonly_progress: None,
            dnf_mutation_progress: None,
            dnf_version_output: None,
            dnf_remove_preview_results: std::collections::VecDeque::new(),
            rpm_qa_results: std::collections::VecDeque::new(),
            pkgdb: crate::fakepkg::FakePkgDb::default(),
            snap_rpm_listing: None,
            rpm_qp_results: std::collections::VecDeque::new(),
            snapshot_listing: None,
            live_cache_find_output: None,
            live_cache_rpms: Vec::new(),
            snap_prune_rpm_listing: None,
            copied_payload_rm_fails: false,
            copied_payload_rm_results: std::collections::VecDeque::new(),
            mktemp_output: None,
            snapshot_mode: "700".to_string(),
            snapshot_mode_after_copy: None,
            snapshot_chmod_fails: false,
            snapshot_stat_fails: false,
            snapshot_rm_fails: false,
            observation_overrides: Default::default(),
            path_observation_overrides: Default::default(),
            unit_shows: Default::default(),
            manager: Default::default(),
            accounts: Default::default(),
            fs: None,
            sudo_failure: None,
            setpriv_missing: false,
            batch: FakeBatch::default(),
            host_lock: FakeHostLock::default(),
            owed: Default::default(),
            fs_events: Vec::new(),
            pg: crate::fakesys::FakePostgres::default(),
            firewalld: None,
            nm: None,
            el: Default::default(),
            facts: BTreeMap::new(),
        }
    }

    /// Script a failing `sudo -n` wrapper (FS-0 tests).
    pub fn with_sudo_failure(mut self, failure: FakeSudoFailure) -> Self {
        self.sudo_failure = Some(failure);
        self
    }

    /// Script another account acting between two commands: before the `nth`
    /// (0-based) `program` command that has `arg` among its arguments, apply
    /// `actions` to the scripted filesystem.
    pub fn with_fs_event(
        mut self,
        program: &str,
        arg: &str,
        nth: usize,
        actions: Vec<FsEventAction>,
    ) -> Self {
        self.fs_events.push(FsEvent {
            program: program.to_string(),
            arg: arg.to_string(),
            nth,
            seen: 0,
            fired: false,
            actions,
        });
        self
    }

    /// Take part in observation batching (DESIGN §69), as an SSH target does.
    pub fn with_observation_batch(mut self) -> Self {
        self.batch.enabled = true;
        self
    }

    /// Take part in observation batching and corrupt every batch response
    /// the way `tamper` says (negative tests).
    pub fn with_batch_tamper(mut self, tamper: BatchTamper) -> Self {
        self.batch.enabled = true;
        self.batch.tamper = Some(tamper);
        self
    }

    /// Make `setpriv` unavailable on the scripted target.
    pub fn without_setpriv(mut self) -> Self {
        self.setpriv_missing = true;
        self
    }

    /// A scripted NetworkManager: `nmcli` and `busctl` present and
    /// `NetworkManager.service` active.
    pub fn with_nm(mut self, nm: std::sync::Arc<std::sync::Mutex<crate::fakesys::FakeNm>>) -> Self {
        self.executables.insert(crate::nm::NMCLI.to_string());
        self.executables.insert(crate::nm::BUSCTL.to_string());
        self.services.insert(
            crate::nm::NM_SERVICE.to_string(),
            ("loaded".into(), "active".into(), "enabled".into()),
        );
        self.nm = Some(nm);
        self
    }

    /// Attach a scripted firewalld (shared with the caller).
    pub fn with_firewalld(
        mut self,
        fw: std::sync::Arc<std::sync::Mutex<crate::fakesys::FakeFirewalld>>,
    ) -> Self {
        self.firewalld = Some(fw);
        self
    }

    /// Make the scripted user root (uid/gid 0, home `/root`).
    pub fn as_root(mut self) -> Self {
        self.uid = 0;
        self.gid = 0;
        self.home = crate::paths::ROOT_HOME.to_string();
        self
    }

    pub fn with_package(mut self, name: &str) -> Self {
        self.packages.insert(name.to_string());
        self
    }

    /// Declare an executable present on the target (used by `test -x`
    /// capability probes and by command-resource dispatch: only declared
    /// programs may run).
    pub fn with_executable(mut self, path: &str) -> Self {
        self.executables.insert(path.to_string());
        self
    }

    /// Queue complete package-query results consumed in order by
    /// `rpm -q`/`dpkg-query` invocations.
    pub fn with_query_results(mut self, results: Vec<Output>) -> Self {
        self.query_results = results.into();
        self
    }

    /// Model marker files under absolute paths (see `marker_files`); the
    /// given ones exist already.
    pub fn with_marker_files(mut self, present: &[&str]) -> Self {
        self.marker_files = Some(present.iter().map(|p| p.to_string()).collect());
        self
    }

    /// `systemd_timer` support: `/usr/bin/systemd-analyze` is present.
    pub fn with_systemd_analyze(mut self) -> Self {
        self.executables
            .insert("/usr/bin/systemd-analyze".to_string());
        self
    }

    /// The `FragmentPath` the manager reports for `unit`.
    pub fn with_fragment_path(mut self, unit: &str, path: &str) -> Self {
        self.manager
            .fragment_paths
            .insert(unit.to_string(), path.to_string());
        self
    }

    /// The `DropInPaths` the manager reports for `unit`.
    pub fn with_dropin_paths(mut self, unit: &str, paths: &str) -> Self {
        self.manager
            .dropin_paths
            .insert(unit.to_string(), paths.to_string());
        self
    }

    /// A calendar expression `systemd-analyze calendar` rejects.
    pub fn with_invalid_calendar(mut self, expr: &str) -> Self {
        self.manager.invalid_calendars.insert(expr.to_string());
        self
    }

    /// Declare a systemd unit. `state` is (LoadState, ActiveState, UnitFileState).
    pub fn with_service(mut self, name: &str, state: (&str, &str, &str)) -> Self {
        self.services.insert(
            name.to_string(),
            (
                state.0.to_string(),
                state.1.to_string(),
                state.2.to_string(),
            ),
        );
        self
    }

    /// Enable the scripted filesystem (standard systemd directories) and the
    /// attribute-inspection tool the file resources require.
    pub fn with_fake_fs(mut self) -> Self {
        self.executables.insert("/usr/bin/getfattr".to_string());
        self.fs = Some(crate::fakesys::FakeFs::default());
        self
    }

    /// Owner #72: script the SELinux mode `getenforce` reports and enable
    /// the two SELinux observation probes (the label audit comparison).
    /// Requires `with_fake_fs` (sets fields on the fake filesystem).
    pub fn with_selinux(mut self, mode: &str) -> Self {
        self.executables.insert("/usr/sbin/getenforce".to_string());
        self.executables
            .insert("/usr/sbin/matchpathcon".to_string());
        if let Some(fs) = &mut self.fs {
            fs.selinux_mode = Some(mode.to_string());
        }
        self
    }

    /// Owner #72: script the policy default context `matchpathcon` reports
    /// for a path (the local-policy expectation the audit compares with).
    pub fn with_policy_label(mut self, path: &str, context: &str) -> Self {
        self.executables
            .insert("/usr/sbin/matchpathcon".to_string());
        if let Some(fs) = &mut self.fs {
            fs.policy_labels
                .insert(path.to_string(), context.to_string());
        }
        self
    }

    /// Owner #73: enable the modeled `restorecon` (sets operands' labels
    /// from the scripted policy labels, `-v` lines for changes).
    pub fn with_restorecon(mut self) -> Self {
        self.executables.insert("/usr/sbin/restorecon".to_string());
        self
    }

    /// Owner #73: script the modeled `restorecon` exit code (the default
    /// modeled behavior relabels; a non-zero code relabels nothing).
    pub fn with_restorecon_exit(mut self, code: i32) -> Self {
        self.executables.insert("/usr/sbin/restorecon".to_string());
        if let Some(fs) = &mut self.fs {
            fs.restorecon_exit = code;
        }
        self
    }

    /// Owner #73: script a `restorecon` that exits 0 but relabels nothing
    /// (the rc-0-without-reaching-the-default case the confirmation must
    /// catch).
    pub fn with_restorecon_noop(mut self) -> Self {
        self.executables.insert("/usr/sbin/restorecon".to_string());
        if let Some(fs) = &mut self.fs {
            fs.restorecon_noop = true;
        }
        self
    }

    /// Owner #72: script the current SELinux label of a path (the
    /// `security.selinux` xattr `getfattr` reports, base64 as on a real
    /// target).
    pub fn with_selinux_label(mut self, path: &str, label: &str) -> Self {
        if let Some(fs) = &mut self.fs {
            let mut bytes = label.as_bytes().to_vec();
            bytes.push(0);
            let value = format!("0s{}", crate::targetfs::b64_encode(&bytes));
            fs.xattrs
                .entry(path.to_string())
                .or_default()
                .insert("security.selinux".to_string(), value);
        }
        self
    }

    /// Add a local group (no members).
    pub fn with_group(mut self, name: &str, gid: u32) -> Self {
        self.accounts.groups.push(crate::fakesys::FakeGroup {
            name: name.to_string(),
            gid,
            members: Vec::new(),
        });
        self
    }

    /// Add a local user with its primary group already present.
    pub fn with_user(mut self, name: &str, uid: u32, gid: u32, home: &str, shell: &str) -> Self {
        self.accounts.users.push(crate::fakesys::FakeUser {
            name: name.to_string(),
            uid,
            gid,
            home: home.to_string(),
            shell: shell.to_string(),
        });
        self
    }

    /// Make an existing local group list `user` as a supplementary member.
    pub fn with_membership(mut self, group: &str, user: &str) -> Self {
        if let Some(g) = self.accounts.groups.iter_mut().find(|g| g.name == group) {
            g.members.push(user.to_string());
        }
        self
    }

    /// Set the stored shadow password field of a local user (`$6$…`, `!`,
    /// `!$6$…` for a locked account, ...).
    pub fn with_shadow(mut self, user: &str, field: &str) -> Self {
        self.accounts
            .shadows
            .insert(user.to_string(), field.to_string());
        self
    }

    /// Create a directory on the scripted filesystem (root-owned 0755).
    pub fn with_fs_dir(mut self, path: &str) -> Self {
        let fs = self.fs.get_or_insert_with(Default::default);
        fs.mkdir_node(path, 0o755, 0, 0);
        self
    }

    /// Put a regular file on the scripted filesystem (root-owned 0644).
    pub fn with_fs_file(mut self, path: &str, content: &str) -> Self {
        let fs = self.fs.get_or_insert_with(Default::default);
        fs.put_file(path, content.as_bytes(), 0o644, 0, 0);
        self
    }

    /// Declare a unit that exists on disk AND is loaded by the manager, with
    /// the given (LoadState, ActiveState, UnitFileState). The unit file is
    /// placed at `/etc/systemd/system/<name>`.
    pub fn with_loaded_unit(
        mut self,
        name: &str,
        content: &str,
        state: (&str, &str, &str),
    ) -> Self {
        let path = format!("/etc/systemd/system/{}", name);
        let fs = self.fs.get_or_insert_with(Default::default);
        fs.put_file(&path, content.as_bytes(), 0o644, 0, 0);
        self.executables.insert("/usr/bin/getfattr".to_string());
        self.manager.disk_changed(name, true);
        let rev = self.manager.disk[name];
        self.manager.loaded.insert(name.to_string(), rev);
        self.services.insert(
            name.to_string(),
            (
                state.0.to_string(),
                state.1.to_string(),
                state.2.to_string(),
            ),
        );
        self
    }

    /// Queue adversarial captures for an observation program (`stat`,
    /// `readlink`, `sha256sum`, ...). Each queued result is served verbatim,
    /// in order, to the next invocation of that program, so a test can drive
    /// a truncated, malformed, or contradictory capture through the real
    /// observation contract instead of a mock of it (IA-01).
    /// v1.18.0 P4-R1: script the plugin's `systemctl show` of one unit.
    pub fn with_unit_show(mut self, unit: &str, results: Vec<Output>) -> Self {
        self.unit_shows.insert(unit.to_string(), results.into());
        self
    }

    pub fn with_observations(mut self, program: &str, results: Vec<Output>) -> Self {
        self.observation_overrides
            .insert(program.to_string(), results.into());
        self
    }

    /// Like [`Self::with_observations`], but only for the observation whose
    /// path operand is `path`.
    pub fn with_observations_at(mut self, program: &str, path: &str, results: Vec<Output>) -> Self {
        self.path_observation_overrides
            .insert((program.to_string(), path.to_string()), results.into());
        self
    }
}

/// The private snapshot root the scripted target hands out via `mktemp`.
const FAKE_SNAP: &str = "/var/tmp/sinter-dnf.fakesnap";

/// The rpm payload file name a `name-[epoch:]version-release.arch` NEVRA
/// operand downloads as (without the `.rpm` suffix): the epoch is never
/// part of the file name.
fn nevra_payload_basename(nevra: &str) -> Option<String> {
    let (body, arch) = nevra.rsplit_once('.')?;
    if arch.is_empty() {
        return None;
    }
    // An epoch sits between the name-EVR separator and the version:
    // `name-<epoch>:<version-release>` → the file name drops `<epoch>:`.
    let body = match body.split_once(':') {
        Some((pre, post)) => match pre.rsplit_once('-') {
            Some((name, ep)) if !ep.is_empty() && ep.bytes().all(|b| b.is_ascii_digit()) => {
                format!("{}-{}", name, post)
            }
            _ => return None,
        },
        None => body.to_string(),
    };
    if body.is_empty() {
        return None;
    }
    Some(format!("{}.{}", body, arch))
}

/// The live DNF metadata cache root the scripted target copies a snapshot
/// from (R4-A04).
const LIVE_CACHE_ROOT: &str = "/var/cache/dnf";

pub struct FakeExecutor {
    pub log: Vec<CommandRecord>,
    pub sudo: bool,
    /// The scripted target user is root, so `--sudo` needs no wrapper.
    pub root_direct: bool,
    /// uid/gid of a `setpriv` wrapper being served (FS-3 tree identity).
    identity_override: Option<(u32, u32)>,
    pub home: String,
    target: FakeTarget,
    /// Whether the metadata cache copy into the private snapshot root has
    /// run, so the post-copy `stat` can report a copy that widened the root.
    snap_copied: bool,
    /// Payload file paths the download-only `dnf install` placed in the
    /// snapshot's package caches — what `find <snap> -name '*.rpm'` then
    /// reports.
    snap_payloads: Vec<String>,
    /// Payloads the metadata-cache copy brought into the snapshot from the
    /// live cache. Kept apart from `snap_payloads` (what the download-only
    /// transport placed) so the post-download enumeration observes their
    /// union, the way the real filesystem does.
    snap_copied_payloads: Vec<String>,
    stats: ExecStatsHandle,
    lock: LockState,
    /// Commands sent that may change something.
    mutations: u64,
}

impl Drop for FakeExecutor {
    fn drop(&mut self) {
        if self.lock == LockState::Held {
            self.target.host_lock.end();
        }
    }
}

/// A model of the lock script on a scripted target: one holder, the record of
/// a run that was cut off, and a lock process that can go away.
#[derive(Debug, Clone, Default)]
pub struct FakeHostLock(pub Arc<Mutex<FakeHostLockState>>);

#[derive(Debug, Default)]
pub struct FakeHostLockState {
    /// Answered instead of the model's own answer.
    pub answer: Option<String>,
    pub holder: Option<String>,
    /// The run whose record was left.
    pub record: Option<String>,
    /// The lock process ends when it has read this many marks.
    pub ends_after: Option<usize>,
    /// Every mark read, over all runs.
    pub marks: Vec<String>,
    pub taken: usize,
    unknown: bool,
}

impl FakeHostLock {
    pub fn state(&self) -> std::sync::MutexGuard<'_, FakeHostLockState> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn take(&self, run: &str) -> Option<String> {
        let mut s = self.state();
        let text = match (&s.answer, &s.holder, &s.record) {
            (Some(a), ..) => a.clone(),
            (_, Some(r), _) => format!("BUSY {r} 4242 1766600000"),
            (_, _, Some(r)) => format!("UNFINISHED cut {r} 4242 1766600000"),
            _ => "HELD".to_string(),
        };
        if text.starts_with("HELD") {
            s.taken += 1;
            s.holder = Some(run.to_string());
            s.unknown = false;
        }
        Some(format!("SINTER-LOCK {text}"))
    }

    fn tell(&self, mark: &str) -> bool {
        let mut s = self.state();
        if s.holder.is_none() || s.ends_after.is_some_and(|n| s.marks.len() >= n) {
            s.record = s.holder.take();
            return false;
        }
        s.unknown |= mark == "L";
        s.marks.push(mark.to_string());
        true
    }

    fn end(&self) -> Option<String> {
        let mut s = self.state();
        let run = s.holder.take()?;
        if s.ends_after.is_some_and(|n| s.marks.len() >= n) {
            s.record = Some(run);
            return None;
        }
        s.marks.push("Q".to_string());
        if s.unknown {
            s.record = Some(run);
            return Some("SINTER-LOCK KEPT".to_string());
        }
        Some("SINTER-LOCK RELEASED".to_string())
    }
}

impl FakeExecutor {
    pub fn new(target: FakeTarget, sudo: bool) -> Self {
        let home = target.home.clone();
        FakeExecutor {
            log: Vec::new(),
            sudo,
            root_direct: sudo && target.uid == 0,
            identity_override: None,
            home,
            target,
            snap_copied: false,
            snap_payloads: Vec::new(),
            snap_copied_payloads: Vec::new(),
            stats: ExecStatsHandle::default(),
            lock: LockState::None,
            mutations: 0,
        }
    }

    fn exited(code: i32, stdout: String, stderr: String) -> Output {
        Output {
            completion: Completion::Exited(code),
            stdout: stdout.into_bytes(),
            stderr: stderr.into_bytes(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    fn wraps_sudo(&self) -> bool {
        self.sudo && !self.root_direct
    }

    fn run(&mut self, req: &ExecRequest) -> Output {
        self.run_with(req, true)
    }

    /// The scripted secret read (unit tests of this crate only): served like
    /// any command, then the standard output is moved into the sink and the
    /// scripted output buffers are zeroized.
    #[cfg(test)]
    fn run_secret(&mut self, req: &ExecRequest, sink: &mut SecretSink) -> SecretRun {
        let mut out = self.run_with(req, true);
        let overflow = sink.push(&out.stdout);
        let stderr_len = out.stderr.len();
        zeroize::Zeroize::zeroize(&mut out.stdout);
        zeroize::Zeroize::zeroize(&mut out.stderr);
        SecretRun {
            completion: out.completion.clone(),
            overflow: overflow || out.stdout_truncated,
            stderr_len,
        }
    }

    /// `allow_wrapper` false: run as the plain target user (diagnostics).
    fn run_with(&mut self, req: &ExecRequest, allow_wrapper: bool) -> Output {
        let started = Instant::now();
        let wrapped = self.wraps_sudo() && allow_wrapper;
        // A scripted sudo failure answers exactly what the wrapper would have
        // printed, before the wrapped program is reached.
        let out = match (wrapped, self.target.sudo_failure) {
            (true, Some(f)) => f.output(),
            _ => self.exec_fake(req),
        };
        self.stats.note(req, wrapped, started.elapsed(), Some(&out));
        out
    }

    fn exec_fake(&mut self, req: &ExecRequest) -> Output {
        if self.target.batch.enabled {
            if let Some((prefix, items)) = crate::obsbatch::decode_request(req) {
                return self.answer_batch(&prefix, &items);
            }
        }
        self.exec_fake_one(req)
    }

    /// Answer an observation batch as the batch script would: every item is
    /// served by this scripted target exactly as its own command would be,
    /// then framed (DESIGN §69). A tampering, if any, is applied last.
    fn answer_batch(&mut self, prefix: &[String], items: &[String]) -> Output {
        self.target
            .batch
            .answered
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let malformed = || Self::exited(2, String::new(), "sh: syntax error".to_string());
        let (Some("/usr/bin/env"), Some("-i"), Some("-C"), Some(cwd)) = (
            prefix.first().map(String::as_str),
            prefix.get(1).map(String::as_str),
            prefix.get(2).map(String::as_str),
            prefix.get(3),
        ) else {
            return malformed();
        };
        let mut env = BTreeMap::new();
        let mut rest = prefix[4..].iter();
        let program = loop {
            match rest.next() {
                Some(w) if w.contains('=') => {
                    let (k, v) = w.split_once('=').expect("checked");
                    env.insert(k.to_string(), v.to_string());
                }
                Some(w) => break w.clone(),
                None => return malformed(),
            }
        };
        let fixed: Vec<String> = rest.cloned().collect();
        let default_cwd = if self.sudo {
            crate::paths::ROOT_HOME.to_string()
        } else {
            self.target.home.clone()
        };
        let mut text = String::new();
        for (k, item) in items.iter().enumerate() {
            let mut inner = ExecRequest::new(&program);
            inner.args = fixed.clone();
            inner.args.push(item.clone());
            inner.env = env.clone();
            inner.cwd = (*cwd != default_cwd).then(|| cwd.clone());
            let mut out = self.exec_fake_one(&inner);
            match out.completion {
                Completion::Exited(_) => {}
                Completion::Signaled(s) => out.completion = Completion::Exited(128 + s),
                Completion::Indeterminate { .. } => return out,
            }
            if let Some(BatchTamper::ItemStatus(i, code)) = &self.target.batch.tamper {
                if *i == k {
                    out.completion = Completion::Exited(*code);
                }
            }
            out.stdout_truncated = false;
            out.stderr_truncated = false;
            text.push_str(&crate::obsbatch::encode_item(k + 1, &out).expect("exited"));
        }
        text.push_str(&format!("Z {}\n", items.len()));
        let mut out = Self::exited(0, text, String::new());
        let records = |s: &str| -> Vec<String> {
            let lines: Vec<&str> = s.lines().collect();
            lines
                .chunks(3)
                .map(|c| c.iter().map(|l| format!("{l}\n")).collect())
                .collect()
        };
        match self.target.batch.tamper.clone() {
            None | Some(BatchTamper::ItemStatus(..)) => {}
            Some(BatchTamper::DropLast) => {
                let s = String::from_utf8(out.stdout.clone()).expect("ascii");
                let mut r = records(&s);
                let end = r.pop().expect("end record");
                r.pop();
                r.push(end);
                out.stdout = r.concat().into_bytes();
            }
            Some(BatchTamper::DuplicateFirst) => {
                let s = String::from_utf8(out.stdout.clone()).expect("ascii");
                let mut r = records(&s);
                let first = r[0].clone();
                r.insert(0, first);
                out.stdout = r.concat().into_bytes();
            }
            Some(BatchTamper::SwapFirstTwo) => {
                let s = String::from_utf8(out.stdout.clone()).expect("ascii");
                let mut r = records(&s);
                if r.len() > 2 {
                    r.swap(0, 1);
                }
                out.stdout = r.concat().into_bytes();
            }
            Some(BatchTamper::Truncate(n)) => out.stdout.truncate(n),
            Some(BatchTamper::Exit(code)) => out.completion = Completion::Exited(code),
            Some(BatchTamper::Stderr(s)) => out.stderr = s.into_bytes(),
            Some(BatchTamper::Garble) => {
                if let Some(p) = out.stdout.windows(3).position(|w| w == b"\nO ") {
                    if out.stdout.get(p + 3).is_some_and(|b| *b != b' ') {
                        out.stdout[p + 3] = b'*';
                    }
                }
            }
            Some(BatchTamper::CaptureTruncated) => out.stdout_truncated = true,
        }
        out
    }

    fn exec_fake_one(&mut self, req: &ExecRequest) -> Output {
        if req.args.get(1).is_some_and(|a| a == crate::owed::SCRIPT) {
            return match self.target.owed.answer(&req.args[3..]) {
                Ok(text) => {
                    let mut out = Self::exited(0, text, String::new());
                    out.stdout_truncated = out.stdout.len() > MAX_CAPTURE;
                    out.stdout.truncate(MAX_CAPTURE);
                    out
                }
                Err(why) => Self::exited(3, String::new(), format!("REJECT: {why}\n")),
            };
        }
        // v1.23.0: the scripted answer of an audit check. Without one, a
        // service last changed state long after every scripted file.
        let line = format!("{} {}", req.program, req.args.join(" "));
        let since = "/usr/bin/systemctl show --property=ActiveState,ActiveEnterTimestamp,";
        let scripted = match self.target.manager.net.answers.get(&line) {
            Some(a) => Some(a.clone()),
            None if line.starts_with(since) => Some((
                0,
                "ActiveState=active\nActiveEnterTimestamp=Thu 2099-01-01 00:00:00 UTC\nStateChangeTimestamp=Thu 2099-01-01 00:00:00 UTC\n".to_string(),
                String::new(),
            )),
            None => None,
        };
        if let Some((code, stdout, stderr)) = scripted {
            return Self::exited(code, stdout, stderr);
        }
        // `setpriv --reuid U --regid G ... -- prog args`: serve `prog` as U:G.
        if req.program.rsplit('/').next() == Some("setpriv") {
            let a = &req.args;
            let val = |flag: &str| {
                a.iter()
                    .position(|x| x == flag)
                    .and_then(|i| a.get(i + 1))
                    .and_then(|v| v.parse::<u32>().ok())
            };
            let (Some(uid), Some(gid), Some(sep)) = (
                val("--reuid"),
                val("--regid"),
                a.iter().position(|x| x == "--"),
            ) else {
                return Self::exited(1, String::new(), "setpriv: bad arguments".to_string());
            };
            let Some(program) = a.get(sep + 1) else {
                return Self::exited(1, String::new(), "setpriv: missing program".to_string());
            };
            if self.target.setpriv_missing {
                return Self::exited(127, String::new(), "setpriv: not found".to_string());
            }
            let mut inner = ExecRequest::new(program);
            inner.args = a[sep + 2..].to_vec();
            inner.env = req.env.clone();
            inner.stdin = req.stdin.clone();
            inner.cwd = req.cwd.clone();
            inner.sensitive = req.sensitive;
            let saved = self.identity_override.replace((uid, gid));
            let out = self.exec_fake(&inner);
            self.identity_override = saved;
            return out;
        }
        // F1 fact queries are answered from `facts` only (never by the
        // modeled programs, `find` included).
        if let Some(q) = crate::facts::FactQuery::from_argv(&req.program, &req.args) {
            return match self.target.facts.get(&q) {
                Some(o) => o.clone(),
                // Every Linux host has a boot id (v1.18.0 SR1: an approval
                // path needs it); a test that wants another one, or none,
                // answers the query itself.
                None if q == crate::facts::FactQuery::BootId => {
                    Self::exited(0, format!("{}\n", FAKE_BOOT_ID), String::new())
                }
                None => Self::exited(
                    127,
                    String::new(),
                    format!("fake target: unmodeled program {}", req.program),
                ),
            };
        }
        let prog = req
            .program
            .rsplit('/')
            .next()
            .unwrap_or(&req.program)
            .to_string();
        if req.program == crate::nm::NMCLI || req.program == crate::nm::BUSCTL {
            if let Some(nm) = &self.target.nm {
                if self.target.executables.contains(&req.program) {
                    return nm
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .run(&req.program, &req.args);
                }
                return Self::exited(
                    127,
                    String::new(),
                    format!("env: '{}': No such file or directory\n", req.program),
                );
            }
        }
        if req.program == "/usr/bin/firewall-cmd" {
            if let Some(fw) = &self.target.firewalld {
                return fw.lock().unwrap_or_else(|e| e.into_inner()).run(&req.args);
            }
        }
        // `psql` talks to the scripted PostgreSQL server as the identity it
        // runs as (peer authentication).
        if prog == "psql" {
            let uid = match self.identity_override {
                Some((u, _)) => u,
                None if self.sudo => 0,
                None => self.target.uid,
            };
            return self.target.pg.psql(&req.args, req.stdin.as_deref(), uid);
        }
        // An adversarial override for an observation program wins over the
        // modeled behavior; the queued capture is served verbatim.
        if let Some(path) = req.args.last() {
            if let Some(o) = self
                .target
                .path_observation_overrides
                .get_mut(&(prog.clone(), path.clone()))
            {
                if let Some(o) = o.pop_front() {
                    return o;
                }
            }
        }
        if let Some(o) = self.target.observation_overrides.get_mut(&prog) {
            if let Some(o) = o.pop_front() {
                return o;
            }
        }
        if let Some(o) = self.run_fake_fs(&prog, req) {
            return o;
        }
        if let Some(o) = self.target.pkgdb.serve(
            &mut self.target.packages,
            self.sudo || self.target.uid == 0,
            &prog,
            &req.args,
        ) {
            return o;
        }
        match prog.as_str() {
            // v1.18.0 MIG-E2: the recording check's `sudo -n -l` (run without
            // the wrapper): a policy without I/O logging. A test scripts
            // another answer through `observation_overrides["sudo"]`.
            "sudo" if req.args == ["-n", "-l"] => Self::exited(
                0,
                format!(
                    "Matching Defaults entries for u on {h}:\n    !visiblepw, always_set_home, \
                     env_reset\n\nUser u may run the following commands on {h}:\n    (ALL) ALL\n",
                    h = self.target.hostname
                ),
                String::new(),
            ),
            "test" => self.run_test(&req.args),
            "hostname" => Self::exited(0, format!("{}\n", self.target.hostname), String::new()),
            "cat" => self.run_cat(&req.args),
            "uname" => Self::exited(0, format!("{}\n", self.target.arch), String::new()),
            "id" => self.run_id(&req.args),
            "getent" => self.run_getent(&req.args),
            // The day `chpasswd` records too.
            "date" if req.args == ["-u", "+%s"] => Self::exited(
                0,
                format!("{}\n", crate::fakesys::FAKE_TODAY_SECS),
                String::new(),
            ),
            "useradd" | "usermod" | "userdel" | "groupadd" | "groupdel" | "chpasswd" | "chage"
            | "gpasswd" => {
                let target = (self.target.uid, self.target.gid, self.target.home.clone());
                let t = (target.0, target.1, target.2.as_str());
                let root = self.sudo || self.target.uid == 0;
                match self
                    .target
                    .accounts
                    .command(&prog, &req.args, req.stdin.as_deref(), root, t)
                {
                    Some(o) => o,
                    None => Self::exited(127, String::new(), "fake target: unmodeled".into()),
                }
            }
            "readlink" => {
                if let Some(o) = self.target.program_outputs.get("/usr/bin/readlink") {
                    o.clone()
                } else {
                    Self::exited(0, "/usr/bin/dnf-3\n".to_string(), String::new())
                }
            }
            "rpm" => self.run_rpm(&req.args),
            "dpkg-query" => self.run_dpkg_query(&req.args),
            "dnf" if crate::fake_el::is_dnf_module(&req.args) => crate::fake_el::dnf_module(
                &self.target.el,
                self.target.fs.as_mut(),
                self.sudo || self.target.uid == 0,
                &req.args,
            ),
            "update-crypto-policies"
                if req.program == crate::cryptopol::TOOL
                    && self.target.executables.contains(&req.program) =>
            {
                crate::fake_el::update_crypto_policies(
                    &self.target.el,
                    self.target.fs.as_ref(),
                    self.sudo || self.target.uid == 0,
                    &req.args,
                )
            }
            "tuned-adm"
                if req.program == crate::tuned::TOOL
                    && self.target.executables.contains(&req.program) =>
            {
                crate::fake_host::tuned_adm(
                    &self.target.el,
                    self.target.fs.as_mut(),
                    self.sudo || self.target.uid == 0,
                    self.target
                        .services
                        .get(crate::tuned::SERVICE)
                        .is_some_and(|s| s.0 != "not-found" && s.1 == "active"),
                    &req.args,
                )
            }
            "getsebool"
                if req.program == crate::selinux_boolean::GETSEBOOL
                    && self.target.executables.contains(&req.program) =>
            {
                crate::fake_osbase::getsebool(&self.target.el, &req.args)
            }
            "setsebool"
                if req.program == crate::selinux_boolean::SETSEBOOL
                    && self.target.executables.contains(&req.program) =>
            {
                crate::fake_osbase::setsebool(
                    &self.target.el,
                    self.target.fs.as_mut(),
                    self.sudo || self.target.uid == 0,
                    &req.args,
                )
            }
            "semanage"
                if req.program == crate::selinux_rules::SEMANAGE
                    && self.target.executables.contains(&req.program) =>
            {
                crate::fake_osbase::semanage(
                    &self.target.el,
                    self.target.fs.as_mut(),
                    self.sudo || self.target.uid == 0,
                    &req.args,
                )
            }
            "timedatectl"
                if req.program == crate::timezone::TOOL
                    && self.target.executables.contains(&req.program) =>
            {
                crate::fake_osbase::timedatectl(
                    &self.target.el,
                    self.target.fs.as_mut(),
                    self.sudo || self.target.uid == 0,
                    &req.args,
                )
            }
            "modprobe"
                if req.program == crate::kmod::TOOL
                    && self.target.executables.contains(&req.program) =>
            {
                crate::fake_osbase::modprobe(
                    &self.target.el,
                    self.target.fs.as_mut(),
                    self.sudo || self.target.uid == 0,
                    &req.args,
                )
            }
            "localectl"
                if req.program == crate::locale::TOOL
                    && self.target.executables.contains(&req.program) =>
            {
                crate::fake_osbase::localectl(
                    &self.target.el,
                    self.target.fs.as_mut(),
                    self.sudo || self.target.uid == 0,
                    &req.args,
                )
            }
            "locale"
                if req.program == crate::locale::LIST_TOOL
                    && self.target.executables.contains(&req.program) =>
            {
                crate::fake_osbase::locale(&self.target.el, &req.args)
            }
            "hostnamectl"
                if req.program == crate::hostname::TOOL
                    && self.target.executables.contains(&req.program) =>
            {
                crate::fake_host::hostnamectl(
                    &self.target.el,
                    self.sudo || self.target.uid == 0,
                    &req.args,
                )
            }
            "sysctl"
                if req.program == crate::sysctl::TOOL
                    && self.target.executables.contains(&req.program) =>
            {
                crate::fake_host::sysctl(
                    &self.target.el,
                    self.sudo || self.target.uid == 0,
                    &req.args,
                )
            }
            "dnf" | "apt-get" => self.run_manager(&prog, &req.args),
            "systemctl" => self.run_systemctl(&req.args),
            "ss" if self.target.manager.net.ss_program() == Some(req.program.as_str()) => {
                self.target.manager.net.ss(&req.args)
            }
            // A missing nmcli answers like env does for a missing program.
            "nmcli"
                if req.program == "/usr/bin/nmcli"
                    && !self.target.program_outputs.contains_key(&req.program)
                    && !self.target.executables.contains(&req.program) =>
            {
                Self::exited(
                    127,
                    String::new(),
                    "env: '/usr/bin/nmcli': No such file or directory\n".into(),
                )
            }
            "ip" if req.program == "/usr/sbin/ip" => self.target.manager.net.ip(&req.args),
            "systemd-analyze" if req.program == "/usr/bin/systemd-analyze" => {
                self.run_systemd_analyze(&req.args)
            }
            "mktemp" => self
                .target
                .mktemp_output
                .clone()
                .unwrap_or_else(|| Self::exited(0, format!("{}\n", FAKE_SNAP), String::new())),
            "chmod" => {
                // The private dnf snapshot root permission enforcement
                // (0700). Only the snapshot root is modeled; any other
                // chmod is an unmodeled no-op that succeeds.
                let is_snap = req.args.iter().any(|a| a == FAKE_SNAP);
                if is_snap && self.target.snapshot_chmod_fails {
                    Self::exited(
                        1,
                        String::new(),
                        "injected snapshot chmod failure".to_string(),
                    )
                } else {
                    Self::exited(0, String::new(), String::new())
                }
            }
            "stat" | "touch"
                if self.target.marker_files.is_some()
                    && req.args.len() == 2
                    && req.args[0] == "--"
                    && req.args[1].starts_with('/') =>
            {
                let files = self.target.marker_files.as_mut().expect("modeled");
                let path = req.args[1].clone();
                if req.program == "/usr/bin/touch" {
                    files.insert(path);
                    Self::exited(0, String::new(), String::new())
                } else if files.contains(&path) {
                    Self::exited(0, format!("  File: {}\n", path), String::new())
                } else {
                    Self::exited(
                        1,
                        String::new(),
                        format!("stat: cannot statx '{}': No such file or directory\n", path),
                    )
                }
            }
            "stat" => self.run_stat(&req.args),
            "cp" => {
                // The metadata cache copy into the private snapshot root:
                // `cp -a -- <child> <snap>/`, one child of the live cache root
                // at a time. Copying children into the existing directory
                // never rewrites the destination root's own mode (R4-A04), so
                // an override is the only way a post-copy root is not 0700.
                let is_snap_copy = req
                    .args
                    .iter()
                    .any(|a| a.starts_with(FAKE_SNAP) || a.starts_with(LIVE_CACHE_ROOT));
                if is_snap_copy {
                    self.snap_copied = true;
                    // The copy is verbatim: whatever a copied child of the
                    // live cache holds arrives inside the snapshot. Only the
                    // RPM payloads are modeled here (see `live_cache_rpms`).
                    for source in req.args.iter().skip_while(|a| *a != "--").skip(1) {
                        let child = match source.strip_prefix(&format!("{}/", LIVE_CACHE_ROOT)) {
                            Some(c) => c,
                            None => continue,
                        };
                        for rpm in &self.target.live_cache_rpms {
                            let landed = format!("{}/{}/packages/{}", FAKE_SNAP, child, rpm);
                            if !self.snap_copied_payloads.contains(&landed) {
                                self.snap_copied_payloads.push(landed);
                            }
                        }
                    }
                }
                Self::exited(0, String::new(), String::new())
            }
            "mkdir" => Self::exited(0, String::new(), String::new()),
            "rm" => {
                // `rm -f -- <snapshot payload paths>` discards the copied
                // payloads before the download. Every operand must already be
                // under the snapshot: an operand that is not is a model
                // defect and fails instead of silently succeeding.
                // Scope this arm to the snapshot payload removal only. Other
                // `rm -f` dispatches exist (`targetfs::remove_file`,
                // `remove_symlink`); they are not this model and must keep
                // their historical unmodeled answer.
                let rm_f_operands: Vec<String> =
                    if req.args.first().map(String::as_str) == Some("-f") {
                        req.args
                            .iter()
                            .skip_while(|a| *a != "--")
                            .skip(1)
                            .cloned()
                            .collect()
                    } else {
                        Vec::new()
                    };
                let removes_snapshot_payloads = !rm_f_operands.is_empty()
                    && rm_f_operands
                        .iter()
                        .any(|o| o.starts_with(&format!("{}/", FAKE_SNAP)));
                if removes_snapshot_payloads {
                    if let Some(out) = self.target.copied_payload_rm_results.pop_front() {
                        if out.completion != Completion::Exited(0) {
                            return out;
                        }
                    }
                    if self.target.copied_payload_rm_fails {
                        return Self::exited(
                            1,
                            String::new(),
                            "injected payload removal failure".to_string(),
                        );
                    }
                    let operands = rm_f_operands;
                    for operand in &operands {
                        if !operand.starts_with(&format!("{}/", FAKE_SNAP)) {
                            return Self::exited(
                                1,
                                String::new(),
                                format!(
                                    "fake rm: refusal to remove a path outside the snapshot: {}",
                                    operand
                                ),
                            );
                        }
                    }
                    if operands
                        .iter()
                        .any(|o| self.snap_copied_payloads.iter().any(|p| p == o))
                    {
                        self.snap_copied_payloads
                            .retain(|p| !operands.iter().any(|o| o == p));
                    }
                    return Self::exited(0, String::new(), String::new());
                }
                // `rm -rf <snap>` cleans up the private dnf metadata
                // snapshot. Only the snapshot root is modeled; any other rm
                // is an unmodeled no-op that succeeds.
                let is_snap = req.args.iter().any(|a| a == FAKE_SNAP);
                if is_snap && self.target.snapshot_rm_fails {
                    Self::exited(
                        1,
                        String::new(),
                        "injected snapshot removal failure".to_string(),
                    )
                } else {
                    Self::exited(0, String::new(), String::new())
                }
            }
            "curl" | "wget" => Self::exited(0, String::new(), String::new()),
            "find" => self.run_find(&req.args),
            // Anything else (e.g. user command resources): an unmodeled
            // operation is only a definite success when the program was
            // explicitly declared present on the target; otherwise it fails
            // deterministically so a missing model can never masquerade as
            // a successful observation.
            _ => {
                if let Some(o) = self.target.program_outputs.get(&req.program) {
                    o.clone()
                } else if self.target.executables.contains(&req.program) {
                    Self::exited(0, String::new(), String::new())
                } else {
                    Self::exited(
                        127,
                        String::new(),
                        format!("fake target: unmodeled program {}", req.program),
                    )
                }
            }
        }
    }

    fn run_test(&self, args: &[String]) -> Output {
        match args.first().map(|s| s.as_str()) {
            Some("-r") => {
                let exists = args.iter().any(|a| a == "/etc/os-release");
                Self::exited(if exists { 0 } else { 1 }, String::new(), String::new())
            }
            Some("-x") => {
                let present = args
                    .last()
                    .map(|p| self.target.executables.contains(p))
                    .unwrap_or(false);
                Self::exited(if present { 0 } else { 1 }, String::new(), String::new())
            }
            _ => Self::exited(1, String::new(), "fake test: unsupported args".to_string()),
        }
    }

    fn run_cat(&self, args: &[String]) -> Output {
        if args.iter().any(|a| a == "/etc/os-release") {
            Self::exited(0, self.target.os_release.clone(), String::new())
        } else {
            Self::exited(
                1,
                String::new(),
                "fake target has no modeled filesystem".to_string(),
            )
        }
    }

    fn run_id(&self, args: &[String]) -> Output {
        match args.first().map(|s| s.as_str()) {
            Some("-u") => {
                let uid = if self.sudo { 0 } else { self.target.uid };
                Self::exited(0, format!("{}\n", uid), String::new())
            }
            Some("-g") => {
                let gid = if self.sudo { 0 } else { self.target.gid };
                Self::exited(0, format!("{}\n", gid), String::new())
            }
            _ => Self::exited(1, String::new(), "fake id: unsupported args".to_string()),
        }
    }

    fn run_getent(&self, args: &[String]) -> Output {
        let target = (self.target.uid, self.target.gid, self.target.home.as_str());
        // `getent -s files <db> [key]`: the local-database lookup of the
        // user/group resources.
        if args.first().map(|s| s.as_str()) == Some("-s") {
            if args.get(1).map(|s| s.as_str()) != Some("files") || args.len() < 3 {
                return Self::exited(1, String::new(), "getent: unsupported service".to_string());
            }
            if args[2] == "shadow" {
                return self.target.accounts.shadow_getent(
                    args.get(3).map(|s| s.as_str()),
                    self.sudo || self.target.uid == 0,
                    target,
                );
            }
            return self.target.accounts.getent(
                true,
                &args[2],
                args.get(3).map(|s| s.as_str()),
                target,
            );
        }
        let db = args.first().map(|s| s.as_str()).unwrap_or("");
        let key = args.get(1).map(|s| s.as_str()).unwrap_or("");
        // Names the scripted accounts add are answered after the built-in
        // fake identity (below) has had its chance.
        let extra = |this: &Self| {
            if key.is_empty() {
                Self::exited(2, String::new(), String::new())
            } else {
                this.target.accounts.getent(false, db, Some(key), target)
            }
        };
        match db {
            "passwd" => {
                let (uid, gid, home) = if self.sudo {
                    (0, 0, crate::paths::ROOT_HOME)
                } else {
                    (self.target.uid, self.target.gid, self.target.home.as_str())
                };
                if key == "root" || key == "0" {
                    return Self::exited(
                        0,
                        "root:x:0:0:root:/root:/bin/sh\n".to_string(),
                        String::new(),
                    );
                }
                if key == uid.to_string() || key == "fakeuser" {
                    return Self::exited(
                        0,
                        format!("fakeuser:x:{}:{}:fake:{}:/bin/sh\n", uid, gid, home),
                        String::new(),
                    );
                }
                extra(self)
            }
            "group" => {
                let gid = if self.sudo { 0 } else { self.target.gid };
                if key == "root" || key == "0" {
                    return Self::exited(0, "root:x:0:\n".to_string(), String::new());
                }
                if key == gid.to_string() || key == "fakegroup" {
                    return Self::exited(0, format!("fakegroup:x:{}:\n", gid), String::new());
                }
                extra(self)
            }
            _ => Self::exited(2, String::new(), String::new()),
        }
    }

    fn next_query_result(&mut self) -> Option<Output> {
        if let Some(o) = self.target.query_results.pop_front() {
            return Some(o);
        }
        self.target.query_completion.as_ref().map(|c| Output {
            completion: c.clone(),
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        })
    }

    fn run_rpm(&mut self, args: &[String]) -> Output {
        if args.iter().any(|a| a == "-qa" || a == "--all") {
            if let Some(o) = self.target.rpm_qa_results.pop_front() {
                return o;
            }
            return Self::exited(1, String::new(), "fake rpm: -qa not configured".to_string());
        }
        // `rpm -qp --queryformat <fmt> <file>` — a payload identity query,
        // not an installed-package observation: queued answers are popped
        // from `rpm_qp_results`, and otherwise the identity is derived
        // from the file's own `<name>-<version-release>.<arch>.rpm` name.
        if args.iter().any(|a| a == "-qp" || a == "-p") {
            if let Some(o) = self.target.rpm_qp_results.pop_front() {
                return o;
            }
            let file = args.last().cloned().unwrap_or_default();
            let base = file.rsplit('/').next().unwrap_or("");
            let Some(stem) = base.strip_suffix(".rpm") else {
                return Self::exited(
                    1,
                    String::new(),
                    format!("fake rpm: {} is not a payload file", file),
                );
            };
            // `<name>-<version>-<release>.<arch>`: the name may contain
            // '-', so version and release split from the right.
            let Some((noarch, arch)) = stem.rsplit_once('.') else {
                return Self::exited(
                    1,
                    String::new(),
                    format!("fake rpm: {} is not a payload file", file),
                );
            };
            let Some((nover, rel)) = noarch.rsplit_once('-') else {
                return Self::exited(
                    1,
                    String::new(),
                    format!("fake rpm: {} is not a payload file", file),
                );
            };
            let Some((name, ver)) = nover.rsplit_once('-') else {
                return Self::exited(
                    1,
                    String::new(),
                    format!("fake rpm: {} is not a payload file", file),
                );
            };
            return Self::exited(
                0,
                format!("{}|(none)|{}|{}|{}\n", name, ver, rel, arch),
                String::new(),
            );
        }
        if let Some(o) = self.next_query_result() {
            return o;
        }
        // The fixed observation queryformat contract: exit 0 with one
        // terminated `NAME|EPOCH|VERSION|RELEASE|ARCH` record per installed
        // instance the operand names (versions and duplicates come from
        // `pkgdb`; a `NAME.ARCH` operand names the instances of that
        // architecture); otherwise reference rpm 4.16 prints the absent
        // marker to stdout (not stderr) and exits 1.
        let name = args.last().cloned().unwrap_or_default();
        self.target
            .pkgdb
            .rpm_observation(&self.target.packages, &name)
    }

    fn run_dpkg_query(&mut self, args: &[String]) -> Output {
        if let Some(o) = self.next_query_result() {
            return o;
        }
        let name = args.last().cloned().unwrap_or_default();
        if self.target.packages.contains(&name) {
            // Reference dpkg 1.21/1.22: one status record on stdout, nothing
            // on stderr, exit 0.
            Self::exited(0, "install ok installed".to_string(), String::new())
        } else {
            // Reference dpkg: the absence answer is exactly one diagnostic
            // line on stderr naming the package, with stdout empty, exit 1.
            Self::exited(
                1,
                String::new(),
                format!("dpkg-query: no packages found matching {}\n", name),
            )
        }
    }

    /// `find <snap> -type f -name '*.rpm'` — the payload enumeration after
    /// the download-only transport: every `.rpm` that landed in the
    /// snapshot. An explicit listing override wins so tests can model a
    /// missing, unexpected or misplaced payload.
    ///
    /// `find <snap> -mindepth 1 -maxdepth 2` — lists the snapshot's
    /// per-repo cache dirs (`<repoid>-<hash>`), repodata, and cached
    /// mirror lists for every modeled repo. An explicit listing override
    /// wins so tests can model ambiguous cache layouts.
    ///
    /// `find /var/cache/dnf -mindepth 1 -maxdepth 1 -print0` — lists the
    /// live cache root's own entries (NUL-separated, hidden ones included),
    /// which the snapshot copy copies one at a time (R4-A04).
    fn run_find(&mut self, args: &[String]) -> Output {
        let root = args.first().cloned().unwrap_or_default();
        if args.iter().any(|a| a == "-name") {
            // The copied-payload enumeration is NUL-framed and runs BEFORE the
            // download; the payload enumeration runs after it and is line
            // framed. They observe different sets, so they are separate arms.
            if args.iter().any(|a| a == "-print0") {
                if let Some(listing) = self.target.snap_prune_rpm_listing.clone() {
                    return Self::exited(0, listing, String::new());
                }
                let mut out: Vec<u8> = Vec::new();
                for p in &self.snap_copied_payloads {
                    out.extend_from_slice(p.as_bytes());
                    out.push(0);
                }
                return Output {
                    completion: Completion::Exited(0),
                    stdout: out,
                    stderr: Vec::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                };
            }
            if let Some(listing) = self.target.snap_rpm_listing.clone() {
                return Self::exited(0, listing, String::new());
            }
            // The post-download enumeration sees the union: what the copy
            // brought over and what this transaction's transport placed.
            let mut all: Vec<String> = self.snap_copied_payloads.clone();
            for p in &self.snap_payloads {
                if !all.contains(p) {
                    all.push(p.clone());
                }
            }
            all.sort();
            let mut out = String::new();
            for p in &all {
                out.push_str(p);
                out.push('\n');
            }
            return Self::exited(0, out, String::new());
        }
        if root == LIVE_CACHE_ROOT {
            // The live metadata cache: one directory per repository whose
            // repodata is cached. A repo with no cached repodata has no
            // directory here at all. An explicit raw-byte override wins so
            // tests can model NUL-framing and path-domain defects (R4-F01).
            if let Some(o) = self.target.live_cache_find_output.clone() {
                return o;
            }
            let mut out = String::new();
            for r in &self.target.dnf_repos {
                if r.repodata_cached {
                    out.push_str(&format!("{}/{}-cafebabecafebabe\0", root, r.id));
                }
            }
            return Self::exited(0, out, String::new());
        }
        if let Some(listing) = self.target.snapshot_listing.clone() {
            return Self::exited(0, listing, String::new());
        }
        let mut out = String::new();
        for r in &self.target.dnf_repos {
            if r.repodata_cached {
                out.push_str(&format!("{}/{}-cafebabecafebabe\n", root, r.id));
                out.push_str(&format!("{}/{}-cafebabecafebabe/repodata\n", root, r.id));
                out.push_str(&format!(
                    "{}/{}-cafebabecafebabe/repodata/repomd.xml\n",
                    root, r.id
                ));
                if r.mirrors && r.mirrorlist_cached {
                    out.push_str(&format!("{}/{}-cafebabecafebabe/mirrorlist\n", root, r.id));
                }
            }
        }
        Self::exited(0, out, String::new())
    }

    /// `stat -c %a %u -- <snap>` — verifies the private snapshot root stays
    /// 0700 and is owned by the effective execution identity. Any other
    /// stat shape is an unmodeled filesystem query and fails honestly.
    fn run_stat(&mut self, args: &[String]) -> Output {
        // The `ss` candidates of the management-path check (R-4).
        if let Some(path) = args
            .last()
            .filter(|p| *p == "/usr/bin/ss" || *p == "/usr/sbin/ss")
        {
            return match self.target.manager.net.ss_stat_line(path) {
                Some(line) => Self::exited(0, format!("{}\n", line), String::new()),
                None => Self::exited(
                    1,
                    String::new(),
                    format!(
                        "/usr/bin/stat: cannot statx '{}': No such file or directory\n",
                        path
                    ),
                ),
            };
        }
        let is_snap_verify = args.iter().any(|a| a == "%a %u")
            && args.last().map(|p| p == FAKE_SNAP).unwrap_or(false);
        if is_snap_verify {
            if self.target.snapshot_stat_fails {
                return Self::exited(
                    1,
                    String::new(),
                    "injected snapshot stat failure".to_string(),
                );
            }
            // A root that is not 0700 after content was placed in it is
            // reported by the post-copy verification; before the copy the
            // mktemp/chmod mode applies. The copy itself cannot widen the
            // root (R4-A04), so an override models some other cause.
            let mode = if self.snap_copied {
                self.target
                    .snapshot_mode_after_copy
                    .as_deref()
                    .unwrap_or(&self.target.snapshot_mode)
            } else {
                &self.target.snapshot_mode
            };
            let uid = if self.sudo { 0 } else { self.target.uid };
            return Self::exited(0, format!("{} {}\n", mode, uid), String::new());
        }
        Self::exited(
            1,
            String::new(),
            "fake target has no modeled filesystem".to_string(),
        )
    }

    fn run_manager(&mut self, prog: &str, args: &[String]) -> Output {
        if prog == "dnf" && args.len() == 1 && args[0] == "--version" {
            if let Some(o) = self.target.dnf_version_output.clone() {
                return o;
            }
            return Self::exited(0, "4.14.0\n".to_string(), String::new());
        }
        if prog == "dnf"
            && args.iter().any(|a| a == "remove")
            && args.iter().any(|a| a == "--assumeno")
        {
            if let Some(o) = self.target.dnf_remove_preview_results.pop_front() {
                return o;
            }
            return Self::exited(
                1,
                String::new(),
                "fake dnf: remove preview not configured".to_string(),
            );
        }
        let name = args.last().cloned().unwrap_or_default();
        if prog == "dnf" && args.iter().any(|a| a == "repolist") {
            // repolist -v: the real dnf 4.14 stream layout (R5-F04). stdout
            // opens with the native preamble — `Loaded plugins:`, then the
            // `-v` debug lines `DNF version:`/`cachedir:` — then one block
            // per enabled repo in the shape
            // `dnf/cli/commands/repolist.py::RepoListCommand.run` prints:
            // blocks joined by a blank line, each opened by `Repo-id` and
            // always showing `Repo-name`, closed by the `Total packages: N`
            // footer. `Repo-status` is deliberately absent — plain
            // `repolist -v` prints it only for `--all` or explicit repo
            // arguments, never for this invocation (R4-F04). repolist
            // redirects INFO to stderr, so the informational metadata-age
            // line lands there — exactly once — on a successful run. An
            // explicit override wins so tests can model truncated or
            // malformed enumeration.
            if let Some(o) = self.target.dnf_repolist_output.clone() {
                return o;
            }
            let mut blocks: Vec<String> = Vec::new();
            let mut total_pkgs = 0usize;
            for r in &self.target.dnf_repos {
                let mut fields: Vec<String> = vec![
                    format!("Repo-id            : {}", r.id),
                    format!("Repo-name          : {}", r.id),
                ];
                if r.mirrors {
                    fields.push("Repo-mirrors       : https://mirrors.example/?repo=x".into());
                }
                fields.push("Repo-expire        : Never (last: unknown)".into());
                fields.push("Repo-filename      : /etc/yum.repos.d/fake.repo".into());
                total_pkgs += 1;
                blocks.push(fields.join("\n"));
            }
            let mut s = String::from(
                "Loaded plugins: builddep, changelog, config-manager, copr, debug, \
                 debuginfo-install, download, generate_completion_cache, groups-manager, \
                 needs-restarting, playground, repoclosure, repodiff, repograph, repomanage, \
                 reposync, system-upgrade\n\
                 DNF version: 4.14.0\n\
                 cachedir: /var/cache/dnf\n",
            );
            if !blocks.is_empty() {
                s.push_str(&blocks.join("\n\n"));
                s.push_str(&format!("\nTotal packages: {}\n", total_pkgs));
            }
            return Self::exited(
                0,
                s,
                "Last metadata expiration check: 0:30:00 ago on Wed Sep 16 10:28:01 2026.\n"
                    .to_string(),
            );
        }
        if prog == "dnf" && args.iter().any(|a| a == "makecache") {
            // `dnf makecache`: populate the target's own metadata cache. With
            // no override the invocation makes every modeled repository's
            // repodata (and, for mirror-resolving repos, its mirror list)
            // available, exactly as a successful refresh does, so the rebuilt
            // snapshot verifies. An override models a refresh that failed or
            // left the cache unchanged (the run must then still fail closed).
            if let Some(o) = self.target.dnf_makecache_output.clone() {
                return o;
            }
            for r in self.target.dnf_repos.iter_mut() {
                r.repodata_cached = true;
                if r.mirrors {
                    r.mirrorlist_cached = true;
                }
            }
            return Self::exited(0, "Metadata cache created.\n".to_string(), String::new());
        }
        if prog == "dnf" && args.iter().any(|a| a == "repoquery") {
            // DESIGN §27 snapshot-usability check: a full-output override
            // wins, then a forced completion; otherwise the check fails iff
            // any enabled repo lacks cached repodata ("Cache-only enabled but
            // no cache"). A real `dnf -C repoquery` emits the metadata-age
            // INFO line on stderr for a successful check (R5-F04).
            if let Some(o) = self.target.dnf_probe_output.clone() {
                return o;
            }
            if let Some(c) = &self.target.probe_completion {
                return Output {
                    completion: c.clone(),
                    stdout: Vec::new(),
                    stderr: b"Cache-only enabled but no cache for 'baseos'\n".to_vec(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                };
            }
            if self.target.dnf_repos.iter().all(|r| r.repodata_cached) {
                return Self::exited(
                    0,
                    format!("{}\n", name),
                    "Last metadata expiration check: 0:30:00 ago on Wed Sep 16 10:28:01 2026.\n"
                        .to_string(),
                );
            }
            let missing = self
                .target
                .dnf_repos
                .iter()
                .find(|r| !r.repodata_cached)
                .map(|r| r.id.clone())
                .unwrap_or_else(|| "baseos".to_string());
            return Self::exited(
                1,
                String::new(),
                format!("Error: Cache-only enabled but no cache for '{}'\n", missing),
            );
        }
        if prog == "dnf"
            && args.iter().any(|a| a == "install")
            && args.iter().any(|a| a == "--assumeno")
        {
            // Cache-only dry run: the transaction table naming the exact
            // payload set, in the real dnf 4.14 stream layout (R5-F04):
            // stdout carries the `Last metadata expiration check` INFO line,
            // the table, `Total download size:` and `Installed size:`;
            // stderr carries `Operation aborted.` — the `CliError` the
            // assumeno abort raises, logged at ERROR (real dnf exits 1). An
            // explicit override wins so tests can model truncated, malformed,
            // or ambiguous transactions.
            if let Some(o) = self.target.dnf_dry_run_output.clone() {
                return o;
            }
            let repoid = self
                .target
                .dnf_repos
                .first()
                .map(|r| r.id.clone())
                .unwrap_or_else(|| "baseos".to_string());
            // dnf's arch-qualified operand `NAME.ARCH` resolves to the
            // package NAME of that architecture: the row names the package
            // and its architecture separately, as dnf prints it.
            let (row_name, row_arch) =
                crate::fakepkg::fake_dnf_split(&name).unwrap_or((name.as_str(), "x86_64"));
            let table = format!(
                "Last metadata expiration check: 0:30:00 ago on Wed Sep 16 10:28:01 2026.\n\
                 Dependencies resolved.\n\
                 ================================================================================\n \
                 Package                Architecture     Version                 Repository        Size\n\
                 ================================================================================\n\
                 Installing:\n \
                 {n:<15}{a:<17}1.0-1.el9             {r:<16} 1 k\n\n\
                 Transaction Summary\n\
                 ================================================================================\n\
                 Install  1 Package\n\n\
                 Total download size: 1 k\n\
                 Installed size: 2 k\n",
                n = row_name,
                a = row_arch,
                r = repoid
            );
            return Self::exited(1, table, "Operation aborted.\n".to_string());
        }
        if prog == "dnf"
            && args.iter().any(|a| a == "install")
            && args.iter().any(|a| a == "--downloadonly")
        {
            // Native payload transport: dnf places one
            // `<name>-<version-release>.<arch>.rpm` per resolved NEVRA
            // operand into the repository's snapshot package dir — no
            // rpmdb mutation. An explicit override wins so tests can model
            // a failed transport; the payload set the run reports is then
            // whatever `snap_rpm_listing` says landed.
            if let Some(o) = self.target.dnf_downloadonly_output.clone() {
                return o;
            }
            let repoid = self
                .target
                .dnf_repos
                .first()
                .map(|r| r.id.clone())
                .unwrap_or_else(|| "baseos".to_string());
            self.snap_payloads.clear();
            for a in args
                .iter()
                .skip_while(|x| x.as_str() != "--downloadonly")
                .skip(1)
            {
                if let Some(base) = nevra_payload_basename(a) {
                    self.snap_payloads.push(format!(
                        "{}/{}-cafebabecafebabe/packages/{}.rpm",
                        FAKE_SNAP, repoid, base
                    ));
                }
            }
            let (progress_out, progress_err) = self
                .target
                .dnf_downloadonly_progress
                .clone()
                .unwrap_or_default();
            return Self::exited(0, progress_out, progress_err);
        }
        if let Some(o) = &self.target.manager_output {
            return o.clone();
        }
        if let Some(c) = &self.target.manager_completion {
            return Output {
                completion: c.clone(),
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            };
        }
        // `-o APT::Status-Fd=1` (Phase 2): a real apt-get writes these records
        // to stdout while it works. Sinter adds the option only when a progress
        // consumer is attached, so a run without progress still sees empty
        // stdout here, exactly as before.
        let status_fd = prog == "apt-get"
            && args
                .windows(2)
                .any(|w| w[0] == "-o" && w[1] == "APT::Status-Fd=1");
        let install = args.iter().any(|a| a == "install");
        let remove = args.iter().any(|a| a == "remove");
        if !install && !remove {
            return Self::exited(
                1,
                String::new(),
                format!("fake {}: unsupported operation", prog),
            );
        }
        let mut stdout = String::new();
        if status_fd && install {
            stdout.push_str("dlstatus:1:0.0000:Retrieving file 1 of 2\n");
            stdout.push_str("dlstatus:1:50.0000:Retrieving file 2 of 2\n");
            stdout.push_str("dlstatus:1:100.0000:Retrieving file 2 of 2\n");
            stdout.push_str(&format!("pmstatus:{name}:20.0000:Preparing {name}\n"));
            stdout.push_str(&format!("pmstatus:{name}:40.0000:Unpacking {name}\n"));
            stdout.push_str(&format!("pmstatus:{name}:100.0000:Installed {name}\n"));
        } else if status_fd && remove {
            stdout.push_str(&format!("pmstatus:{name}:40.0000:Removing {name}\n"));
            stdout.push_str(&format!("pmstatus:{name}:100.0000:Removing {name}\n"));
        }
        if install {
            let base = if prog == "dnf" {
                crate::platform::split_rpm_arch(&name).0
            } else {
                name.as_str()
            };
            if let Some(paths) = self.target.package_executables.get(base) {
                self.target.executables.extend(paths.iter().cloned());
            }
            if prog == "dnf" {
                // `NAME.ARCH` installs that architecture beside the others.
                self.target
                    .pkgdb
                    .dnf_install_operand(&mut self.target.packages, &name);
            } else {
                self.target.packages.insert(name);
            }
            self.target
                .pkgdb
                .apply_install_side_effects(&mut self.target.packages);
        } else if prog == "dnf" {
            // `NAME.ARCH` removes only that architecture's instances.
            self.target
                .pkgdb
                .dnf_remove_operand(&mut self.target.packages, &name);
        } else {
            self.target.packages.remove(&name);
        }
        let mut stderr = String::new();
        if prog == "dnf" {
            if let Some((progress_out, progress_err)) = &self.target.dnf_mutation_progress {
                stdout.push_str(progress_out);
                stderr.push_str(progress_err);
            }
        }
        Self::exited(0, stdout, stderr)
    }

    /// Route a filesystem command to the scripted filesystem when one is
    /// enabled. Returns `None` for anything the scripted filesystem does not
    /// model (so the historical behavior is unchanged) and for the dnf
    /// snapshot paths the existing package model owns.
    fn run_fake_fs(&mut self, prog: &str, req: &ExecRequest) -> Option<Output> {
        self.target.fs.as_ref()?;
        if req.args.iter().any(|a| a.starts_with(FAKE_SNAP)) {
            return None;
        }
        if prog == "cat" && req.args.iter().any(|a| a == "/etc/os-release") {
            return None;
        }
        // The `ss` candidates belong to the scripted network (R-4).
        if prog == "stat"
            && req
                .args
                .last()
                .is_some_and(|p| p == "/usr/bin/ss" || p == "/usr/sbin/ss")
        {
            return None;
        }
        let (uid, gid) = if let Some(ids) = self.identity_override {
            ids
        } else if self.sudo {
            (0, 0)
        } else {
            (self.target.uid, self.target.gid)
        };
        let fs = self.target.fs.as_mut()?;
        let mut failed: Option<Output> = None;
        for ev in self.target.fs_events.iter_mut() {
            if ev.fired || ev.program != prog || !req.args.contains(&ev.arg) {
                continue;
            }
            if ev.seen < ev.nth {
                ev.seen += 1;
                continue;
            }
            ev.fired = true;
            for action in &ev.actions {
                match action {
                    FsEventAction::PutFile {
                        path,
                        data,
                        mode,
                        uid,
                        gid,
                    } => fs.put_file(path, data, *mode, *uid, *gid),
                    FsEventAction::PutSymlink {
                        path,
                        target,
                        uid,
                        gid,
                    } => fs.put_symlink(path, target, *uid, *gid),
                    FsEventAction::MkDir {
                        path,
                        mode,
                        uid,
                        gid,
                    } => fs.mkdir_node(path, *mode, *uid, *gid),
                    FsEventAction::Remove { path } => {
                        fs.nodes.remove(path);
                    }
                    FsEventAction::PutHardlink { src, dst } => fs.put_hardlink(src, dst),
                    FsEventAction::WriteInPlace { path, data } => fs.write_in_place(path, data),
                    FsEventAction::Chown { path, uid, gid } => {
                        if let Some(n) = fs.nodes.get_mut(path) {
                            n.uid = *uid;
                            n.gid = *gid;
                        }
                    }
                    FsEventAction::FailCommand { code, stderr } => {
                        failed = Some(Self::exited(*code, String::new(), stderr.clone()));
                    }
                }
            }
        }
        if failed.is_some() {
            return failed;
        }
        let (out, touched) = fs.run(prog, &req.args, req.stdin.as_deref(), uid, gid)?;
        if out.completion == Completion::Exited(0) {
            for (path, link, present) in touched {
                if let Some(unit) = crate::fakesys::FakeFs::unit_of_touched(&path, link) {
                    self.target.manager.disk_changed(&unit, present);
                }
            }
        }
        Some(out)
    }

    fn show_need_record(&self, unit: &str) -> Vec<String> {
        use crate::fakesys::NeedOverride;
        // A unit the manager has not loaded reports no staleness.
        let loaded = self.target.services.contains_key(unit);
        match self.target.manager.need_override.get(unit) {
            Some(NeedOverride::Missing) => vec![],
            Some(NeedOverride::Duplicate) => {
                vec![
                    "NeedDaemonReload=no".to_string(),
                    "NeedDaemonReload=no".to_string(),
                ]
            }
            Some(NeedOverride::Value(v)) => vec![format!("NeedDaemonReload={}", v)],
            None => vec![format!(
                "NeedDaemonReload={}",
                if loaded
                    && (self.target.manager.need_daemon_reload(unit)
                        || self.target.manager.forced_stale.contains(unit))
                {
                    "yes"
                } else {
                    "no"
                }
            )],
        }
    }

    /// `systemd-analyze calendar <expr>`: present only when declared as an
    /// executable; rejects the expressions the manager lists as invalid.
    fn run_systemd_analyze(&mut self, args: &[String]) -> Output {
        if !self.target.executables.contains("/usr/bin/systemd-analyze") {
            return Self::exited(127, String::new(), "systemd-analyze: not found".into());
        }
        match args {
            [verb, expr] if verb == "calendar" => {
                self.target.manager.calendar_checks += 1;
                if self.target.manager.invalid_calendars.contains(expr) {
                    Self::exited(
                        1,
                        String::new(),
                        format!("Failed to parse calendar specification '{}'", expr),
                    )
                } else {
                    Self::exited(0, format!("  Original form: {}\n", expr), String::new())
                }
            }
            [verb, unit] if verb == "cat-config" && unit == "sysctl.d" => {
                crate::fake_host::sysctl_cat_config(&self.target.el, self.target.fs.as_ref())
            }
            _ => Self::exited(
                1,
                String::new(),
                "fake systemd-analyze: unexpected argv".into(),
            ),
        }
    }

    fn run_systemctl(&mut self, args: &[String]) -> Output {
        let verb = args.first().map(|s| s.as_str()).unwrap_or("");
        // `sinter discover`: enabled service and timer unit files with their
        // vendor preset (only this exact form is modeled).
        if verb == "list-unit-files" {
            let want = [
                "list-unit-files",
                "--type=service",
                "--type=timer",
                "--state=enabled",
                "--no-legend",
                "--plain",
                "--no-pager",
            ];
            if args.iter().map(|s| s.as_str()).ne(want.iter().copied()) {
                return Self::exited(
                    1,
                    String::new(),
                    "fake target: unmodeled list-unit-files".into(),
                );
            }
            let mut body = String::new();
            for (unit, (_, _, file)) in &self.target.services {
                if file == "enabled" && (unit.ends_with(".service") || unit.ends_with(".timer")) {
                    let preset = self
                        .target
                        .manager
                        .presets
                        .get(unit)
                        .cloned()
                        .unwrap_or_else(|| "disabled".into());
                    body.push_str(&format!("{} enabled {}\n", unit, preset));
                }
            }
            return Self::exited(0, body, String::new());
        }
        if verb == "show-environment" && args.len() == 1 {
            let q = &mut self.target.manager.manager_env;
            return match q.len() {
                0 => Self::exited(0, String::new(), String::new()),
                1 => q.front().cloned().expect("non-empty"),
                _ => q.pop_front().expect("non-empty"),
            };
        }
        if verb == "show"
            && args.get(1).is_some_and(|a| {
                a.strip_prefix("--property=") == Some(crate::plugin::probe::SHOW_PROPERTIES)
            })
        {
            let unit = args.last().cloned().unwrap_or_default();
            return match self.target.unit_shows.get_mut(&unit) {
                Some(q) if q.len() > 1 => q.pop_front().expect("non-empty"),
                Some(q) if q.len() == 1 => q.front().cloned().expect("non-empty"),
                _ => Self::exited(1, String::new(), "fake target: unmodeled show".into()),
            };
        }
        if verb == "show"
            && args
                .get(1)
                .is_some_and(|a| a == "--property=ActiveState,InvocationID")
        {
            let unit = args.last().cloned().unwrap_or_default();
            let active = self
                .target
                .services
                .get(&unit)
                .map_or("inactive", |e| e.1.as_str());
            let id = self.target.owed.invocation(&unit);
            return Self::exited(
                0,
                format!("ActiveState={active}\nInvocationID={id}\n"),
                String::new(),
            );
        }
        if verb == "show" && args.iter().any(|a| a == "--property=UnitPath") {
            return match self.target.manager.unit_path_output.clone() {
                Some(o) => o,
                None => Self::exited(
                    0,
                    crate::fakesys::FAKE_UNIT_PATH_OUTPUT.to_string(),
                    String::new(),
                ),
            };
        }
        if verb == "show"
            && args.len() == 4
            && args[1] == "--property=FragmentPath,DropInPaths"
            && args[2] == "--"
        {
            let name = &args[3];
            let fragment = match self.target.manager.fragment_paths.get(name) {
                Some(f) => f.clone(),
                None if self.target.manager.disk.contains_key(name) => {
                    format!("/etc/systemd/system/{}", name)
                }
                None if self
                    .target
                    .services
                    .get(name)
                    .is_some_and(|e| e.0 != "not-found") =>
                {
                    format!("/usr/lib/systemd/system/{}", name)
                }
                None => String::new(),
            };
            let dropins = self
                .target
                .manager
                .dropin_paths
                .get(name)
                .cloned()
                .unwrap_or_default();
            return Self::exited(
                0,
                format!("FragmentPath={}\nDropInPaths={}\n", fragment, dropins),
                String::new(),
            );
        }
        if verb == "daemon-reload" {
            if args.len() != 1 {
                return Self::exited(1, String::new(), "fake systemctl: unexpected argv".into());
            }
            self.target.manager.reload_count += 1;
            if let Some(c) = self.target.manager.reload_completion.clone() {
                return Output {
                    completion: c,
                    stdout: Vec::new(),
                    stderr: self.target.manager.reload_stderr.clone().into_bytes(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                };
            }
            self.target.manager.sync(&mut self.target.services);
            self.target.manager.show_failures_left = self.target.manager.show_fail_after_reload;
            self.target.manager.forced_stale = self.target.manager.stale_after_reload.clone();
            return Self::exited(0, String::new(), String::new());
        }
        if verb == "show" {
            // Observation argv is `show --property=... -- <unit>`: the unit
            // name is the operand after `--`.
            let name = args.last().cloned().unwrap_or_default();
            if self.target.manager.show_failures_left > 0 {
                self.target.manager.show_failures_left -= 1;
                let stderr = self
                    .target
                    .manager
                    .show_fail_stderr
                    .clone()
                    .unwrap_or_else(|| "Failed to get properties: connection lost".into());
                return match self.target.manager.show_fail_completion.clone() {
                    None => Self::exited(1, String::new(), stderr),
                    Some(completion) => Output {
                        completion,
                        stdout: Vec::new(),
                        stderr: stderr.into_bytes(),
                        stdout_truncated: false,
                        stderr_truncated: false,
                    },
                };
            }
            self.target
                .manager
                .lazy_load(&name, &mut self.target.services, true);
            return match self.target.services.get(&name) {
                Some((load, active, unitfile)) => {
                    let mut lines = vec![
                        format!("LoadState={}", load),
                        format!("ActiveState={}", active),
                        format!("UnitFileState={}", unitfile),
                    ];
                    lines.extend(self.show_need_record(&name));
                    Self::exited(0, format!("{}\n", lines.join("\n")), String::new())
                }
                None => {
                    let mut lines = vec![
                        "LoadState=not-found".to_string(),
                        "ActiveState=inactive".to_string(),
                        "UnitFileState=".to_string(),
                    ];
                    lines.extend(self.show_need_record(&name));
                    Self::exited(0, format!("{}\n", lines.join("\n")), String::new())
                }
            };
        }
        // Mutating argv is `<verb> -- <unit>`; any other shape is refused so
        // a unit name can never be dispatched where systemctl parses options.
        let name = match args {
            [_, sep, unit] if sep == "--" => unit.clone(),
            _ => {
                return Self::exited(
                    1,
                    String::new(),
                    format!("fake systemctl: expected `{} -- <unit>`", verb),
                )
            }
        };
        if matches!(verb, "enable" | "disable") {
            // enable/disable read the unit from disk even when it was never
            // loaded (or only a stale not-found stub is cached).
            self.target
                .manager
                .lazy_load(&name, &mut self.target.services, false);
        }
        if let Some(forced) = self.target.manager.verb_override.get(verb) {
            return forced.clone();
        }
        let Some(entry) = self.target.services.get_mut(&name) else {
            if verb == "reset-failed" {
                // systemd's answer for a unit that is not in memory.
                return Self::exited(
                    1,
                    String::new(),
                    format!(
                        "Failed to reset failed state of unit {}: Unit {} not loaded.\n",
                        name, name
                    ),
                );
            }
            return Self::exited(1, String::new(), format!("Unit {} not found", name));
        };
        match verb {
            "start" | "restart" => {
                entry.1 = "active".to_string();
                *self.target.owed.state().starts.entry(name).or_insert(0) += 1;
            }
            "stop" => {
                entry.1 = "inactive".to_string();
                if self.target.manager.show_fail_after_stop > 0 {
                    self.target.manager.show_failures_left =
                        self.target.manager.show_fail_after_stop;
                }
                if self.target.manager.unload_on_stop.contains(&name) {
                    self.target.services.remove(&name);
                }
            }
            "reset-failed" => {
                if entry.1 == "failed" {
                    entry.1 = "inactive".to_string();
                }
            }
            "enable" => {
                entry.2 = "enabled".to_string();
                if self.target.manager.enable_starts.contains(&name) {
                    entry.1 = "active".to_string();
                }
            }
            "disable" => entry.2 = "disabled".to_string(),
            // v1.22.0 P2A-05: the persistent mask, a link to /dev/null in
            // /etc/systemd/system. Like systemd, mask refuses to replace any
            // other entry there and unmask removes only the mask link.
            "mask" => {
                let path = crate::model::mask_link_path(&name);
                if let Some(fs) = self.target.fs.as_mut() {
                    match fs.nodes.get(&path).map(|n| n.kind.clone()) {
                        None => fs.put_symlink(&path, "/dev/null", 0, 0),
                        Some(crate::fakesys::FakeKind::Symlink(t)) if t == "/dev/null" => {}
                        Some(_) => {
                            return Self::exited(
                                1,
                                String::new(),
                                format!("Failed to mask unit: File {} already exists.\n", path),
                            )
                        }
                    }
                }
                if entry.2 != "masked" {
                    self.target
                        .manager
                        .masked_from
                        .insert(name.clone(), entry.2.clone());
                }
                entry.0 = "masked".to_string();
                entry.2 = "masked".to_string();
            }
            "unmask" => {
                let path = crate::model::mask_link_path(&name);
                if let Some(fs) = self.target.fs.as_mut() {
                    if matches!(
                        fs.nodes.get(&path).map(|n| &n.kind),
                        Some(crate::fakesys::FakeKind::Symlink(t)) if t == "/dev/null"
                    ) {
                        fs.nodes.remove(&path);
                    }
                }
                if entry.2 == "masked" {
                    entry.0 = "loaded".to_string();
                    entry.2 = self
                        .target
                        .manager
                        .masked_from
                        .remove(&name)
                        .unwrap_or_else(|| "disabled".to_string());
                }
            }
            "reload" => {}
            _ => {
                return Self::exited(
                    1,
                    String::new(),
                    format!("fake systemctl: unsupported verb {}", verb),
                )
            }
        }
        if matches!(verb, "enable" | "disable" | "mask" | "unmask")
            && self.target.manager.implicit_reload_on_enable
        {
            // Native implicit daemon-reload after the unit-file link change.
            self.target.manager.implicit_reload_count += 1;
            self.target.manager.sync(&mut self.target.services);
        }
        Self::exited(0, String::new(), String::new())
    }
}

#[cfg(test)]
mod hostkey_tests {
    use super::*;

    fn blob(t: &str) -> Vec<u8> {
        let mut b = (t.len() as u32).to_be_bytes().to_vec();
        b.extend_from_slice(t.as_bytes());
        b.extend_from_slice(&[0, 0, 0, 1, 7]);
        b
    }

    #[test]
    fn key_type_from_blob() {
        assert_eq!(ssh_key_type(&blob("ssh-ed25519")), Some("ssh-ed25519"));
        assert_eq!(
            ssh_key_type(&blob("ecdsa-sha2-nistp256")),
            Some("ecdsa-sha2-nistp256")
        );
        assert_eq!(ssh_key_type(&[0, 0, 0, 9, b'x']), None);
        assert_eq!(ssh_key_type(&[]), None);
    }

    #[test]
    fn identity_is_port_scoped_and_alias_aware() {
        assert_eq!(known_hosts_identity("h", 22, None), "h");
        assert_eq!(known_hosts_identity("h", 2222, None), "[h]:2222");
        assert_eq!(known_hosts_identity("10.0.0.1", 22, Some("web01")), "web01");
        assert_eq!(
            known_hosts_identity("10.0.0.1", 2222, Some("web01")),
            "[web01]:2222"
        );
    }

    #[test]
    fn known_types_are_preferred_within_the_allowlist() {
        let p = hostkey_preference(&["ssh-ed25519".to_string()], SSH_HOSTKEY_ALGORITHMS);
        assert_eq!(
            p,
            "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256"
        );
        // An RSA host key is reached through rsa-sha2-*, never SHA-1 ssh-rsa.
        let p = hostkey_preference(&["ssh-rsa".to_string()], SSH_HOSTKEY_ALGORITHMS);
        assert!(
            p.starts_with("rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256"),
            "{p}"
        );
        assert!(!p.split(',').any(|a| a == "ssh-rsa"), "{p}");
        // Nothing known, or an unsupported known type: the allowlist order.
        let all = SSH_HOSTKEY_ALGORITHMS.join(",");
        assert_eq!(hostkey_preference(&[], SSH_HOSTKEY_ALGORITHMS), all);
        assert_eq!(
            hostkey_preference(&["ssh-dss".to_string()], SSH_HOSTKEY_ALGORITHMS),
            all
        );
    }

    const POLICY: &[(&str, &[&str])] = &[
        ("kex", SSH_KEX_ALGORITHMS),
        ("hostkey", SSH_HOSTKEY_ALGORITHMS),
        ("cipher", SSH_CIPHERS),
        ("mac", SSH_MACS),
    ];

    #[test]
    fn ssh_policy_lists_are_well_formed() {
        for (cat, list) in POLICY {
            assert!(!list.is_empty(), "{cat}: empty");
            for (i, a) in list.iter().enumerate() {
                assert!(
                    !a.is_empty() && !a.contains(',') && !a.contains(char::is_whitespace),
                    "{cat}: bad name {a:?}"
                );
                assert!(!list[..i].contains(a), "{cat}: duplicate {a}");
            }
        }
    }

    /// Every policy name is supported by the linked libssh2 (which silently
    /// drops unknown names), and every supported name left out of the
    /// policy is one of the known legacy algorithms, never a modern one
    /// dropped by accident.
    #[test]
    fn ssh_policy_matches_the_linked_libssh2() {
        let s = ssh2::Session::new().unwrap();
        let cats = [
            (ssh2::MethodType::Kex, SSH_KEX_ALGORITHMS),
            (ssh2::MethodType::HostKey, SSH_HOSTKEY_ALGORITHMS),
            (ssh2::MethodType::CryptCs, SSH_CIPHERS),
            (ssh2::MethodType::CryptSc, SSH_CIPHERS),
            (ssh2::MethodType::MacCs, SSH_MACS),
            (ssh2::MethodType::MacSc, SSH_MACS),
        ];
        // Supported names deliberately excluded. `ext-info-c` and
        // `kex-strict-c-v00@openssh.com` are KEX extensions that libssh2
        // adds to any KEX preference itself.
        let excluded = [
            "diffie-hellman-group1-sha1",
            "diffie-hellman-group14-sha1",
            "diffie-hellman-group-exchange-sha1",
            "ext-info-c",
            "kex-strict-c-v00@openssh.com",
            // Hybrid post-quantum KEX added by the libssh2 1.11.2_DEV
            // snapshot of libssh2-sys 0.3.4 (#84). Not in the policy: adding
            // algorithms was not part of the #84 dependency update.
            "mlkem768x25519-sha256",
            "mlkem768nistp256-sha256",
            "mlkem1024nistp384-sha384",
            "ssh-rsa",
            "aes256-cbc",
            "rijndael-cbc@lysator.liu.se",
            "aes192-cbc",
            "aes128-cbc",
            "blowfish-cbc",
            "arcfour128",
            "arcfour",
            "cast128-cbc",
            "3des-cbc",
            "hmac-sha1",
            "hmac-sha1-etm@openssh.com",
            "hmac-sha1-96",
            "hmac-md5",
            "hmac-md5-96",
            "hmac-ripemd160",
            "hmac-ripemd160@openssh.com",
        ];
        for (t, list) in cats {
            let supported = s.supported_algs(t).unwrap();
            for a in list {
                assert!(
                    supported.contains(a),
                    "{a} not supported by the linked libssh2"
                );
            }
            for a in &supported {
                if !list.contains(a) {
                    assert!(
                        excluded.contains(a) || a.ends_with("-cert-v01@openssh.com"),
                        "{a} is supported but neither allowed nor a known exclusion"
                    );
                }
            }
        }
    }

    #[test]
    fn ssh_policy_excludes_legacy_and_keeps_modern_algorithms() {
        let all: Vec<&str> = POLICY.iter().flat_map(|(_, l)| l.iter().copied()).collect();
        for weak in [
            "diffie-hellman-group1-sha1",
            "diffie-hellman-group14-sha1",
            "diffie-hellman-group-exchange-sha1",
            "ssh-rsa",
            "3des-cbc",
            "aes128-cbc",
            "aes256-cbc",
            "blowfish-cbc",
            "cast128-cbc",
            "arcfour",
            "arcfour128",
            "hmac-md5",
            "hmac-sha1",
            "hmac-ripemd160",
        ] {
            assert!(!all.contains(&weak), "{weak} must not be allowed");
        }
        assert!(!all.iter().any(|a| a.ends_with("-cbc") || a.contains("md5")));
        for (cat, list, want) in [
            ("kex", SSH_KEX_ALGORITHMS, "curve25519-sha256"),
            ("kex", SSH_KEX_ALGORITHMS, "ecdh-sha2-nistp256"),
            ("kex", SSH_KEX_ALGORITHMS, "diffie-hellman-group14-sha256"),
            ("hostkey", SSH_HOSTKEY_ALGORITHMS, "ssh-ed25519"),
            ("hostkey", SSH_HOSTKEY_ALGORITHMS, "ecdsa-sha2-nistp256"),
            ("hostkey", SSH_HOSTKEY_ALGORITHMS, "rsa-sha2-256"),
            ("cipher", SSH_CIPHERS, "chacha20-poly1305@openssh.com"),
            ("cipher", SSH_CIPHERS, "aes256-gcm@openssh.com"),
            ("cipher", SSH_CIPHERS, "aes128-ctr"),
            ("mac", SSH_MACS, "hmac-sha2-256-etm@openssh.com"),
            ("mac", SSH_MACS, "hmac-sha2-256"),
        ] {
            assert!(list.contains(&want), "{cat}: {want} missing");
        }
    }

    #[test]
    fn ssh_policy_installs_on_a_session() {
        let s = ssh2::Session::new().unwrap();
        apply_fixed_algorithm_policy(&s).unwrap();
        let hostkeys = hostkey_preference(&[], SSH_HOSTKEY_ALGORITHMS);
        set_algorithm_pref(&s, ssh2::MethodType::HostKey, "host key", &hostkeys).unwrap();
    }

    #[test]
    fn ssh_policy_failure_is_an_error() {
        let s = ssh2::Session::new().unwrap();
        let e = set_algorithm_pref(&s, ssh2::MethodType::CryptCs, "cipher", "no-such-cipher")
            .unwrap_err();
        assert_eq!(e.kind, crate::error::ErrorKind::Connect);
        assert!(
            e.message
                .contains("cannot apply the SSH cipher algorithm policy"),
            "{}",
            e.message
        );
    }

    #[test]
    fn revoked_marker_lines_are_collected() {
        let text = "# c\n@revoked * ssh-ed25519 AAAAREVOKED c\nh ssh-ed25519 AAAAOK\n@cert-authority * ssh-rsa AAAACA\n";
        assert_eq!(revoked_keys(text), vec!["AAAAREVOKED".to_string()]);
        assert!(revoked_keys("h ssh-ed25519 AAAA\n").is_empty());
    }

    #[test]
    fn auth_failure_message_never_names_agent_socket() {
        let a = AuthAttempts {
            agent: Some("agent: 3 key(s) offered".to_string()),
            files: vec!["/home/u/.ssh/id_rsa".to_string()],
        };
        let d = a.describe();
        assert!(d.contains("3 key(s) offered"));
        assert!(d.contains("/home/u/.ssh/id_rsa"));
        assert!(d.contains("ssh-agent"));
        assert!(!d.contains("SSH_AUTH_SOCK"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_is_exact() {
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote("$(rm)"), "'$(rm)'");
        assert_eq!(shell_quote("a;b"), "'a;b'");
        assert_eq!(shell_quote("-x"), "'-x'");
        assert_eq!(shell_quote("μ"), "'μ'");
    }

    #[test]
    fn remote_command_contains_quoted_argv() {
        let req = ExecRequest::new("/usr/bin/printf")
            .arg("%s")
            .arg("a b")
            .arg("$(x)");
        let line = build_remote_command(&req, false, "/home/u");
        assert!(line.contains("'/usr/bin/printf'"));
        assert!(line.contains("'a b'"));
        assert!(line.contains("'$(x)'"));
    }

    // ----- FS-0: root needs no sudo wrapper; a failing wrapper is named -----

    fn failed(code: i32, stderr: &str) -> Output {
        Output {
            completion: Completion::Exited(code),
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    #[test]
    fn a_root_target_gets_the_sudo_contract_without_the_wrapper() {
        let req = ExecRequest::new("/usr/bin/id").arg("-u");
        let wrapped = build_remote_command_with(&req, true, true, "/home/u");
        let direct = build_remote_command_with(&req, true, false, "/home/u");
        assert!(wrapped.starts_with("/usr/bin/sudo -n -u root -- '/usr/bin/env' -i -C '/root'"));
        // Same environment and working directory contract, minus the wrapper.
        assert_eq!(wrapped, format!("/usr/bin/sudo -n -u root -- {}", direct));
        assert!(!direct.contains("sudo"), "{}", direct);
        assert!(direct.starts_with("'/usr/bin/env' -i -C '/root'"));
        // Without --sudo nothing changes: the user's home, no wrapper.
        let plain = build_remote_command_with(&req, false, false, "/home/u");
        assert_eq!(plain, build_remote_command(&req, false, "/home/u"));
        assert!(plain.contains("-C '/home/u'") && !plain.contains("sudo"));
        // The two-argument form is exactly "wrap iff --sudo".
        assert_eq!(
            build_remote_command(&req, true, "/home/u"),
            build_remote_command_with(&req, true, true, "/home/u")
        );
    }

    fn local(sudo: bool, root_direct: bool) -> LocalExecutor {
        LocalExecutor {
            sudo,
            root_direct,
            home: "/".to_string(),
            log: Vec::new(),
            stats: ExecStatsHandle::default(),
            holder: None,
            lock: LockState::None,
            mutations: 0,
            wait_fault: None,
        }
    }

    // ---- RW-068: a failed wait after dispatch -------------------------------

    /// A failure of `try_wait` *after* the command was started is its own
    /// outcome: never a timeout, never a normal exit, and never retried.
    #[test]
    fn wait_failure_is_its_own_outcome() {
        let exited = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .status()
            .expect("sh");
        let mut calls = 0;
        let outcome = wait_for_child(
            &mut || {
                calls += 1;
                // A retry would see an exit here, so it fails the test rather
                // than looping.
                if calls == 1 {
                    Err(std::io::Error::from_raw_os_error(libc::ECHILD))
                } else {
                    Ok(Some(exited))
                }
            },
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(1),
        );
        assert_eq!(calls, 1, "a failed wait is final: no retry of try_wait");
        match outcome {
            WaitOutcome::WaitFailed(e) => assert_eq!(e.raw_os_error(), Some(libc::ECHILD)),
            _ => panic!("expected WaitFailed"),
        }
    }

    #[test]
    fn wait_failure_after_polling_is_not_a_timeout() {
        let mut calls = 0;
        let outcome = wait_for_child(
            &mut || {
                calls += 1;
                match calls {
                    1..=3 => Ok(None),
                    4 => Err(std::io::Error::other("injected")),
                    // A retry would see an exit here, so it fails the test
                    // rather than looping.
                    _ => Ok(Some(
                        std::process::Command::new("/bin/sh")
                            .args(["-c", "exit 0"])
                            .status()
                            .expect("sh"),
                    )),
                }
            },
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(1),
        );
        assert_eq!(calls, 4);
        assert!(matches!(outcome, WaitOutcome::WaitFailed(_)));
    }

    #[test]
    fn wait_deadline_is_a_timeout_and_a_normal_exit_is_an_exit() {
        let outcome = wait_for_child(&mut || Ok(None), Instant::now(), Duration::from_millis(1));
        assert!(matches!(outcome, WaitOutcome::TimedOut));

        let status = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .status()
            .expect("sh");
        let mut once = Some(status);
        let outcome = wait_for_child(
            &mut || Ok(once.take()),
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(1),
        );
        assert!(matches!(outcome, WaitOutcome::Exited(s) if s.success()));
    }

    fn local_req(script: &str, timeout: u64) -> ExecRequest {
        let mut r = ExecRequest::new("/bin/sh").arg("-c").arg(script);
        r.env.insert("PATH".into(), "/usr/bin:/bin".into());
        r.cwd = Some("/".into());
        r.timeout_secs = timeout;
        r
    }

    fn wait_for_file(p: &std::path::Path, secs: u64) -> bool {
        let end = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < end {
            if p.exists() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        p.exists()
    }

    /// The failure RW-068 is about, with a real child: the wait fails after
    /// the command was started. The result says "started, outcome unknown",
    /// and the command still runs to completion on its own, which is why
    /// "failed, nothing changed" would be wrong.
    #[test]
    fn a_wait_failure_after_dispatch_is_started_but_unknown_and_the_command_still_runs() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran");
        let mut ex = local(false, false);
        ex.wait_fault = Some(std::io::ErrorKind::Other);
        let t0 = Instant::now();
        let out = ex
            .run(&local_req(
                &format!("sleep 1; echo ran > '{}'", marker.display()),
                30,
            ))
            .expect("a started command is never an Err");
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "bounded: {:?}",
            t0.elapsed()
        );
        match &out.completion {
            Completion::Indeterminate { started, reason } => {
                assert!(*started);
                assert!(
                    reason.contains("failed to wait for child after dispatch"),
                    "{reason}"
                );
            }
            other => panic!("expected Indeterminate, got {other:?}"),
        }
        assert!(
            wait_for_file(&marker, 10),
            "the command was not stopped by the wait failure, so its effect is possible"
        );
    }

    /// Before dispatch: a spawn failure is still a definite "nothing happened".
    #[test]
    fn a_spawn_failure_stays_a_plain_apply_error_with_no_mutation() {
        let mut ex = local(false, false);
        ex.wait_fault = Some(std::io::ErrorKind::Other);
        let mut r = ExecRequest::new("/nonexistent-dir/sinter-no-such-program");
        r.cwd = Some("/".into());
        let e = ex.run(&r).expect_err("spawn must fail");
        assert_eq!(e.kind, crate::error::ErrorKind::Apply);
        assert_eq!(e.mutation, crate::error::MutationState::None);
        assert!(e.message.contains("failed to start"), "{}", e.message);
        // The unused fault stays armed: it belongs to the next dispatched command.
        assert!(ex.wait_fault.is_some());
    }

    /// No change to the ordinary completions: success, a failing exit code
    /// and a signal are reported exactly as before.
    #[test]
    fn exit_codes_and_signals_are_unchanged() {
        let mut ex = local(false, false);
        assert_eq!(
            ex.run(&local_req("exit 0", 30)).unwrap().completion,
            Completion::Exited(0)
        );
        assert_eq!(
            ex.run(&local_req("exit 3", 30)).unwrap().completion,
            Completion::Exited(3)
        );
        assert_eq!(
            ex.run(&local_req("kill -TERM $$", 30)).unwrap().completion,
            Completion::Signaled(libc::SIGTERM)
        );
    }

    /// A-D1 (Owner #83): every exit-signal the SSH server reports ends the
    /// command abnormally. Names OpenSSH sends for signals outside its own
    /// table ("SIG@openssh.com"), empty and unknown names were once passed on
    /// to the exit status, whose libssh2 default is 0, and became success.
    #[test]
    fn every_reported_exit_signal_is_a_failure_never_success() {
        for (name, n) in [
            ("TERM", 15),
            ("KILL", 9),
            ("BUS", 7),
            ("XFSZ", 25),
            ("SYS", 31),
            ("XCPU", 24),
            ("SIGSEGV", 11),
        ] {
            assert_eq!(
                completion_from_exit_signal(name),
                Completion::Signaled(n),
                "{name}"
            );
        }
        for name in [
            "SIG@openssh.com",
            "",
            " ",
            "NOSUCH",
            "SIG",
            "TERM\u{0}",
            "\u{1b}[31m",
            "99",
        ] {
            let c = completion_from_exit_signal(name);
            assert!(
                matches!(c, Completion::Indeterminate { started: true, .. }),
                "{name:?} -> {c:?}"
            );
            let out = Output {
                completion: c,
                stdout: vec![],
                stderr: vec![],
                stdout_truncated: false,
                stderr_truncated: false,
            };
            assert!(!out.is_success());
            assert_eq!(out.exit_code(), None);
        }
        // The reason names the reported value without control characters.
        match completion_from_exit_signal("\u{1b}[31mX") {
            Completion::Indeterminate { reason, .. } => {
                assert!(!reason.contains('\u{1b}'), "{reason}");
                assert!(reason.contains("does not recognise"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// #84 H-01: the libssh2 actually linked into this test binary is the
    /// bundled, patched one: the marker function exists only there (an
    /// unpatched library could not even be linked) and returns the level
    /// Sinter requires; `connect` checks it before any network traffic.
    #[test]
    fn the_linked_libssh2_is_the_patched_one() {
        // SAFETY: a plain C function without arguments or side effects.
        let level = unsafe { libssh2_sys::libssh2_sinter_exit_patch_level() };
        assert_eq!(level, LIBSSH2_SINTER_PATCH_LEVEL);
        assert!(require_patched_libssh2().is_ok());
    }

    /// A-D1 / #84: "no exit status received", contradictory and malformed
    /// reports and unreadable signal names are only distinguishable from
    /// exit 0 because of the vendored libssh2's patches. Guard the patches,
    /// the build script that refuses any other libssh2, the
    /// `[patch.crates-io]` entry and the path source. (The behaviour of the
    /// linked library over real SSH is covered by the M-01 protocol fixture
    /// and tests/ssh.rs.)
    #[test]
    fn the_libssh2_exit_status_patch_is_in_the_build() {
        let channel_c = include_str!("../vendor/libssh2-sys/libssh2/src/channel.c");
        assert_eq!(
            channel_c
                .matches("session->open_channel->exit_status = -1;")
                .count(),
            1
        );
        assert_eq!(
            channel_c
                .matches("int libssh2_sinter_exit_patch_level(void)")
                .count(),
            2
        );
        assert!(
            channel_c.contains("int libssh2_sinter_exit_patch_level(void)\n{\n    return 3;\n}")
        );
        let packet_c = include_str!("../vendor/libssh2-sys/libssh2/src/packet.c");
        assert_eq!(
            packet_c.matches("Sinter patch (SINTER-PATCH.md)").count(),
            3
        );
        assert_eq!(packet_c.matches("channelp->exit_status = -2;").count(), 3);
        // D-85-1 (Owner #85): when the signal name cannot be allocated, the
        // outcome is marked unknown before the error code can be lost (the
        // want_reply reply overwrites rc), and a later exit-status (even 0)
        // cannot replace -2 because it differs from the recorded value.
        let alloc_branch = packet_c
            .split("Sinter patch (SINTER-PATCH.md, D-85-1)")
            .nth(1)
            .expect("D-85-1 patch in packet.c");
        let mark = alloc_branch
            .find("channelp->exit_status = -2;")
            .expect("-2 on allocation failure");
        let err = alloc_branch
            .find("\"exit signal alloc error\"")
            .expect("allocation error kept");
        assert!(mark < err);
        assert!(
            alloc_branch
                .find("if(want_reply)")
                .expect("want_reply after")
                > err
        );
        assert_eq!(
            packet_c
                .matches("(channelp->exit_status != -1 &&\n                                channelp->exit_status != sinter_new_status))")
                .count(),
            1
        );
        assert_eq!(packet_c.matches("sinter_sig[sinter_i] = '?';").count(), 1);
        // #84: the bundled libssh2 is the libssh2-sys 0.3.4 snapshot (upstream
        // master 373022ad, with the 2026 CVE fixes), not the older 1.11.1 base.
        let header = include_str!("../vendor/libssh2-sys/libssh2/include/libssh2.h");
        assert!(
            header.contains("#define LIBSSH2_VERSION                             \"1.11.2_DEV\"")
        );
        // #84: the upstream security fixes after 373022ad (SINTER-PATCH.md,
        // change 6) are in the bundled sources.
        let kex_c = include_str!("../vendor/libssh2-sys/libssh2/src/kex.c");
        assert!(kex_c.contains("if(method->exchange_keys &&"));
        assert!(kex_c.contains("crypt_next"));
        let transport_c = include_str!("../vendor/libssh2-sys/libssh2/src/transport.c");
        assert!(transport_c.contains("if(session->fullpacket_payload_len < 1) {"));
        let knownhost_c = include_str!("../vendor/libssh2-sys/libssh2/src/knownhost.c");
        assert!(knownhost_c.contains("!memcmp(key, node->key, keylen)"));
        assert!(knownhost_c.contains("        keylen = nlen;\n"));
        let build_rs = include_str!("../vendor/libssh2-sys/build.rs");
        assert!(
            !build_rs.contains("pkg_config::"),
            "no system libssh2 lookup"
        );
        assert!(!build_rs.contains("vcpkg::"), "no vcpkg libssh2 lookup");
        assert!(
            !build_rs.contains("submodule"),
            "no git call from the build"
        );
        assert!(build_rs.contains("LIBSSH2_SYS_USE_PKG_CONFIG is set, but Sinter links only"));
        let manifest = include_str!("../Cargo.toml");
        assert!(
            manifest.contains("[patch.crates-io]\nlibssh2-sys = { path = \"vendor/libssh2-sys\" }")
        );
        let lock = include_str!("../Cargo.lock");
        let entry = lock
            .split("[[package]]")
            .find(|p| p.contains("name = \"libssh2-sys\""))
            .expect("libssh2-sys in Cargo.lock");
        assert!(entry.contains("version = \"0.3.4\""), "{entry}");
        assert!(
            !entry.contains("source ="),
            "libssh2-sys must come from the vendored path: {entry}"
        );
        assert!(!entry.contains("checksum ="), "{entry}");
    }

    /// A-D1: the classification of everything a closed channel can report.
    #[test]
    fn remote_exit_classification_covers_every_report() {
        let ok = |s: Option<&str>| Ok(s.map(str::to_string));
        // Plain exits.
        assert_eq!(classify_remote_exit(ok(None), 0), Completion::Exited(0));
        assert_eq!(classify_remote_exit(ok(None), 1), Completion::Exited(1));
        assert_eq!(classify_remote_exit(ok(None), 3), Completion::Exited(3));
        // Contradictory or malformed exit-status reports (patched libssh2: -2).
        match classify_remote_exit(ok(None), -2) {
            Completion::Indeterminate {
                started: true,
                reason,
            } => assert!(reason.contains("contradictory"), "{reason}"),
            other => panic!("{other:?}"),
        }
        // A signal name the patched libssh2 sanitised ('?' for bytes that are
        // not printable ASCII) or recorded empty is never success.
        for name in ["??BUS", "??", ""] {
            assert!(
                matches!(
                    classify_remote_exit(ok(Some(name)), 0),
                    Completion::Indeterminate { started: true, .. }
                ),
                "{name:?}"
            );
        }
        // No exit-status and no signal (patched libssh2 leaves -1).
        match classify_remote_exit(ok(None), -1) {
            Completion::Indeterminate {
                started: true,
                reason,
            } => {
                assert!(reason.contains("without an exit status"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
        // Known and unknown signals, with or without a status alongside.
        assert_eq!(
            classify_remote_exit(ok(Some("TERM")), -1),
            Completion::Signaled(15)
        );
        assert_eq!(
            classify_remote_exit(ok(Some("KILL")), 0),
            Completion::Signaled(9)
        );
        assert_eq!(
            classify_remote_exit(ok(Some("TERM")), 3),
            Completion::Signaled(15)
        );
        for name in ["SIG@openssh.com", "", "NOPE"] {
            for status in [-1, 0, 3] {
                let c = classify_remote_exit(ok(Some(name)), status);
                assert!(
                    matches!(c, Completion::Indeterminate { started: true, .. }),
                    "{name:?}/{status}: {c:?}"
                );
            }
        }
        // The signal could not be read: unknown, whatever the status says.
        for status in [-1, 0, 1] {
            let c = classify_remote_exit(Err("alloc".to_string()), status);
            match c {
                Completion::Indeterminate {
                    started: true,
                    reason,
                } => {
                    assert!(reason.contains("exit signal unavailable"), "{reason}")
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// A-D1: an exit status outside 0..=255 cannot come from a process exit.
    #[test]
    fn exit_status_outside_the_process_range_is_not_trusted() {
        assert_eq!(completion_from_exit_status(0), Completion::Exited(0));
        assert_eq!(completion_from_exit_status(3), Completion::Exited(3));
        assert_eq!(completion_from_exit_status(255), Completion::Exited(255));
        for code in [-1, 256, i32::MIN, i32::MAX] {
            assert!(
                matches!(
                    completion_from_exit_status(code),
                    Completion::Indeterminate { started: true, .. }
                ),
                "{code}"
            );
        }
    }

    /// The timeout path is unchanged: Indeterminate, the whole process group
    /// is killed (the descendant never writes its marker), prompt return.
    #[test]
    fn the_timeout_path_still_kills_the_group_and_is_indeterminate() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("late");
        let mut ex = local(false, false);
        let t0 = Instant::now();
        let out = ex
            .run(&local_req(
                &format!("(sleep 3; echo late > '{}') & wait", marker.display()),
                1,
            ))
            .unwrap();
        assert!(t0.elapsed() < Duration::from_secs(8), "{:?}", t0.elapsed());
        match &out.completion {
            Completion::Indeterminate { started, reason } => {
                assert!(*started);
                assert!(
                    reason.contains("timeout of 1s elapsed after dispatch"),
                    "{reason}"
                );
            }
            other => panic!("expected Indeterminate, got {other:?}"),
        }
        assert!(
            !wait_for_file(&marker, 5),
            "the process group must have been killed"
        );
    }

    #[test]
    fn a_local_root_runs_with_sudo_requested_but_never_starts_sudo() {
        let mut ex = local(true, true);
        assert!(!ex.wraps_sudo());
        let mut req = ExecRequest::new("/bin/echo").arg("direct");
        req.cwd = Some("/".to_string());
        // The sudo binary is not involved: `sudo -n` on this machine could not
        // run this without credentials. A direct start can.
        let out = ex.run(&req).unwrap();
        assert_eq!(out.completion, Completion::Exited(0));
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "direct");
        assert_eq!(ex.stats.snapshot().sudo_commands(), 0);
        // A non-root target user with --sudo does wrap.
        assert!(local(true, false).wraps_sudo());
        assert!(!local(false, false).wraps_sudo());
        let (program, args) = local(true, false).wrap(&req, true);
        assert_eq!(program, "/usr/bin/sudo");
        assert_eq!(args[..4], ["-n", "-u", "root", "--"].map(String::from));
        let (program, args) = local(true, true).wrap(&req, false);
        assert_eq!((program.as_str(), args), ("/bin/echo", req.args.clone()));
    }

    /// Split a command line made of POSIX single-quoted words (what
    /// `shell_quote` produces) into its words.
    fn posix_words(line: &str) -> Vec<String> {
        let mut words = Vec::new();
        let mut cur = String::new();
        let mut in_word = false;
        let mut quoted = false;
        let mut chars = line.chars();
        while let Some(c) = chars.next() {
            match (quoted, c) {
                (true, '\'') => quoted = false,
                (true, c) => cur.push(c),
                (false, '\'') => {
                    quoted = true;
                    in_word = true;
                }
                (false, '\\') => {
                    cur.push(chars.next().expect("a character after a backslash"));
                    in_word = true;
                }
                (false, ' ') => {
                    if in_word {
                        words.push(std::mem::take(&mut cur));
                        in_word = false;
                    }
                }
                (false, c) => {
                    cur.push(c);
                    in_word = true;
                }
            }
        }
        assert!(!quoted, "unterminated quote in {:?}", line);
        if in_word {
            words.push(cur);
        }
        words
    }

    /// Requests whose words must survive the wrapper unchanged: spaces, quotes,
    /// shell syntax, option-like words, an empty word, a newline, and a
    /// secret-looking environment value.
    fn wrapper_requests() -> Vec<ExecRequest> {
        vec![
            ExecRequest::new("/usr/bin/id").arg("-u"),
            ExecRequest::new("/bin/sh")
                .args([
                    "a b",
                    "it's",
                    "$(touch /x)",
                    ";rm -rf /",
                    "-u",
                    "--",
                    "-n",
                    "",
                    "line\nbreak",
                ])
                .env("K", "v w'x")
                .env("SECRET", "p@ss word; $(id)")
                .cwd("/var/lib/my dir"),
        ]
    }

    #[test]
    fn the_wrapper_arguments_are_pinned() {
        assert_eq!(SUDO_WRAPPER_ARGS, ["-n", "-u", "root", "--"]);
    }

    #[test]
    fn the_ssh_wrapper_names_root_and_leaves_everything_else_alone() {
        for req in wrapper_requests() {
            let wrapped = build_remote_command_with(&req, true, true, "/home/u");
            let direct = build_remote_command_with(&req, true, false, "/home/u");
            // Only the prefix differs: the command, its quoting, its
            // environment and its working directory are those of the direct
            // form.
            assert_eq!(wrapped, format!("/usr/bin/sudo -n -u root -- {}", direct));
            let words = posix_words(&wrapped);
            assert_eq!(
                words[..6],
                ["/usr/bin/sudo", "-n", "-u", "root", "--", "/usr/bin/env"].map(String::from)
            );
            assert_eq!(words[5..], posix_words(&direct)[..]);
            // The program and its arguments come back word for word.
            let tail = &words[words.len() - req.args.len() - 1..];
            assert_eq!(tail[0], req.program);
            assert_eq!(tail[1..], req.args[..]);
            // No wrapper words in the direct form, and none of the request's
            // values in the wrapper prefix.
            assert!(!direct.starts_with("/usr/bin/sudo"), "{}", direct);
            for v in req.env.values() {
                assert!(!words[..5].contains(v), "{}", v);
            }
            // Without --sudo and for a root target nothing is wrapped.
            for (sudo, wrap) in [(false, false), (true, false)] {
                let line = build_remote_command_with(&req, sudo, wrap, "/home/u");
                assert!(!line.contains("/usr/bin/sudo"), "{}", line);
            }
        }
    }

    #[test]
    fn the_local_wrapper_names_root_and_matches_the_ssh_wrapper() {
        for req in wrapper_requests() {
            let (program, args) = local(true, false).wrap(&req, true);
            assert_eq!(program, "/usr/bin/sudo");
            assert_eq!(args[..4], ["-n", "-u", "root", "--"].map(String::from));
            // Word for word the command the SSH wrapper sends.
            let mut local_words = vec![program];
            local_words.extend(args);
            let ssh = build_remote_command_with(&req, true, true, "/home/u");
            assert_eq!(local_words, posix_words(&ssh));
            // Not wrapped: the request as it is, for a root target and for a
            // run without --sudo.
            for (sudo, root_direct) in [(true, true), (false, false)] {
                let (program, args) = local(sudo, root_direct).wrap(&req, false);
                assert_eq!((program, args), (req.program.clone(), req.args.clone()));
            }
        }
    }

    #[test]
    fn sudo_refusals_are_told_apart_by_what_sudo_printed() {
        use SudoFailure::*;
        let cases: [(i32, &str, SudoFailure); 13] = [
            // sudo 1.9 under `-n` (seen on 1.9.15p5 and 1.9.17p2): what it
            // prints for no rule, a rule that needs a password, a rule for
            // another user only, a rule without Runas_Spec under a non-root
            // `runas_default`, and a rule that does not cover the command
            (1, "sudo: a password is required\n", PasswordRequired),
            (
                1,
                "sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper\n",
                PasswordRequired,
            ),
            (1, "sudo: no tty present and no askpass program specified\n", PasswordRequired),
            // (the two sentences just above are sudo's wording without `-n` and
            // without a terminal; not seen on the tested hosts)
            // sudo-rs 0.2.13 under `-n`: a rule that needs a password
            (1, "sudo: interactive authentication is required\n", PasswordRequired),
            // sudo-rs 0.2.13 under `-n`: no rule, a rule for another user only,
            // a rule that does not cover the command
            (1, "sudo: I'm sorry fake. I'm afraid I can't do that\n", NotAuthorized),
            // classic sudo wording (without `-n`, or once authenticated); not
            // seen under `-n` from sudo 1.9 or sudo-rs on the tested hosts, kept
            // so that such a refusal is never left unrecognized
            (1, "fake is not in the sudoers file.\n", NotAuthorized),
            (1, "Sorry, user fake is not allowed to execute '/usr/bin/id -u' as root on h.\n", NotAuthorized),
            // classic sudo wording for a refused `-u root`; sudo 1.9 under `-n`
            // prints "a password is required" for a rule that allows another
            // user only (first case above), so this is kept as a defensive
            // pattern, not as a claim about what sudo 1.9 prints
            (
                1,
                "Sorry, user fake is not allowed to execute '/usr/bin/env -i -C /root /usr/bin/test -r /etc/os-release' as root on h.\n",
                NotAuthorized,
            ),
            (1, "Sorry, user fake may not run sudo on h.\n", NotAuthorized),
            // the remote shell of a target without sudo
            (127, "sh: 1: /usr/bin/sudo: not found\n", Missing),
            (127, "bash: line 1: /usr/bin/sudo: No such file or directory\n", Missing),
            // not the wrapper's own words: never guessed
            (127, "env: '/usr/bin/test': No such file or directory\n", Unrecognized),
            (1, "sudo: unable to resolve host x: Name or service not known\n", Unrecognized),
        ];
        for (code, text, want) in cases {
            assert_eq!(
                classify_sudo_failure(&failed(code, text)),
                want,
                "{} / {:?}",
                code,
                text
            );
        }
        assert_eq!(
            classify_sudo_failure(&Output {
                completion: Completion::Signaled(9),
                ..failed(0, "")
            }),
            Unrecognized
        );
    }

    #[test]
    fn only_a_sentence_that_names_the_cause_is_recognized() {
        for (code, text) in [
            (1, "sudo: a password is required"),
            (1, "fake is not in the sudoers file."),
            (127, "sh: 1: /usr/bin/sudo: not found"),
        ] {
            let e = recognized_sudo_failure(&failed(code, text)).expect("named");
            assert_eq!(e.kind, crate::error::ErrorKind::Connect, "{}", e.message);
            assert!(
                e.message.starts_with("--sudo was requested"),
                "{}",
                e.message
            );
            // Fixed text: nothing sudo printed is copied, and no password is
            // ever requested.
            assert!(!e.message.to_lowercase().contains("enter"), "{}", e.message);
        }
        // A message in general is not a cause: unknown wording, sudo-rs text
        // Sinter has no pattern for, a stderr from the command itself, a
        // generic "not allowed to run".
        for (code, text) in [
            (1, "sudo: something nobody has seen"),
            (1, "test: not allowed to run here"),
            (1, "sudo-rs: nouveau message"),
            (255, "weird"),
            (1, ""),
            (1, "  \n"),
        ] {
            assert!(
                recognized_sudo_failure(&failed(code, text)).is_none(),
                "{} / {:?}",
                code,
                text
            );
        }
        assert!(recognized_sudo_failure(&Output {
            completion: Completion::Signaled(9),
            ..failed(0, "sudo: a password is required")
        })
        .is_none());
    }

    #[test]
    fn the_password_message_does_not_claim_more_than_sudo_said() {
        let e = recognized_sudo_failure(&failed(1, "sudo: a password is required")).unwrap();
        let m = &e.message;
        // Under -n sudo 1.9 prints this for a rule that needs a password and
        // also when no rule lets the user run the command as root (G3: no
        // rule, a rule for another user only, a rule for other commands
        // only); the sentence does not tell which, and the message says so
        // instead of choosing.
        assert!(m.contains("reported that a password is required"), "{}", m);
        assert!(m.contains("never asks for a password"), "{}", m);
        assert!(m.contains("does not say which"), "{}", m);
        assert!(!m.contains("both"), "{}", m);
        // Those extra causes belong to sudo 1.9 only: sudo-rs words them as a
        // refusal (NotAuthorized), so the message must not state them as
        // what every sudo means.
        let v = m
            .find("sudo 1.9")
            .expect("the sudo 1.9 causes are attributed");
        // The cause both sudo 1.9 and sudo-rs report comes first; sudo-rs is
        // not named as having the extra causes; the remedy stays a NOPASSWD
        // rule that includes root, or a root login.
        let main_cause = m
            .find("the sudoers rule for this user needs a password")
            .expect("the cause that sudo 1.9 and sudo-rs both report");
        assert!(main_cause < v, "{}", m);
        assert!(!m.contains("sudo-rs"), "{}", m);
        assert!(
            m.contains("NOPASSWD") && m.contains("connect as root"),
            "{}",
            m
        );
        for cause in [
            "no rule at all",
            "a rule for another user only",
            "a rule for other commands only",
        ] {
            let at = m.find(cause).unwrap_or_else(|| panic!("{}: {}", cause, m));
            assert!(
                at > v,
                "{} must follow the sudo 1.9 attribution: {}",
                cause,
                m
            );
        }
        // Fixed text: whichever sentence classified it, the same message, and
        // nothing sudo printed is copied into it.
        for text in [
            "sudo: interactive authentication is required",
            "sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper",
            "sudo: no tty present and no askpass program specified",
        ] {
            let other = recognized_sudo_failure(&failed(1, text)).unwrap();
            assert_eq!(&other.message, m, "{}", text);
        }
        assert!(!m.contains("interactive authentication"), "{}", m);
        // The refusal stays a different answer with its own text.
        let n = recognized_sudo_failure(&failed(
            1,
            "sudo: I'm sorry fake. I'm afraid I can't do that",
        ))
        .unwrap();
        assert_ne!(&n.message, m);
        assert!(
            n.message
                .contains("sudoers does not allow this user to run commands as root"),
            "{}",
            n.message
        );
        assert!(!n.message.contains("password"), "{}", n.message);
    }

    #[test]
    fn the_diagnostic_is_one_command_without_sudo_and_only_when_needed() {
        let mut probe = ExecRequest::new("/usr/bin/test");
        probe.args = vec!["-r".to_string(), "/etc/os-release".to_string()];
        probe.cwd = Some("/root".to_string());
        let mut ex = Executor::Fake(Box::new(FakeExecutor::new(FakeTarget::ubuntu2404(), true)));
        assert!(ex.wraps_sudo());

        // A sentence that names the cause settles it: nothing is run.
        let e = diagnose_sudo_probe_failure(
            &mut ex,
            &probe,
            &failed(1, "sudo: a password is required"),
        )
        .unwrap();
        assert!(e.message.contains("password is required"));
        // A command that did not finish: nothing is run either.
        let e = diagnose_sudo_probe_failure(
            &mut ex,
            &probe,
            &Output {
                completion: Completion::Signaled(15),
                ..failed(0, "")
            },
        )
        .unwrap();
        assert!(e.message.contains("did not finish normally"));
        assert!(ex.log().is_empty());
        assert_eq!(ex.stats_handle().snapshot().total(), 0);

        // Otherwise exactly one command, as the plain user, from "/".
        let e = diagnose_sudo_probe_failure(&mut ex, &probe, &failed(1, "")).unwrap();
        assert!(e.message.contains("readable without sudo"), "{}", e.message);
        let log = ex.log();
        assert_eq!(log.len(), 1);
        assert!(!log[0].sudo, "a diagnostic is never a sudo command");
        assert_eq!(
            (log[0].program.as_str(), log[0].args.clone()),
            ("/usr/bin/test", probe.args.clone())
        );
        let stats = ex.stats_handle().snapshot();
        assert_eq!((stats.total(), stats.sudo_commands()), (1, 0));
        // The probe itself still goes through the wrapper afterwards.
        assert!(ex.wraps_sudo());
    }

    #[test]
    fn a_completion_is_described_by_status_only() {
        assert_eq!(describe_completion(&failed(7, "SECRET stderr")), "exit 7");
        assert_eq!(
            describe_completion(&Output {
                completion: Completion::Signaled(9),
                ..failed(0, "SECRET")
            }),
            "terminated by signal 9"
        );
        let indeterminate = Output {
            completion: Completion::Indeterminate {
                started: true,
                reason: "SECRET reason text".to_string(),
            },
            ..failed(0, "")
        };
        assert_eq!(describe_completion(&indeterminate), "did not complete");
    }
}

#[cfg(test)]
mod stats_tests {
    use super::*;

    fn out(completion: Completion) -> Output {
        Output {
            completion,
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    #[test]
    fn outcomes_programs_scopes_and_order_are_recorded() {
        let h = ExecStatsHandle::default();
        let d = Duration::from_millis(3);
        h.note(
            &ExecRequest::new("/usr/bin/stat"),
            false,
            d,
            Some(&out(Completion::Exited(0))),
        );
        h.set_scope("file");
        h.note(
            &ExecRequest::new("/usr/bin/getent"),
            true,
            d,
            Some(&out(Completion::Exited(2))),
        );
        h.note(
            &ExecRequest::new("/bin/dd"),
            true,
            d,
            Some(&out(Completion::Signaled(9))),
        );
        h.note(
            &ExecRequest::new("/usr/bin/sha256sum"),
            true,
            d,
            Some(&out(Completion::Indeterminate {
                started: true,
                reason: "timed out".into(),
            })),
        );
        h.note(&ExecRequest::new("/usr/bin/id"), false, d, None);
        let s = h.snapshot();
        assert_eq!(s.total(), 5);
        let programs: Vec<&str> = s.commands.iter().map(|c| c.program.as_str()).collect();
        assert_eq!(programs, ["stat", "getent", "dd", "sha256sum", "id"]);
        let outcomes: Vec<CommandOutcome> = s.commands.iter().map(|c| c.outcome).collect();
        assert_eq!(
            outcomes,
            [
                CommandOutcome::Success,
                CommandOutcome::NonZeroExit,
                CommandOutcome::Signaled,
                CommandOutcome::Indeterminate,
                CommandOutcome::TransportError,
            ]
        );
        assert_eq!(s.count_scope("setup"), 1);
        assert_eq!(s.count_scope("file"), 4);
        assert_eq!(s.sudo_commands(), 3);
        assert_eq!(s.not_successful(), 4);
        assert_eq!(s.elapsed(), d * 5);
        assert_eq!(s.count_program("getent"), 1);
    }

    #[test]
    fn a_sensitive_request_keeps_no_program_name() {
        let h = ExecStatsHandle::default();
        let mut req = ExecRequest::new("/opt/SECRET-PROGRAM-NAME");
        req.args = vec!["SECRET-ARG".to_string()];
        req.stdin = Some(b"SECRET-STDIN".to_vec());
        req.env.insert("K".into(), "SECRET-ENV".into());
        req.sensitive = true;
        h.note(
            &req,
            false,
            Duration::ZERO,
            Some(&out(Completion::Exited(0))),
        );
        let shown = format!("{:?}", h.snapshot());
        assert!(!shown.contains("SECRET"), "{shown}");
        assert_eq!(h.snapshot().commands[0].program, "[redacted]");
    }

    #[test]
    fn a_clone_shares_the_same_statistics() {
        let h = ExecStatsHandle::default();
        let c = h.clone();
        c.note(&ExecRequest::new("/bin/true"), false, Duration::ZERO, None);
        assert_eq!(h.snapshot().total(), 1);
    }

    #[test]
    fn the_connect_lookup_is_counted_without_a_request() {
        let h = ExecStatsHandle::default();
        h.note_connect("getent", Duration::from_millis(1), true);
        let s = h.snapshot();
        assert_eq!(
            (
                s.total(),
                s.count_scope("connect"),
                s.count_program("getent")
            ),
            (1, 1, 1)
        );
    }
}

#[cfg(test)]
mod observer_tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Recorder {
        out: Mutex<Vec<u8>>,
        err: Mutex<Vec<u8>>,
    }

    impl ExecObserver for Recorder {
        fn stdout(&self, chunk: &[u8]) {
            self.out
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(chunk);
        }

        fn stderr(&self, chunk: &[u8]) {
            self.err
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(chunk);
        }
    }

    impl Recorder {
        fn out_bytes(&self) -> Vec<u8> {
            self.out.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }

        fn err_bytes(&self) -> Vec<u8> {
            self.err.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }
    }

    struct Panicking;

    impl ExecObserver for Panicking {
        fn stdout(&self, _chunk: &[u8]) {
            panic!("observer panic on stdout");
        }

        fn stderr(&self, _chunk: &[u8]) {
            panic!("observer panic on stderr");
        }
    }

    fn local() -> LocalExecutor {
        LocalExecutor {
            sudo: false,
            root_direct: false,
            home: "/".to_string(),
            log: Vec::new(),
            stats: ExecStatsHandle::default(),
            holder: None,
            lock: LockState::None,
            mutations: 0,
            wait_fault: None,
        }
    }

    // --- the lock of an apply, with the real script and real processes ---

    /// Places of one test host; macOS gets a `flock` and a GNU-like `stat`.
    fn lock_places(at: &std::path::Path) -> crate::applylock::Places {
        use std::os::unix::fs::PermissionsExt;
        let s = |n: &str| at.join(n).to_str().unwrap().to_string();
        if !at.join("bin").exists() {
            for d in ["bin", "home", "run", "proc/1", "proc/sys/kernel/random"] {
                std::fs::create_dir_all(at.join(d)).unwrap();
            }
            for d in ["home", "run"] {
                std::fs::set_permissions(at.join(d), std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
            std::fs::write(at.join("proc/sys/kernel/random/boot_id"), "boot-1\n").unwrap();
            std::fs::write(at.join("machine-id"), "0123\n").unwrap();
            if !cfg!(target_os = "linux") {
                for (n, t) in [
                    ("stat", include_str!("../tests/fixtures/applylock/stat.pl")),
                    (
                        "flock",
                        include_str!("../tests/fixtures/applylock/flock.pl"),
                    ),
                ] {
                    let p = at.join("bin").join(n);
                    std::fs::write(&p, t).unwrap();
                    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
                }
            }
        }
        crate::applylock::Places {
            path: format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", s("bin")),
            proc_dir: s("proc"),
            cgroup: s("cg"),
            machine_id: s("machine-id"),
            root_dir: s("run/sinter-apply"),
            account_dir: Some(s("home/.sinter-apply")),
        }
    }

    fn lock_request(at: &std::path::Path, run: &str) -> crate::applylock::Request {
        let mut r = crate::applylock::Request::new(run);
        r.places = lock_places(at);
        r
    }

    fn lock_code(ex: &mut Executor, r: &crate::applylock::Request) -> Option<&'static str> {
        ex.take_apply_lock(r).err().map(|e| {
            assert_eq!(e.kind, crate::error::ErrorKind::Connect, "{}", e.message);
            e.code.expect("a code")
        })
    }

    #[test]
    fn a_local_apply_holds_its_lock_from_first_to_last_command() {
        use crate::applylock::{LockEnd, BUSY};
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().canonicalize().unwrap();
        let (mut a, mut b) = (Executor::Local(local()), Executor::Local(local()));
        assert_eq!(
            a.take_apply_lock(&lock_request(&at, "run-a")).unwrap(),
            None
        );
        assert_eq!(lock_code(&mut b, &lock_request(&at, "run-b")), Some(BUSY));
        for _ in 0..3 {
            let out = a.run_mutating(&sh("printf x; exit 4"), None).unwrap();
            assert_eq!(out.completion, Completion::Exited(4));
        }
        assert!(!a.apply_lock_lost());
        assert_eq!(lock_code(&mut b, &lock_request(&at, "run-b")), Some(BUSY));
        assert_eq!(a.release_apply_lock(), Some(LockEnd::Released));
        assert_eq!(a.release_apply_lock(), None);
        assert_eq!(
            b.take_apply_lock(&lock_request(&at, "run-b")).unwrap(),
            None
        );
        // A run that ends early, by an error or a panic: the lock goes too.
        b.run(&sh("exit 1")).unwrap();
        drop(b);
        assert_eq!(
            a.take_apply_lock(&lock_request(&at, "run-c")).unwrap(),
            None
        );
    }

    /// Runs on different hosts change them at the same time; of runs on one
    /// host only one does.
    #[test]
    fn applies_to_different_hosts_run_in_parallel() {
        use crate::applylock::{LockEnd, BUSY};
        let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        for d in &dirs {
            lock_places(&d.path().canonicalize().unwrap());
        }
        // Reached only when all three are inside a command at once.
        let inside = std::sync::Barrier::new(dirs.len());
        std::thread::scope(|s| {
            for d in &dirs {
                let inside = &inside;
                s.spawn(move || {
                    let at = d.path().canonicalize().unwrap();
                    let mut a = Executor::Local(local());
                    a.take_apply_lock(&lock_request(&at, "run-a")).unwrap();
                    a.run_mutating(&sh("exit 0"), None).unwrap();
                    a.lock_mark("B");
                    inside.wait();
                    a.lock_mark("E");
                    let mut b = Executor::Local(local());
                    assert_eq!(lock_code(&mut b, &lock_request(&at, "run-b")), Some(BUSY));
                    assert_eq!(a.release_apply_lock(), Some(LockEnd::Released));
                });
            }
        });
    }

    #[test]
    fn a_command_of_unknown_end_leaves_the_host_marked() {
        use crate::applylock::{LockEnd, UNFINISHED};
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().canonicalize().unwrap();
        let mut a = Executor::Local(local());
        a.take_apply_lock(&lock_request(&at, "run-a")).unwrap();
        // What an executor reports when it lost sight of a started command.
        a.lock_mark("B");
        a.lock_mark("L");
        assert_eq!(a.release_apply_lock(), Some(LockEnd::Kept));
        assert_eq!(
            lock_code(&mut a, &lock_request(&at, "run-b")),
            Some(UNFINISHED)
        );
    }

    #[test]
    fn without_its_lock_a_run_reads_but_changes_nothing() {
        use crate::applylock::{LockEnd, LOST};
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().canonicalize().unwrap();
        let mut a = Executor::Local(local());
        a.take_apply_lock(&lock_request(&at, "run-a")).unwrap();
        if let Executor::Local(l) = &mut a {
            let h = l.holder.as_mut().unwrap();
            h.child.kill().unwrap();
            h.child.wait().unwrap();
        }
        let made = at.join("made");
        let e = a
            .run_mutating(&sh(&format!(": > '{}'", made.display())), None)
            .unwrap_err();
        assert_eq!(e.code, Some(LOST));
        assert_eq!(e.kind, crate::error::ErrorKind::Indeterminate);
        assert!(!made.exists());
        assert!(a.apply_lock_lost());
        assert_eq!(
            a.run(&sh("printf y")).unwrap().stdout,
            b"y",
            "observing goes on"
        );
        assert_eq!(a.release_apply_lock(), Some(LockEnd::Lost));
    }

    /// The controller of the next test: takes the lock and runs a command
    /// that outlives it. Does nothing when run as an ordinary test.
    #[test]
    fn lock_controller_child() {
        let Some(at) = std::env::var_os("SINTER_TEST_LOCK_CHILD") else {
            return;
        };
        let at = std::path::PathBuf::from(at);
        let mut a = Executor::Local(local());
        a.take_apply_lock(&lock_request(&at, "run-a")).unwrap();
        let _ = a.run_mutating(
            &sh(&format!(
                "echo $$ > '{0}/pid.new'; mv '{0}/pid.new' '{0}/pid'; exec sleep 60",
                at.display()
            )),
            None,
        );
    }

    #[test]
    fn a_killed_controller_leaves_the_lock_to_nobody_while_its_command_runs() {
        use crate::applylock::UNFINISHED;
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().canonicalize().unwrap();
        let next = lock_request(&at, "run-b");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "executor::observer_tests::lock_controller_child"])
            .env("SINTER_TEST_LOCK_CHILD", &at)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        while !at.join("pid").exists() {
            assert!(Instant::now() < deadline, "the command did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
        let pid: i32 = std::fs::read_to_string(at.join("pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        // The lock process notices the end of its input on its own.
        let mut b = Executor::Local(local());
        let mut code = lock_code(&mut b, &next);
        while code == Some(crate::applylock::BUSY) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
            code = lock_code(&mut b, &next);
        }
        assert_eq!(code, Some(UNFINISHED));
        unsafe { libc::kill(pid, libc::SIGKILL) };
        let mut held = b.take_apply_lock(&next);
        while held.is_err() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
            held = b.take_apply_lock(&next);
        }
        let previous = held.unwrap().expect("the run that was cut off");
        assert_eq!(
            (previous.run.as_str(), previous.proof.as_str()),
            ("run-a", "commands-ended")
        );
    }

    fn sh(script: &str) -> ExecRequest {
        let mut req = ExecRequest::new("/bin/sh");
        req.args = vec!["-c".to_string(), script.to_string()];
        req.timeout_secs = 30;
        req
    }

    #[test]
    fn observer_sees_exactly_the_captured_streams() {
        let mut ex = local();
        let observer = Arc::new(Recorder::default());
        let out = ex
            .run_with_observer(
                &sh("printf 'out-1'; printf 'err-1' >&2"),
                false,
                Some(observer.clone()),
            )
            .expect("command runs");
        assert_eq!(out.completion, Completion::Exited(0));
        assert_eq!(out.stdout, b"out-1");
        assert_eq!(out.stderr, b"err-1");
        assert_eq!(observer.out_bytes(), out.stdout);
        assert_eq!(observer.err_bytes(), out.stderr);
    }

    #[test]
    fn observer_bytes_are_in_command_order() {
        let mut ex = local();
        let observer = Arc::new(Recorder::default());
        let out = ex
            .run_with_observer(
                &sh("i=1; while [ $i -le 200 ]; do printf 'line-%03d\\n' $i; i=$((i+1)); done"),
                false,
                Some(observer.clone()),
            )
            .expect("command runs");
        assert_eq!(out.completion, Completion::Exited(0));
        let seen = observer.out_bytes();
        assert_eq!(seen, out.stdout);
        let text = String::from_utf8(seen).expect("ascii");
        let numbers: Vec<&str> = text
            .lines()
            .map(|l| l.trim_start_matches("line-"))
            .collect();
        assert_eq!(numbers.len(), 200);
        let ordered: Vec<String> = (1..=200).map(|n| format!("{n:03}")).collect();
        assert_eq!(numbers, ordered);
    }

    #[test]
    fn observer_sees_bytes_beyond_the_capture_cap() {
        let mut ex = local();
        let observer = Arc::new(Recorder::default());
        let out = ex
            .run_with_observer(
                &sh(&format!(
                    "dd if=/dev/zero bs=1024 count={} 2>/dev/null",
                    (MAX_CAPTURE * 2) / 1024
                )),
                false,
                Some(observer.clone()),
            )
            .expect("command runs");
        assert_eq!(out.completion, Completion::Exited(0));
        // The capture is capped and marked truncated...
        assert_eq!(out.stdout.len(), MAX_CAPTURE);
        assert!(out.stdout_truncated);
        // ...but the observer saw the whole stream, which is what progress needs.
        assert_eq!(observer.out_bytes().len(), MAX_CAPTURE * 2);
    }

    #[test]
    fn a_panicking_observer_changes_nothing() {
        let script = "printf 'payload'; printf 'problem' >&2; exit 3";
        let mut ex = local();
        let baseline = ex.run(&sh(script)).expect("command runs");
        let observed = ex
            .run_with_observer(&sh(script), false, Some(Arc::new(Panicking)))
            .expect("command runs");
        assert_eq!(baseline.completion, Completion::Exited(3));
        assert_eq!(observed.completion, baseline.completion);
        assert_eq!(observed.stdout, baseline.stdout);
        assert_eq!(observed.stderr, baseline.stderr);
        assert_eq!(observed.stdout_truncated, baseline.stdout_truncated);
        assert_eq!(observed.stderr_truncated, baseline.stderr_truncated);
    }
}

#[cfg(test)]
mod fake_observer_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
    use std::sync::Mutex;

    #[derive(Default)]
    struct Recorder {
        out: Mutex<Vec<u8>>,
        err: Mutex<Vec<u8>>,
        called: AtomicBool,
    }

    impl ExecObserver for Recorder {
        fn stdout(&self, chunk: &[u8]) {
            self.called.store(true, AtomicOrdering::SeqCst);
            self.out
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(chunk);
        }

        fn stderr(&self, chunk: &[u8]) {
            self.called.store(true, AtomicOrdering::SeqCst);
            self.err
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(chunk);
        }
    }

    impl Recorder {
        fn out_bytes(&self) -> Vec<u8> {
            self.out.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }

        fn err_bytes(&self) -> Vec<u8> {
            self.err.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }
    }

    struct Panicking;

    impl ExecObserver for Panicking {
        fn stdout(&self, _chunk: &[u8]) {
            panic!("observer panic on stdout");
        }

        fn stderr(&self, _chunk: &[u8]) {
            panic!("observer panic on stderr");
        }
    }

    fn fake() -> Executor {
        Executor::Fake(Box::new(FakeExecutor::new(FakeTarget::ubuntu2404(), false)))
    }

    fn hostname() -> ExecRequest {
        ExecRequest::new("hostname")
    }

    fn getent_error() -> ExecRequest {
        let mut req = ExecRequest::new("getent");
        req.args = vec!["-s".to_string(), "bogus".to_string(), "hosts".to_string()];
        req
    }

    #[test]
    fn fake_replay_delivers_the_scripted_stdout() {
        let mut ex = fake();
        let observer = Arc::new(Recorder::default());
        let out = ex
            .run_with_observer(&hostname(), Some(observer.clone()))
            .expect("fake run");
        assert_eq!(out.completion, Completion::Exited(0));
        assert_eq!(observer.out_bytes(), out.stdout);
        assert!(!out.stdout.is_empty());
        assert!(observer.err_bytes().is_empty());
    }

    #[test]
    fn fake_replay_delivers_the_scripted_stderr() {
        let mut ex = fake();
        let observer = Arc::new(Recorder::default());
        let out = ex
            .run_with_observer(&getent_error(), Some(observer.clone()))
            .expect("fake run");
        assert_eq!(out.completion, Completion::Exited(1));
        assert!(out.stdout.is_empty());
        assert_eq!(observer.err_bytes(), out.stderr);
        assert!(!out.stderr.is_empty());
    }

    #[test]
    fn fake_replay_does_not_change_the_result_or_the_streams() {
        let req = hostname();
        let mut plain = fake();
        let baseline = plain.run(&req).expect("fake run");
        let mut observed = fake();
        let with_observer = observed
            .run_with_observer(&req, Some(Arc::new(Recorder::default())))
            .expect("fake run");
        assert_eq!(with_observer.completion, baseline.completion);
        assert_eq!(with_observer.stdout, baseline.stdout);
        assert_eq!(with_observer.stderr, baseline.stderr);
        assert_eq!(with_observer.stdout_truncated, baseline.stdout_truncated);
        assert_eq!(with_observer.stderr_truncated, baseline.stderr_truncated);
    }

    #[test]
    fn fake_replay_finishes_before_the_call_returns() {
        let mut ex = fake();
        let observer = Arc::new(Recorder::default());
        let out = ex
            .run_with_observer(&hostname(), Some(observer.clone()))
            .expect("fake run");
        assert!(
            observer.called.load(AtomicOrdering::SeqCst),
            "the replay must complete before run_with_observer returns"
        );
        assert!(!out.stdout.is_empty());
    }

    #[test]
    fn a_panicking_observer_does_not_change_a_fake_run() {
        let req = hostname();
        let mut plain = fake();
        let baseline = plain.run(&req).expect("fake run");
        let mut observed = fake();
        let with_observer = observed
            .run_with_observer(&req, Some(Arc::new(Panicking)))
            .expect("fake run");
        assert_eq!(with_observer.completion, baseline.completion);
        assert_eq!(with_observer.stdout, baseline.stdout);
        assert_eq!(with_observer.stderr, baseline.stderr);
    }

    #[test]
    fn fake_replay_adds_no_command_record() {
        let req = hostname();
        let mut plain = fake();
        plain.run(&req).expect("fake run");
        let mut observed = fake();
        observed
            .run_with_observer(&req, Some(Arc::new(Recorder::default())))
            .expect("fake run");
        assert_eq!(observed.log().len(), plain.log().len());
        assert_eq!(observed.log().len(), 1);
        assert_eq!(observed.log()[0].program, plain.log()[0].program);
    }
}

/// Deterministic real-SSH regression tests for the stdout loss caused by
/// discarding queued, unread stdout before stdin EOF (T-2a/b/c).
///
/// They use the test-only seam [`ssh_seam`]: the first stdout pass finds no
/// data (the remote command sleeps first), the seam pauses before the stderr
/// pass, the stderr pass then queues the stdout packets that arrived during
/// the pause, and stdin EOF is sent right after. Each test first proves that
/// this ordering really happened (events recorded by the seam) and only then
/// checks the content, length and SHA-256 of stdout. Exit status 0 alone is
/// never a pass.
///
/// They need a disposable SSH target (`SINTER_TEST_SSH_HOST`, `_PORT`,
/// `_USER`, `_KNOWN_HOSTS`, `_IDENTITY`). Without one they are skipped with a
/// `SINTER_TEST_SKIPPED` marker, or fail under `SINTER_TEST_STRICT=1`.
/// The lock of an apply over a real SSH connection (`crate::applylock`). Uses
/// the target of the other SSH tests as an ordinary account and a directory
/// of its own there. `SINTER_TEST_LOCK_PLACES`: a directory on the target with
/// `bin`, `proc` and `machine-id`, for one that is not Linux.
#[cfg(test)]
mod ssh_lock_tests {
    use super::*;
    use crate::applylock::{LockEnd, Request, BUSY, LOST, UNFINISHED};

    fn sh(script: &str) -> ExecRequest {
        let mut req = ExecRequest::new("/bin/sh").args(["-c", script]);
        req.timeout_secs = 20;
        req
    }

    fn connect(cfg: &SshConfig) -> Executor {
        Executor::Ssh(SshExecutor::connect(cfg, false).unwrap_or_else(|e| panic!("{}", e.message)))
    }

    fn text(ex: &mut Executor, script: &str) -> String {
        let o = ex
            .run(&sh(script))
            .unwrap_or_else(|e| panic!("{}", e.message));
        assert_eq!(o.completion, Completion::Exited(0), "{o:?}");
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    }

    fn request(dir: &str, run: &str) -> Request {
        let mut r = Request::new(run);
        r.places.account_dir = Some(format!("{dir}/lock"));
        if let Ok(p) = std::env::var("SINTER_TEST_LOCK_PLACES") {
            r.places.path = format!("{p}/bin:/usr/bin:/bin:/usr/sbin:/sbin");
            r.places.proc_dir = format!("{p}/proc");
            r.places.machine_id = format!("{p}/machine-id");
        }
        r
    }

    fn code(ex: &mut Executor, r: &Request) -> Option<&'static str> {
        ex.take_apply_lock(r).err().map(|e| e.code.expect("a code"))
    }

    /// Ask until the answer is another one than `not`.
    fn settled(ex: &mut Executor, r: &Request, not: &str) -> Option<&'static str> {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let c = code(ex, r);
            if c != Some(not) || Instant::now() > deadline {
                return c;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    #[test]
    fn one_connection_holds_the_lock_and_another_is_refused() {
        let Some(cfg) = super::ssh_stdout_race_tests::target() else {
            return;
        };
        let (mut a, mut b) = (connect(&cfg), connect(&cfg));
        let dir = text(&mut a, "cd /tmp && mktemp -d \"$PWD/sinter-lock-XXXXXX\"");
        assert!(a
            .take_apply_lock(&request(&dir, "run-a"))
            .unwrap()
            .is_none());
        for _ in 0..20 {
            assert_eq!(code(&mut b, &request(&dir, "run-b")), Some(BUSY));
            let o = a
                .run_mutating(
                    &sh("i=0; while [ $i -lt 3000 ]; do echo 0123456789; i=$((i+1)); done; exit 5"),
                    None,
                )
                .unwrap();
            assert_eq!(o.completion, Completion::Exited(5));
            assert_eq!(o.stdout.len(), 33_000);
        }
        // With input, too: it shares the connection with the marks.
        let mut req = sh("cat | wc -c");
        req.stdin = Some(vec![b'x'; 3_000_000]);
        let o = a.run_mutating(&req, None).unwrap();
        assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "3000000");
        assert!(!a.apply_lock_lost());
        assert_eq!(a.release_apply_lock(), Some(LockEnd::Released));
        // Free at once; the connection goes on.
        assert_eq!(text(&mut a, "echo still"), "still");
        assert!(b
            .take_apply_lock(&request(&dir, "run-b"))
            .unwrap()
            .is_none());
        // Dropped without a release, as after an error.
        drop(b);
        assert_eq!(settled(&mut a, &request(&dir, "run-c"), BUSY), None);
        assert_eq!(a.release_apply_lock(), Some(LockEnd::Released));
        text(&mut a, &format!("rm -r '{dir}'"));
    }

    #[test]
    fn a_cut_connection_keeps_the_next_run_out_while_its_command_runs() {
        let Some(cfg) = super::ssh_stdout_race_tests::target() else {
            return;
        };
        let (mut a, mut b) = (connect(&cfg), connect(&cfg));
        let dir = text(&mut b, "cd /tmp && mktemp -d \"$PWD/sinter-lock-XXXXXX\"");
        a.take_apply_lock(&request(&dir, "run-a")).unwrap();
        let fd = match &a {
            Executor::Ssh(s) => s.session.as_raw_fd(),
            _ => unreachable!(),
        };
        let cut = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(2));
            unsafe { libc::shutdown(fd, libc::SHUT_RDWR) };
        });
        let out = a.run_mutating(
            &sh(&format!(
                "echo $$ > '{dir}/pid'; exec sleep 15 > /dev/null 2>&1 < /dev/null"
            )),
            None,
        );
        cut.join().unwrap();
        assert!(
            match &out {
                Ok(o) => matches!(o.completion, Completion::Indeterminate { .. }),
                Err(e) => e.kind == crate::error::ErrorKind::Indeterminate,
            },
            "{out:?}"
        );
        assert_eq!(a.release_apply_lock(), Some(LockEnd::Lost));
        assert_eq!(
            settled(&mut b, &request(&dir, "run-b"), BUSY),
            Some(UNFINISHED)
        );
        text(&mut b, &format!("kill -0 $(cat '{dir}/pid')"));
        text(&mut b, &format!("kill $(cat '{dir}/pid')"));
        drop(a);
        // Only a login session's control group can prove the end.
        let after = settled(&mut b, &request(&dir, "run-b"), UNFINISHED);
        eprintln!("after the command ended: {after:?}");
        b.release_apply_lock();
        text(&mut b, &format!("rm -r '{dir}'"));
    }

    #[test]
    fn a_lost_lock_process_stops_changes_but_not_observations() {
        let Some(cfg) = super::ssh_stdout_race_tests::target() else {
            return;
        };
        let (mut a, mut b) = (connect(&cfg), connect(&cfg));
        let dir = text(&mut b, "cd /tmp && mktemp -d \"$PWD/sinter-lock-XXXXXX\"");
        a.take_apply_lock(&request(&dir, "run-a")).unwrap();
        text(
            &mut b,
            &format!("kill -9 $(sed -n 's/^pid //p' '{dir}'/lock/*.run)"),
        );
        std::thread::sleep(Duration::from_millis(500));
        let e = a
            .run_mutating(&sh(&format!(": > '{dir}/made'")), None)
            .unwrap_err();
        assert_eq!(e.code, Some(LOST));
        assert_eq!(text(&mut a, &format!("ls '{dir}'")), "lock");
        assert_eq!(a.release_apply_lock(), Some(LockEnd::Lost));
        assert_eq!(text(&mut a, "echo still"), "still");
        text(&mut a, &format!("rm -r '{dir}'"));
    }

    /// A new connection in the middle of a run (as after a NetworkManager
    /// checkpoint) does not get the lock back, whether the old one is dead or
    /// not; the next run does.
    #[test]
    fn a_new_connection_reads_but_does_not_change() {
        let Some(cfg) = super::ssh_stdout_race_tests::target() else {
            return;
        };
        let mut b = connect(&cfg);
        for cut in [true, false] {
            let mut a = connect(&cfg);
            let dir = text(&mut b, "cd /tmp && mktemp -d \"$PWD/sinter-lock-XXXXXX\"");
            a.take_apply_lock(&request(&dir, "run-a")).unwrap();
            a.run_mutating(&sh("exit 0"), None).unwrap();
            if let (true, Executor::Ssh(s)) = (cut, &a) {
                unsafe { libc::shutdown(s.session.as_raw_fd(), libc::SHUT_RDWR) };
            }
            assert!(a.reconnect());
            assert!(a.apply_lock_lost());
            assert_eq!(text(&mut a, "echo still"), "still");
            let e = a
                .run_mutating(&sh(&format!(": > '{dir}/made'")), None)
                .unwrap_err();
            assert_eq!(e.code, Some(LOST));
            assert_eq!(text(&mut a, &format!("ls '{dir}'")), "lock");
            assert_eq!(a.release_apply_lock(), Some(LockEnd::Lost));
            // No command was running, so nothing is left behind.
            assert_eq!(settled(&mut b, &request(&dir, "run-b"), BUSY), None);
            assert_eq!(b.release_apply_lock(), Some(LockEnd::Released));
            text(&mut b, &format!("rm -r '{dir}'"));
        }
    }

    /// For a server with `MaxSessions 1` (`SINTER_TEST_SSH_ONE_SESSION=1`).
    #[test]
    fn a_server_with_one_session_per_connection_gives_no_lock() {
        if std::env::var_os("SINTER_TEST_SSH_ONE_SESSION").is_none() {
            eprintln!("SINTER_TEST_SKIPPED: SINTER_TEST_SSH_ONE_SESSION not set");
            return;
        }
        let cfg = super::ssh_stdout_race_tests::target().expect("a target");
        let mut a = connect(&cfg);
        let dir = text(&mut a, "cd /tmp && mktemp -d \"$PWD/sinter-lock-XXXXXX\"");
        for _ in 0..2 {
            assert_eq!(
                code(&mut a, &request(&dir, "run-a")),
                Some(crate::applylock::UNAVAILABLE)
            );
        }
        // Released, and the connection still works.
        assert_eq!(
            text(&mut a, &format!("ls '{dir}/lock' | grep -c 'run$' || true")),
            "0"
        );
        text(&mut a, &format!("rm -r '{dir}'"));
        // Without the lock every command still gets its session, and so do
        // the questions of a new connection.
        for _ in 0..30 {
            assert_eq!(text(&mut a, "echo x"), "x");
        }
        for _ in 0..5 {
            assert_eq!(text(&mut connect(&cfg), "echo x"), "x");
        }
    }
}

#[cfg(test)]
mod ssh_stdout_race_tests {
    use super::ssh_seam::{self, Event};
    use super::*;
    use sha2::{Digest, Sha256};

    /// Remote delay before the first stdout byte.
    const REMOTE_DELAY: &str = "0.3";
    /// Seam pause before the first stderr pass; leaves 0.7 s of margin.
    const SEAM_PAUSE: Duration = Duration::from_millis(1000);
    const MARK: &[u8] = b"R-MARK\n";
    /// 131072 lines of 8 bytes: exactly 1 MiB, non-periodic.
    const BIG_LINES: usize = 131072;

    pub(super) fn target() -> Option<SshConfig> {
        let host = match std::env::var("SINTER_TEST_SSH_HOST") {
            Ok(h) => h,
            Err(_) => {
                if std::env::var("SINTER_TEST_STRICT").ok().as_deref() == Some("1") {
                    panic!("SINTER_TEST_REQUIRED: SINTER_TEST_SSH_HOST not set");
                }
                eprintln!("SINTER_TEST_SKIPPED: SINTER_TEST_SSH_HOST not set");
                return None;
            }
        };
        let spec = crate::engine::SshSpec {
            host,
            port: std::env::var("SINTER_TEST_SSH_PORT")
                .ok()
                .and_then(|p| p.parse().ok())
                .unwrap_or(22),
            user: std::env::var("SINTER_TEST_SSH_USER")
                .expect("SINTER_TEST_SSH_USER must be set when SSH tests run"),
            known_hosts: std::env::var_os("SINTER_TEST_SSH_KNOWN_HOSTS")
                .map(std::path::PathBuf::from)
                .expect("SINTER_TEST_SSH_KNOWN_HOSTS must be set when SSH tests run"),
            identity_files: std::env::var_os("SINTER_TEST_SSH_IDENTITY")
                .map(|i| vec![std::path::PathBuf::from(i)])
                .unwrap_or_default(),
            agent: crate::engine::AgentSource::Disabled,
            ..Default::default()
        };
        Some(SshConfig::from(&spec))
    }

    fn request(script: String, stdin: Option<Vec<u8>>) -> ExecRequest {
        let mut req = ExecRequest::new("/bin/sh");
        req.args = vec!["-c".into(), script];
        req.timeout_secs = 20;
        req.stdin = stdin;
        req.env.insert(
            "PATH".to_string(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
        );
        req.env.insert("LC_ALL".to_string(), "C".to_string());
        req
    }

    fn big_expected() -> Vec<u8> {
        let mut v = Vec::with_capacity(BIG_LINES * 8);
        for i in 0..BIG_LINES {
            v.extend_from_slice(format!("{:07}\n", i).as_bytes());
        }
        v
    }

    fn sha_hex(b: &[u8]) -> String {
        Sha256::digest(b)
            .iter()
            .map(|x| format!("{:02x}", x))
            .collect()
    }

    /// T-9: classify a wrong stdout precisely instead of a bare inequality.
    fn stdout_verdict(got: &[u8], truncated: bool, want: &[u8]) -> Option<String> {
        if got == want && !truncated {
            return None;
        }
        let kind = if truncated {
            "TRUNCATED(capture cap)"
        } else if got.is_empty() {
            "EMPTY"
        } else if want.ends_with(got) {
            "HEAD-MISSING"
        } else if want.starts_with(got) {
            "TAIL-MISSING"
        } else {
            "MISMATCH"
        };
        let first_diff = got
            .iter()
            .zip(want.iter())
            .position(|(a, b)| a != b)
            .unwrap_or(got.len().min(want.len()));
        Some(format!(
            "stdout {}: got {} bytes sha256={}, want {} bytes sha256={}, first difference at offset {}",
            kind,
            got.len(),
            sha_hex(got),
            want.len(),
            sha_hex(want),
            first_diff
        ))
    }

    /// Run `req` with the seam armed, prove the race was set up, then check
    /// stdout exactly.
    fn run_forced(label: &str, req: ExecRequest, want: &[u8]) {
        let Some(cfg) = target() else { return };
        let mut ex = Executor::Ssh(
            SshExecutor::connect(&cfg, false).expect("connect to the SSH test target"),
        );
        let armed = ssh_seam::arm(SEAM_PAUSE);
        let out = ex.run(&req).expect("remote command must complete");
        let events = ssh_seam::events();
        drop(armed);
        eprintln!("SINTER_SSH_TEST_EXECUTED: {} events={:?}", label, events);

        // Precondition: the forced ordering really happened. Otherwise the
        // test proves nothing and must not count as a pass.
        assert_eq!(
            events.first(),
            Some(&Event::PausedBeforeStderrPass { stdout_captured: 0 }),
            "{}: seam did not pause before the first stderr pass with no stdout read yet: {:?}",
            label,
            events
        );
        let queued = events.iter().find_map(|e| match e {
            Event::BeforeStdinEof { queued_stdout } => Some(*queued_stdout),
            _ => None,
        });
        assert!(
            matches!(queued, Some(q) if q > 0),
            "{}: stdout was not queued unread when stdin EOF was sent (race not set up): {:?}",
            label,
            events
        );

        assert_eq!(
            out.completion,
            Completion::Exited(0),
            "{}: remote command must exit 0",
            label
        );
        if let Some(v) = stdout_verdict(&out.stdout, out.stdout_truncated, want) {
            panic!("{}: exit 0 but wrong observation: {}", label, v);
        }
        assert!(out.stderr.is_empty(), "{}: unexpected stderr", label);
    }

    #[test]
    fn t2a_forced_no_stdin_short_stdout_exact() {
        let req = request(format!("sleep {}; printf 'R-MARK\\n'", REMOTE_DELAY), None);
        run_forced("T-2a", req, MARK);
    }

    #[test]
    fn t2b_forced_with_stdin_short_stdout_exact() {
        let stdin: Vec<u8> = (0..64u8).map(|i| b'a' + (i % 26)).collect();
        let req = request(
            format!("sleep {}; printf 'R-MARK\\n'; cat >/dev/null", REMOTE_DELAY),
            Some(stdin),
        );
        run_forced("T-2b", req, MARK);
    }

    #[test]
    fn t2c_forced_no_stdin_1mib_stdout_exact() {
        let req = request(
            format!(
                "sleep {}; awk 'BEGIN {{ for (i = 0; i < {}; i++) printf \"%07d\\n\", i }}'",
                REMOTE_DELAY, BIG_LINES
            ),
            None,
        );
        let want = big_expected();
        assert_eq!(want.len(), MAX_CAPTURE, "1 MiB fixture must equal the cap");
        run_forced("T-2c", req, &want);
    }

    /// The seam is inert unless armed, and the guard clears it even on panic.
    #[test]
    fn seam_is_disarmed_by_guard_even_on_panic() {
        assert!(ssh_seam::events().is_empty());
        let r = std::panic::catch_unwind(|| {
            let _armed = ssh_seam::arm(Duration::from_millis(1));
            ssh_seam::before_stderr_pass(false, 0);
            assert_eq!(ssh_seam::events().len(), 1);
            panic!("simulated test failure");
        });
        assert!(r.is_err());
        assert!(ssh_seam::events().is_empty(), "events must be cleared");
        let t = Instant::now();
        ssh_seam::before_stderr_pass(false, 0);
        ssh_seam::before_stdin_eof(5);
        assert!(
            ssh_seam::events().is_empty(),
            "disarmed seam must not record"
        );
        assert!(
            t.elapsed() < Duration::from_millis(50),
            "disarmed seam must not pause"
        );
        // Armed, but stdin EOF already sent: no pause.
        let _armed = ssh_seam::arm(Duration::from_millis(500));
        let t = Instant::now();
        ssh_seam::before_stderr_pass(true, 0);
        assert!(t.elapsed() < Duration::from_millis(50));
        assert!(ssh_seam::events().is_empty());
    }
}

#[cfg(test)]
mod send_without_delay_tests {
    use super::*;

    /// Both ways to connect (an address literal, a name that is resolved) give
    /// a socket that sends small packets at once.
    #[test]
    fn every_ssh_connection_sends_without_delay() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        assert!(
            !std::net::TcpStream::connect(("127.0.0.1", port))
                .unwrap()
                .nodelay()
                .unwrap(),
            "the system default is off, so the check below means something"
        );
        for host in ["127.0.0.1", "localhost"] {
            let until = Instant::now() + Duration::from_secs(10);
            let tcp = connect_tcp_bounded(host, port, until)
                .unwrap_or_else(|e| panic!("{host}: {}", e.message));
            assert!(tcp.nodelay().unwrap(), "{host}");
        }
    }
}

#[cfg(test)]
mod g_deadline_message_tests {
    use super::*;

    const ONE: &str = "remote command timed out after 3s after dispatch";

    /// v1.21.0 report 19 N-1: one operation deadline yields one message.
    /// The read loop of `exec_ssh` checks the deadline at its top and
    /// `drain_stream` checks it again before each read; whichever notices
    /// first gives the same text (before: "SSH stdout read failed after
    /// dispatch: SSH operation deadline exceeded").
    #[test]
    fn g6_stream_deadline_gives_the_loop_timeout_message() {
        let past = Instant::now() - Duration::from_millis(1);
        for kind in [StreamKind::Stdout, StreamKind::Stderr] {
            let mut r: &[u8] = b"data";
            let mut sink = Vec::new();
            let mut trunc = false;
            let e = drain_stream(&mut r, &mut sink, &mut trunc, 1024, past, None, kind)
                .expect_err("deadline");
            assert!(matches!(e, StreamErr::Deadline));
            let msg = stream_failure_after_dispatch(e, "stdout", 3);
            assert_eq!(msg.message, ONE);
            assert_eq!(msg.kind, crate::error::ErrorKind::Indeterminate);
            assert!(sink.is_empty(), "nothing is read after the deadline");
        }
        // The loop's own check gives the very same error.
        let loop_err = timed_out_after_dispatch(3);
        assert_eq!(loop_err.message, ONE);
        assert_eq!(loop_err.kind, crate::error::ErrorKind::Indeterminate);
    }

    /// The secret read path checks the same deadline the same way.
    #[test]
    fn g6_secret_stream_deadline_is_a_deadline() {
        let past = Instant::now() - Duration::from_millis(1);
        let mut r: &[u8] = b"secret";
        let mut overflow = false;
        let mut err = zeroize::Zeroizing::new(Vec::with_capacity(16));
        let e =
            drain_secret(&mut r, None, Some(&mut err), &mut overflow, past).expect_err("deadline");
        assert!(matches!(e, StreamErr::Deadline));
        assert!(err.is_empty());
    }

    /// A stdin EOF that hits the deadline gives the one message; any other
    /// EOF failure keeps its own text, and a read failure that is not the
    /// deadline keeps its own text too (no failure is hidden as a timeout).
    #[test]
    fn g6_other_failures_keep_their_own_message() {
        let t = std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "SSH stdin EOF deadline exceeded",
        );
        assert_eq!(stdin_eof_failure_after_dispatch(t, 3).message, ONE);
        let o = std::io::Error::other("SSH stdin EOF failed: broken");
        let m = stdin_eof_failure_after_dispatch(o, 3);
        assert_eq!(
            m.message,
            "SSH stdin EOF failed after dispatch: SSH stdin EOF failed: broken"
        );
        assert_eq!(m.kind, crate::error::ErrorKind::Indeterminate);
        let r = stream_failure_after_dispatch(StreamErr::Other("reset".into()), "stderr", 3);
        assert_eq!(r.message, "SSH stderr read failed after dispatch: reset");
    }

    /// A channel close not confirmed by the deadline is the same timeout;
    /// one that failed earlier keeps the close message.
    #[test]
    fn g6_unconfirmed_close_at_the_deadline_is_the_same_timeout() {
        let reason = |c: Completion| match c {
            Completion::Indeterminate { started, reason } => {
                assert!(started);
                reason
            }
            other => panic!("{:?}", other),
        };
        let past = Instant::now() - Duration::from_millis(1);
        assert_eq!(reason(close_unconfirmed(past, 3)), ONE);
        let later = Instant::now() + Duration::from_secs(60);
        assert_eq!(
            reason(close_unconfirmed(later, 3)),
            "SSH channel close was not confirmed within 3s after dispatch"
        );
    }
}
