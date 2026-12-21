//! Encrypted collection of `sinter discover --secrets` (v1.18.0 MIG-E2 and
//! the collection part of MIG-E3; design
//! `docs/design/v1.18.0/migration-collect-restore.md` §4–§9, §12).
//!
//! The collector runs on the read-only engine of `sinter discover` (a
//! plan-mode `TargetFs`, no mutation permit). Every command is a fixed argv
//! form of [`crate::targetfs::CollectQuery`] or
//! [`crate::targetfs::CollectSecret`]; content flows only through the SSH
//! secret sink into a zeroizing buffer, is checked (before/after `stat`,
//! forbidden set, content rules, classes) and only then written into the
//! `sinter-collect/1` container, which is encrypted with age while it is
//! streamed into a ciphertext temporary file and published without
//! replacing anything. Nothing here prints content; failure and exclusion
//! paths are returned to the CLI for transient stderr only.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Instant;

use zeroize::{Zeroize, Zeroizing};

use crate::collect_class::{self as cc, Glob};
use crate::collect_format::{
    self as cf, Account, AccountState, Class, ContainerWriter, DigestWriter, Entry, Exclusion,
    ExclusionKind, Header, Kind, Limits, Mtime, Permissions, Purpose, Reason, Selections,
    ShadowAging, Sidecar, Source, Trailer,
};
use crate::engine::{Engine, Mode};
use crate::error::{ErrorKind, Result, SinterError};
use crate::executor::{Completion, Output, SecretSink};
use crate::secrets::Recipient;
use crate::secrets_cli::{AllowList, Prompter};
use crate::targetfs::{CollectQuery as Q, CollectSecret, ReadAs};

/// `--secrets preview|encrypt` (`exclude` never reaches this module).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretsMode {
    Preview,
    Encrypt,
}

/// What the CLI asks for (validated by [`validate`] before contact).
#[derive(Debug, Clone)]
pub struct CollectConfig {
    pub mode: SecretsMode,
    pub roots: Vec<String>,
    pub excludes: Vec<String>,
    pub users: Vec<String>,
    pub allow_private_keys: bool,
    pub allow_host_keys: bool,
    pub purpose: Purpose,
    /// `age1…` texts from `--recipient` and `--recipients-file`.
    pub recipients: Vec<String>,
    /// The artifact (`--secrets-output`); required with `encrypt`.
    pub output: Option<PathBuf>,
    pub host_label: String,
    /// The label is a generic one (`cli-host`, `inventory-host`).
    pub host_label_generic: bool,
    /// RFC 3339 UTC.
    pub created_at: String,
}

/// The result of [`validate`]: parsed globs and recipients.
pub struct Validated {
    globs: Vec<Glob>,
    recipients: Vec<Recipient>,
}

impl std::fmt::Debug for Validated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Validated({} globs, {} recipients)",
            self.globs.len(),
            self.recipients.len()
        )
    }
}

/// A published artifact.
#[derive(Debug, Clone)]
pub struct ArtifactInfo {
    pub path: PathBuf,
    pub sidecar: Option<PathBuf>,
    pub artifact_id: String,
    pub ciphertext_sha256: String,
    pub ciphertext_bytes: u64,
    pub trailer: Trailer,
    /// The sidecar could not be written (the artifact is complete).
    pub sidecar_error: Option<String>,
}

/// One line of the transient stderr report (path or user, reason, class).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub what: String,
    pub reason: Reason,
    pub class: Option<Class>,
    pub failed: bool,
}

/// R3 F-7: the per-reason counts of the excluded (not failed) notes, in
/// reason order, for the summary line after the per-entry lines. Behaviour
/// is unchanged: every entry is still listed.
pub fn excluded_counts(notes: &[Note]) -> Vec<(&'static str, usize)> {
    let mut m: BTreeMap<&'static str, usize> = BTreeMap::new();
    for n in notes.iter().filter(|n| !n.failed) {
        *m.entry(n.reason.as_str()).or_default() += 1;
    }
    m.into_iter().collect()
}

/// One preview line (`--secrets preview`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewLine {
    pub path: String,
    pub kind: char,
    pub size: u64,
    pub class: Class,
    pub decision: String,
}

/// The outcome of a collection that did not end in an error.
#[derive(Debug, Clone, Default)]
pub struct CollectOutcome {
    pub artifact: Option<ArtifactInfo>,
    pub preview: Vec<PreviewLine>,
    pub notes: Vec<Note>,
    /// 0, or 4 when entries failed (trailer `partial`).
    pub exit: u8,
    pub counts_by_class: BTreeMap<String, u64>,
    pub users: u64,
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

fn usage(msg: impl Into<String>) -> SinterError {
    SinterError::schema(format!("discover --secrets: {}", msg.into()))
}

/// 4 (a): a preflight refusal after contact; nothing read, nothing published.
fn preflight(msg: impl Into<String>) -> SinterError {
    SinterError::plan(format!(
        "discover --secrets: preflight refused, nothing was read or written: {}",
        msg.into()
    ))
}

/// 3: recording detected or undeterminable.
fn recording(msg: impl Into<String>) -> SinterError {
    let mut e = SinterError::apply(format!(
        "discover --secrets: target-side recording check: {}; nothing was read",
        msg.into()
    ));
    e.kind = ErrorKind::Connect;
    e
}

/// 5: the operation failed; nothing published.
/// The `hostkey` lines of `sshd -T` (MIG-R1 F-07): exit 0, output not
/// truncated, at least one line, every path absolute and normalized.
/// Warnings on standard error (deprecated options) do not refuse.
pub(crate) fn parse_sshd_host_keys(o: &Output) -> std::result::Result<Vec<String>, &'static str> {
    if o.completion != Completion::Exited(0) {
        return Err("sshd -T did not succeed");
    }
    if o.stdout_truncated {
        return Err("the output was truncated");
    }
    let text = std::str::from_utf8(&o.stdout).map_err(|_| "the output is not UTF-8")?;
    let mut out = Vec::new();
    for l in text.lines() {
        let mut it = l.splitn(2, ' ');
        if it.next() != Some("hostkey") {
            continue;
        }
        let p = it.next().unwrap_or("").trim();
        if !cf::valid_path(p) {
            return Err("a HostKey path is not an absolute normalized path");
        }
        if !out.iter().any(|x: &String| x == p) {
            out.push(p.to_string());
        }
    }
    if out.is_empty() {
        return Err("no HostKey is listed");
    }
    Ok(out)
}

/// The listener of `sshd -T` that the keyscan check asks (V19-MIG-14): the
/// first IPv4 `listenaddress` (a wildcard as 127.0.0.1), else the first IPv6
/// one (a wildcard as ::1). Fail closed: no usable `listenaddress` line is
/// an error, never a guessed default.
pub(crate) fn parse_sshd_listener(
    o: &Output,
) -> std::result::Result<(std::net::IpAddr, u16), &'static str> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    if o.completion != Completion::Exited(0) || o.stdout_truncated {
        return Err("sshd -T did not succeed");
    }
    let text = std::str::from_utf8(&o.stdout).map_err(|_| "the output is not UTF-8")?;
    let mut v4: Option<(IpAddr, u16)> = None;
    let mut v6: Option<(IpAddr, u16)> = None;
    for l in text.lines() {
        let mut it = l.split_whitespace();
        if it.next() != Some("listenaddress") {
            continue;
        }
        // `ADDR:PORT` or `[ADDR6]:PORT`, possibly followed by `rdomain …`.
        let sa: SocketAddr = it
            .next()
            .and_then(|a| a.parse().ok())
            .ok_or("a listenaddress is not an address and port")?;
        if sa.port() == 0 {
            return Err("a listenaddress has no port");
        }
        let ip = match sa.ip() {
            IpAddr::V4(a) if a.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(a) if a.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            ip => ip,
        };
        let slot = if ip.is_ipv4() { &mut v4 } else { &mut v6 };
        if slot.is_none() {
            *slot = Some((ip, sa.port()));
        }
    }
    v4.or(v6).ok_or("no listenaddress is listed")
}

/// One public key line (`TYPE BASE64 [comment]`) as `TYPE BASE64`: the key
/// type is a short token, the blob standard base64. Anything else is `None`.
fn public_key_token(ty: &str, blob: &str) -> Option<String> {
    let ty_ok = !ty.is_empty()
        && ty.len() <= 64
        && ty
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'@' | b'.'));
    let blob_ok = blob.len() >= 16
        && blob.len() <= 16 * 1024
        && blob
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
    (ty_ok && blob_ok).then(|| format!("{} {}", ty, blob))
}

/// The public key `ssh-keygen -y` printed for one HostKey (V19-MIG-14).
pub(crate) fn parse_keygen_public(o: &Output) -> std::result::Result<String, &'static str> {
    if o.completion != Completion::Exited(0) || o.stdout_truncated {
        return Err("its public key could not be derived (ssh-keygen -y)");
    }
    let text = std::str::from_utf8(&o.stdout).map_err(|_| "the output is not UTF-8")?;
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let (Some(l), None) = (lines.next(), lines.next()) else {
        return Err("ssh-keygen -y did not print exactly one public key");
    };
    let mut it = l.split_whitespace();
    let (Some(ty), Some(blob)) = (it.next(), it.next()) else {
        return Err("ssh-keygen -y did not print a public key");
    };
    public_key_token(ty, blob).ok_or("ssh-keygen -y did not print a public key")
}

/// The public keys `ssh-keyscan` received from the running sshd
/// (V19-MIG-14): `HOST TYPE BASE64` lines on standard output (comments and
/// the banner lines on standard error are ignored). At least one key.
pub(crate) fn parse_keyscan(o: &Output) -> std::result::Result<BTreeSet<String>, &'static str> {
    if o.completion != Completion::Exited(0) || o.stdout_truncated {
        return Err("ssh-keyscan did not succeed against the local listener");
    }
    let text = std::str::from_utf8(&o.stdout).map_err(|_| "the output is not UTF-8")?;
    let mut out = BTreeSet::new();
    for l in text.lines() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() != 3 {
            return Err("ssh-keyscan printed a line that is not a host key");
        }
        let k = public_key_token(f[1], f[2]).ok_or("ssh-keyscan printed an unusable key")?;
        out.insert(k);
    }
    if out.is_empty() {
        return Err("the running sshd offered no host key");
    }
    Ok(out)
}

/// The wait before the one keyscan retry (V19-MIG-14, Owner decision
/// 2026-12-15). OpenSSH 9.8 and later penalize a source address that opens
/// connections without authenticating (`PerSourcePenalties`, on by default);
/// the keyscan of one collection can put 127.0.0.1 under such a penalty and
/// the next collection's keyscan is then refused (16 s measured on Rocky 10
/// x86_64, OpenSSH 9.9). One retry after this wait; never more.
pub(crate) const KEYSCAN_RETRY_WAIT_SECS: u64 = 30;

/// What one `ssh-keyscan` run gave (V19-MIG-14, MIG14-R1-M02).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyscanOutcome {
    /// A normal exit (status 0) with host key lines: parsed and compared
    /// (a malformed line among them refuses there, never retried).
    Keys,
    /// No answer: a normal exit with any status, complete UTF-8 output and
    /// no line but blank or `#` comment lines (the daemon closed or refused
    /// the connection, as under PerSourcePenalties). The only case retried.
    NoAnswer,
    /// Anything else: a failure that still printed lines, a truncated
    /// output, output that is not UTF-8, a signal or an indeterminate
    /// completion. Refused at once, never retried.
    Anomalous,
}

/// The classification of one keyscan output (MIG14-R1-M02): the content is
/// always inspected, whatever the exit status.
pub(crate) fn keyscan_outcome(o: &Output) -> KeyscanOutcome {
    let Completion::Exited(code) = o.completion else {
        return KeyscanOutcome::Anomalous;
    };
    if o.stdout_truncated || o.stderr_truncated {
        return KeyscanOutcome::Anomalous;
    }
    let Ok(text) = std::str::from_utf8(&o.stdout) else {
        return KeyscanOutcome::Anomalous;
    };
    let content = text
        .lines()
        .any(|l| !l.trim().is_empty() && !l.trim().starts_with('#'));
    match (content, code) {
        (false, _) => KeyscanOutcome::NoAnswer,
        (true, 0) => KeyscanOutcome::Keys,
        (true, _) => KeyscanOutcome::Anomalous,
    }
}

/// The wait before the keyscan retry, in one-second steps; a stop request
/// (Ctrl-C) ends it before anything more is asked or read (V19-MIG-20 F-10,
/// MIG14-R1-L01).
fn keyscan_retry_wait() -> Result<()> {
    #[cfg(test)]
    TEST_KEYSCAN_WAITS.with(|c| c.set(c.get() + 1));
    for _step in 0..KEYSCAN_RETRY_WAIT_SECS {
        #[cfg(test)]
        if TEST_KEYSCAN_WAIT_SIGNAL_AT_STEP.with(|c| c.get()) == Some(_step) {
            // A scripted stop request at this step of the wait: the next
            // stop check sees it (the same path as a real signal).
            let n = TEST_SIGNAL_CHECKS.with(|c| c.get());
            TEST_SIGNAL_AT.with(|c| c.set(Some(n + 1)));
        }
        check_stop()?;
        #[cfg(not(test))]
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    check_stop()
}

/// The HostKey state the keyscan check rests on (V19-MIG-14): the whole
/// `sshd -T` output, the listener asked, every listed HostKey path with the
/// identity of its file (absent: skipped as sshd skips it, K-0) and the
/// public keys derived from those files. Taken again before a retry and
/// compared whole (MIG14-R1-M01).
#[derive(Debug, PartialEq, Eq)]
struct HostKeyState {
    sshd_t: Vec<u8>,
    listener: (std::net::IpAddr, u16),
    files: Vec<(String, Option<StatRec>)>,
    configured: BTreeSet<String>,
}

/// The keyscan decision (V19-MIG-14, RR-MIG-01, design §23.8 candidate G):
/// the public keys of the `sshd -T` HostKey set must be exactly the keys the
/// running daemon offers. Compared by key type and blob (an RSA key is the
/// same blob whatever signature algorithm it is offered with). A configured
/// key not offered (no reload after a HostKey change, two keys of one type,
/// a HostKeyAlgorithms restriction) or an offered key not configured (a
/// daemon started with `-h` / `-f` or from another configuration) refuses:
/// which private key the daemon really uses is then not determinable.
pub(crate) fn keyscan_decision(
    configured: &BTreeSet<String>,
    offered: &BTreeSet<String>,
) -> std::result::Result<(), String> {
    let missing = configured.difference(offered).count();
    let extra = offered.difference(configured).count();
    if missing == 0 && extra == 0 {
        return Ok(());
    }
    Err(format!(
        "the host keys the running sshd offers differ from the HostKey set of sshd -T (the \
         configuration on disk): {} configured but not offered, {} offered but not configured. \
         Reload sshd after a HostKey change and run the collection again (a daemon started \
         with -h or -f, from another configuration, with two keys of one type or with \
         HostKeyAlgorithms restricting them cannot be checked)",
        missing, extra
    ))
}

/// MIG-R1 F-03 (Owner #6 D-2): the environments on which every fixed argv
/// of encrypted collection was measured (Rocky Linux 10.2 aarch64 in a Lima
/// VM with native virtualization, not bare metal) — the walk and stat
/// forms (`find`, `stat`, `readlink`), `getfattr`, `getfacl`, `getent -s
/// files`, the secret read `dd iflag=nofollow,nonblock`, the recording check
/// (`sudo -n -l`, `cat /etc/sudo.conf`, `grep … /etc/sssd`), `sshd -T` and
/// the `/etc/machine-id` read — as (`ID` of os-release, major of
/// `VERSION_ID`, normalized architecture). A major version alone never
/// admits an unmeasured architecture. The gate works per major version:
/// another minor of a measured major (for example 10.0 or a later 10.x) is
/// admitted without its own measurement (MIG-R1 audit C-06, a documented
/// assumption; formal acceptance measures the RC's minor). An entry with a
/// dot (Ubuntu `24.04`) admits that release only: 24.10 is another system
/// (v1.20.0). Widening the
/// list is a code change
/// made only with the real-host evidence of that environment (F-06 matrix).
pub(crate) const COLLECT_MEASURED: &[(&str, &str, &str)] = &[
    ("rocky", "10", "aarch64"),
    // v1.20.0 NR-12, 2026-12-19, Rocky Linux 10.3
    ("rocky", "10", "x86_64"),
    // v1.20.0 NR-12, 2026-12-19, Ubuntu 26.04 (sudo-rs: --sudo stays refused)
    ("ubuntu", "26.04", "x86_64"),
    // v1.20.0 NR-12, 2026-12-19, Ubuntu 24.04
    ("ubuntu", "24.04", "x86_64"),
    // v1.20.0 NR-12, 2026-12-19, AlmaLinux 10.3
    ("almalinux", "10", "x86_64"),
    // v1.20.0 NR-12, 2026-12-19, Rocky Linux 9.9 ($y$ hashes stay refused on EL 9)
    ("rocky", "9", "x86_64"),
    // v1.20.0 NR-12, 2026-12-19, AlmaLinux 9.9 ($y$ hashes stay refused on EL 9)
    ("almalinux", "9", "x86_64"),
    // v1.21.1 R1, 2026-12-21, Rocky Linux 8.10 (Hyper-V); RHEL 8 is not measured and stays refused
    ("rocky", "8", "x86_64"),
    // v1.21.1 R1, 2026-12-21, AlmaLinux 8.10 (Hyper-V)
    ("almalinux", "8", "x86_64"),
];

/// The measured environments of `measured` for a message, derived from the
/// list itself so that adding a tuple needs no wording change (V19-MIG,
/// approved condition 5): each as "<OS name> <major> <arch>", joined with
/// ", ". An `ID` without a known name is shown as the `ID`.
pub(crate) fn measured_env_text(measured: &[(&str, &str, &str)]) -> String {
    let name = |id: &str| -> String {
        match id {
            "rocky" => "Rocky Linux".to_string(),
            "almalinux" => "AlmaLinux".to_string(),
            "rhel" => "Red Hat Enterprise Linux".to_string(),
            "centos" => "CentOS Stream".to_string(),
            "fedora" => "Fedora".to_string(),
            "ubuntu" => "Ubuntu".to_string(),
            "debian" => "Debian".to_string(),
            other => other.to_string(),
        }
    };
    if measured.is_empty() {
        return "none".to_string();
    }
    measured
        .iter()
        .map(|(i, v, a)| format!("{} {} {}", name(i), v, a))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether (`os_id`, `os_version`, `arch`) is in `measured`. `Err` names why
/// not: undeterminable or malformed facts are refused like an unmeasured
/// environment (fail closed).
pub(crate) fn measured_env(
    measured: &[(&str, &str, &str)],
    os_id: &str,
    os_version: &str,
    arch: &str,
) -> std::result::Result<(), String> {
    let id_ok = !os_id.is_empty()
        && os_id.len() <= 64
        && os_id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    let mut parts = os_version.split('.');
    let major = parts.next().unwrap_or("");
    let ver_ok = !major.is_empty()
        && os_version.len() <= 32
        && os_version
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    let arch_ok = !arch.is_empty() && arch.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !id_ok || !ver_ok || !arch_ok {
        return Err(
            "the operating system, its version or the architecture could not be \
                    determined"
                .to_string(),
        );
    }
    // An entry with a dot (Ubuntu `24.04`) names that release only.
    let version_listed = |v: &str| match v.contains('.') {
        true => {
            os_version == v
                || os_version
                    .strip_prefix(v)
                    .is_some_and(|r| r.starts_with('.'))
        }
        false => v == major,
    };
    if measured
        .iter()
        .any(|(i, v, a)| *i == os_id && version_listed(v) && *a == arch)
    {
        Ok(())
    } else {
        // Where the list names a full version, the refusal shows it too.
        let shown = match measured
            .iter()
            .any(|(i, v, _)| *i == os_id && v.contains('.'))
        {
            true => os_version,
            false => major,
        };
        Err(format!(
            "{} {} on {} has not been measured for this feature",
            os_id, shown, arch
        ))
    }
}

fn failed(msg: impl Into<String>) -> SinterError {
    SinterError::apply(format!(
        "discover --secrets: {}; nothing was published",
        msg.into()
    ))
}

/// An error during the reads ends the run with exit 5 (nothing published),
/// whatever its kind; a usage error keeps its code.
fn as_failure(mut e: SinterError) -> SinterError {
    if e.kind != ErrorKind::Schema && e.kind != ErrorKind::Apply {
        e.kind = ErrorKind::Apply;
        e.message = format!("discover --secrets: {}; nothing was published", e.message);
    }
    e
}

// ---------------------------------------------------------------------------
// Stop signals and the run limit (design §8.5, §12.1)
// ---------------------------------------------------------------------------

static STOP_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_stop(sig: libc::c_int) {
    let _ = STOP_SIGNAL.compare_exchange(0, sig, Ordering::SeqCst, Ordering::SeqCst);
}

/// Install SIGINT/SIGTERM/SIGHUP handlers that only record the signal; the
/// collection checks it between commands and aborts (the ciphertext
/// temporary file is removed, nothing is published).
pub fn install_stop_handlers() {
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: a zeroed sigaction with an async-signal-safe handler (one
        // atomic store).
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_stop as extern "C" fn(libc::c_int) as usize;
            sa.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

#[cfg(test)]
thread_local! {
    // A scripted stop request (unit tests only).
    pub(crate) static TEST_STOP_AFTER: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    // The keyscan retry waits requested in this thread (unit tests do not
    // sleep; V19-MIG-14 PerSourcePenalties retry).
    pub(crate) static TEST_KEYSCAN_WAITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    // A scripted stop request at this step of the keyscan retry wait
    // (MIG14-R1-L01).
    pub(crate) static TEST_KEYSCAN_WAIT_SIGNAL_AT_STEP: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    // A scripted write limit of the ciphertext file (disk full, unit tests only).
    pub(crate) static TEST_WRITE_LIMIT: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    // A scripted transient write failure (P0 audit MEDIUM-1): the n-th
    // write call of the ciphertext file (1-based) fails once with ENOSPC,
    // later calls succeed. TEST_WRITE_CALLS counts the calls of a run.
    pub(crate) static TEST_WRITE_FAIL_CALL: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    pub(crate) static TEST_WRITE_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    // V19-MIG-20 F-10: a scripted stop signal seen from the n-th signal
    // check of a run on (1-based), without touching the process-wide
    // STOP_SIGNAL that other tests share. TEST_SIGNAL_CHECKS counts them.
    pub(crate) static TEST_SIGNAL_AT: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    pub(crate) static TEST_SIGNAL_CHECKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    // V19-MIG-20 F-09: the final flush of the buffered ciphertext file fails
    // (ENOSPC): the bytes still in the buffer reach the file only there,
    // outside the write calls that TEST_WRITE_FAIL_CALL counts.
    pub(crate) static TEST_FLUSH_FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether a stop signal was received (design §8.5, §12.1). V19-MIG-20 F-10:
/// checked between the preflight steps and around the confirmation too, not
/// only while the body is written.
fn stop_requested() -> bool {
    #[cfg(test)]
    {
        let n = TEST_SIGNAL_CHECKS.with(|c| {
            c.set(c.get() + 1);
            c.get()
        });
        if TEST_SIGNAL_AT.with(|c| c.get()).is_some_and(|at| n >= at) {
            return true;
        }
    }
    STOP_SIGNAL.load(Ordering::SeqCst) != 0
}

/// The refusal of a run stopped by a signal before the artifact exists.
fn check_stop() -> Result<()> {
    if stop_requested() {
        return Err(failed("interrupted by a signal"));
    }
    Ok(())
}

struct Clock {
    started: Instant,
    steps: u64,
}

impl Clock {
    fn check(&mut self) -> Result<()> {
        self.steps += 1;
        #[cfg(test)]
        if TEST_STOP_AFTER
            .with(|c| c.get())
            .is_some_and(|n| self.steps > n)
        {
            return Err(failed("interrupted"));
        }
        check_stop()?;
        if self.started.elapsed().as_secs() > cf::RUN_LIMIT_SECS {
            return Err(failed("the run limit of 4 hours was reached"));
        }
        Ok(())
    }
}

/// The ciphertext file writer, with an optional scripted limit (disk full).
struct FileOut<'a> {
    f: std::io::BufWriter<&'a mut std::fs::File>,
    written: u64,
}

impl Write for FileOut<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        #[cfg(test)]
        if let Some(limit) = TEST_WRITE_LIMIT.with(|c| c.get()) {
            if self.written + buf.len() as u64 > limit {
                return Err(std::io::Error::from_raw_os_error(libc::ENOSPC));
            }
        }
        #[cfg(test)]
        {
            let n = TEST_WRITE_CALLS.with(|c| {
                c.set(c.get() + 1);
                c.get()
            });
            if TEST_WRITE_FAIL_CALL.with(|c| c.get()) == Some(n) {
                return Err(std::io::Error::from_raw_os_error(libc::ENOSPC));
            }
        }
        let n = self.f.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        #[cfg(test)]
        if TEST_FLUSH_FAIL.with(|c| c.get()) {
            return Err(std::io::Error::from_raw_os_error(libc::ENOSPC));
        }
        self.f.flush()
    }
}

// ---------------------------------------------------------------------------
// Validation before contact (design §6.2, §9.1, §9.4, §9.6)
// ---------------------------------------------------------------------------

/// The artifact path: a new `.age` file in a real directory owned by this
/// account and not writable by group or others; neither it nor its sidecar
/// may exist.
pub fn check_artifact_output(out: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let name_ok = out.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        n.len() > 4
            && n.ends_with(".age")
            && !n.starts_with('.')
            && n.bytes().all(|b| (0x21..0x7f).contains(&b))
    });
    if !name_ok {
        return Err(usage(
            "--secrets-output: the file name must end in .age, be printable ASCII without spaces \
             and must not start with a dot",
        ));
    }
    for p in [out.to_path_buf(), cf::sidecar_path(out)] {
        match std::fs::symlink_metadata(&p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => {
                return Err(usage(format!(
                    "--secrets-output: {} already exists (collection never overwrites)",
                    p.display()
                )))
            }
        }
    }
    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let m = std::fs::symlink_metadata(&parent).map_err(|e| {
        usage(format!(
            "--secrets-output: the directory {} cannot be used: {}",
            parent.display(),
            e
        ))
    })?;
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if !m.file_type().is_dir() || m.uid() != euid || m.mode() & 0o022 != 0 {
        return Err(usage(format!(
            "--secrets-output: the directory {} must be a real directory owned by this account \
             and not writable by group or others",
            parent.display()
        )));
    }
    Ok(())
}

/// Whether the explicitly named root needs a permission that was not given.
fn root_permission(cfg: &CollectConfig, class: Class) -> Option<&'static str> {
    match class {
        Class::Plain | Class::PasswordHash => None,
        Class::PrivateKey if cfg.allow_private_keys => None,
        Class::PrivateKey => Some("--allow-private-keys"),
        Class::HostIdentity => host_identity_refusal(cfg),
    }
}

fn host_identity_refusal(cfg: &CollectConfig) -> Option<&'static str> {
    if !cfg.allow_private_keys || !cfg.allow_host_keys {
        Some("--allow-private-keys and --allow-host-keys")
    } else if cfg.purpose != Purpose::Restore {
        Some("--secret-purpose restore")
    } else if cfg.host_label_generic {
        Some("a host addressed by a specific inventory label")
    } else {
        None
    }
}

/// Everything that can be decided before contact (exit 2 on refusal),
/// including the recipient allow-list (design §9.4).
pub fn validate(cfg: &CollectConfig, allow: &AllowList) -> Result<Validated> {
    if cfg.roots.is_empty() && cfg.users.is_empty() {
        return Err(usage(
            "nothing selected: give --include-secret or --include-password-hash",
        ));
    }
    if cfg.roots.len() > cf::MAX_ROOTS {
        return Err(usage(format!(
            "--include-secret: at most {} paths",
            cf::MAX_ROOTS
        )));
    }
    if cfg.excludes.len() > cf::MAX_EXCLUDES {
        return Err(usage(format!(
            "--exclude-secret: at most {} patterns",
            cf::MAX_EXCLUDES
        )));
    }
    if cfg.users.len() > cf::MAX_USERS {
        return Err(usage(format!(
            "--include-password-hash: at most {} accounts",
            cf::MAX_USERS
        )));
    }
    let mut seen = BTreeSet::new();
    for r in &cfg.roots {
        if !cf::valid_path(r) {
            return Err(usage(format!(
                "--include-secret {}: must be an absolute, normalized UTF-8 path without control \
                 or format characters (component at most 255 bytes, path at most 4096)",
                show(r)
            )));
        }
        if !seen.insert(r.as_str()) {
            return Err(usage(format!("--include-secret {}: given twice", show(r))));
        }
        if cc::forbidden_shadow_path(r) {
            return Err(usage(format!(
                "--include-secret {}: shadow-family files are never collected",
                show(r)
            )));
        }
        if cc::password_database_path(r) {
            return Err(usage(format!(
                "--include-secret {}: password databases are never collected",
                show(r)
            )));
        }
        if cc::pseudo_filesystem_path(r) {
            return Err(usage(format!(
                "--include-secret {}: /proc, /sys, /dev and /run are never collected",
                show(r)
            )));
        }
        // A `.pem` / `.der` root is decided by its content when it is read
        // (v1.21.1 G2-PEM): a private key there is then excluded and fails.
        let root_class = if cfg.mode == SecretsMode::Encrypt {
            cc::path_class_before_content(r)
        } else {
            cc::path_class(r)
        };
        if let Some(need) = root_permission(cfg, root_class) {
            return Err(usage(format!(
                "--include-secret {}: class {} needs {}",
                show(r),
                root_class.as_str(),
                need
            )));
        }
    }
    for (i, a) in cfg.roots.iter().enumerate() {
        for (j, b) in cfg.roots.iter().enumerate() {
            if i != j && cf::is_at_or_below(a, b) {
                return Err(usage(format!(
                    "--include-secret {} lies below {}: give only the outer path",
                    show(a),
                    show(b)
                )));
            }
        }
    }
    let mut globs = Vec::new();
    for x in &cfg.excludes {
        globs.push(
            Glob::parse(x).map_err(|e| usage(format!("--exclude-secret {}: {}", show(x), e)))?,
        );
    }
    let mut users = BTreeSet::new();
    for u in &cfg.users {
        if !cf::valid_account_name(u) || u.len() > 32 {
            return Err(usage(format!(
                "--include-password-hash {}: not a local account name",
                show(u)
            )));
        }
        if !users.insert(u.as_str()) {
            return Err(usage(format!("--include-password-hash {}: given twice", u)));
        }
    }
    if cfg.allow_host_keys {
        if let Some(need) = host_identity_refusal(cfg) {
            return Err(usage(format!("--allow-host-keys needs {}", need)));
        }
    }
    let mut recipients = Vec::new();
    if cfg.mode == SecretsMode::Encrypt {
        let out = cfg
            .output
            .as_ref()
            .ok_or_else(|| usage("--secrets encrypt needs --secrets-output FILE.age"))?;
        check_artifact_output(out)?;
        if cfg.recipients.len() < cf::MIN_RECIPIENTS || cfg.recipients.len() > cf::MAX_RECIPIENTS {
            return Err(usage(format!(
                "between {} and {} recipients are needed (--recipient, --recipients-file)",
                cf::MIN_RECIPIENTS,
                cf::MAX_RECIPIENTS
            )));
        }
        let mut seen = BTreeSet::new();
        for (i, r) in cfg.recipients.iter().enumerate() {
            let parsed = crate::secrets::parse_recipients(r)
                .ok()
                .filter(|v| v.len() == 1)
                .ok_or_else(|| {
                    usage(format!(
                        "recipient #{} is not a valid native age recipient",
                        i + 1
                    ))
                })?;
            if parsed[0].to_text() != *r {
                return Err(usage(format!(
                    "recipient #{} must be written in the canonical lower-case age1 form",
                    i + 1
                )));
            }
            if !seen.insert(r.clone()) {
                return Err(usage(format!("recipient #{} is given twice", i + 1)));
            }
            recipients.extend(parsed);
        }
        // Owner #6 D-7: the allow-list is required for every encrypted
        // collection (not only with key or hash permissions): content the
        // rules cannot classify must still go only to listed recipients.
        allow.check(&cfg.recipients, true)?;
    }
    Ok(Validated { globs, recipients })
}

/// A path for a message: printable as is, or escaped.
fn show(p: &str) -> String {
    p.chars()
        .map(|c| {
            if c.is_control() {
                format!("\\u{{{:x}}}", c as u32)
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// A listed name for a message: UTF-8 as is, other bytes as `\xNN`.
fn escape_bytes(b: &[u8]) -> String {
    let mut s = String::new();
    for &c in b {
        if (0x20..0x7f).contains(&c) && c != b'\\' {
            s.push(c as char);
        } else {
            s.push_str(&format!("\\x{:02x}", c));
        }
    }
    s
}

// ---------------------------------------------------------------------------
// Parsers of the fixed captures
// ---------------------------------------------------------------------------

/// One record of the walk.
#[derive(Debug, Clone)]
struct WalkRec {
    y: char,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    dev: u64,
    ino: u64,
    nlink: u64,
    mtime: Mtime,
    /// The path, or the escaped bytes of an undecodable name.
    path: std::result::Result<String, String>,
}

fn parse_time(t: &str) -> Option<Mtime> {
    let (s, f) = t.split_once('.').unwrap_or((t, ""));
    let sec: i64 = s.parse().ok()?;
    if f.len() > 10 || !f.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut digits = f.to_string();
    digits.truncate(9);
    while digits.len() < 9 {
        digits.push('0');
    }
    Some(Mtime {
        sec,
        nsec: digits.parse().ok()?,
    })
}

/// Parse the walk capture strictly (design §5.1). Refusals of the whole root
/// are returned as errors: truncation, non-zero exit or any stderr
/// (`walk_incomplete`), depth 17 (`depth_exceeded`), malformed records.
fn parse_walk(o: &Output) -> std::result::Result<Vec<WalkRec>, &'static str> {
    if o.stdout_truncated || o.stdout.len() > cf::MAX_WALK_CAPTURE {
        return Err("the walk output was truncated");
    }
    if o.completion != Completion::Exited(0) || !o.stderr.is_empty() || o.stderr_truncated {
        return Err("walk_incomplete: find did not list the whole tree");
    }
    if o.stdout.is_empty() || *o.stdout.last().unwrap_or(&1) != 0 {
        return Err("the walk output is not NUL-terminated");
    }
    let fields: Vec<&[u8]> = o.stdout[..o.stdout.len() - 1].split(|b| *b == 0).collect();
    if !fields.len().is_multiple_of(12) {
        return Err("the walk output has a malformed record");
    }
    if fields.len() / 12 > cf::MAX_WALK_RECORDS {
        return Err("the walk lists more than 50000 records");
    }
    let mut out = Vec::new();
    for r in fields.chunks(12) {
        let txt = |i: usize| std::str::from_utf8(r[i]).ok();
        let num = |i: usize| txt(i).and_then(|s| s.parse::<u64>().ok());
        let y = match txt(0) {
            Some(s) if s.len() == 1 => s.chars().next().unwrap_or('?'),
            _ => return Err("the walk output has a malformed type"),
        };
        let mode = txt(1)
            .and_then(|s| u32::from_str_radix(s, 8).ok())
            .filter(|m| *m <= 0o7777)
            .ok_or("the walk output has a malformed mode")?;
        let (Some(uid), Some(gid), Some(size), Some(dev), Some(ino), Some(nlink), Some(depth)) =
            (num(2), num(3), num(4), num(5), num(6), num(7), num(10))
        else {
            return Err("the walk output has a malformed number");
        };
        let mtime = txt(8)
            .and_then(parse_time)
            .ok_or("the walk output has a malformed time")?;
        txt(9)
            .and_then(parse_time)
            .ok_or("the walk output has a malformed time")?;
        if depth >= cf::WALK_DEPTH as u64 {
            return Err("depth_exceeded: the tree is deeper than 16 levels below the root");
        }
        let path = match std::str::from_utf8(r[11]) {
            Ok(p) if cf::valid_path(p) => Ok(p.to_string()),
            Ok(p) => Err(show(p)),
            Err(_) => Err(escape_bytes(r[11])),
        };
        out.push(WalkRec {
            y,
            mode,
            uid: u32::try_from(uid).map_err(|_| "uid out of range")?,
            gid: u32::try_from(gid).map_err(|_| "gid out of range")?,
            size,
            dev,
            ino,
            nlink,
            mtime,
            path,
        });
    }
    Ok(out)
}

/// One record of the collection `stat` form.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StatRec {
    kind: String,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    dev: u64,
    ino: u64,
    mtime: String,
    ctime: String,
    nlink: u64,
}

impl StatRec {
    fn kind_char(&self) -> char {
        match self.kind.as_str() {
            "regular file" | "regular empty file" => 'f',
            "directory" => 'd',
            "symbolic link" => 'l',
            _ => '?',
        }
    }
}

/// Parse one collection `stat` call. Missing operands are tolerated only
/// when they are listed in `may_be_missing` and the diagnostic says "No such
/// file or directory"; anything else is an error (fail closed).
fn parse_stat(
    o: &Output,
    operands: &[String],
    may_be_missing: &BTreeSet<String>,
) -> std::result::Result<BTreeMap<String, StatRec>, &'static str> {
    if o.stdout_truncated || o.stderr_truncated {
        return Err("stat output truncated");
    }
    let code = match o.completion {
        Completion::Exited(c) => c,
        _ => return Err("stat did not complete"),
    };
    let mut recs = BTreeMap::new();
    if !o.stdout.is_empty() {
        if *o.stdout.last().unwrap_or(&1) != 0 {
            return Err("stat output is not NUL-terminated");
        }
        for r in o.stdout[..o.stdout.len() - 1].split(|b| *b == 0) {
            let text = std::str::from_utf8(r).map_err(|_| "stat output is not UTF-8")?;
            let f: Vec<&str> = text.splitn(11, '|').collect();
            if f.len() != 11 {
                return Err("stat output has a malformed record");
            }
            let n = |i: usize| {
                f[i].parse::<u64>()
                    .map_err(|_| "stat output has a bad number")
            };
            let rec = StatRec {
                kind: f[0].to_string(),
                mode: u32::from_str_radix(f[1], 8).map_err(|_| "stat output has a bad mode")?,
                uid: u32::try_from(n(2)?).map_err(|_| "bad uid")?,
                gid: u32::try_from(n(3)?).map_err(|_| "bad gid")?,
                size: n(4)?,
                dev: n(5)?,
                ino: n(6)?,
                mtime: f[7].to_string(),
                ctime: f[8].to_string(),
                nlink: n(9)?,
            };
            if f[7].is_empty() || f[8].is_empty() {
                return Err("stat output is missing a time");
            }
            if !operands.iter().any(|p| p == f[10]) || recs.insert(f[10].to_string(), rec).is_some()
            {
                return Err("stat output names an unexpected object");
            }
        }
    }
    let missing: Vec<&String> = operands.iter().filter(|p| !recs.contains_key(*p)).collect();
    let err = std::str::from_utf8(&o.stderr).map_err(|_| "stat diagnostics are not UTF-8")?;
    let err_lines: Vec<&str> = err.lines().filter(|l| !l.is_empty()).collect();
    if err_lines.len() != missing.len() {
        return Err("stat diagnostics do not match the operands");
    }
    if err_lines
        .iter()
        .any(|l| !l.ends_with(": No such file or directory"))
    {
        return Err("stat failed for an operand");
    }
    if missing.iter().any(|p| !may_be_missing.contains(*p)) {
        return Err("stat did not report a required object");
    }
    if (code == 0) != missing.is_empty() {
        return Err("stat exit status contradicts its output");
    }
    Ok(recs)
}

/// The passwd fields of one account: name, uid, gid, home, shell.
#[derive(Debug, Clone)]
struct PasswdRec {
    name: String,
    uid: u32,
    gid: u32,
    home: String,
    shell: String,
}

fn parse_passwd_line(line: &str) -> Option<PasswdRec> {
    let f: Vec<&str> = line.split(':').collect();
    if f.len() != 7 {
        return None;
    }
    Some(PasswdRec {
        name: f[0].to_string(),
        uid: f[2].parse().ok()?,
        gid: f[3].parse().ok()?,
        home: f[5].to_string(),
        shell: f[6].to_string(),
    })
}

fn ok_stdout(o: &Output) -> Option<&str> {
    if o.completion == Completion::Exited(0) && !o.stdout_truncated && !o.stderr_truncated {
        std::str::from_utf8(&o.stdout).ok()
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Shadow record (design §7.1)
// ---------------------------------------------------------------------------

/// The parsed shadow record of one user; the hash is zeroized on drop.
struct ShadowRead {
    state: AccountState,
    format: Option<String>,
    locked: bool,
    aging: ShadowAging,
    hash: Option<Zeroizing<Vec<u8>>>,
}

fn format_class(h: &str) -> &'static str {
    if h.starts_with("$y$") {
        "yescrypt"
    } else if h.starts_with("$gy$") {
        "gost-yescrypt"
    } else if h.starts_with("$6$") {
        "sha512crypt"
    } else if h.starts_with("$5$") {
        "sha256crypt"
    } else if h.starts_with("$1$") {
        "md5crypt"
    } else if h.starts_with("$2a$") || h.starts_with("$2b$") || h.starts_with("$2y$") {
        "bcrypt"
    } else if h.starts_with("$7$") {
        "scrypt"
    } else if h.starts_with("$sha1$") {
        "sha1crypt"
    } else if h.starts_with("$argon2") {
        "argon2"
    } else if h.starts_with('_') && h.len() == 20 {
        "bsdicrypt"
    } else if h.len() == 13
        && h.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'/')
    {
        "descrypt"
    } else {
        "unknown"
    }
}

fn aging_field(f: &str) -> std::result::Result<Option<i64>, ()> {
    if f.is_empty() {
        return Ok(None);
    }
    if !f.bytes().all(|b| b.is_ascii_digit()) || f.len() > 10 {
        return Err(());
    }
    let v: i64 = f.parse().map_err(|_| ())?;
    if v > cf::MAX_AGING_VALUE {
        return Err(());
    }
    Ok(Some(v))
}

/// Parse one `getent -s files shadow NAME` record held in a zeroizing
/// buffer. Errors carry the reason class only.
fn parse_shadow(name: &str, b: &[u8]) -> std::result::Result<ShadowRead, Reason> {
    let text = std::str::from_utf8(b).map_err(|_| Reason::RecordMismatch)?;
    let line = text.strip_suffix('\n').ok_or(Reason::RecordMismatch)?;
    if line.contains('\n') || line.contains('\r') {
        return Err(Reason::RecordMismatch);
    }
    let f: Vec<&str> = line.split(':').collect();
    if f.len() != 9 || f[0] != name {
        return Err(Reason::RecordMismatch);
    }
    let mut v = [None; 7];
    for (i, slot) in v.iter_mut().enumerate() {
        *slot = aging_field(f[2 + i]).map_err(|_| Reason::AgingUnparsable)?;
    }
    let aging = ShadowAging {
        last_change: v[0],
        min_days: v[1],
        max_days: v[2],
        warn_days: v[3],
        inactive_days: v[4],
        expire_date: v[5],
        reserved: v[6],
    };
    let field = f[1];
    if field.is_empty() {
        return Ok(ShadowRead {
            state: AccountState::Empty,
            format: None,
            locked: false,
            aging,
            hash: None,
        });
    }
    let (locked, rest) = if let Some(r) = field.strip_prefix("!!") {
        (true, r)
    } else if let Some(r) = field.strip_prefix('!') {
        (true, r)
    } else {
        (false, field)
    };
    if rest.is_empty() || rest.starts_with('*') || rest.starts_with('!') {
        return Ok(ShadowRead {
            state: AccountState::NoPassword,
            format: None,
            locked,
            aging,
            hash: None,
        });
    }
    match crate::passwd_hash::parse_secret(rest.as_bytes()) {
        Ok((fmt, _)) => {
            let mut h = Zeroizing::new(Vec::with_capacity(rest.len()));
            h.extend_from_slice(rest.as_bytes());
            Ok(ShadowRead {
                state: AccountState::Hash,
                format: Some(
                    match fmt {
                        crate::passwd_hash::Format::Yescrypt => "yescrypt",
                        crate::passwd_hash::Format::Sha512 => "sha512crypt",
                    }
                    .to_string(),
                ),
                locked,
                aging,
                hash: Some(h),
            })
        }
        Err(_) => Ok(ShadowRead {
            state: AccountState::UnsupportedFormat,
            format: Some(format_class(rest).to_string()),
            locked,
            aging,
            hash: None,
        }),
    }
}

// ---------------------------------------------------------------------------
// Recording check helpers (design §5.5)
// ---------------------------------------------------------------------------

/// `sudo -n -l` output (run as the connecting account, so it lists the
/// Defaults and rules that apply to that invoker): `Ok(true)` when I/O
/// logging is configured anywhere in it (a `log_input`, `log_output` or
/// `log_subcmds` Default, global, user-, host-, runas- or command-specific,
/// or a `LOG_INPUT:`/`LOG_OUTPUT:` tag), `Err(())` when the output is not in
/// the measured form (R3 F-1: both the "Matching Defaults entries for" and
/// the "may run the following commands" sections of sudo 1.9 in the C
/// locale). A negated Default (`!log_output`) or a `NOLOG_*` tag is not
/// recording; any other occurrence is (fail closed).
fn sudo_policy_records(text: &str) -> std::result::Result<bool, ()> {
    if !text.contains("Matching Defaults entries for ")
        || !text.contains("may run the following commands")
    {
        return Err(());
    }
    for tok in text.split(|c: char| c == ',' || c.is_whitespace()) {
        let t = tok.trim();
        let name = t.split('=').next().unwrap_or("");
        if matches!(name, "log_output" | "log_input" | "log_subcmds") {
            return Ok(true);
        }
    }
    for tag in ["LOG_OUTPUT:", "LOG_INPUT:"] {
        for (i, _) in text.match_indices(tag) {
            if !text[..i].ends_with("NO") {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// `/etc/sudo.conf`: the plugins other than the three plugins of sudoers
/// (policy, I/O logging and audit). Read only for a `--sudo` connection (R3
/// F-1): an unknown plugin refuses; `sudoers_io` is judged through the
/// sudoers policy ([`sudo_policy_records`]), which decides whether it records
/// anything for this invoker.
fn sudo_conf_plugins(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('#') {
            continue;
        }
        let mut it = t.split_whitespace();
        if it.next() == Some("Plugin") {
            let name = it.next().unwrap_or("").to_string();
            if !matches!(
                name.as_str(),
                "sudoers_policy" | "sudoers_audit" | "sudoers_io"
            ) {
                out.push(name);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// The plan of one run
// ---------------------------------------------------------------------------

/// An attribute that may grant access beyond the mode bits: a directory
/// carrying one gives its children no trust (design §5.2, DESIGN §23). The
/// judgement is the shared one of apply and the parent walk
/// ([`crate::targetfs::Xattrs::unsafe_attr`]): the SELinux label and the
/// `security.sehash` digest are accepted (R3 F-6); ACLs, `trusted.*` and
/// every other `security.*` attribute are not. `user.*` grants no access.
fn access_attr(x: &crate::targetfs::Xattrs) -> bool {
    x.unsafe_attr().is_some()
}

/// The trust of a directory for its children (design §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trust {
    /// Only root (or, on an unprivileged connection, the connection's own
    /// account) can change it: children are read as the connection.
    Root,
    /// The tree of an unprivileged account: children are read as it.
    Tree { uid: u32, gid: u32 },
    /// Anything else: children are refused (`identity_mixed`).
    Mixed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Decision {
    Collect,
    Exclude { reason: Reason, failed: bool },
}

#[derive(Debug, Clone)]
struct Item {
    root: u32,
    rec: WalkRec,
    path: String,
    class: Class,
    explicit: bool,
    as_: ReadAs,
    decision: Decision,
    /// Captured attributes of a directory (read during the plan).
    dir_xattrs: Option<crate::targetfs::Xattrs>,
}

/// What the preflight found.
struct Plan {
    items: Vec<Item>,
    /// Exclusions without an item (undecodable names, subtrees of excluded
    /// directories are silent).
    loose: Vec<Exclusion>,
    users: Vec<PasswdRec>,
    names: BTreeMap<u32, String>,
    groups: BTreeMap<u32, String>,
    forbidden_ops: Vec<String>,
    forbidden: BTreeSet<(u64, u64)>,
    host_keys: BTreeSet<(u64, u64)>,
    data_bytes: u64,
    /// `--allow-private-keys` given; host identity entries permitted.
    perm: (bool, bool),
    /// The source SSH host key (`SHA256:…`) the content rule compares an
    /// OpenSSH private key's embedded public key with (MIG-R1 F-07).
    source_key: Option<String>,
}

impl Plan {
    fn collected(&self) -> impl Iterator<Item = &Item> {
        self.items
            .iter()
            .filter(|i| i.decision == Decision::Collect)
    }
}

/// Hard-link groups at collection: (dev, ino) → the index of the entry that
/// carries the data and the head's content facts (MIG-R1 recheck R-04), or
/// the reason the first link failed.
type LinkGroups = BTreeMap<(u64, u64), std::result::Result<(u64, cc::ContentFacts), Reason>>;

fn exclusion_of(path: &str, reason: Reason, class: Option<Class>, failed: bool) -> Exclusion {
    Exclusion {
        kind: ExclusionKind::Path,
        path: Some(path.to_string()),
        user: None,
        class,
        reason,
        failed: failed || reason.always_failure(),
    }
}

impl Engine {
    fn conn_root(&self) -> bool {
        self.fs.runs_as_root()
    }

    fn observe(&mut self, q: &Q, as_: ReadAs) -> Result<Output> {
        self.fs.collect_observe(q, as_)
    }

    /// The primary gid of `uid` (for a tree identity found inside a root).
    fn gid_of(&mut self, uid: u32, cache: &mut BTreeMap<u32, Option<u32>>) -> Option<u32> {
        if let Some(g) = cache.get(&uid) {
            return *g;
        }
        let g = self
            .observe(&Q::GetentPasswd(uid.to_string()), ReadAs::Connection)
            .ok()
            .and_then(|o| ok_stdout(&o).map(str::to_string))
            .and_then(|t| parse_passwd_line(t.trim_end_matches('\n')))
            .filter(|p| p.uid == uid)
            .map(|p| p.gid);
        cache.insert(uid, g);
        g
    }

    fn read_as(&self, t: Trust) -> Option<ReadAs> {
        match t {
            Trust::Root => Some(ReadAs::Connection),
            Trust::Tree { uid, gid } if self.conn_root() => Some(ReadAs::Account { uid, gid }),
            Trust::Tree { .. } => Some(ReadAs::Connection),
            Trust::Mixed => None,
        }
    }

    /// The trust a directory gives its children.
    fn child_trust(
        &mut self,
        parent: Trust,
        rec: &WalkRec,
        unsafe_attr: bool,
        gids: &mut BTreeMap<u32, Option<u32>>,
    ) -> Trust {
        if rec.mode & 0o022 != 0 || unsafe_attr {
            return Trust::Mixed;
        }
        let me = self.fs.target_uid();
        match parent {
            Trust::Mixed => Trust::Mixed,
            Trust::Tree { uid, gid } => {
                if rec.uid == uid {
                    Trust::Tree { uid, gid }
                } else {
                    Trust::Mixed
                }
            }
            Trust::Root => {
                if rec.uid == 0 {
                    Trust::Root
                } else if !self.conn_root() {
                    if rec.uid == me {
                        Trust::Root
                    } else {
                        Trust::Mixed
                    }
                } else if rec.mode & 0o1000 != 0 {
                    Trust::Mixed
                } else {
                    match self.gid_of(rec.uid, gids) {
                        Some(gid) => Trust::Tree { uid: rec.uid, gid },
                        None => Trust::Mixed,
                    }
                }
            }
        }
    }

    /// A directory with an ACL or another access-affecting attribute (or
    /// attributes that could not be read) gives its children no trust.
    fn dir_unsafe(item: Option<&Item>) -> bool {
        item.and_then(|i| i.dir_xattrs.as_ref())
            .map(|x| !x.inspected || access_attr(x))
            .unwrap_or(true)
    }

    /// Whether an entry in a directory of trust `t` may be read.
    fn entry_allowed(&self, t: Trust, rec: &WalkRec) -> bool {
        match t {
            Trust::Root => true,
            Trust::Tree { uid, .. } => rec.uid == uid,
            Trust::Mixed => false,
        }
    }

    /// The trust of the root's parent from the DESIGN §23 ancestor walk.
    fn ancestor_trust(&mut self, root: &str) -> Result<Trust> {
        let r = self.fs.check_trusted_parents(root);
        let (shared, writable) = self.fs.collect_parent_flags();
        let tree = self.fs.tree_identity().cloned();
        self.fs.clear_identity();
        if let Err(e) = r {
            return Err(preflight(format!(
                "{}: the directories above it are not safe to read through ({})",
                show(root),
                e.message
            )));
        }
        if shared || writable {
            return Err(preflight(format!(
                "{}: identity_mixed: its directory can be written by other accounts",
                show(root)
            )));
        }
        Ok(match tree {
            None => Trust::Root,
            Some(t) if t.in_shared => {
                return Err(preflight(format!(
                    "{}: identity_mixed: it lies in an account directory inside a shared directory",
                    show(root)
                )))
            }
            Some(t) => Trust::Tree {
                uid: t.uid,
                gid: t.gid,
            },
        })
    }

    fn stat_one(&mut self, path: &str, as_: ReadAs) -> Result<Option<StatRec>> {
        let ops = vec![path.to_string()];
        let o = self.observe(&Q::Stat(ops.clone()), as_)?;
        let may: BTreeSet<String> = ops.iter().cloned().collect();
        let recs =
            parse_stat(&o, &ops, &may).map_err(|e| preflight(format!("{}: {}", show(path), e)))?;
        Ok(recs.get(path).cloned())
    }

    /// The forbidden set (design §5.4, §6.1): fixed shadow-family objects,
    /// `/var/backups/*shadow*` and the SSH host private keys.
    fn forbidden_set(&mut self, cfg: &CollectConfig, plan: &mut Plan) -> Result<()> {
        let mut ops: Vec<String> = cc::FORBIDDEN_FIXED.iter().map(|s| s.to_string()).collect();
        let mut keys = Vec::new();
        let mut sshd_t: Option<Output> = None;
        for (q, dir) in [
            (Q::ListShadowBackups, cc::BACKUPS_DIR),
            (Q::ListHostKeys, cc::SSH_DIR),
        ] {
            let o = self.observe(&q, ReadAs::Connection)?;
            let absent = o.completion == Completion::Exited(1)
                && o.stdout.is_empty()
                && String::from_utf8_lossy(&o.stderr).contains("No such file or directory");
            if absent {
                continue;
            }
            if o.completion != Completion::Exited(0) || !o.stderr.is_empty() || o.stdout_truncated {
                return Err(preflight(format!("{} could not be listed", dir)));
            }
            for p in o.stdout.split(|b| *b == 0).filter(|p| !p.is_empty()) {
                let p = std::str::from_utf8(p)
                    .ok()
                    .filter(|p| cf::valid_path(p))
                    .ok_or_else(|| preflight(format!("{} lists an unusable name", dir)))?;
                if dir == cc::SSH_DIR {
                    keys.push(p.to_string());
                }
                ops.push(p.to_string());
            }
        }
        // MIG-R1 F-07: with --allow-private-keys, every HostKey of the
        // effective sshd configuration is a host identity wherever it lies.
        // The set is taken as root only (`sshd -T` needs the host keys); a
        // collection that cannot take it is refused, never relaxed.
        if cfg.allow_private_keys {
            if !self.conn_root() {
                return Err(preflight(
                    "--allow-private-keys needs a root login or --sudo: the sshd HostKey set \
                     (sshd -T) can be determined only as root, and without it a host key outside \
                     /etc/ssh could not be told from another private key",
                ));
            }
            let o = self.observe(&Q::SshdHostKeys, ReadAs::Connection)?;
            let paths = parse_sshd_host_keys(&o).map_err(|e| {
                preflight(format!(
                    "the sshd HostKey set could not be determined (sshd -T): {}; private keys \
                     are not collected",
                    e
                ))
            })?;
            for p in paths {
                if !keys.contains(&p) {
                    keys.push(p.clone());
                    ops.push(p);
                }
            }
            sshd_t = Some(o);
        }
        let may: BTreeSet<String> = ops.iter().cloned().collect();
        let o = self.observe(&Q::Stat(ops.clone()), ReadAs::Connection)?;
        let recs =
            parse_stat(&o, &ops, &may).map_err(|e| preflight(format!("forbidden set: {}", e)))?;
        for (p, r) in &recs {
            if keys.contains(p) {
                // MIG-R1 audit B-01: the set is keyed by inode and `stat`
                // does not follow links, so a host key that is a symbolic
                // link (or anything but a regular file) would leave the
                // real key unbound. Refused, never relaxed.
                if cfg.allow_private_keys && r.kind_char() != 'f' {
                    return Err(preflight(format!(
                        "the host key {} is not a regular file (a symbolic link or other type); \
                         its target could not be bound as a host identity, so private keys are \
                         not collected",
                        p
                    )));
                }
                plan.host_keys.insert((r.dev, r.ino));
            } else {
                plan.forbidden.insert((r.dev, r.ino));
            }
        }
        plan.forbidden_ops = ops;
        if cfg.allow_private_keys {
            self.keyscan_check(&sshd_t, plan)?;
        }
        Ok(())
    }

    /// V19-MIG-14 (RR-MIG-01): with `--allow-private-keys`, the HostKey set
    /// of `sshd -T` is trusted only when the running sshd offers exactly its
    /// public keys; otherwise, or when that cannot be determined, private
    /// keys are not collected (fail closed). Only public keys are compared;
    /// the private keys stay on the target (`ssh-keygen -y` runs there).
    fn keyscan_check(&mut self, sshd_t: &Option<Output>, plan: &Plan) -> Result<()> {
        let refuse = |why: String| {
            preflight(format!(
                "the HostKey set of the running sshd could not be confirmed: {}; private keys \
                 are not collected",
                why
            ))
        };
        let o = sshd_t
            .as_ref()
            .ok_or_else(|| refuse("sshd -T was not taken".to_string()))?;
        let first = self.host_key_state(o, plan)?;
        let (addr, port) = first.listener;
        let mut k = self.observe(&Q::Keyscan { addr, port }, ReadAs::Connection)?;
        let mut retried = false;
        if keyscan_outcome(&k) == KeyscanOutcome::NoAnswer {
            keyscan_retry_wait()?;
            // MIG14-R1-M01: nothing taken before the wait is used after it
            // unless it is still the same: `sshd -T`, the listener, every
            // HostKey path, the identity of its file and its public key.
            let o2 = self.observe(&Q::SshdHostKeys, ReadAs::Connection)?;
            let again = self.host_key_state(&o2, plan)?;
            if again != first {
                return Err(refuse(
                    "the sshd configuration (sshd -T), a HostKey file or its public key changed \
                     during the wait before the keyscan retry; run the collection again"
                        .to_string(),
                ));
            }
            k = self.observe(&Q::Keyscan { addr, port }, ReadAs::Connection)?;
            retried = true;
        }
        let outcome = keyscan_outcome(&k);
        let offered = match outcome {
            KeyscanOutcome::Keys => parse_keyscan(&k).map_err(|e| refuse(e.to_string())),
            KeyscanOutcome::NoAnswer if retried => Err(refuse(format!(
                "ssh-keyscan got no host key from the local listener, also on one retry {} s \
                 later; OpenSSH 9.8 and later penalize unauthenticated connections per source \
                 address (PerSourcePenalties), so a collection right after another one can be \
                 refused: wait and run the collection again",
                KEYSCAN_RETRY_WAIT_SECS
            ))),
            KeyscanOutcome::NoAnswer | KeyscanOutcome::Anomalous => Err(refuse(
                "ssh-keyscan did not succeed against the local listener (its output is not a \
                 plain absence of an answer: a failure that still printed lines, a truncated or \
                 non-UTF-8 output, a signal or an indeterminate completion; not retried)"
                    .to_string(),
            )),
        }?;
        keyscan_decision(&first.configured, &offered).map_err(refuse)
    }

    /// The [`HostKeyState`] of one `sshd -T` output (V19-MIG-14).
    fn host_key_state(&mut self, o: &Output, plan: &Plan) -> Result<HostKeyState> {
        let refuse = |why: String| {
            preflight(format!(
                "the HostKey set of the running sshd could not be confirmed: {}; private keys \
                 are not collected",
                why
            ))
        };
        let paths = parse_sshd_host_keys(o).map_err(|e| refuse(e.to_string()))?;
        let listener = parse_sshd_listener(o).map_err(|e| refuse(format!("sshd -T: {}", e)))?;
        let mut files = Vec::new();
        let mut configured = BTreeSet::new();
        for p in &paths {
            // `sshd -T` also lists the default HostKey paths when no key file
            // exists there; sshd itself skips a missing file and serves the
            // rest. A path that does not exist is therefore not a key the
            // daemon can serve (measured on Rocky 10 x86_64, cloud-init
            // ed25519 only). A path that exists but yields no public key is
            // still a refusal, and a key the daemon serves without a file is
            // still "offered but not configured".
            let rec = self.stat_one(p, ReadAs::Connection)?;
            if let Some(r) = &rec {
                // The file must be the one the forbidden set bound as a host
                // identity (by inode, MIG-R1 audit B-01): a regular file
                // whose (dev, inode) is in `plan.host_keys`.
                if r.kind_char() != 'f' || !plan.host_keys.contains(&(r.dev, r.ino)) {
                    return Err(refuse(format!(
                        "the HostKey {} is not the file classified as a host key (it changed \
                         after the classification)",
                        show(p)
                    )));
                }
                let k = self.observe(&Q::HostKeyPublic(p.clone()), ReadAs::Connection)?;
                let key = parse_keygen_public(&k)
                    .map_err(|e| refuse(format!("the HostKey {}: {}", show(p), e)))?;
                configured.insert(key);
            }
            files.push((p.clone(), rec));
        }
        Ok(HostKeyState {
            sshd_t: o.stdout.clone(),
            listener,
            files,
            configured,
        })
    }

    fn name_maps(&mut self, plan: &mut Plan) -> Result<()> {
        let o = self
            .fs
            .discover_observe(&crate::targetfs::DiscoverQuery::GetentPasswd)?;
        if let Some(t) = ok_stdout(&o) {
            for l in t.lines() {
                if let Some(p) = parse_passwd_line(l) {
                    if cf::valid_account_name(&p.name) {
                        plan.names.entry(p.uid).or_insert(p.name);
                    }
                }
            }
        }
        let o = self.observe(&Q::GetentGroup, ReadAs::Connection)?;
        if let Some(t) = ok_stdout(&o) {
            for l in t.lines() {
                let f: Vec<&str> = l.split(':').collect();
                if f.len() == 4 && cf::valid_account_name(f[0]) {
                    if let Ok(g) = f[2].parse::<u32>() {
                        plan.groups.entry(g).or_insert_with(|| f[0].to_string());
                    }
                }
            }
        }
        Ok(())
    }

    /// The getfattr capture of one object, as `as_`.
    fn xattrs_as(&mut self, path: &str, as_: ReadAs) -> Result<Option<crate::targetfs::Xattrs>> {
        let o = self.observe(&Q::Getfattr(path.to_string()), as_)?;
        Ok(crate::targetfs::parse_getfattr_output(&o))
    }

    /// The preflight: users, forbidden set, roots, walks, decisions.
    fn collect_plan(&mut self, cfg: &CollectConfig, v: &Validated) -> Result<Plan> {
        let mut plan = Plan {
            items: Vec::new(),
            loose: Vec::new(),
            users: Vec::new(),
            names: BTreeMap::new(),
            groups: BTreeMap::new(),
            forbidden_ops: Vec::new(),
            forbidden: BTreeSet::new(),
            host_keys: BTreeSet::new(),
            data_bytes: 0,
            perm: (cfg.allow_private_keys, host_identity_refusal(cfg).is_none()),
            source_key: None,
        };
        if !self.fs.collect_has_getfattr() {
            return Err(preflight(
                "getfattr (attr) is not installed on the host; it is required to record \
                 attributes",
            ));
        }
        if !cfg.users.is_empty() && !self.conn_root() {
            return Err(preflight(
                "--include-password-hash needs a root login or --sudo",
            ));
        }
        for u in &cfg.users {
            let o = self.observe(&Q::GetentPasswd(u.clone()), ReadAs::Connection)?;
            let rec = ok_stdout(&o)
                .map(|t| t.trim_end_matches('\n').to_string())
                .filter(|t| !t.contains('\n'))
                .and_then(|t| parse_passwd_line(&t))
                .filter(|p| p.name == *u);
            match rec {
                Some(p) => plan.users.push(p),
                None => return Err(preflight(format!("the local account {} does not exist", u))),
            }
        }
        self.name_maps(&mut plan)?;
        self.forbidden_set(cfg, &mut plan)?;
        let mut gids: BTreeMap<u32, Option<u32>> = BTreeMap::new();
        for (ri, root) in cfg.roots.iter().enumerate() {
            let parent = self.ancestor_trust(root)?;
            let as_ = self
                .read_as(parent)
                .ok_or_else(|| preflight(format!("{}: identity_mixed", show(root))))?;
            let st = self
                .stat_one(root, as_)?
                .ok_or_else(|| preflight(format!("{} does not exist", show(root))))?;
            let rec = WalkRec {
                y: st.kind_char(),
                mode: st.mode,
                uid: st.uid,
                gid: st.gid,
                size: st.size,
                dev: st.dev,
                ino: st.ino,
                nlink: st.nlink,
                mtime: Mtime { sec: 0, nsec: 0 },
                path: Ok(root.clone()),
            };
            if rec.y == '?' {
                return Err(preflight(format!(
                    "{} is not a regular file, directory or symbolic link",
                    show(root)
                )));
            }
            if rec.y == 'f' && rec.size > cf::MAX_FILE_BYTES {
                return Err(preflight(format!(
                    "{} is larger than 16 MiB (not read)",
                    show(root)
                )));
            }
            if !self.entry_allowed(parent, &rec) {
                return Err(preflight(format!(
                    "{}: identity_mixed: it does not belong to the account whose directory holds \
                     it",
                    show(root)
                )));
            }
            if rec.y != 'd' {
                // The walk gives the time; a single object is listed by
                // `find` too, so that the record has the same fields.
                let o = self.observe(&Q::Walk(root.clone()), as_)?;
                let recs =
                    parse_walk(&o).map_err(|e| preflight(format!("{}: {}", show(root), e)))?;
                let [r] = recs.as_slice() else {
                    return Err(preflight(format!("{}: unexpected walk", show(root))));
                };
                self.plan_entry(cfg, &mut plan, ri as u32, root, r.clone(), as_, true)?;
                continue;
            }
            // The walk lists the root's children: it runs as the identity the
            // root directory gives them (design §5.2).
            let rx = self.xattrs_as(root, as_)?;
            let root_unsafe = rx.map(|x| !x.inspected || access_attr(&x)).unwrap_or(true);
            let root_trust = self.child_trust(parent, &rec, root_unsafe, &mut gids);
            let walk_as = self.read_as(root_trust).unwrap_or(ReadAs::Connection);
            let o = self.observe(&Q::Walk(root.clone()), walk_as)?;
            let recs = parse_walk(&o).map_err(|e| preflight(format!("{}: {}", show(root), e)))?;
            if recs.first().map(|r| r.path.as_deref() == Ok(root.as_str())) != Some(true) {
                return Err(preflight(format!(
                    "{}: the walk does not start at the root",
                    show(root)
                )));
            }
            let root_dev = recs[0].dev;
            // Trust of every collected directory; a listed directory not in
            // the map holds nothing collected (its subtree is silent).
            let mut trust: BTreeMap<String, Trust> = BTreeMap::new();
            let mut listed: BTreeSet<String> = BTreeSet::new();
            for r in recs {
                let path = match &r.path {
                    Ok(p) => p.clone(),
                    Err(escaped) => {
                        // An undecodable name; everything below it is
                        // undecodable too.
                        plan.loose.push(Exclusion {
                            kind: ExclusionKind::Path,
                            path: Some(escaped.clone()),
                            user: None,
                            class: None,
                            reason: Reason::UndecodableName,
                            failed: false,
                        });
                        continue;
                    }
                };
                if path == *root {
                    listed.insert(path.clone());
                    if self.plan_entry(cfg, &mut plan, ri as u32, &path, r.clone(), as_, true)? {
                        let t = if Self::dir_unsafe(plan.items.last()) {
                            Trust::Mixed
                        } else {
                            root_trust
                        };
                        trust.insert(path, t);
                    }
                    continue;
                }
                let dir = cf::parent_of(&path).to_string();
                if !listed.contains(&dir) {
                    return Err(preflight(format!(
                        "{}: the walk lists an entry before its directory",
                        show(root)
                    )));
                }
                listed.insert(path.clone());
                let Some(pt) = trust.get(&dir).copied() else {
                    continue;
                };
                let rel = cc::relative_to(&path, root).unwrap_or("");
                let skip = if r.dev != root_dev {
                    Some(Reason::OtherFilesystem)
                } else if v.globs.iter().any(|g| g.matches(rel)) {
                    Some(Reason::ExcludedByPattern)
                } else if self.read_as(pt).is_none() || !self.entry_allowed(pt, &r) {
                    Some(Reason::IdentityMixed)
                } else {
                    None
                };
                if let Some(reason) = skip {
                    plan.loose.push(exclusion_of(&path, reason, None, false));
                    continue;
                }
                let eas = self.read_as(pt).unwrap_or(ReadAs::Connection);
                if self.plan_entry(cfg, &mut plan, ri as u32, &path, r.clone(), eas, false)?
                    && r.y == 'd'
                {
                    let unsafe_attr = Self::dir_unsafe(plan.items.last());
                    let t = self.child_trust(pt, &r, unsafe_attr, &mut gids);
                    trust.insert(path, t);
                }
            }
        }
        self.hardlink_groups(&mut plan);
        // A selected root that is itself refused on the host (forbidden
        // object, link outside the selection, missing permission found from
        // its inode): 4 (a), nothing read, nothing published.
        for i in plan.items.iter().filter(|i| i.explicit) {
            if let Decision::Exclude { reason, .. } = &i.decision {
                return Err(preflight(format!("{}: {}", show(&i.path), reason.as_str())));
            }
        }
        let entries = plan.collected().count();
        if entries > cf::MAX_ENTRIES {
            return Err(preflight(format!(
                "{} entries are selected; at most {} fit in one artifact (split the selection)",
                entries,
                cf::MAX_ENTRIES
            )));
        }
        plan.data_bytes = plan
            .collected()
            .filter(|i| i.rec.y == 'f')
            .map(|i| i.rec.size)
            .sum();
        if plan.data_bytes > cf::MAX_TOTAL_BYTES {
            return Err(preflight(
                "the selected files hold more than 256 MiB; split the selection",
            ));
        }
        Ok(plan)
    }

    /// Decide one listed entry. Returns whether it is collected (a
    /// directory then gives its children a trust).
    #[allow(clippy::too_many_arguments)]
    fn plan_entry(
        &mut self,
        cfg: &CollectConfig,
        plan: &mut Plan,
        root: u32,
        path: &str,
        rec: WalkRec,
        as_: ReadAs,
        explicit: bool,
    ) -> Result<bool> {
        // v1.21.1 G2-PEM: a regular file's `.pem` / `.der` name is decided
        // by its content when it is read (`class_from_facts`).
        // Preview reads no content, so it keeps the name's class there.
        let mut class = if rec.y == 'f' && cfg.mode == SecretsMode::Encrypt {
            cc::path_class_before_content(path)
        } else {
            cc::path_class(path)
        };
        if rec.y == 'f' && plan.host_keys.contains(&(rec.dev, rec.ino)) {
            class = Class::HostIdentity;
        }
        let decision = if !matches!(rec.y, 'f' | 'd' | 'l') {
            Some((Reason::SpecialFile, explicit))
        } else if cc::pseudo_filesystem_path(path) {
            Some((Reason::PseudoFilesystem, explicit))
        } else if cc::forbidden_shadow_path(path) {
            Some((Reason::ForbiddenShadow, explicit))
        } else if cc::password_database_path(path) {
            Some((Reason::PasswordDatabase, explicit))
        } else if plan.forbidden.contains(&(rec.dev, rec.ino)) && rec.y != 'd' {
            Some((Reason::ForbiddenInode, explicit))
        } else if rec.y == 'f' && rec.size > cf::MAX_FILE_BYTES {
            Some((Reason::OverLimit, true))
        } else if rec.y == 'f' && self.permission_missing(cfg, class) {
            Some((Reason::PermissionMissing, explicit))
        } else {
            None
        };
        let decision = match decision {
            Some((reason, failed)) => Decision::Exclude { reason, failed },
            None => Decision::Collect,
        };
        let collect = decision == Decision::Collect;
        let dir_xattrs = if collect && rec.y == 'd' {
            self.xattrs_as(path, as_)?
        } else {
            None
        };
        if collect && rec.y == 'd' && dir_xattrs.is_none() {
            // Attributes of a directory that cannot be read: the directory
            // and its subtree are not collected.
            plan.items.push(Item {
                root,
                rec,
                path: path.to_string(),
                class,
                explicit,
                as_,
                decision: Decision::Exclude {
                    reason: Reason::Unreadable,
                    failed: true,
                },
                dir_xattrs: None,
            });
            return Ok(false);
        }
        plan.items.push(Item {
            root,
            rec,
            path: path.to_string(),
            class,
            explicit,
            as_,
            decision,
            dir_xattrs,
        });
        Ok(collect)
    }

    fn permission_missing(&self, cfg: &CollectConfig, class: Class) -> bool {
        match class {
            Class::Plain | Class::PasswordHash => false,
            Class::PrivateKey => !cfg.allow_private_keys,
            Class::HostIdentity => host_identity_refusal(cfg).is_some(),
        }
    }

    /// A file with more than one link is collected only when every link is
    /// a collected entry of this run (design §5.4).
    fn hardlink_groups(&self, plan: &mut Plan) {
        let mut count: BTreeMap<(u64, u64), u64> = BTreeMap::new();
        for i in plan
            .collected()
            .filter(|i| i.rec.y == 'f' && i.rec.nlink > 1)
        {
            *count.entry((i.rec.dev, i.rec.ino)).or_default() += 1;
        }
        for i in plan.items.iter_mut() {
            if i.decision == Decision::Collect && i.rec.y == 'f' && i.rec.nlink > 1 {
                let n = count.get(&(i.rec.dev, i.rec.ino)).copied().unwrap_or(0);
                if n != i.rec.nlink {
                    i.decision = Decision::Exclude {
                        reason: Reason::HardlinkOutsideSelection,
                        failed: i.explicit,
                    };
                }
            }
        }
    }

    /// The recording check before the first secret read (design §5.5):
    /// detected or undeterminable → exit 3.
    fn recording_check(&mut self) -> Result<()> {
        if let Some(o) = self.fs.collect_sudo_policy()? {
            let sudo_rs = self.facts.os_id == "ubuntu" && self.facts.os_version.starts_with("26");
            if sudo_rs {
                return Err(recording(
                    "the sudo policy of this OS version (sudo-rs) has not been measured; \
                     use a root login",
                ));
            }
            let text = ok_stdout(&o)
                .ok_or_else(|| recording("the sudo policy could not be listed (sudo -n -l)"))?;
            match sudo_policy_records(text) {
                Ok(false) => {}
                Ok(true) => return Err(recording("sudo I/O logging is configured")),
                Err(()) => return Err(recording("the sudo policy output is not understood")),
            }
            // R3 F-1: sudo.conf matters only when commands go through sudo.
            // The sudoers I/O plugin (loaded by default and by the stock
            // file) records nothing when the policy above enables neither
            // log_input nor log_output; any other plugin refuses.
            let o = self.observe(&Q::SudoConf, ReadAs::Connection)?;
            match ok_stdout(&o) {
                Some(t) => {
                    let p = sudo_conf_plugins(t);
                    if !p.is_empty() {
                        return Err(recording(format!(
                            "/etc/sudo.conf configures the plugin(s) {}",
                            p.join(", ")
                        )));
                    }
                }
                None => {
                    let absent = o.completion == Completion::Exited(1)
                        && String::from_utf8_lossy(&o.stderr).contains("No such file or directory");
                    if !absent {
                        return Err(recording("/etc/sudo.conf could not be read"));
                    }
                }
            }
        }
        // The connecting account: its SSH user name, else (a root login or
        // a scripted target) the invocation's uid.
        let key = self
            .fs
            .ssh_user()
            .filter(|u| cf::valid_account_name(u))
            .unwrap_or_else(|| self.fs.target_uid().to_string());
        let o = self.observe(&Q::GetentPasswd(key), ReadAs::Connection)?;
        let shell = ok_stdout(&o)
            .and_then(|t| parse_passwd_line(t.trim_end_matches('\n')))
            .map(|p| p.shell)
            .ok_or_else(|| recording("the login shell of the connecting account is unknown"))?;
        let base = shell.rsplit('/').next().unwrap_or("");
        if base == "tlog-rec-session" || base == "tlog-rec" {
            return Err(recording(
                "the login shell of the connecting account records sessions (tlog)",
            ));
        }
        let ops = vec!["/etc/sssd".to_string()];
        let may: BTreeSet<String> = ops.iter().cloned().collect();
        let o = self.observe(&Q::Stat(ops.clone()), ReadAs::Connection)?;
        let recs =
            parse_stat(&o, &ops, &may).map_err(|_| recording("/etc/sssd could not be examined"))?;
        if recs.contains_key("/etc/sssd") {
            let o = self.observe(&Q::SssdRecording, ReadAs::Connection)?;
            match o.completion {
                Completion::Exited(1) if o.stdout.is_empty() => {}
                Completion::Exited(0) => {
                    return Err(recording("SSSD session recording is configured"))
                }
                _ => return Err(recording("the SSSD configuration could not be examined")),
            }
        }
        Ok(())
    }

    /// The `/dev/tty` confirmation (design §9.4).
    fn confirm(
        &mut self,
        cfg: &CollectConfig,
        plan: &Plan,
        prompter: &mut dyn Prompter,
        fingerprint: Option<&str>,
    ) -> Result<()> {
        if !prompter.interactive() {
            return Err(usage(
                "encrypted collection needs a terminal for its confirmation (/dev/tty); there is \
                 no non-interactive mode",
            ));
        }
        let mut by_class: BTreeMap<&str, u64> = BTreeMap::new();
        for i in plan.collected() {
            *by_class.entry(i.class.as_str()).or_default() += 1;
        }
        let mut t = String::new();
        t.push_str("sinter discover --secrets encrypt: confirm the collection\n");
        t.push_str(&format!("  host label:    {}\n", show(&cfg.host_label)));
        t.push_str(&format!(
            "  host key:      {}\n",
            fingerprint.unwrap_or("(local target)")
        ));
        t.push_str(&format!("  purpose:       {}\n", cfg.purpose.as_str()));
        t.push_str(&format!(
            "  permissions:   private keys {}, host keys {}\n",
            if cfg.allow_private_keys { "yes" } else { "no" },
            if cfg.allow_host_keys { "yes" } else { "no" }
        ));
        t.push_str("  roots:\n");
        for r in &cfg.roots {
            t.push_str(&format!("    {}\n", show(r)));
        }
        t.push_str("  entries by class:\n");
        for (c, n) in &by_class {
            t.push_str(&format!("    {}: {}\n", c, n));
        }
        let keys: Vec<&Item> = plan
            .collected()
            .filter(|i| matches!(i.class, Class::PrivateKey | Class::HostIdentity))
            .collect();
        if !keys.is_empty() {
            t.push_str("  key files found by path:\n");
            for i in &keys {
                t.push_str(&format!("    {} ({})\n", show(&i.path), i.class.as_str()));
            }
        }
        if keys.iter().any(|i| i.class == Class::HostIdentity) {
            t.push_str(HOST_KEY_DANGER);
        }
        if !cfg.users.is_empty() {
            t.push_str("  password hashes of:\n");
            for u in &cfg.users {
                t.push_str(&format!("    {}\n", u));
            }
        }
        t.push_str("  recipients:\n");
        for r in &cfg.recipients {
            t.push_str(&format!("    {}\n", r));
        }
        if let Some(o) = &cfg.output {
            t.push_str(&format!(
                "  artifact:      {}\n",
                show(&o.display().to_string())
            ));
        }
        t.push_str(
            "  Entries are read one after the other: the artifact is not a snapshot.\n\
             Type yes to continue: ",
        );
        let a = prompter
            .read_line(&t)
            .map_err(|_| usage("the confirmation could not be read from the terminal"))?;
        if a.trim() != "yes" {
            return Err(usage("not confirmed; nothing was read"));
        }
        for (i, r) in cfg.recipients.iter().enumerate() {
            let tail = &r[r.len().saturating_sub(8)..];
            let a = prompter
                .read_line(&format!(
                    "Type the last 8 characters of recipient #{}: ",
                    i + 1
                ))
                .map_err(|_| usage("the confirmation could not be read from the terminal"))?;
            if a.trim() != tail {
                return Err(usage(format!(
                    "recipient #{} was not confirmed; nothing was read",
                    i + 1
                )));
            }
        }
        Ok(())
    }

    /// `/etc/machine-id` through the secret sink (32 lower-case hex digits).
    fn machine_id(&mut self) -> Option<String> {
        let mut sink = SecretSink::new(33, 64).ok()?;
        let run = self
            .fs
            .collect_secret(
                &CollectSecret::Read {
                    path: "/etc/machine-id".into(),
                    size: 33,
                },
                ReadAs::Connection,
                &mut sink,
            )
            .ok()?;
        if !run.is_success() || run.overflow || sink.grew() {
            return None;
        }
        let b = sink.bytes();
        let t = std::str::from_utf8(b).ok()?.strip_suffix('\n')?;
        (t.len() == 32
            && t.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()))
        .then(|| t.to_string())
    }

    /// Run encrypted collection (design §9.1) on the read-only engine of
    /// `sinter discover`. `prompter` is the `/dev/tty` prompter in
    /// production (tests inject one through the crate-private seam).
    pub fn collect_secrets(
        &mut self,
        cfg: &CollectConfig,
        v: &Validated,
        prompter: &mut dyn Prompter,
    ) -> Result<CollectOutcome> {
        if self.opts.mode != Mode::Plan || self.fs.mutation_permit().is_ok() {
            return Err(SinterError::schema(
                "internal error: collection needs a read-only engine",
            ));
        }
        let r = self.collect_inner(cfg, v, prompter);
        self.fs.clear_identity();
        r
    }

    fn collect_inner(
        &mut self,
        cfg: &CollectConfig,
        v: &Validated,
        prompter: &mut dyn Prompter,
    ) -> Result<CollectOutcome> {
        // MIG-R1 F-03: no collection argv runs on an unmeasured environment.
        measured_env(
            COLLECT_MEASURED,
            &self.facts.os_id,
            &self.facts.os_version,
            &self.facts.arch,
        )
        .map_err(|why| {
            preflight(format!(
                "collection is refused (preview and encrypted alike): {}; nothing was read",
                why
            ))
        })?;
        if cfg.mode == SecretsMode::Encrypt && !crate::secrets::harden_process() {
            return Err(failed(
                "the process could not be protected against core dumps",
            ));
        }
        if cfg.mode == SecretsMode::Encrypt {
            self.recording_check()?;
        }
        check_stop()?;
        let mut plan = self.collect_plan(cfg, v)?;
        check_stop()?;
        let mut outcome = CollectOutcome::default();
        for i in &plan.items {
            if let Decision::Exclude { reason, failed } = &i.decision {
                outcome.notes.push(Note {
                    what: i.path.clone(),
                    reason: *reason,
                    class: Some(i.class).filter(|c| *c != Class::Plain),
                    failed: *failed || reason.always_failure(),
                });
            }
        }
        for x in &plan.loose {
            outcome.notes.push(Note {
                what: x.path.clone().unwrap_or_default(),
                reason: x.reason,
                class: x.class,
                failed: x.failed,
            });
        }
        if cfg.mode == SecretsMode::Preview {
            for i in &plan.items {
                outcome.preview.push(PreviewLine {
                    path: i.path.clone(),
                    kind: i.rec.y,
                    size: if i.rec.y == 'f' { i.rec.size } else { 0 },
                    class: i.class,
                    decision: match &i.decision {
                        Decision::Collect => "collect".to_string(),
                        Decision::Exclude { reason, .. } => reason.as_str().to_string(),
                    },
                });
            }
            for i in plan.collected() {
                *outcome
                    .counts_by_class
                    .entry(i.class.as_str().to_string())
                    .or_default() += 1;
            }
            outcome.users = plan.users.len() as u64;
            return Ok(outcome);
        }
        let out = cfg
            .output
            .clone()
            .ok_or_else(|| usage("--secrets-output is missing"))?;
        let dir = match out.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let planned = plan.data_bytes
            + (plan.collected().count() as u64 + plan.loose.len() as u64) * 2048
            + plan.users.len() as u64 * 4096
            + 1024 * 1024;
        match crate::securefile::check_free_space(&dir, planned) {
            Ok(true) => {}
            Ok(false) => {
                return Err(failed(format!(
                    "not enough free space in {} for the artifact",
                    dir.display()
                )))
            }
            Err(e) => {
                return Err(failed(format!(
                    "free space of {} unknown: {}",
                    dir.display(),
                    e
                )))
            }
        }
        let fingerprint = self
            .fs
            .host_key_sha256()
            .and_then(|h| cf::ssh_fingerprint_from_hex(&h));
        plan.source_key = fingerprint.clone();
        // MIG-R1 F-08: a host identity is collected only with the source
        // machine-id recorded (the same-host binding of restore needs it).
        self.confirm(cfg, &plan, prompter, fingerprint.as_deref())?;
        // F-10: a signal received while the operator was asked (the read
        // restarts under SA_RESTART) ends the run before anything is read.
        check_stop()?;
        let machine_id = self.machine_id();
        if plan.perm.1 && machine_id.is_none() {
            return Err(preflight(
                "/etc/machine-id could not be read (32 lower-case hex digits); host identity is \
                 not collected without it; no file was read",
            ));
        }
        check_artifact_output(&out)?;
        let header = Header {
            schema: cf::FORMAT.to_string(),
            artifact_id: cf::new_artifact_id()
                .map_err(|e| failed(format!("no random artifact id: {}", e)))?,
            created_at: cfg.created_at.clone(),
            sinter_version: env!("CARGO_PKG_VERSION").to_string(),
            source: Source {
                host_label: cfg.host_label.clone(),
                host_label_generic: cfg.host_label_generic,
                ssh_host_key_sha256: fingerprint.clone(),
                ssh_host_key_algorithm: self.fs.host_key_algorithm(),
                machine_id,
                os_id: Some(self.facts.os_id.clone()).filter(|s| !s.is_empty()),
                os_version: Some(self.facts.os_version.clone()).filter(|s| !s.is_empty()),
                arch: Some(self.facts.arch.clone()).filter(|s| !s.is_empty()),
                connected_as_root: self.conn_root() && !self.fs.collect_wraps_sudo(),
                sudo: self.fs.sudo(),
            },
            purpose: cfg.purpose,
            permissions: Permissions {
                private_keys: cfg.allow_private_keys,
                host_keys: cfg.allow_host_keys,
            },
            selections: Selections {
                roots: cfg.roots.clone(),
                excludes: cfg.excludes.clone(),
                users: cfg.users.clone(),
            },
            recipients: cfg.recipients.clone(),
            limits: Limits::v1(),
        };
        let mut tmp = crate::securefile::StreamTemp::create(&out)
            .map_err(|e| failed(format!("the temporary file could not be created: {}", e)))?;
        let (trailer, digest, bytes, notes) = {
            let file_out = FileOut {
                f: std::io::BufWriter::new(tmp.file()),
                written: 0,
            };
            let digest = DigestWriter::new(file_out);
            let enc = crate::secrets::encrypt_stream_to_recipients(&v.recipients, digest)
                .map_err(|_| failed("encryption could not start"))?;
            let mut w = ContainerWriter::new(enc, &header)
                .map_err(|e| failed(format!("the artifact could not be written ({})", e.what)))?;
            let mut clock = Clock {
                started: Instant::now(),
                steps: 0,
            };
            let notes = self
                .write_body(&plan, &mut w, &mut clock)
                .map_err(as_failure)?;
            let (enc, trailer) = w
                .finish()
                .map_err(|e| failed(format!("the artifact could not be finished ({})", e.what)))?;
            let digest = enc
                .finish()
                .map_err(|_| failed("the encryption could not be finished"))?;
            let (mut file_out, hex, n) = digest.finish();
            file_out
                .flush()
                .map_err(|e| failed(format!("the artifact could not be written: {}", e)))?;
            (trailer, hex, n, notes)
        };
        tmp.publish_noreplace(&out)
            .map_err(|e| failed(format!("the artifact could not be published: {}", e)))?;
        let sidecar = Sidecar::new(&header, digest.clone(), bytes);
        let sp = cf::sidecar_path(&out);
        let sidecar_error =
            crate::securefile::publish_new(&sp, sidecar.to_text().as_bytes(), 0o600)
                .err()
                .map(|e| e.to_string());
        outcome.notes.extend(notes);
        outcome.exit = if trailer.failed_count > 0 { 4 } else { 0 };
        for i in plan.collected() {
            *outcome
                .counts_by_class
                .entry(i.class.as_str().to_string())
                .or_default() += 1;
        }
        outcome.users = plan.users.len() as u64;
        outcome.artifact = Some(ArtifactInfo {
            path: out,
            sidecar: if sidecar_error.is_none() {
                Some(sp)
            } else {
                None
            },
            artifact_id: header.artifact_id.clone(),
            ciphertext_sha256: digest,
            ciphertext_bytes: bytes,
            trailer,
            sidecar_error,
        });
        Ok(outcome)
    }

    /// Entries, accounts and exclusions into the container. Returns the
    /// notes of failures found while reading.
    fn write_body<W: Write>(
        &mut self,
        plan: &Plan,
        w: &mut ContainerWriter<W>,
        clock: &mut Clock,
    ) -> Result<Vec<Note>> {
        let mut notes = Vec::new();
        let mut forbidden = plan.forbidden.clone();
        // (dev, ino) → index of the entry that carries the data, or the
        // reason the first link failed.
        let mut groups: LinkGroups = BTreeMap::new();
        // Directories whose entry could not be written: their subtree is
        // dropped (an entry needs its directory listed before it).
        let mut dropped: Vec<String> = Vec::new();
        let write_err =
            |e: cf::FormatError| failed(format!("the artifact could not be written ({})", e.what));
        for item in &plan.items {
            clock.check()?;
            if dropped.iter().any(|d| cf::is_at_or_below(&item.path, d)) {
                continue;
            }
            if let Decision::Exclude { reason, failed } = &item.decision {
                let x = exclusion_of(
                    &item.path,
                    *reason,
                    Some(item.class).filter(|c| *c != Class::Plain),
                    *failed,
                );
                w.exclusion(&x).map_err(write_err)?;
                if item.rec.y == 'd' {
                    dropped.push(item.path.clone());
                }
                continue;
            }
            let res = self.write_entry(plan, item, w, &mut forbidden, &mut groups)?;
            if let Some((reason, class, failed)) = res {
                let x = exclusion_of(&item.path, reason, class, failed);
                w.exclusion(&x).map_err(write_err)?;
                notes.push(Note {
                    what: item.path.clone(),
                    reason,
                    class,
                    failed: x.failed,
                });
                if item.rec.y == 'd' {
                    dropped.push(item.path.clone());
                }
            }
        }
        for x in &plan.loose {
            clock.check()?;
            w.exclusion(x).map_err(write_err)?;
        }
        for u in &plan.users {
            clock.check()?;
            if let Some((reason, failed)) = self.write_account(plan, u, w)? {
                w.exclusion(&Exclusion {
                    kind: ExclusionKind::User,
                    path: None,
                    user: Some(u.name.clone()),
                    class: Some(Class::PasswordHash),
                    reason,
                    failed,
                })
                .map_err(write_err)?;
                notes.push(Note {
                    what: format!("user {}", u.name),
                    reason,
                    class: Some(Class::PasswordHash),
                    failed,
                });
            }
        }
        Ok(notes)
    }

    fn entry_record(&self, plan: &Plan, item: &Item, index: u64) -> Entry {
        let r = &item.rec;
        Entry {
            index,
            root: item.root,
            path: item.path.clone(),
            kind: match r.y {
                'd' => Kind::Dir,
                'l' => Kind::Symlink,
                _ => Kind::File,
            },
            mode: format!("{:04o}", r.mode & 0o7777),
            uid: r.uid,
            gid: r.gid,
            owner: plan.names.get(&r.uid).cloned(),
            group: plan.groups.get(&r.gid).cloned(),
            size: (r.y == 'f').then_some(r.size),
            mtime: r.mtime,
            link_target: None,
            hardlink_of: None,
            class: item.class,
            acl_access: None,
            acl_default: None,
            xattrs: BTreeMap::new(),
            selinux: None,
            capability_present: false,
        }
    }

    /// Attributes into the entry (design §10): every captured attribute
    /// (base64), the SELinux label, capability presence and ACL texts.
    fn fill_attrs(
        &mut self,
        e: &mut Entry,
        x: &crate::targetfs::Xattrs,
        as_: ReadAs,
    ) -> std::result::Result<(), Reason> {
        for (k, val) in &x.attrs {
            let b64 = val.strip_prefix("0s").unwrap_or(val);
            if !b64
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            {
                return Err(Reason::Unreadable);
            }
            e.xattrs.insert(k.clone(), b64.to_string());
            if k == "security.selinux" {
                let raw = crate::targetfs::b64_decode(b64).ok_or(Reason::Unreadable)?;
                let raw = raw.strip_suffix(&[0]).unwrap_or(&raw);
                let label = String::from_utf8(raw.to_vec()).map_err(|_| Reason::Unreadable)?;
                e.selinux = Some(label);
            }
            if k == "security.capability" {
                e.capability_present = true;
            }
        }
        for (attr, q, slot) in [
            ("system.posix_acl_access", 0, &mut e.acl_access),
            ("system.posix_acl_default", 1, &mut e.acl_default),
        ] {
            if !x.attrs.contains_key(attr) {
                continue;
            }
            let qq = if q == 0 {
                Q::Getfacl(e.path.clone())
            } else {
                Q::GetfaclDefault(e.path.clone())
            };
            let o = self.observe(&qq, as_).map_err(|_| Reason::Unreadable)?;
            let t = ok_stdout(&o).ok_or(Reason::Unreadable)?;
            *slot = Some(
                t.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .map(str::to_string)
                    .collect(),
            );
        }
        Ok(())
    }

    /// One collected entry. `Ok(Some(..))` is a failure or exclusion found
    /// while reading (the bytes are already zeroized).
    fn write_entry<W: Write>(
        &mut self,
        plan: &Plan,
        item: &Item,
        w: &mut ContainerWriter<W>,
        forbidden: &mut BTreeSet<(u64, u64)>,
        groups: &mut LinkGroups,
    ) -> Result<Option<(Reason, Option<Class>, bool)>> {
        let write_err =
            |e: cf::FormatError| failed(format!("the artifact could not be written ({})", e.what));
        let index = w.next_index();
        let mut e = self.entry_record(plan, item, index);
        let explicit = item.explicit;
        match item.rec.y {
            'd' => {
                let x = item.dir_xattrs.clone().unwrap_or_default();
                if let Err(r) = self.fill_attrs(&mut e, &x, item.as_) {
                    return Ok(Some((r, None, true)));
                }
                if w.entry_fits(&e).is_err() {
                    return Ok(Some((Reason::OverLimit, None, true)));
                }
                w.entry(&e).map_err(write_err)?;
                Ok(None)
            }
            'l' => {
                let o = self.observe(&Q::Readlink(item.path.clone()), item.as_)?;
                let target = match ok_stdout(&o) {
                    Some(t) if o.stderr.is_empty() => t.to_string(),
                    _ => return Ok(Some((Reason::Unreadable, None, true))),
                };
                if target.len() as u64 != item.rec.size {
                    return Ok(Some((Reason::ChangedDuringRead, None, true)));
                }
                if target.is_empty()
                    || target.len() > cf::MAX_PATH_BYTES
                    || target.chars().any(|c| c.is_control())
                {
                    return Ok(Some((Reason::UndecodableName, None, explicit)));
                }
                e.link_target = Some(target);
                match self.xattrs_as(&item.path, item.as_)? {
                    Some(x) => {
                        if let Err(r) = self.fill_attrs(&mut e, &x, item.as_) {
                            return Ok(Some((r, None, true)));
                        }
                    }
                    None => return Ok(Some((Reason::Unreadable, None, true))),
                }
                if w.entry_fits(&e).is_err() {
                    return Ok(Some((Reason::OverLimit, None, true)));
                }
                w.entry(&e).map_err(write_err)?;
                Ok(None)
            }
            _ => {
                let key = (item.rec.dev, item.rec.ino);
                if item.rec.nlink > 1 {
                    if let Some(first) = groups.get(&key) {
                        // A later link of a group: no data, but the object
                        // must still be the one listed.
                        let (first, facts) = match first {
                            Ok(f) => *f,
                            Err(r) => return Ok(Some((*r, None, true))),
                        };
                        let st = self.entry_stat(plan, &item.path, item.as_, forbidden)?;
                        match st {
                            Some(s) if same_as_listing(&s, &item.rec) => {}
                            _ => return Ok(Some((Reason::ChangedDuringRead, None, true))),
                        }
                        // The member carries no data, but its path gets
                        // the head's content rule (MIG-R1 recheck R-04): a
                        // key linked under /etc/ssh/ is host identity at
                        // this path, as restore classifies it (B-02).
                        let class =
                            std::cmp::max(item.class, cc::class_from_facts(&item.path, facts));
                        if self.permission_missing_class(plan, class) {
                            return Ok(Some((Reason::PermissionMissing, Some(class), explicit)));
                        }
                        e.class = class;
                        e.hardlink_of = Some(first);
                        match self.xattrs_as(&item.path, item.as_)? {
                            Some(x) => {
                                if let Err(r) = self.fill_attrs(&mut e, &x, item.as_) {
                                    return Ok(Some((r, None, true)));
                                }
                            }
                            None => return Ok(Some((Reason::Unreadable, None, true))),
                        }
                        w.entry(&e).map_err(write_err)?;
                        return Ok(None);
                    }
                }
                let mut facts = cc::ContentFacts::default();
                let r = self.read_file(plan, item, &mut e, w, forbidden, &mut facts)?;
                if item.rec.nlink > 1 {
                    groups.insert(
                        key,
                        match &r {
                            None => Ok((index, facts)),
                            Some((reason, _, _)) => Err(*reason),
                        },
                    );
                }
                Ok(r)
            }
        }
    }

    /// One entry check (design §5.1): `stat` of the entry, then the
    /// forbidden set again. Forbidden objects replaced since the last check
    /// are followed. `Ok(None)` when the entry is gone or its `stat` failed.
    ///
    /// F-B2-1 (batch 2 audit B2-A-M02): the entry is stat'ed under its own
    /// reading identity `as_` only; the forbidden set is re-checked under the
    /// connection identity, as the preflight took it (v1.18.0 design §5.1
    /// table: "the forbidden set is stat'ed as root"). A reading account
    /// cannot stat a HostKey in a root-only directory, and the combined call
    /// turned every entry of that account into `unreadable`. The re-check
    /// runs after the entry's `stat`, so the forbidden inodes the caller
    /// compares with are at least as recent as the entry record. A re-check
    /// that fails or is incomplete is never "nothing forbidden": it ends the
    /// run (nothing published).
    fn entry_stat(
        &mut self,
        plan: &Plan,
        path: &str,
        as_: ReadAs,
        forbidden: &mut BTreeSet<(u64, u64)>,
    ) -> Result<Option<StatRec>> {
        let ops = vec![path.to_string()];
        let may: BTreeSet<String> = ops.iter().cloned().collect();
        let o = self.observe(&Q::Stat(ops.clone()), as_)?;
        if !matches!(o.completion, Completion::Exited(_)) {
            return Err(failed("the connection was lost during an entry check"));
        }
        let entry = parse_stat(&o, &ops, &may)
            .ok()
            .and_then(|recs| recs.get(path).cloned());
        self.forbidden_recheck(plan, path, forbidden)?;
        Ok(entry)
    }

    /// The forbidden set of [`Self::forbidden_set`] stat'ed again under the
    /// connection identity (F-B2-1). Every object found that is not a
    /// classified host key (`plan.host_keys`) is added to `forbidden`, so a
    /// replaced forbidden object is followed by its new inode. Any failure
    /// is an error: an unusable answer never shrinks or skips the set.
    fn forbidden_recheck(
        &mut self,
        plan: &Plan,
        path: &str,
        forbidden: &mut BTreeSet<(u64, u64)>,
    ) -> Result<()> {
        let ops: Vec<String> = plan
            .forbidden_ops
            .iter()
            .filter(|p| *p != path)
            .cloned()
            .collect();
        if ops.is_empty() {
            return Ok(());
        }
        let may: BTreeSet<String> = ops.iter().cloned().collect();
        let o = self.observe(&Q::Stat(ops.clone()), ReadAs::Connection)?;
        if !matches!(o.completion, Completion::Exited(_)) {
            return Err(failed("the connection was lost during an entry check"));
        }
        let recs = parse_stat(&o, &ops, &may).map_err(|e| {
            failed(format!(
                "the forbidden set could not be checked again before or after reading {} ({}); \
                 no entry is taken without that check",
                show(path),
                e
            ))
        })?;
        for r in recs.values() {
            if !plan.host_keys.contains(&(r.dev, r.ino)) {
                forbidden.insert((r.dev, r.ino));
            }
        }
        Ok(())
    }

    /// Read one regular file through the secret sink and write it.
    fn read_file<W: Write>(
        &mut self,
        plan: &Plan,
        item: &Item,
        e: &mut Entry,
        w: &mut ContainerWriter<W>,
        forbidden: &mut BTreeSet<(u64, u64)>,
        facts_out: &mut cc::ContentFacts,
    ) -> Result<Option<(Reason, Option<Class>, bool)>> {
        let path = &item.path;
        let explicit = item.explicit;
        let before = match self.entry_stat(plan, path, item.as_, forbidden)? {
            Some(s) => s,
            None => return Ok(Some((Reason::Unreadable, None, true))),
        };
        if forbidden.contains(&(before.dev, before.ino)) {
            return Ok(Some((Reason::ForbiddenInode, None, explicit)));
        }
        if !same_as_listing(&before, &item.rec) {
            return Ok(Some((Reason::ChangedDuringRead, None, true)));
        }
        let x = match self.xattrs_as(path, item.as_)? {
            Some(x) => x,
            None => return Ok(Some((Reason::Unreadable, None, true))),
        };
        let size = before.size;
        let mut sink = SecretSink::new(size as usize, cf::MAX_FILE_BYTES as usize)?;
        let run = self.fs.collect_secret(
            &CollectSecret::Read {
                path: path.clone(),
                size,
            },
            item.as_,
            &mut sink,
        )?;
        if !matches!(run.completion, Completion::Exited(_)) {
            sink.clear();
            return Err(failed(
                "a read did not complete (connection lost or timeout)",
            ));
        }
        // A failed check after the read ends the run; the bytes read are
        // discarded first (the sink also zeroizes on drop).
        let after = match self.entry_stat(plan, path, item.as_, forbidden) {
            Ok(a) => a,
            Err(e) => {
                sink.clear();
                return Err(e);
            }
        };
        let grew = sink.grew() || run.overflow;
        let read_ok = run.is_success() && sink.len() as u64 == size;
        let verdict = match after {
            _ if grew => Some(Reason::GrewDuringRead),
            None => Some(Reason::ChangedDuringRead),
            Some(a) if forbidden.contains(&(a.dev, a.ino)) => Some(Reason::ForbiddenInode),
            Some(a) if a != before => Some(Reason::ChangedDuringRead),
            Some(_) if !read_ok => Some(Reason::Unreadable),
            Some(_) => None,
        };
        if let Some(r) = verdict {
            sink.clear();
            let failed = r != Reason::ForbiddenInode || explicit;
            return Ok(Some((r, None, failed)));
        }
        let bytes = sink.into_zeroizing();
        if cc::forbidden_content(&bytes) {
            drop(bytes);
            return Ok(Some((Reason::ForbiddenContent, None, true)));
        }
        let facts = cc::content_facts(&bytes, plan.source_key.as_deref());
        *facts_out = facts;
        let class = std::cmp::max(item.class, cc::class_from_facts(path, facts));
        if self.permission_missing_class(plan, class) {
            drop(bytes);
            return Ok(Some((Reason::PermissionMissing, Some(class), explicit)));
        }
        e.class = class;
        if let Err(r) = self.fill_attrs(e, &x, item.as_) {
            return Ok(Some((r, Some(class), true)));
        }
        // Shape and limits only, before anything is written (P0 audit
        // MEDIUM-1): a write failure after this is fatal, never over_limit.
        if w.entry_fits(e).is_err() {
            return Ok(Some((Reason::OverLimit, Some(class), true)));
        }
        w.entry(e)
            .map_err(|e| failed(format!("the artifact could not be written ({})", e.what)))?;
        w.data(&bytes)
            .map_err(|e| failed(format!("the artifact could not be written ({})", e.what)))?;
        Ok(None)
    }

    fn permission_missing_class(&self, plan: &Plan, class: Class) -> bool {
        match class {
            Class::Plain | Class::PasswordHash => false,
            Class::PrivateKey => !plan.perm.0,
            Class::HostIdentity => !plan.perm.1,
        }
    }

    /// One user's account record and hash (design §7.1, §7.2).
    fn write_account<W: Write>(
        &mut self,
        plan: &Plan,
        u: &PasswdRec,
        w: &mut ContainerWriter<W>,
    ) -> Result<Option<(Reason, bool)>> {
        let mut sink = SecretSink::new(4096, 4096)?;
        let run = self.fs.collect_secret(
            &CollectSecret::Shadow(u.name.clone()),
            ReadAs::Connection,
            &mut sink,
        )?;
        if !matches!(run.completion, Completion::Exited(_)) {
            sink.clear();
            return Err(failed(
                "a read did not complete (connection lost or timeout)",
            ));
        }
        if !run.is_success() || run.overflow || sink.grew() {
            sink.clear();
            return Ok(Some((Reason::Unreadable, true)));
        }
        let buf = sink.into_zeroizing();
        let parsed = parse_shadow(&u.name, &buf);
        drop(buf);
        let s = match parsed {
            Ok(s) => s,
            Err(r) => return Ok(Some((r, true))),
        };
        let mut home = u.home.clone();
        if !cf::valid_path(&home) && home != "/" {
            home = "/".to_string();
        }
        let a = Account {
            name: u.name.clone(),
            uid: u.uid,
            gid: u.gid,
            group: plan.groups.get(&u.gid).cloned(),
            home,
            shell: u.shell.clone(),
            state: s.state,
            format: s.format.clone(),
            locked: s.locked,
            shadow_aging: s.aging,
        };
        w.account(&a)
            .map_err(|e| failed(format!("the artifact could not be written ({})", e.what)))?;
        if let Some(h) = &s.hash {
            w.hash(h)
                .map_err(|e| failed(format!("the artifact could not be written ({})", e.what)))?;
        }
        Ok(None)
    }
}

/// The before-`stat` matches the walk listing (kind, mode, owner, size,
/// device, inode, links).
fn same_as_listing(s: &StatRec, r: &WalkRec) -> bool {
    s.kind_char() == r.y
        && s.mode & 0o7777 == r.mode & 0o7777
        && s.uid == r.uid
        && s.gid == r.gid
        && s.size == r.size
        && s.dev == r.dev
        && s.ino == r.ino
        && s.nlink == r.nlink
}

/// The host key danger statement (design §13.1).
pub const HOST_KEY_DANGER: &str =
    "  WARNING: restoring SSH host private keys makes the new server \
indistinguishable from the old one to every client. Use only when the old server is retired or \
being replaced; never run both with the same keys; never for clones or additional servers; rotate \
the keys when the old machine may be compromised.\n";

impl Drop for ShadowRead {
    fn drop(&mut self) {
        if let Some(h) = self.hash.as_mut() {
            h.zeroize();
        }
    }
}

#[cfg(test)]
#[path = "collect_tests.rs"]
mod tests;
