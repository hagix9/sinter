//! `sinter secrets inspect` and `sinter secrets restore-recipe` (v1.18.0
//! MIG-E4, design `docs/design/v1.18.0/migration-collect-restore.md` §8.4,
//! §9.2–§9.5, §10, §11).
//!
//! Both commands are offline: they never contact a host. `inspect` describes
//! an encrypted collection artifact (without an identity: the plaintext
//! sidecar, the age header and the ciphertext digest; with one: a full
//! streaming decryption and validation in memory, then the entry and account
//! table, never content or hashes). `restore-recipe` turns an artifact into a
//! **candidate restore recipe** that the ordinary `plan` / `apply` / `audit`
//! flow restores: every carried file and hash is re-encrypted, one entry at a
//! time, to explicit recipients; nothing is extracted to a host and no
//! plaintext is written to the controller's disk.
//!
//! What is written and where (design §11.1, R2 RL-5):
//!
//! * a private staging directory `.sinter-restore-staging-<pid>-<nanos>`
//!   beside `--output-dir` (0700), holding `secrets/*.age` (ciphertext to the
//!   explicit recipients), `restore.yaml` and `restore-report.json`
//!   (plaintext **metadata**: paths, owners, modes, user names, uids, lock and
//!   aging values; never secret content or hashes);
//! * it is published by a no-replace rename to `--output-dir` only after the
//!   age stream ended authenticated and the trailer matched, and after the
//!   recipe loaded through `model::load_model`;
//! * an error, SIGINT, SIGTERM or SIGHUP removes the staging directory;
//!   SIGKILL, a crash or power loss leave it in place and Sinter never deletes
//!   it automatically (a later run cannot prove ownership): the operator
//!   removes it.

use crate::collect_format::{
    self as cf, AccountState, Class, ContainerReader, Entry, Header, Kind, Purpose, Record,
    Sidecar, Status, Trailer,
};
use crate::diff::sanitize_line;
use crate::error::{Result, SinterError};
use crate::secrets::{self, Keys, Recipient};
use crate::secrets_cli::{self, Io};
use crate::value::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Helpers shared with model / resources (validate/plan warning, source_host)
// ---------------------------------------------------------------------------

/// The report's note on backups (design §11.6, MIG-BACKUP-SAFETY): plan and
/// apply refuse a declared backup that covers a restored secret file.
pub(crate) const BACKUP_SECRET_NOTE: &str =
    "plan and apply refuse a declared backup.paths entry that covers a restored secret file (it would copy the secret in plaintext into the backup store), unless the entry is exactly that file and backup.recipients names age public keys, so that the copy is encrypted";

/// V19-MIG-20 F-12 (MIG-E audit C L-3): the refusal of an account with uid 0
/// under a name other than `root`. uid 0 cannot be declared in a `user`
/// resource, so emitting it would create an ordinary account of that name on
/// the target; the account is not emitted and its hash is not carried.
pub(crate) const UID0_ALIAS_REFUSAL: &str = "uid0_alias_not_restored";

/// The explanation of [`UID0_ALIAS_REFUSAL`] (recipe header, stderr).
pub(crate) const UID0_ALIAS_NOTE: &str = "uid 0 under a name other than root is not restored (it \
     would be created as an ordinary account); create it by hand on the target if it is needed";

/// An account with uid 0 that is not `root` (F-12).
fn uid0_alias(a: &cf::Account) -> bool {
    a.uid == 0 && a.name != "root"
}

/// Constant-time equality of two byte strings (the lengths are not secret).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        d |= x ^ y;
    }
    d == 0
}

/// An OpenSSH SHA-256 host key fingerprint: `SHA256:` and 43 characters of
/// unpadded base64.
pub(crate) fn valid_fingerprint(s: &str) -> bool {
    match s.strip_prefix("SHA256:") {
        Some(b) => {
            b.len() == 43
                && b.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
        }
        None => false,
    }
}

/// Load-time rule of the `file` field `source_host` (design §8.4, R1 M-4,
/// R2 RL-3, MIG-R1 F-04): same host `{ ssh_host_key_sha256: "SHA256:…",
/// machine_id: <static secret reference> }`, or rebuilt host
/// `{ ssh_host_key_sha256: "SHA256:…", machine_id: null, recovery: {
/// target_ssh_host_key_sha256: "SHA256:…" } }`, only on a file whose
/// `content` is a secret reference. The machine-id reference is resolved at
/// plan time.
pub(crate) fn validate_source_host(with: &BTreeMap<String, Value>, ctx: &str) -> Result<()> {
    let Some(v) = with.get("source_host") else {
        return Ok(());
    };
    let bad = |what: &str| SinterError::schema(format!("{}: source_host {}", ctx, what));
    let Value::Map(m) = v else {
        return Err(bad("must be a map"));
    };
    let recovery = m.get("recovery");
    let keys_ok = m.contains_key("ssh_host_key_sha256")
        && m.contains_key("machine_id")
        && m.len() == 2 + usize::from(recovery.is_some());
    if !keys_ok {
        return Err(bad(
            "must have exactly the keys ssh_host_key_sha256 and machine_id (and recovery on the rebuilt-host path)",
        ));
    }
    match m.get("ssh_host_key_sha256") {
        Some(Value::Str(s)) if valid_fingerprint(s) => {}
        _ => {
            return Err(bad(
                "ssh_host_key_sha256 must be a literal SHA256:… fingerprint",
            ))
        }
    }
    match (recovery, m.get("machine_id")) {
        // Same host (MIG-R1 F-04/F-08): the machine-id binding is required.
        (None, Some(Value::Str(s))) => {
            crate::secret_source::check_reference_text(s).map_err(&bad)?;
        }
        (None, _) => {
            return Err(bad(
                "machine_id must be a secret file reference on the same-host path (a host identity is restored onto the same machine only with its machine-id binding)",
            ))
        }
        // Rebuilt host: pinned to the target's current key; no machine-id.
        (Some(Value::Map(r)), Some(Value::Null)) => {
            let ok = r.len() == 1
                && matches!(r.get("target_ssh_host_key_sha256"), Some(Value::Str(t)) if valid_fingerprint(t));
            if !ok {
                return Err(bad(
                    "recovery must be { target_ssh_host_key_sha256: \"SHA256:…\" }",
                ));
            }
            if r.get("target_ssh_host_key_sha256") == m.get("ssh_host_key_sha256") {
                return Err(bad(
                    "recovery.target_ssh_host_key_sha256 must differ from ssh_host_key_sha256",
                ));
            }
        }
        (Some(_), _) => {
            return Err(bad(
                "on the rebuilt-host path recovery must be a map and machine_id must be null",
            ))
        }
    }
    match with.get("content") {
        Some(c) => match crate::secret_source::content_shape(c) {
            Ok(crate::secret_source::ContentShape::Secret(_)) => Ok(()),
            _ => Err(bad(
                "is allowed only on a file whose content is a secret reference",
            )),
        },
        None => Err(bad(
            "is allowed only on a file whose content is a secret reference",
        )),
    }
}

// ---------------------------------------------------------------------------
// Errors and small utilities
// ---------------------------------------------------------------------------

fn usage(msg: impl Into<String>) -> SinterError {
    SinterError::schema(msg)
}

fn failure(msg: impl Into<String>) -> SinterError {
    SinterError::apply(msg)
}

fn note(io: &mut Io<'_>, msg: &str) {
    let _ = writeln!(io.stderr, "sinter: {}", sanitize_line(msg));
}

fn line(io: &mut Io<'_>, msg: &str) {
    let _ = writeln!(io.stderr, "{}", sanitize_line(msg));
}

fn format_error(e: cf::FormatError) -> SinterError {
    usage(format!("the artifact is invalid: {}", e))
}

fn shown(p: &Path) -> String {
    secrets_cli::show(p)
}

/// A value placed in a YAML comment line: no control or line-separator
/// character can end the comment (defence in depth; the reader already
/// refuses them in paths and labels).
fn cmt(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || c == '\u{2028}' || c == '\u{2029}' || c == '\u{85}' {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// JSON string literal (also a valid YAML double-quoted scalar).
fn q(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

// ---------------------------------------------------------------------------
// Recipient allow-list (design §9.3, §9.4; minimal local implementation)
// ---------------------------------------------------------------------------

/// The fixed path of the root-owned recipient allow-list (the same file as
/// collection, [`secrets_cli::DISCOVER_ALLOWLIST`]). There is no option,
/// environment variable, MCP tool or serve profile that moves it; tests use
/// the crate-private seam [`AllowListSource::at`].
pub const ALLOW_LIST_PATH: &str = secrets_cli::DISCOVER_ALLOWLIST;

/// Where the allow-list is read: a thin wrapper of the one loader,
/// [`secrets_cli::AllowList`] (integration: B's local loader unified with
/// collection's, on the stricter rules of both).
#[derive(Debug, Clone)]
pub(crate) struct AllowListSource(secrets_cli::AllowList);

impl AllowListSource {
    pub(crate) fn production() -> Self {
        AllowListSource(secrets_cli::AllowList::system())
    }

    /// Test seam: an injected path owned by `owner`, checked from
    /// `trust_from` downwards.
    #[cfg(test)]
    pub(crate) fn at(path: &Path, owner: u32, trust_from: &Path) -> Self {
        AllowListSource(secrets_cli::AllowList::at(path, trust_from, owner))
    }
}

/// The allow-list, when present.
#[derive(Debug)]
pub(crate) enum AllowList {
    Absent,
    Present(BTreeSet<String>),
}

/// Load the allow-list through the shared loader. Absent →
/// [`AllowList::Absent`]; present but unusable → refused (exit 2).
pub(crate) fn load_allow_list(src: &AllowListSource) -> Result<AllowList> {
    Ok(match src.0.load()? {
        None => AllowList::Absent,
        Some(set) => AllowList::Present(set),
    })
}

// ---------------------------------------------------------------------------
// Target path rules
// ---------------------------------------------------------------------------

/// A shadow-family name or a Samba password database (design §6.1 path
/// rule): restore never writes one, under any name mapping. The collection
/// class rules are the single source ([`crate::collect_class`]).
pub(crate) fn forbidden_shadow_path(path: &str) -> bool {
    crate::collect_class::forbidden_shadow_path(path)
        || crate::collect_class::password_database_path(path)
}

/// Pseudo filesystems a restored path may never land in.
fn pseudo_fs(path: &str) -> bool {
    ["/proc", "/sys", "/dev", "/run"]
        .iter()
        .any(|r| cf::is_at_or_below(path, r))
}

/// Privileged locations listed first under "NEW PRIVILEGED PATHS" (design
/// §8.4, R1 M-5).
pub(crate) fn privileged_path(path: &str) -> bool {
    privileged_root(path).is_some()
}

/// The privileged location (design §8.4, R1 M-5) `path` lies at or below, as
/// a fixed label: plan names it in a typed warning (V19-MIG-20 F-13) without
/// showing the path itself.
pub(crate) fn privileged_root(path: &str) -> Option<&'static str> {
    let base = path.rsplit('/').next().unwrap_or(path);
    if base.starts_with("authorized_keys") {
        return Some("authorized_keys*");
    }
    for r in [
        crate::paths::ROOT_HOME,
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/etc/ssh",
        "/etc/pam.d",
        "/etc/security",
        "/etc/systemd",
        "/usr/lib/systemd",
        "/var/spool/cron",
        "/etc/profile.d",
    ] {
        if cf::is_at_or_below(path, r) {
            return Some(r);
        }
    }
    // /etc/cron* and /etc/ld.so.* (prefix of the component below /etc).
    if let Some(rest) = path.strip_prefix("/etc/") {
        let first = rest.split('/').next().unwrap_or("");
        if first.starts_with("cron") {
            return Some("/etc/cron*");
        }
        if first.starts_with("ld.so.") {
            return Some("/etc/ld.so.*");
        }
    }
    None
}

/// Path-based class at restore: the one path rule of collection
/// ([`crate::collect_class::path_class`], MIG-R1 CA-1/CA-2). Restore applies
/// it to the recorded source path and to the mapped target path, and the
/// strictest of those and the recorded class is used (fail closed).
fn path_class(path: &str) -> Class {
    crate::collect_class::path_class(path)
}

fn stricter(a: Class, b: Class) -> Class {
    let rank = |c: Class| match c {
        Class::Plain => 0,
        Class::PrivateKey => 1,
        Class::PasswordHash => 2,
        Class::HostIdentity => 3,
    };
    if rank(a) >= rank(b) {
        a
    } else {
        b
    }
}

/// `--map-path SRC=DST`: whole-component prefix replacement between
/// normalized absolute paths; the longest matching source wins.
#[derive(Debug, Clone)]
struct PathMap(Vec<(String, String)>);

impl PathMap {
    fn parse(args: &[String]) -> Result<PathMap> {
        let mut v = Vec::new();
        for a in args {
            let (s, d) = a
                .split_once('=')
                .ok_or_else(|| usage("--map-path must be SRC=DST"))?;
            if !cf::valid_path(s) || !cf::valid_path(d) || has_braces(s) || has_braces(d) {
                return Err(usage(
                    "--map-path SRC and DST must be normalized absolute paths (§9.6 rule)",
                ));
            }
            if v.iter().any(|(x, _): &(String, String)| x == s) {
                return Err(usage("--map-path names the same source twice"));
            }
            v.push((s.to_string(), d.to_string()));
        }
        v.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        Ok(PathMap(v))
    }

    fn apply(&self, path: &str) -> (String, bool) {
        for (s, d) in &self.0 {
            if cf::is_at_or_below(path, s) {
                return (format!("{}{}", d, &path[s.len()..]), true);
            }
        }
        (path.to_string(), false)
    }
}

fn parse_name_map(args: &[String], what: &str) -> Result<BTreeMap<String, String>> {
    let mut m = BTreeMap::new();
    for a in args {
        let (s, d) = a
            .split_once('=')
            .ok_or_else(|| usage(format!("--map-{} must be SRC=DST", what)))?;
        if !cf::valid_account_name(s) || !cf::valid_account_name(d) {
            return Err(usage(format!("--map-{} names must be account names", what)));
        }
        if m.insert(s.to_string(), d.to_string()).is_some() {
            return Err(usage(format!("--map-{} names the same source twice", what)));
        }
    }
    Ok(m)
}

fn has_braces(s: &str) -> bool {
    s.contains("{{") || s.contains("}}") || s.contains("{%") || s.contains("%}")
}

// ---------------------------------------------------------------------------
// Artifact opening (design §11.1 step 1)
// ---------------------------------------------------------------------------

/// Largest ciphertext the plaintext caps allow.
fn max_artifact_bytes() -> u64 {
    let p = cf::max_plaintext_bytes();
    p + (p / (64 * 1024) + 1) * 16 + 16 + 64 * 1024
}

fn open_artifact(path: &Path, euid: u32) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                usage(format!(
                    "{}: refusing to follow a symbolic link",
                    shown(path)
                ))
            } else {
                usage(format!("cannot open {}: {}", shown(path), e.kind()))
            }
        })?;
    let md = f
        .metadata()
        .map_err(|e| failure(format!("cannot inspect {}: {}", shown(path), e.kind())))?;
    if !md.file_type().is_file() {
        return Err(usage(format!("{}: not a regular file", shown(path))));
    }
    if md.uid() != euid {
        return Err(usage(format!("{}: owned by another user", shown(path))));
    }
    if md.mode() & 0o022 != 0 {
        return Err(usage(format!(
            "{}: writable by group or others",
            shown(path)
        )));
    }
    if md.nlink() != 1 {
        return Err(usage(format!(
            "{}: has more than one hard link",
            shown(path)
        )));
    }
    if md.len() > max_artifact_bytes() {
        return Err(usage(format!(
            "{}: larger than an artifact can be",
            shown(path)
        )));
    }
    Ok(f)
}

/// The sidecar next to the artifact, if present.
fn read_sidecar(artifact: &Path) -> Result<Option<Sidecar>> {
    let p = cf::sidecar_path(artifact);
    match std::fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(usage(format!("cannot inspect {}", shown(&p)))),
        Ok(_) => {
            let (bytes, _) =
                secrets_cli::read_regular(&p, secrets_cli::Follow::No, cf::MAX_SIDECAR_BYTES)?;
            Sidecar::parse(&bytes)
                .map(Some)
                .map_err(|e| usage(format!("{}: {}", shown(&p), e)))
        }
    }
}

fn digest_file(f: &mut File) -> Result<(String, u64)> {
    f.rewind()
        .map_err(|e| failure(format!("cannot read the artifact: {}", e.kind())))?;
    let r = cf::sha256_reader(&mut *f)
        .map_err(|e| failure(format!("cannot read the artifact: {}", e.kind())))?;
    f.rewind()
        .map_err(|e| failure(format!("cannot read the artifact: {}", e.kind())))?;
    Ok(r)
}

fn load_keys(identity: &Path, io: &mut Io<'_>) -> Result<Keys> {
    let found = secrets_cli::find_identity(Some(identity), Path::new("."), io.env)?;
    let Some((path, origin)) = found else {
        return Err(usage("--identity must name an identity file"));
    };
    let mut keys = Keys::new();
    secrets_cli::load_identity(&path, origin, &mut keys, io)?;
    Ok(keys)
}

fn open_container(f: File, keys: &Keys) -> Result<ContainerReader<secrets::StreamDecryptor<File>>> {
    let d = secrets::decrypt_stream(f, keys, cf::max_plaintext_bytes())
        .map_err(|e| usage(format!("cannot decrypt the artifact: {}", e)))?;
    Ok(ContainerReader::new(d))
}

fn partial_banner(t: &Trailer) -> Option<String> {
    (t.status == Status::Partial).then(|| {
        format!(
            "PARTIAL ARTIFACT: {} entries failed at collection",
            t.failed_count
        )
    })
}

// ---------------------------------------------------------------------------
// inspect
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct InspectArgs {
    pub file: PathBuf,
    pub identity: Option<PathBuf>,
    pub json: bool,
}

struct InspectEntry {
    entry: Entry,
}

/// `sinter secrets inspect`. Exit 0 described, 2 invalid artifact or usage,
/// 5 operation failure.
pub fn inspect(args: &InspectArgs, io: &mut Io<'_>) -> Result<u8> {
    let mut f = open_artifact(&args.file, io.env.euid)?;
    let (digest, bytes) = digest_file(&mut f)?;
    let sidecar = read_sidecar(&args.file)?;
    let mut prefix = Vec::new();
    (&mut f)
        .take(64 * 1024)
        .read_to_end(&mut prefix)
        .map_err(|e| failure(format!("cannot read the artifact: {}", e.kind())))?;
    f.rewind()
        .map_err(|e| failure(format!("cannot read the artifact: {}", e.kind())))?;
    let age = secrets::inspect(&prefix)
        .map_err(|e| usage(format!("the artifact is not a usable age file: {}", e)))?;
    if age.armored || age.method != secrets::Method::Recipients {
        return Err(usage(
            "the artifact must be a binary age file encrypted to recipients",
        ));
    }
    let sidecar_digest = sidecar.as_ref().map(|s| {
        if s.ciphertext_sha256 == digest && s.ciphertext_bytes == bytes {
            "match"
        } else {
            "mismatch"
        }
    });

    let Some(identity) = &args.identity else {
        if args.json {
            let v = serde_json::json!({
                "schema": "sinter-secrets-inspect/1",
                "decrypted": false,
                "ciphertext_sha256": digest,
                "ciphertext_bytes": bytes,
                "age_recipient_stanzas": age.recipients,
                "sidecar": sidecar.as_ref().map(|s| serde_json::json!({
                    "artifact_id": s.artifact_id,
                    "format": s.format,
                    "sinter_version": s.sinter_version,
                    "created_at": s.created_at,
                    "recipients": s.recipients,
                    "ciphertext": sidecar_digest,
                })),
            });
            writeln!(io.stdout, "{}", v).map_err(|e| failure(format!("cannot write: {}", e)))?;
        } else {
            let mut out = String::new();
            out.push_str(&format!("artifact: {}\n", shown(&args.file)));
            out.push_str(&format!("ciphertext_sha256: {}\n", digest));
            out.push_str(&format!("ciphertext_bytes: {}\n", bytes));
            out.push_str(&format!("age recipient stanzas: {}\n", age.recipients));
            match &sidecar {
                None => out.push_str("sidecar: absent\n"),
                Some(s) => {
                    out.push_str(&format!(
                        "sidecar: artifact_id {} format {} created_at {} sinter {}\n",
                        s.artifact_id, s.format, s.created_at, s.sinter_version
                    ));
                    for r in &s.recipients {
                        out.push_str(&format!("  recipient: {}\n", r));
                    }
                    out.push_str(&format!(
                        "sidecar ciphertext digest: {}\n",
                        sidecar_digest.unwrap_or("absent")
                    ));
                }
            }
            out.push_str(
                "content not decrypted (give --identity to validate the artifact and list its entries)\n",
            );
            io.stdout
                .write_all(sanitize_block(&out).as_bytes())
                .map_err(|e| failure(format!("cannot write: {}", e)))?;
        }
        return Ok(0);
    };

    if !secrets::harden_process() {
        return Err(failure(
            "process hardening (core dumps / tracing) could not be applied; refusing to decrypt",
        ));
    }
    let keys = load_keys(identity, io)?;
    let mut reader = open_container(f, &keys)?;
    let mut header: Option<Header> = None;
    let mut entries: Vec<InspectEntry> = Vec::new();
    let mut accounts: Vec<cf::Account> = Vec::new();
    let mut exclusions: Vec<cf::Exclusion> = Vec::new();
    while let Some(rec) = reader.next_record().map_err(format_error)? {
        match rec {
            Record::Header(h) => header = Some(*h),
            Record::Entry(e) => entries.push(InspectEntry { entry: *e }),
            Record::Data(d) => drop(d),
            Record::Account(a) => accounts.push(*a),
            Record::Hash(h) => drop(h),
            Record::Exclusion(x) => exclusions.push(*x),
            Record::Trailer(_) => {}
        }
    }
    let trailer = reader.finish().map_err(format_error)?;
    let header = header.ok_or_else(|| usage("the artifact is invalid: no header"))?;
    if let Some(s) = &sidecar {
        if s.artifact_id != header.artifact_id {
            return Err(usage(
                "the sidecar's artifact_id does not match the artifact (mixed-up files)",
            ));
        }
    }
    let banner = partial_banner(&trailer);
    if let Some(b) = &banner {
        line(io, b);
    }
    // Failure and exclusion paths: transient stderr only (R1 L-7).
    for x in &exclusions {
        let who = x
            .path
            .as_deref()
            .or(x.user.as_deref())
            .unwrap_or("(unnamed)");
        line(
            io,
            &format!(
                "{} {}: {}",
                if x.failed { "failed" } else { "excluded" },
                who,
                x.reason.as_str()
            ),
        );
    }
    let mut reasons: BTreeMap<&'static str, u64> = BTreeMap::new();
    for x in &exclusions {
        *reasons.entry(x.reason.as_str()).or_default() += 1;
    }
    let machine = if header.source.machine_id.is_some() {
        "recorded"
    } else {
        "not recorded"
    };
    if args.json {
        let v = serde_json::json!({
            "schema": "sinter-secrets-inspect/1",
            "decrypted": true,
            "artifact_status": match trailer.status { Status::Complete => "complete", Status::Partial => "partial" },
            "failed_count": trailer.failed_count,
            "excluded_count": trailer.excluded_count,
            "ciphertext_sha256": digest,
            "ciphertext_bytes": bytes,
            "sidecar_ciphertext": sidecar_digest,
            "artifact_id": header.artifact_id,
            "created_at": header.created_at,
            "sinter_version": header.sinter_version,
            "source": {
                "host_label": header.source.host_label,
                "host_label_generic": header.source.host_label_generic,
                "ssh_host_key_sha256": header.source.ssh_host_key_sha256,
                "machine_id": machine,
                "os_id": header.source.os_id,
                "os_version": header.source.os_version,
                "arch": header.source.arch,
            },
            "purpose": header.purpose.as_str(),
            "permissions": { "private_keys": header.permissions.private_keys, "host_keys": header.permissions.host_keys },
            "recipients": header.recipients,
            "entries": entries.iter().map(|e| { let e = &e.entry; serde_json::json!({
                "index": e.index, "path": e.path, "kind": kind_str(e.kind), "mode": e.mode,
                "uid": e.uid, "gid": e.gid, "owner": e.owner, "group": e.group, "size": e.size,
                "class": e.class.as_str(), "link_target": e.link_target, "hardlink_of": e.hardlink_of,
                "capability_present": e.capability_present,
            })}).collect::<Vec<_>>(),
            "accounts": accounts.iter().map(|a| serde_json::json!({
                "name": a.name, "uid": a.uid, "gid": a.gid, "group": a.group, "home": a.home,
                "shell": a.shell, "state": state_str(a.state), "format": a.format, "locked": a.locked,
                "aging": aging_json(&a.shadow_aging),
            })).collect::<Vec<_>>(),
            "exclusion_reasons": reasons,
        });
        writeln!(io.stdout, "{}", v).map_err(|e| failure(format!("cannot write: {}", e)))?;
    } else {
        let mut out = String::new();
        if let Some(b) = &banner {
            out.push_str(b);
            out.push('\n');
        }
        out.push_str(&format!("artifact: {}\n", shown(&args.file)));
        out.push_str(&format!(
            "artifact_id: {}\nciphertext_sha256: {}\nciphertext_bytes: {}\n",
            header.artifact_id, digest, bytes
        ));
        if let Some(d) = sidecar_digest {
            out.push_str(&format!("sidecar ciphertext digest: {}\n", d));
        }
        out.push_str(&format!(
            "created_at: {}  sinter: {}\n",
            header.created_at, header.sinter_version
        ));
        out.push_str(&format!(
            "source host label: {}{}\n",
            header.source.host_label,
            if header.source.host_label_generic {
                " (generic label)"
            } else {
                ""
            }
        ));
        out.push_str(&format!(
            "source SSH host key: {}\n",
            header
                .source
                .ssh_host_key_sha256
                .as_deref()
                .unwrap_or("(not recorded)")
        ));
        out.push_str(&format!("source machine_id: {}\n", machine));
        out.push_str(&format!(
            "purpose: {}  permissions: private_keys={} host_keys={}\n",
            header.purpose.as_str(),
            header.permissions.private_keys,
            header.permissions.host_keys
        ));
        for r in &header.recipients {
            out.push_str(&format!("recipient: {}\n", r));
        }
        out.push_str(&format!(
            "status: {}  failed: {}  excluded: {}\n",
            match trailer.status {
                Status::Complete => "complete",
                Status::Partial => "partial",
            },
            trailer.failed_count,
            trailer.excluded_count
        ));
        out.push_str("entries:\n");
        for e in &entries {
            let e = &e.entry;
            out.push_str(&format!(
                "  {:>5} {:<7} {} {}:{} {:>10} {:<13} {}{}\n",
                e.index,
                kind_str(e.kind),
                e.mode,
                e.owner.clone().unwrap_or_else(|| e.uid.to_string()),
                e.group.clone().unwrap_or_else(|| e.gid.to_string()),
                e.size.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                e.class.as_str(),
                e.path,
                match (&e.link_target, e.hardlink_of) {
                    (Some(t), _) => format!(" -> {}", t),
                    (None, Some(h)) => format!(" (hard link of #{})", h),
                    _ => String::new(),
                }
            ));
        }
        out.push_str("accounts:\n");
        for a in &accounts {
            out.push_str(&format!(
                "  {} uid {} gid {} state {}{} locked {}\n",
                a.name,
                a.uid,
                a.gid,
                state_str(a.state),
                a.format
                    .as_deref()
                    .map(|f| format!(" ({})", f))
                    .unwrap_or_default(),
                a.locked
            ));
        }
        out.push_str(&format!(
            "exclusions: {} (paths are shown on stderr only)\n",
            exclusions.len()
        ));
        io.stdout
            .write_all(sanitize_block(&out).as_bytes())
            .map_err(|e| failure(format!("cannot write: {}", e)))?;
    }
    Ok(0)
}

fn sanitize_block(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for l in s.lines() {
        out.push_str(&sanitize_line(l));
        out.push('\n');
    }
    out
}

fn kind_str(k: Kind) -> &'static str {
    match k {
        Kind::File => "file",
        Kind::Dir => "dir",
        Kind::Symlink => "symlink",
    }
}

fn state_str(s: AccountState) -> &'static str {
    match s {
        AccountState::Hash => "hash",
        AccountState::UnsupportedFormat => "unsupported_format",
        AccountState::NoPassword => "no_password",
        AccountState::Empty => "empty",
    }
}

fn aging_json(a: &cf::ShadowAging) -> serde_json::Value {
    serde_json::json!({
        "last_change": a.last_change, "min_days": a.min_days, "max_days": a.max_days,
        "warn_days": a.warn_days, "inactive_days": a.inactive_days, "expire_date": a.expire_date,
    })
}

// ---------------------------------------------------------------------------
// restore-recipe
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct RestoreArgs {
    pub file: PathBuf,
    pub identity: PathBuf,
    pub target_host: String,
    pub output_dir: PathBuf,
    pub recipients: Vec<String>,
    pub recipients_file: Option<PathBuf>,
    pub secret_purpose: Option<String>,
    pub allow_private_keys: bool,
    pub allow_host_keys: bool,
    pub allow_overwrite: bool,
    pub allow_setid: bool,
    pub map_path: Vec<String>,
    pub map_owner: Vec<String>,
    pub map_group: Vec<String>,
    pub owner_by_id: bool,
    pub users: Option<String>,
    pub select: Vec<String>,
    pub selinux_relabel: bool,
    pub expect_sha256: Option<String>,
    pub expect_artifact_id: Option<String>,
    pub confirm_source_host_key: Option<String>,
    /// `--rebuilt-host-recovery SHA256:…` (MIG-R1 F-04): the current SSH
    /// host key of a rebuilt target, as verified by the operator in
    /// known_hosts. Selects the recovery path of host identity entries.
    pub rebuilt_host_recovery: Option<String>,
}

/// The recipe file name inside the output directory.
pub const RECIPE_FILE: &str = "restore.yaml";
/// The report file name inside the output directory.
pub const REPORT_FILE: &str = "restore-report.json";
/// Prefix of the private staging directory.
pub const STAGING_PREFIX: &str = ".sinter-restore-staging-";

const AUTHENTICITY_NOT_CHECKED: &str = "artifact authenticity is not checked (mix-up check only)";
const NO_SENDER_AUTH: &str = "authenticity of the artifact is not verified: age gives no sender authenticity and the artifact is not signed";
const SHA_PIN_NOTE: &str = "artifact pinned by --expect-sha256: this defends against a forged or substituted artifact only when the digest was recorded at collection outside the artifact's directory (a digest copied from a sidecar next to the artifact does not)";
const RESIDUE_NOTE: &str = "if this process is killed (SIGKILL, crash, power loss) a .sinter-restore-staging-* directory may remain beside the output; it holds ciphertext and plaintext metadata (paths, owners, modes, user names, uids, lock and aging values), never secret content or hashes; Sinter never removes it automatically: remove it yourself";

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: libc::c_int) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

/// SIGINT/SIGTERM/SIGHUP set a flag the streaming loop checks between
/// records, so a handled interruption removes the staging directory.
struct SignalGuard {
    previous: Vec<(libc::c_int, libc::sighandler_t)>,
}

impl SignalGuard {
    fn install() -> SignalGuard {
        INTERRUPTED.store(false, Ordering::SeqCst);
        let h = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        let previous = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP]
            .into_iter()
            .map(|s| (s, unsafe { libc::signal(s, h) }))
            .collect();
        SignalGuard { previous }
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        for (s, old) in &self.previous {
            unsafe {
                libc::signal(*s, *old);
            }
        }
    }
}

/// The error of a handled interruption. Whether the staging directory was
/// removed is added from its cleanup outcome (C-20), never assumed.
const INTERRUPTED_MESSAGE: &str = "interrupted; nothing was published";

fn check_interrupted() -> Result<()> {
    if INTERRUPTED.load(Ordering::SeqCst) {
        return Err(failure(INTERRUPTED_MESSAGE));
    }
    Ok(())
}

thread_local! {
    /// The outcome of the last removal of an unpublished staging directory
    /// (C-20, Owner #83): `Ok` when it is gone, otherwise what is left.
    /// Taken by `restore_recipe_with`, which reports it with the result.
    static STAGING_CLEANUP: std::cell::RefCell<Option<std::result::Result<(), String>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// Test seam: the staging directory cannot be removed.
    pub(crate) static FAIL_STAGING_REMOVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The staging directory; removed on drop unless published. The outcome of
/// the removal is recorded, never dropped (C-20).
struct Staging {
    path: PathBuf,
    armed: bool,
}

impl Drop for Staging {
    fn drop(&mut self) {
        if self.armed {
            #[cfg(test)]
            let removed = if FAIL_STAGING_REMOVE.with(|f| f.get()) {
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            } else {
                std::fs::remove_dir_all(&self.path)
            };
            #[cfg(not(test))]
            let removed = std::fs::remove_dir_all(&self.path);
            let outcome = match removed {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!(
                    "the staging directory {} could not be removed ({:?}); it may hold restored files and secrets: remove it by hand",
                    sanitize_line(&self.path.display().to_string()),
                    e.kind()
                )),
            };
            STAGING_CLEANUP.with(|c| *c.borrow_mut() = Some(outcome));
        }
    }
}

impl Staging {
    fn create(parent: &Path) -> Result<Staging> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let path = parent.join(format!(
            "{}{:x}-{:x}",
            STAGING_PREFIX,
            std::process::id(),
            nanos
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| failure(format!("cannot create the staging directory: {}", e.kind())))?;
        let s = Staging { path, armed: true };
        std::fs::set_permissions(&s.path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| failure(format!("cannot secure the staging directory: {}", e.kind())))?;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(s.path.join("secrets"))
            .map_err(|e| failure(format!("cannot create the staging directory: {}", e.kind())))?;
        Ok(s)
    }

    fn write(&self, rel: &str, data: &[u8]) -> Result<()> {
        crate::securefile::create_exclusive(&self.path.join(rel), data, 0o600)
            .map_err(|e| failure(format!("cannot write the restore output: {}", e.kind())))
    }

    fn remove(&self, rel: &str) {
        let _ = std::fs::remove_file(self.path.join(rel));
    }
}

/// Rename `from` to `to` without replacing anything; no non-atomic fallback.
fn rename_dir_noreplace(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let f = CString::new(from.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::other("a path contains a NUL byte"))?;
    let t = CString::new(to.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::other("a path contains a NUL byte"))?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            f.as_ptr(),
            libc::AT_FDCWD,
            t.as_ptr(),
            libc::RENAME_NOREPLACE,
        ) as libc::c_int
    };
    #[cfg(target_os = "macos")]
    let r = unsafe { libc::renamex_np(f.as_ptr(), t.as_ptr(), libc::RENAME_EXCL) };
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    let r = {
        let _ = (&f, &t);
        return Err(std::io::Error::from_raw_os_error(libc::ENOTSUP));
    };
    if r == 0 {
        if let Some(p) = to.parent() {
            if let Ok(d) = File::open(p) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Why an entry is not restored (report reason codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Refusal {
    NotSelected,
    PurposeDeploy,
    PrivateKeyNotPermitted,
    HostIdentityNotPermitted,
    NotPermittedAtCollection,
    SetidRefused,
    PathRefused,
    PseudoFilesystem,
    ForbiddenShadow,
    HostIdentityRemapped,
    OwnerNameUnknown,
    SshDirWritable,
    SshKeyReadable,
    SshFileWritable,
    SshOwnerMismatch,
    LinkTargetRefused,
    DuplicateTarget,
    ParentNotRestored,
    TypeClash,
    HardlinkHeadNotRestored,
}

impl Refusal {
    fn as_str(self) -> &'static str {
        match self {
            Refusal::NotSelected => "not_selected",
            Refusal::PurposeDeploy => "purpose_deploy",
            Refusal::PrivateKeyNotPermitted => "private_key_not_permitted",
            Refusal::HostIdentityNotPermitted => "host_identity_not_permitted",
            Refusal::NotPermittedAtCollection => "not_permitted_at_collection",
            Refusal::SetidRefused => "setid_refused",
            Refusal::PathRefused => "path_refused",
            Refusal::PseudoFilesystem => "pseudo_filesystem",
            Refusal::ForbiddenShadow => "forbidden_shadow",
            Refusal::HostIdentityRemapped => "host_identity_remapped",
            Refusal::OwnerNameUnknown => "owner_name_unknown",
            Refusal::SshDirWritable => "ssh_dir_writable",
            Refusal::SshKeyReadable => "ssh_private_key_group_or_other_accessible",
            Refusal::SshFileWritable => "ssh_file_group_or_other_writable",
            Refusal::SshOwnerMismatch => "ssh_owner_not_home_owner",
            Refusal::LinkTargetRefused => "link_target_refused",
            Refusal::DuplicateTarget => "duplicate_target_path",
            Refusal::ParentNotRestored => "parent_not_restored",
            Refusal::TypeClash => "target_parent_not_a_directory",
            Refusal::HardlinkHeadNotRestored => "hardlink_head_not_restored",
        }
    }
}

/// One entry of the metadata index (no content).
struct Planned {
    entry: Entry,
    class: Class,
    target: String,
    mapped: bool,
    owner: String,
    group: String,
    dropped: Option<Refusal>,
    /// `secrets/<n>.age` holding this entry's content (files only).
    secret: Option<String>,
}

struct PlannedUser {
    account: cf::Account,
    secret: Option<String>,
}

struct Ctx<'a> {
    args: &'a RestoreArgs,
    purpose: Purpose,
    header: Header,
    paths: PathMap,
    owners: BTreeMap<String, String>,
    groups: BTreeMap<String, String>,
    select_hits: Vec<bool>,
}

impl Ctx<'_> {
    /// Decisions that depend only on the entry's own metadata (design §11.1
    /// step 3/4): applied before anything is re-encrypted.
    fn decide(&mut self, e: &Entry) -> Planned {
        let (target, mapped) = self.paths.apply(&e.path);
        // MIG-R1 CA-2: the strictest of the recorded class and the path
        // classes of the source and of the mapped target.
        // v1.21.1 G2-PEM: a regular file's `.pem` / `.der` name is decided
        // by its content (the content rule below raises the class of
        // anything that is not only public certificates or public keys).
        let pc: fn(&str) -> Class = if e.kind == crate::collect_format::Kind::File {
            crate::collect_class::path_class_before_content
        } else {
            path_class
        };
        let class = stricter(stricter(e.class, pc(&e.path)), pc(&target));
        let owner_src = if self.args.owner_by_id {
            Some(e.uid.to_string())
        } else {
            e.owner.clone()
        };
        let group_src = if self.args.owner_by_id {
            Some(e.gid.to_string())
        } else {
            e.group.clone()
        };
        let owner = owner_src
            .map(|o| self.owners.get(&o).cloned().unwrap_or(o))
            .unwrap_or_default();
        let group = group_src
            .map(|g| self.groups.get(&g).cloned().unwrap_or(g))
            .unwrap_or_default();
        let mut p = Planned {
            entry: e.clone(),
            class,
            target,
            mapped,
            owner,
            group,
            dropped: None,
            secret: None,
        };
        p.dropped = self.drop_reason(&p);
        p
    }

    fn drop_reason(&mut self, p: &Planned) -> Option<Refusal> {
        let e = &p.entry;
        if !self.args.select.is_empty() {
            let mut hit = false;
            for (i, s) in self.args.select.iter().enumerate() {
                if cf::is_at_or_below(&e.path, s) {
                    self.select_hits[i] = true;
                    hit = true;
                }
            }
            if !hit {
                return Some(Refusal::NotSelected);
            }
        }
        match p.class {
            Class::HostIdentity => {
                if self.purpose != Purpose::Restore {
                    return Some(Refusal::PurposeDeploy);
                }
                if !self.header.permissions.host_keys || !self.header.permissions.private_keys {
                    return Some(Refusal::NotPermittedAtCollection);
                }
                if !self.args.allow_private_keys || !self.args.allow_host_keys {
                    return Some(Refusal::HostIdentityNotPermitted);
                }
                if p.mapped || p.target != e.path {
                    return Some(Refusal::HostIdentityRemapped);
                }
            }
            Class::PrivateKey => {
                if !self.header.permissions.private_keys {
                    return Some(Refusal::NotPermittedAtCollection);
                }
                if !self.args.allow_private_keys {
                    return Some(Refusal::PrivateKeyNotPermitted);
                }
            }
            Class::PasswordHash => return Some(Refusal::NotPermittedAtCollection),
            Class::Plain => {}
        }
        if e.kind != Kind::Symlink && e.mode_bits() & 0o6000 != 0 && !self.args.allow_setid {
            return Some(Refusal::SetidRefused);
        }
        if !cf::valid_path(&p.target) || has_braces(&p.target) {
            return Some(Refusal::PathRefused);
        }
        if pseudo_fs(&p.target) {
            return Some(Refusal::PseudoFilesystem);
        }
        if forbidden_shadow_path(&p.target) || forbidden_shadow_path(&e.path) {
            return Some(Refusal::ForbiddenShadow);
        }
        if e.kind != Kind::Symlink {
            if p.owner.is_empty() || p.group.is_empty() {
                return Some(Refusal::OwnerNameUnknown);
            }
            let ok = |n: &str| cf::valid_account_name(n) || n.bytes().all(|b| b.is_ascii_digit());
            if !ok(&p.owner) || !ok(&p.group) {
                return Some(Refusal::OwnerNameUnknown);
            }
        }
        if e.kind == Kind::Symlink {
            match &e.link_target {
                Some(t)
                    if !t.is_empty()
                        && t.len() <= cf::MAX_PATH_BYTES
                        && !has_braces(t)
                        && !t.chars().any(|c| c.is_control()) => {}
                _ => return Some(Refusal::LinkTargetRefused),
            }
        }
        // `.ssh` mode rules (design §10).
        let comps: Vec<&str> = p.target[1..].split('/').collect();
        let base = *comps.last().unwrap_or(&"");
        if e.kind == Kind::Dir && base == ".ssh" && e.mode_bits() & 0o022 != 0 {
            return Some(Refusal::SshDirWritable);
        }
        let under_ssh = comps[..comps.len().saturating_sub(1)].contains(&".ssh");
        if under_ssh && e.kind == Kind::File {
            if p.class != Class::Plain && e.mode_bits() & 0o077 != 0 {
                return Some(Refusal::SshKeyReadable);
            }
            if e.mode_bits() & 0o022 != 0 {
                return Some(Refusal::SshFileWritable);
            }
        }
        None
    }
}

fn parse_recipients(args: &RestoreArgs) -> Result<Vec<Recipient>> {
    let mut out = Vec::new();
    for (i, a) in args.recipients.iter().enumerate() {
        let mut one = secrets::parse_recipients(a)
            .map_err(|_| usage(format!("recipient #{} is not a valid age recipient", i + 1)))?;
        if one.len() != 1 {
            return Err(usage(format!(
                "recipient #{} must be a single age recipient",
                i + 1
            )));
        }
        out.push(one.remove(0));
    }
    if let Some(f) = &args.recipients_file {
        let (bytes, _) = secrets_cli::read_regular(f, secrets_cli::Follow::No, 1024 * 1024)?;
        let text =
            std::str::from_utf8(&bytes).map_err(|_| usage(format!("{}: not UTF-8", shown(f))))?;
        out.extend(
            secrets::parse_recipients(text).map_err(|e| usage(format!("{}: {}", shown(f), e)))?,
        );
    }
    let mut seen = BTreeSet::new();
    out.retain(|r| seen.insert(r.to_text()));
    if out.len() < cf::MIN_RECIPIENTS || out.len() > cf::MAX_RECIPIENTS {
        return Err(usage(format!(
            "restore-recipe needs {}–{} explicit recipients (--recipient or --recipients-file); recipients recorded in the artifact are never used",
            cf::MIN_RECIPIENTS,
            cf::MAX_RECIPIENTS
        )));
    }
    Ok(out)
}

fn check_output(out: &Path, euid: u32) -> Result<PathBuf> {
    match std::fs::symlink_metadata(out) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(usage(format!(
                "{} already exists; --output-dir must name a new directory",
                shown(out)
            )))
        }
        Err(e) => {
            return Err(usage(format!(
                "cannot inspect {}: {}",
                shown(out),
                e.kind()
            )))
        }
    }
    let parent = secrets_cli::parent_dir(out);
    let md = std::fs::symlink_metadata(&parent)
        .map_err(|e| usage(format!("cannot inspect {}: {}", shown(&parent), e.kind())))?;
    if !md.file_type().is_dir() {
        return Err(usage(format!(
            "{}: the parent of --output-dir must be a real directory",
            shown(&parent)
        )));
    }
    if md.uid() != euid || md.mode() & 0o022 != 0 {
        return Err(usage(format!(
            "{}: the parent of --output-dir must be owned by you and not writable by group or others",
            shown(&parent)
        )));
    }
    Ok(parent)
}

/// `sinter secrets restore-recipe` (production: fixed allow-list path and
/// signal handling).
pub fn restore_recipe(args: &RestoreArgs, io: &mut Io<'_>) -> Result<u8> {
    let _signals = SignalGuard::install();
    restore_recipe_with(args, io, &AllowListSource::production())
}

/// [`restore_recipe`] with an explicit allow-list source (crate-private seam).
/// The result of the restore and the cleanup of its staging directory are
/// separate facts (C-20): a staging directory that could not be removed is
/// added to the error, and a handled interruption says whether it was.
pub(crate) fn restore_recipe_with(
    args: &RestoreArgs,
    io: &mut Io<'_>,
    allow: &AllowListSource,
) -> Result<u8> {
    STAGING_CLEANUP.with(|c| c.borrow_mut().take());
    let result = restore_recipe_body(args, io, allow);
    let cleanup = STAGING_CLEANUP.with(|c| c.borrow_mut().take());
    match (result, cleanup) {
        (Err(mut e), Some(Err(left))) => {
            e.message = format!("{}; {}", e.message, left);
            Err(e)
        }
        (Err(mut e), Some(Ok(()))) if e.message == INTERRUPTED_MESSAGE => {
            e.message = format!("{}; the staging directory was removed", e.message);
            Err(e)
        }
        // A success never leaves an armed staging directory; should one have
        // been left, the run does not end as a plain success.
        (Ok(_), Some(Err(left))) => Err(failure(left)),
        (r, _) => r,
    }
}

fn restore_recipe_body(args: &RestoreArgs, io: &mut Io<'_>, allow: &AllowListSource) -> Result<u8> {
    // ---- usage checks, before anything is opened ----
    let exp_sha = match &args.expect_sha256 {
        Some(s) if is_hex(s, 64) => Some(s.to_ascii_lowercase()),
        Some(_) => return Err(usage("--expect-sha256 must be 64 hexadecimal characters")),
        None => None,
    };
    let exp_id = match &args.expect_artifact_id {
        Some(s) if is_hex(s, 32) => Some(s.to_ascii_lowercase()),
        Some(_) => {
            return Err(usage(
                "--expect-artifact-id must be 32 hexadecimal characters",
            ))
        }
        None => None,
    };
    if exp_sha.is_none() && exp_id.is_none() {
        return Err(usage(
            "restore-recipe requires --expect-sha256 (the ciphertext digest recorded at collection) or --expect-artifact-id; nothing was decrypted",
        ));
    }
    if !crate::document::valid_name(&args.target_host) {
        return Err(usage("--target-host must be an inventory host label"));
    }
    let requested_purpose = match args.secret_purpose.as_deref() {
        None => None,
        Some("restore") => Some(Purpose::Restore),
        Some("deploy") => Some(Purpose::Deploy),
        Some(_) => return Err(usage("--secret-purpose must be restore or deploy")),
    };
    let existing_only = match args.users.as_deref() {
        None => false,
        Some("existing-only") => true,
        Some(_) => return Err(usage("--users accepts only existing-only")),
    };
    if let Some(k) = &args.confirm_source_host_key {
        if !valid_fingerprint(k) {
            return Err(usage(
                "--confirm-source-host-key must be an OpenSSH SHA256:… fingerprint",
            ));
        }
    }
    if let Some(k) = &args.rebuilt_host_recovery {
        if !valid_fingerprint(k) {
            return Err(usage(
                "--rebuilt-host-recovery must be the OpenSSH SHA256:… fingerprint of the rebuilt target's current SSH host key",
            ));
        }
    }
    for s in &args.select {
        if !cf::valid_path(s) {
            return Err(usage("--select must name normalized absolute source paths"));
        }
    }
    let paths = PathMap::parse(&args.map_path)?;
    let owners = parse_name_map(&args.map_owner, "owner")?;
    let groups = parse_name_map(&args.map_group, "group")?;
    let recipients = parse_recipients(args)?;
    let parent = check_output(&args.output_dir, io.env.euid)?;

    // ---- step 1: harden, open, pin, sidecar ----
    if !secrets::harden_process() {
        return Err(failure(
            "process hardening (core dumps / tracing) could not be applied; refusing to decrypt",
        ));
    }
    let mut f = open_artifact(&args.file, io.env.euid)?;
    let (digest, bytes) = digest_file(&mut f)?;
    if let Some(e) = &exp_sha {
        if *e != digest {
            return Err(usage(
                "the artifact's ciphertext digest does not match --expect-sha256 (a different or substituted artifact); nothing was decrypted",
            ));
        }
    }
    let sidecar = read_sidecar(&args.file)?;
    if let Some(s) = &sidecar {
        if s.ciphertext_sha256 != digest || s.ciphertext_bytes != bytes {
            return Err(usage(
                "the sidecar's ciphertext digest does not match the artifact; nothing was decrypted",
            ));
        }
    }

    // ---- step 2: allow-list, staging ----
    // Owner #6 D-7: re-encryption, like collection, goes only to recipients
    // of the root-owned allow-list, whatever the entries' classes (content
    // the rules cannot classify included); checked before anything is
    // decrypted.
    let allow_list = load_allow_list(allow)?;
    match &allow_list {
        AllowList::Absent => {
            return Err(usage(format!(
                "the root-owned recipient allow-list {} is required to re-encrypt an artifact; nothing was decrypted",
                ALLOW_LIST_PATH
            )))
        }
        AllowList::Present(set) => {
            if let Some(i) = recipients.iter().position(|r| !set.contains(&r.to_text())) {
                return Err(usage(format!(
                    "re-encryption recipient #{} is not in the recipient allow-list",
                    i + 1
                )));
            }
        }
    }
    let keys = load_keys(&args.identity, io)?;
    let staging = Staging::create(&parent)?;

    // ---- step 3: stream ----
    let mut reader = open_container(f, &keys)?;
    let mut ctx: Option<Ctx<'_>> = None;
    let mut planned: Vec<Planned> = Vec::new();
    let mut users: Vec<PlannedUser> = Vec::new();
    let mut exclusions: Vec<cf::Exclusion> = Vec::new();
    let mut pending_entry: Option<usize> = None;
    // MIG-R1 audit B-02: what the content rule saw in each hard-link head
    // (private key content, public key equal to the source host key), so a
    // member, which carries no data, gets the same rule on its own target.
    let mut head_content: BTreeMap<u64, crate::collect_class::ContentFacts> = BTreeMap::new();
    let mut pending_user: Option<usize> = None;
    let mut secret_digests: BTreeMap<String, String> = BTreeMap::new();
    let encrypt_to =
        |data: &[u8], rel: &str, digests: &mut BTreeMap<String, String>| -> Result<()> {
            let ct = secrets::encrypt_to_recipients(data, &recipients)
                .map_err(|e| failure(format!("cannot re-encrypt: {}", e)))?;
            staging.write(rel, &ct)?;
            digests.insert(rel.to_string(), cf::hex(&sha2_digest(&ct)));
            Ok(())
        };
    while let Some(rec) = reader.next_record().map_err(format_error)? {
        check_interrupted()?;
        match rec {
            Record::Header(h) => {
                let h = *h;
                if let Some(id) = &exp_id {
                    if !ct_eq(id.as_bytes(), h.artifact_id.as_bytes()) {
                        return Err(usage(
                            "the artifact's id does not match --expect-artifact-id; nothing was written",
                        ));
                    }
                }
                if let Some(s) = &sidecar {
                    if s.artifact_id != h.artifact_id {
                        return Err(usage(
                            "the sidecar's artifact_id does not match the artifact; nothing was written",
                        ));
                    }
                }
                let purpose = match (h.purpose, requested_purpose) {
                    (Purpose::Deploy, Some(Purpose::Restore)) => return Err(usage(
                        "--secret-purpose restore cannot widen an artifact collected for deploy",
                    )),
                    (p, None) => p,
                    (_, Some(r)) => r,
                };
                ctx = Some(Ctx {
                    args,
                    purpose,
                    header: h,
                    paths: paths.clone(),
                    owners: owners.clone(),
                    groups: groups.clone(),
                    select_hits: vec![false; args.select.len()],
                });
            }
            Record::Entry(e) => {
                let c = ctx
                    .as_mut()
                    .ok_or_else(|| usage("the artifact is invalid: no header"))?;
                let p = c.decide(&e);
                planned.push(p);
                if e.carries_data() {
                    pending_entry = Some(planned.len() - 1);
                }
            }
            Record::Data(d) => {
                let i = pending_entry
                    .take()
                    .ok_or_else(|| usage("the artifact is invalid: unexpected data"))?;
                let c = ctx
                    .as_mut()
                    .ok_or_else(|| usage("the artifact is invalid: no header"))?;
                if planned[i].dropped.is_none() {
                    // Content rule (MIG-R1 CA-1/CA-2): the one content rule
                    // of collection, on the source and on the target path;
                    // a raised class re-runs every refusal.
                    let fp = c.header.source.ssh_host_key_sha256.clone();
                    let facts = crate::collect_class::content_facts(&d, fp.as_deref());
                    head_content.insert(planned[i].entry.index, facts);
                    let by_content = stricter(
                        crate::collect_class::class_from_facts(&planned[i].entry.path, facts),
                        crate::collect_class::class_from_facts(&planned[i].target, facts),
                    );
                    let raised = stricter(planned[i].class, by_content);
                    if raised != planned[i].class {
                        planned[i].class = raised;
                        let p = &planned[i];
                        let again = c.drop_reason(p);
                        planned[i].dropped = again;
                    }
                }
                if planned[i].dropped.is_none() {
                    let rel = format!("secrets/{}.age", planned[i].entry.index);
                    encrypt_to(&d, &rel, &mut secret_digests)?;
                    planned[i].secret = Some(rel);
                }
                drop(d);
            }
            Record::Account(a) => {
                // The recipe is a template (P0 audit LOW-3): an account field
                // with template braces would inject an expression, as a path
                // would. Real homes and shells never carry them.
                if has_braces(&a.home) || has_braces(&a.shell) {
                    return Err(usage(format!(
                        "the artifact is invalid: the home or shell of account #{} contains template braces",
                        users.len()
                    )));
                }
                users.push(PlannedUser {
                    account: *a,
                    secret: None,
                });
                if users.last().map(|u| u.account.state) == Some(AccountState::Hash) {
                    pending_user = Some(users.len() - 1);
                }
            }
            Record::Hash(h) => {
                let i = pending_user
                    .take()
                    .ok_or_else(|| usage("the artifact is invalid: unexpected hash"))?;
                let c = ctx
                    .as_ref()
                    .ok_or_else(|| usage("the artifact is invalid: no header"))?;
                if c.purpose == Purpose::Restore && !existing_only && !uid0_alias(&users[i].account)
                {
                    // The carried hash must be one `password_hash` accepts
                    // (no lock prefix: the lock travels as `locked`).
                    crate::passwd_hash::parse_secret(&h).map_err(|_| {
                        usage(format!(
                            "the artifact is invalid: the carried hash of account #{} is not a supported crypt string",
                            i
                        ))
                    })?;
                    let rel = format!("secrets/user-{}.age", i);
                    encrypt_to(&h, &rel, &mut secret_digests)?;
                    users[i].secret = Some(rel);
                }
                drop(h);
            }
            Record::Exclusion(x) => exclusions.push(*x),
            Record::Trailer(_) => {}
        }
    }
    let trailer = reader.finish().map_err(format_error)?;
    check_interrupted()?;
    let mut ctx = ctx.ok_or_else(|| usage("the artifact is invalid: no header"))?;
    // MIG-R1 audit B-02: a hard-link member is classified by its head's
    // content on its own source and target paths; a raised class re-runs
    // every refusal (a member mapped under /etc/ssh is a host identity).
    for p in &mut planned {
        let Some(h) = p.entry.hardlink_of else {
            continue;
        };
        if p.dropped.is_some() {
            continue;
        }
        let Some(&facts) = head_content.get(&h) else {
            continue;
        };
        let by_content = stricter(
            crate::collect_class::class_from_facts(&p.entry.path, facts),
            crate::collect_class::class_from_facts(&p.target, facts),
        );
        let raised = stricter(p.class, by_content);
        if raised != p.class {
            p.class = raised;
            let again = ctx.drop_reason(p);
            p.dropped = again;
        }
    }
    if let Some(i) = ctx.select_hits.iter().position(|h| !h) {
        return Err(usage(format!(
            "--select #{} matches no entry of the artifact; nothing was written",
            i + 1
        )));
    }

    // ---- step 4: cross-entry checks ----
    let header = ctx.header.clone();
    let purpose = ctx.purpose;
    cross_checks(&mut planned, &header, &users);
    for p in &mut planned {
        if p.dropped.is_some() {
            if let Some(rel) = p.secret.take() {
                staging.remove(&rel);
                secret_digests.remove(&rel);
            }
        }
    }
    // Hard-link members share the head's secret.
    let heads: BTreeMap<u64, Option<String>> = planned
        .iter()
        .filter(|p| p.entry.kind == Kind::File && p.entry.hardlink_of.is_none())
        .map(|p| (p.entry.index, p.secret.clone()))
        .collect();
    for p in &mut planned {
        if let (None, Some(h)) = (&p.dropped, p.entry.hardlink_of) {
            match heads.get(&h).cloned().flatten() {
                Some(s) => p.secret = Some(s),
                None => p.dropped = Some(Refusal::HardlinkHeadNotRestored),
            }
        }
    }
    // F-12: a uid 0 account under another name than root is never emitted.
    let kept_users: Vec<&PlannedUser> = if purpose == Purpose::Restore && !existing_only {
        users.iter().filter(|u| !uid0_alias(&u.account)).collect()
    } else {
        Vec::new()
    };

    // Host identity binding (design §8.4, R1 M-4).
    let host_identity = planned
        .iter()
        .any(|p| p.dropped.is_none() && p.class == Class::HostIdentity);
    let mut machine_ref: Option<String> = None;
    if host_identity {
        if header.source.host_label_generic {
            return Err(usage(
                "host identity entries cannot be restored from an artifact collected under a generic host label",
            ));
        }
        if args.target_host != header.source.host_label {
            return Err(usage(
                "host identity entries are restored only with --target-host equal to the source host label",
            ));
        }
        let recorded = header
            .source
            .ssh_host_key_sha256
            .as_deref()
            .ok_or_else(|| {
                usage("host identity entries need a recorded source SSH host key; none is recorded")
            })?;
        match &args.confirm_source_host_key {
            None => {
                return Err(usage(
                    "host identity entries require --confirm-source-host-key SHA256:… equal to the recorded source key (see `sinter secrets inspect`)",
                ))
            }
            Some(k) if k != recorded => {
                return Err(usage(
                    "--confirm-source-host-key does not match the recorded source SSH host key",
                ))
            }
            Some(_) => {}
        }
        // MIG-R1 F-04/F-08: two separate paths. Same host (default): the
        // recorded machine-id is required and bound at plan time. Rebuilt
        // host (`--rebuilt-host-recovery`): the recipe is pinned to the
        // target's current host key as the operator verified it; machine-id
        // is not compared (a rebuilt host has a new one).
        match &args.rebuilt_host_recovery {
            Some(t) if t == recorded => {
                return Err(usage(
                    "--rebuilt-host-recovery names the recorded source host key: the target still has the source key, so restore it on the same-host path (without --rebuilt-host-recovery)",
                ))
            }
            Some(_) => {}
            None => {
                let m = header.source.machine_id.as_ref().ok_or_else(|| {
                    usage("host identity entries need the recorded source machine-id for a same-host restore; none is recorded")
                })?;
                let mut v = Zeroizing::new(m.as_bytes().to_vec());
                v.push(b'\n');
                let rel = "secrets/source-machine-id.age".to_string();
                encrypt_to(&v, &rel, &mut secret_digests)?;
                machine_ref = Some(rel);
            }
        }
    } else if args.rebuilt_host_recovery.is_some() {
        return Err(usage(
            "--rebuilt-host-recovery is used only when host identity entries are restored; none is",
        ));
    }

    // ---- step 5: recipe and report ----
    let out = Output {
        args,
        header: &header,
        trailer: &trailer,
        purpose,
        planned: &planned,
        users: &kept_users,
        all_users: &users,
        exclusions: &exclusions,
        digest: &digest,
        pin_sha: exp_sha.is_some(),
        pin_id: exp_id.is_some(),
        machine_ref: machine_ref.as_deref(),
        secret_digests: &secret_digests,
        existing_only,
    };
    let (recipe, report, privileged) = out.render();
    staging.write(RECIPE_FILE, recipe.as_bytes())?;
    staging.write(REPORT_FILE, report.as_bytes())?;

    // ---- step 6: round trip, publish ----
    crate::model::load_model(&staging.path.join(RECIPE_FILE)).map_err(|e| {
        failure(format!(
            "the generated restore recipe does not load ({}); nothing was published",
            e.message
        ))
    })?;
    check_interrupted()?;
    let mut staging = staging;
    rename_dir_noreplace(&staging.path, &args.output_dir).map_err(|e| {
        failure(format!(
            "cannot publish {} without replacing anything: {}; nothing was published",
            shown(&args.output_dir),
            e.kind()
        ))
    })?;
    staging.armed = false;

    // ---- summary (stderr) ----
    if let Some(b) = partial_banner(&trailer) {
        line(io, &b);
    }
    if !privileged.is_empty() {
        line(io, "NEW PRIVILEGED PATHS:");
        for p in &privileged {
            line(io, &format!("  {}", p));
        }
    }
    if exp_sha.is_some() {
        note(io, SHA_PIN_NOTE);
    } else {
        note(io, AUTHENTICITY_NOT_CHECKED);
    }
    for x in &exclusions {
        let who = x
            .path
            .as_deref()
            .or(x.user.as_deref())
            .unwrap_or("(unnamed)");
        line(
            io,
            &format!(
                "collection {} {}: {}",
                if x.failed { "failed" } else { "excluded" },
                who,
                x.reason.as_str()
            ),
        );
    }
    for p in planned.iter().filter(|p| p.dropped.is_some()) {
        if p.dropped == Some(Refusal::NotSelected) {
            continue;
        }
        line(
            io,
            &format!(
                "not restored {}: {}",
                p.entry.path,
                p.dropped.map(Refusal::as_str).unwrap_or("")
            ),
        );
    }
    if purpose == Purpose::Restore && !existing_only {
        for u in users.iter().filter(|u| uid0_alias(&u.account)) {
            line(
                io,
                &format!(
                    "not restored account {}: {}: {}",
                    u.account.name, UID0_ALIAS_REFUSAL, UID0_ALIAS_NOTE
                ),
            );
        }
    }
    let kept = planned.iter().filter(|p| p.dropped.is_none()).count();
    note(
        io,
        &format!(
            "candidate restore recipe written to {} ({} entries, {} users); it restores nothing by itself: review it with `sinter plan`",
            shown(&args.output_dir.join(RECIPE_FILE)),
            kept,
            kept_users.len()
        ),
    );
    note(io, RESIDUE_NOTE);
    Ok(0)
}

fn sha2_digest(b: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(b).to_vec()
}

/// Cross-entry checks (design §11.1 step 4): unique targets, parent present,
/// parents are directories, `.ssh` owner = home owner where known.
fn cross_checks(planned: &mut [Planned], header: &Header, users: &[PlannedUser]) {
    // Parent present (source structure).
    let mut by_src: BTreeMap<String, usize> = BTreeMap::new();
    for i in 0..planned.len() {
        let e = &planned[i].entry;
        let root = header
            .selections
            .roots
            .get(e.root as usize)
            .cloned()
            .unwrap_or_default();
        if planned[i].dropped.is_none() && e.path != root {
            let parent = cf::parent_of(&e.path).to_string();
            match by_src.get(&parent) {
                Some(&j)
                    if planned[j].dropped.is_none()
                        || planned[j].dropped == Some(Refusal::NotSelected) => {}
                Some(_) => planned[i].dropped = Some(Refusal::ParentNotRestored),
                None => {}
            }
        }
        by_src.insert(planned[i].entry.path.clone(), i);
    }
    // Unique targets and parents that are directories.
    let mut by_target: BTreeMap<String, usize> = BTreeMap::new();
    for (i, p) in planned.iter_mut().enumerate() {
        if p.dropped.is_some() {
            continue;
        }
        if by_target.contains_key(&p.target) {
            p.dropped = Some(Refusal::DuplicateTarget);
            continue;
        }
        by_target.insert(p.target.clone(), i);
    }
    for i in 0..planned.len() {
        if planned[i].dropped.is_some() {
            continue;
        }
        let tp = cf::parent_of(&planned[i].target).to_string();
        if let Some(&j) = by_target.get(&tp) {
            if planned[j].entry.kind != Kind::Dir || planned[j].dropped.is_some() {
                planned[i].dropped = Some(Refusal::TypeClash);
            }
        }
    }
    // `.ssh` owner must be the owner of the home directory (after mapping),
    // where the home owner is known offline (a restored home directory entry
    // or a carried account whose home is that directory).
    let home_owner = |home: &str, planned: &[Planned]| -> Option<String> {
        if let Some(p) = planned
            .iter()
            .find(|p| p.target == home && p.entry.kind == Kind::Dir && p.dropped.is_none())
        {
            return Some(p.owner.clone());
        }
        users
            .iter()
            .find(|u| u.account.home == home)
            .map(|u| u.account.name.clone())
    };
    let mut drops = Vec::new();
    for (i, p) in planned.iter().enumerate() {
        if p.dropped.is_some() || p.entry.kind == Kind::Symlink {
            continue;
        }
        let comps: Vec<&str> = p.target[1..].split('/').collect();
        if let Some(k) = comps.iter().position(|c| *c == ".ssh") {
            let home = if k == 0 {
                "/".to_string()
            } else {
                format!("/{}", comps[..k].join("/"))
            };
            if let Some(o) = home_owner(&home, planned) {
                if o != p.owner {
                    drops.push(i);
                }
            }
        }
    }
    for i in drops {
        planned[i].dropped = Some(Refusal::SshOwnerMismatch);
    }
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

struct Output<'a> {
    args: &'a RestoreArgs,
    header: &'a Header,
    trailer: &'a Trailer,
    purpose: Purpose,
    planned: &'a [Planned],
    users: &'a [&'a PlannedUser],
    all_users: &'a [PlannedUser],
    exclusions: &'a [cf::Exclusion],
    digest: &'a str,
    pin_sha: bool,
    pin_id: bool,
    machine_ref: Option<&'a str>,
    secret_digests: &'a BTreeMap<String, String>,
    existing_only: bool,
}

fn res_id(p: &Planned) -> String {
    format!("entry_{}", p.entry.index)
}

impl Output<'_> {
    fn privileged_users(&self) -> Vec<String> {
        use crate::operate::policy::PRIVILEGED_GROUPS;
        self.users
            .iter()
            .filter(|u| {
                u.account.uid == 0
                    || u.account
                        .group
                        .as_deref()
                        .is_some_and(|g| PRIVILEGED_GROUPS.contains(&g))
            })
            .map(|u| format!("user {} (uid {})", u.account.name, u.account.uid))
            .collect()
    }

    /// F-12: the uid 0 accounts not named root that a restore recipe in
    /// create mode leaves out.
    fn refused_uid0_aliases(&self) -> Vec<String> {
        if self.purpose != Purpose::Restore || self.existing_only {
            return Vec::new();
        }
        self.all_users
            .iter()
            .filter(|u| uid0_alias(&u.account))
            .map(|u| u.account.name.clone())
            .collect()
    }

    fn render(&self) -> (String, String, Vec<String>) {
        let kept: Vec<&Planned> = self
            .planned
            .iter()
            .filter(|p| p.dropped.is_none())
            .collect();
        let mut privileged: Vec<String> = kept
            .iter()
            .filter(|p| privileged_path(&p.target))
            .map(|p| p.target.clone())
            .collect();
        privileged.extend(self.privileged_users());
        let on_conflict = if self.args.allow_overwrite {
            "replace"
        } else {
            "refuse"
        };
        let pin = match (self.pin_sha, self.pin_id) {
            (true, true) => "expect_sha256+expect_artifact_id",
            (true, false) => "expect_sha256",
            _ => "expect_artifact_id",
        };

        // ---- recipe ----
        let mut y = String::new();
        if let Some(b) = partial_banner(self.trailer) {
            y.push_str(&format!("# {}\n", b));
        }
        y.push_str("# NEW PRIVILEGED PATHS:\n");
        if privileged.is_empty() {
            y.push_str("#   (none)\n");
        }
        for p in &privileged {
            y.push_str(&format!("#   {}\n", cmt(p)));
        }
        let aliases = self.refused_uid0_aliases();
        if !aliases.is_empty() {
            y.push_str(&format!("# ACCOUNTS NOT RESTORED ({}):\n", UID0_ALIAS_NOTE));
            for a in &aliases {
                y.push_str(&format!("#   user {} (uid 0)\n", cmt(a)));
            }
        }
        y.push_str("#\n# Sinter candidate restore recipe (generated by `sinter secrets restore-recipe`).\n");
        y.push_str(
            "# It has NOT been applied. Review it with `sinter plan` before `sinter apply`.\n",
        );
        y.push_str(&format!(
            "# source host label: {}\n# target host: {}\n# artifact_id: {}\n# ciphertext_sha256: {}\n# purpose: {}\n# pin: {}\n",
            cmt(&self.header.source.host_label),
            self.args.target_host,
            cmt(&self.header.artifact_id),
            self.digest,
            self.purpose.as_str(),
            pin
        ));
        if let Some(t) = &self.args.rebuilt_host_recovery {
            y.push_str(&format!(
                "# REBUILT-HOST RECOVERY: host identity entries are bound to the rebuilt target's current SSH host key {} (as verified by the operator); machine-id is not compared and the same-host identity is not proven cryptographically\n",
                t
            ));
        }
        if !self.pin_sha {
            y.push_str(&format!("# {}\n", AUTHENTICITY_NOT_CHECKED));
        }
        y.push_str(&format!("# {}\n", NO_SENDER_AUTH));
        y.push_str("# not preserved: mtime, hard links (independent copies), ACLs, xattrs, SELinux labels, file capabilities\n");
        y.push_str("# re-encrypted secrets (SHA-256 of each .age file):\n");
        for (f, d) in self.secret_digests {
            y.push_str(&format!("#   {}  {}\n", d, f));
        }
        y.push_str("version: 1\n");
        y.push_str(&format!(
            "targets:\n  hosts: [{}]\n",
            q(&self.args.target_host)
        ));
        let header_len = y.len();
        y.push_str("resources:\n");
        let resources_start = y.len();
        let mut groups_done: BTreeMap<String, String> = BTreeMap::new();
        let mut user_ids: BTreeMap<String, String> = BTreeMap::new();
        let today = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| (d.as_secs() / 86_400) as i64);
        for (i, u) in self.users.iter().enumerate() {
            let a = &u.account;
            let mut deps = Vec::new();
            if let Some(g) = a.group.as_ref().filter(|_| a.gid != 0) {
                if let Some(id) = groups_done.get(g) {
                    deps.push(id.clone());
                } else {
                    let id = format!("group_{}", i);
                    y.push_str(&format!(
                        "  - id: {}\n    type: group\n    with:\n      name: {}\n      gid: {}\n",
                        id,
                        q(g),
                        a.gid
                    ));
                    groups_done.insert(g.clone(), id.clone());
                    deps.push(id);
                }
            }
            let id = format!("user_{}", i);
            y.push_str(&format!("  - id: {}\n    type: user\n", id));
            if !deps.is_empty() {
                y.push_str(&format!("    depends_on: [{}]\n", deps.join(", ")));
            }
            y.push_str("    with:\n");
            y.push_str(&format!("      name: {}\n", q(&a.name)));
            // uid 0 cannot be declared; the account exists and plan refuses
            // the expiry fence for it (design §7.3, R2 RH-1 (c)).
            if a.uid != 0 {
                y.push_str(&format!("      uid: {}\n", a.uid));
            }
            if let Some(g) = &a.group {
                y.push_str(&format!("      group: {}\n", q(g)));
            }
            y.push_str(&format!(
                "      home: {}\n      shell: {}\n",
                q(&a.home),
                q(&a.shell)
            ));
            if let Some(s) = &u.secret {
                let ag = &a.shadow_aging;
                let v = |x: Option<i64>| x.map(|n| n.to_string()).unwrap_or_else(|| "null".into());
                // An expired account stays expired, in the form apply accepts
                // for it. PAM reads day 0 as expired too; a day after the
                // year 9999 never comes.
                let expire = ag.expire_date.filter(|d| *d <= crate::accounts::LAST_DAY);
                let expired = expire.is_some_and(|d| d <= today);
                y.push_str(&format!("      password_hash: {{ secret: {} }}\n", q(s)));
                y.push_str(&format!("      password_locked: {}\n", a.locked));
                y.push_str(&format!(
                    "      password_aging: {{ last_change: {}, min_days: {}, max_days: {}, warn_days: {}, inactive_days: {}{} }}\n",
                    v(ag.last_change),
                    v(ag.min_days),
                    v(ag.max_days),
                    v(ag.warn_days),
                    v(ag.inactive_days),
                    if expired {
                        String::new()
                    } else {
                        format!(", expire_date: {}", v(expire))
                    }
                ));
                if expired {
                    y.push_str("      expires: expired\n");
                }
            }
            user_ids.insert(a.name.clone(), id);
        }
        let by_target: BTreeMap<&str, &Planned> =
            kept.iter().map(|p| (p.target.as_str(), *p)).collect();
        for p in &kept {
            let e = &p.entry;
            let mut deps: Vec<String> = Vec::new();
            if let Some(par) = by_target.get(cf::parent_of(&p.target)) {
                deps.push(res_id(par));
            }
            if e.kind != Kind::Symlink {
                if let Some(u) = user_ids.get(&p.owner) {
                    deps.push(u.clone());
                }
                if let Some(g) = groups_done.get(&p.group) {
                    if !deps.contains(g) {
                        deps.push(g.clone());
                    }
                }
            }
            let ty = match e.kind {
                Kind::File => "file",
                Kind::Dir => "directory",
                Kind::Symlink => "link",
            };
            y.push_str(&format!("  - id: {}\n    type: {}\n", res_id(p), ty));
            if e.kind == Kind::File {
                y.push_str("    sensitive: true\n");
            }
            if !deps.is_empty() {
                y.push_str(&format!("    depends_on: [{}]\n", deps.join(", ")));
            }
            y.push_str("    with:\n");
            y.push_str(&format!("      path: {}\n", q(&p.target)));
            match e.kind {
                Kind::File => {
                    let s = p.secret.as_deref().unwrap_or("");
                    y.push_str(&format!("      content: {{ secret: {} }}\n", q(s)));
                }
                Kind::Symlink => {
                    y.push_str(&format!(
                        "      target: {}\n",
                        q(e.link_target.as_deref().unwrap_or(""))
                    ));
                }
                Kind::Dir => {}
            }
            if e.kind != Kind::Symlink {
                let mode = if self.args.allow_setid {
                    e.mode_bits()
                } else {
                    e.mode_bits() & !0o6000
                };
                y.push_str(&format!(
                    "      owner: {}\n      group: {}\n      mode: {}\n",
                    q(&p.owner),
                    q(&p.group),
                    q(&format!("{:04o}", mode))
                ));
            }
            // Owner #72 (§10.1): with --selinux-relabel the relabel roots'
            // file/directory resources are audit-managed for their SELinux
            // type. The marking fixes nothing by itself; the relabel_N
            // command below is the only relabel operation.
            if self.args.selinux_relabel && e.kind != Kind::Symlink {
                y.push_str("      selinux_relabel: true\n");
            }
            if p.class == Class::HostIdentity {
                let fp = self
                    .header
                    .source
                    .ssh_host_key_sha256
                    .as_deref()
                    .unwrap_or("");
                match &self.args.rebuilt_host_recovery {
                    None => y.push_str(&format!(
                        "      source_host: {{ ssh_host_key_sha256: {}, machine_id: {} }}\n",
                        q(fp),
                        self.machine_ref.map(q).unwrap_or_else(|| "null".into())
                    )),
                    Some(t) => y.push_str(&format!(
                        "      source_host: {{ ssh_host_key_sha256: {}, machine_id: null, recovery: {{ target_ssh_host_key_sha256: {} }} }}\n",
                        q(fp),
                        q(t)
                    )),
                }
            }
            y.push_str(&format!("      on_conflict: {}\n", on_conflict));
        }
        if self.args.selinux_relabel {
            let roots: BTreeSet<String> = kept
                .iter()
                .filter(|p| !by_target.contains_key(cf::parent_of(&p.target)))
                .map(|p| p.target.clone())
                .collect();
            for (i, r) in roots.iter().enumerate() {
                let deps: Vec<String> = kept
                    .iter()
                    .filter(|p| cf::is_at_or_below(&p.target, r))
                    .map(|p| res_id(p))
                    .collect();
                // Owner #73 (design §10.1): name exactly the managed
                // (marked, non-link) targets as non-recursive operands, so
                // unmanaged files under the root are never relabelled.
                let operands: BTreeSet<String> = kept
                    .iter()
                    .filter(|p| cf::is_at_or_below(&p.target, r) && p.entry.kind != Kind::Symlink)
                    .map(|p| p.target.clone())
                    .collect();
                if operands.is_empty() {
                    continue;
                }
                let operand_args: Vec<String> = operands.iter().map(|p| q(p)).collect();
                y.push_str(&format!(
                    "  - id: relabel_{}\n    type: command\n    depends_on: [{}]\n    with:\n      program: \"/usr/sbin/restorecon\"\n      args: [\"-v\", \"--\", {}]\n      changed_when: 'result.stdout != \"\"'\n",
                    i,
                    deps.join(", "),
                    operand_args.join(", ")
                ));
            }
        }

        if y.len() == resources_start {
            y.truncate(header_len);
            y.push_str("resources: []\n");
        }

        // ---- report ----
        let mut reasons: BTreeMap<&'static str, u64> = BTreeMap::new();
        for x in self.exclusions {
            *reasons.entry(x.reason.as_str()).or_default() += 1;
        }
        let entries: Vec<serde_json::Value> = self
            .planned
            .iter()
            .filter(|p| p.dropped != Some(Refusal::NotSelected))
            .map(|p| {
                let e = &p.entry;
                let mut np = vec!["mtime"];
                if e.hardlink_of.is_some() {
                    np.push("hardlink");
                }
                if e.acl_access.is_some() || e.acl_default.is_some() {
                    np.push("acl");
                }
                if !e.xattrs.is_empty() {
                    np.push("xattrs");
                }
                if e.selinux.is_some() {
                    np.push("selinux");
                }
                if e.capability_present {
                    np.push("capability");
                }
                if e.mode_bits() & 0o6000 != 0 && !self.args.allow_setid {
                    np.push("setid");
                }
                let mut flags = Vec::new();
                if let Some(t) = &e.link_target {
                    if t.starts_with('/') {
                        flags.push("absolute_link_target");
                    }
                    let root = self
                        .header
                        .selections
                        .roots
                        .get(e.root as usize)
                        .cloned()
                        .unwrap_or_default();
                    let resolved = if t.starts_with('/') {
                        t.clone()
                    } else {
                        format!("{}/{}", cf::parent_of(&e.path), t)
                    };
                    if !lexically_inside(&resolved, &root) {
                        flags.push("link_target_outside_root");
                    }
                }
                if privileged_path(&p.target) {
                    flags.push("privileged_path");
                }
                serde_json::json!({
                    "index": e.index,
                    "kind": kind_str(e.kind),
                    "class": p.class.as_str(),
                    "source_path": e.path,
                    "target_path": p.target,
                    "mapping_applied": p.mapped,
                    "resource": if p.dropped.is_none() { Some(res_id(p)) } else { None },
                    "refused": p.dropped.map(Refusal::as_str),
                    "not_preserved": np,
                    "flags": flags,
                })
            })
            .collect();
        let users_json: Vec<serde_json::Value> = self
            .all_users
            .iter()
            .map(|u| {
                let a = &u.account;
                // The recipe numbers the emitted users (`user_N`), which F-12
                // makes a subset of the artifact's accounts.
                let pos = self.users.iter().position(|k| std::ptr::eq(*k, u));
                let emitted = pos.is_some();
                serde_json::json!({
                    "name": a.name,
                    "uid": a.uid,
                    "resource": pos.map(|i| format!("user_{}", i)),
                    "refused": (uid0_alias(a) && self.purpose == Purpose::Restore && !self.existing_only)
                        .then_some(UID0_ALIAS_REFUSAL),
                    "state": state_str(a.state),
                    "password": match (a.state, emitted && u.secret.is_some()) {
                        (AccountState::Hash, true) => "hash restored under the expiry fence",
                        (AccountState::Hash, false) => "hash not restored",
                        (AccountState::Empty, _) => "empty password not carried (authentication changes: the account has no password)",
                        (AccountState::NoPassword, _) => "no password (account created locked)",
                        (AccountState::UnsupportedFormat, _) => "unsupported hash format not carried (account created locked)",
                    },
                    "locked": a.locked,
                    "aging": aging_json(&a.shadow_aging),
                    "privileged": a.uid == 0 || a.group.as_deref().is_some_and(|g| crate::operate::policy::PRIVILEGED_GROUPS.contains(&g)),
                })
            })
            .collect();
        let overwrite: Vec<&str> = if self.args.allow_overwrite {
            kept.iter().map(|p| p.target.as_str()).collect()
        } else {
            Vec::new()
        };
        let report = serde_json::json!({
            "schema": "sinter-restore-report/1",
            "artifact_status": match self.trailer.status { Status::Complete => "complete", Status::Partial => "partial" },
            "failed_count": self.trailer.failed_count,
            "partial_banner": partial_banner(self.trailer),
            "privileged_paths": privileged,
            "artifact_id": self.header.artifact_id,
            "ciphertext_sha256": self.digest,
            "pin": pin,
            "authenticity": if self.pin_sha { SHA_PIN_NOTE } else { AUTHENTICITY_NOT_CHECKED },
            "sender_authenticity": NO_SENDER_AUTH,
            "source_host_label": self.header.source.host_label,
            "target_host": self.args.target_host,
            "host_identity_path": match &self.args.rebuilt_host_recovery {
                None => "same_host",
                Some(_) => "rebuilt_host_recovery",
            },
            "rebuilt_target_ssh_host_key_sha256": self.args.rebuilt_host_recovery,
            "purpose": self.purpose.as_str(),
            "on_conflict": on_conflict,
            "may_replace_paths": overwrite,
            "users_mode": if self.existing_only { "existing-only" } else { "create" },
            "collection_excluded_count": self.trailer.excluded_count,
            "collection_exclusion_reasons": reasons,
            "entries": entries,
            "users": users_json,
            "secrets": self.secret_digests.iter().map(|(f, d)| serde_json::json!({"file": f, "sha256": d})).collect::<Vec<_>>(),
            "warnings": [
                "the expiry fence: if apply fails after the account was expired, re-run apply after fixing the cause; do not lift the fence by hand with chage -E -1",
                BACKUP_SECRET_NOTE,
            ],
            "staging_note": RESIDUE_NOTE,
        });
        let report = serde_json::to_string_pretty(&report).unwrap_or_default() + "\n";
        (y, report, privileged)
    }
}

/// `path` (possibly with `.`/`..` components) lies lexically at or below
/// `root`.
fn lexically_inside(path: &str, root: &str) -> bool {
    let mut stack: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            x => stack.push(x),
        }
    }
    let norm = format!("/{}", stack.join("/"));
    cf::is_at_or_below(&norm, root)
}

#[cfg(test)]
#[path = "restore_recipe_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "restore_engine_tests.rs"]
mod engine_tests;
