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

/// The validate/plan warning when a declared `backup.paths` covers a secret
/// `file` (design §11.6, R1 L-4). A warning, not a refusal.
pub(crate) const BACKUP_SECRET_WARNING: &str =
    "backup copies the current target file in plaintext to the backup store before the secret is written";

/// Whether one of the declared backup paths equals or is an ancestor of
/// `path` (whole components).
pub(crate) fn backup_covers(backups: &[String], path: &str) -> bool {
    backups.iter().any(|b| {
        let b = if b.len() > 1 {
            b.trim_end_matches('/')
        } else {
            b.as_str()
        };
        b == "/" || cf::is_at_or_below(path, b)
    })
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
/// R2 RL-3): `{ ssh_host_key_sha256: "SHA256:…", machine_id: null |
/// <static secret reference> }`, only on a file whose `content` is a secret
/// reference. The machine-id reference is resolved at plan time.
pub(crate) fn validate_source_host(with: &BTreeMap<String, Value>, ctx: &str) -> Result<()> {
    let Some(v) = with.get("source_host") else {
        return Ok(());
    };
    let bad = |what: &str| SinterError::schema(format!("{}: source_host {}", ctx, what));
    let Value::Map(m) = v else {
        return Err(bad("must be a map"));
    };
    if m.len() != 2 || !m.contains_key("ssh_host_key_sha256") || !m.contains_key("machine_id") {
        return Err(bad(
            "must have exactly the keys ssh_host_key_sha256 and machine_id",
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
    match m.get("machine_id") {
        Some(Value::Null) => {}
        Some(Value::Str(s)) => {
            crate::secret_source::check_reference_text(s).map_err(&bad)?;
        }
        _ => return Err(bad("machine_id must be null or a secret file reference")),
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

/// The fixed path of the root-owned recipient allow-list. There is no option,
/// environment variable, MCP tool or serve profile that moves it; tests use
/// the crate-private seam [`AllowListSource::at`].
#[cfg(target_os = "macos")]
pub const ALLOW_LIST_PATH: &str = "/private/etc/sinter/discover-recipients";
#[cfg(not(target_os = "macos"))]
pub const ALLOW_LIST_PATH: &str = "/etc/sinter/discover-recipients";

const MAX_ALLOW_LIST_BYTES: usize = 64 * 1024;

/// Where the allow-list is read and which owner it must have. Production:
/// the fixed path, every component owned by root.
#[derive(Debug, Clone)]
pub(crate) struct AllowListSource {
    path: PathBuf,
    owner: u32,
    /// Components strictly above this directory are not checked (only the
    /// test seam sets it; production checks from `/`).
    trust_from: Option<PathBuf>,
}

impl AllowListSource {
    pub(crate) fn production() -> Self {
        AllowListSource {
            path: PathBuf::from(ALLOW_LIST_PATH),
            owner: 0,
            trust_from: None,
        }
    }

    /// Test seam: an injected path owned by `owner`, checked from
    /// `trust_from` downwards.
    #[cfg(test)]
    pub(crate) fn at(path: &Path, owner: u32, trust_from: &Path) -> Self {
        AllowListSource {
            path: path.to_path_buf(),
            owner,
            trust_from: Some(trust_from.to_path_buf()),
        }
    }
}

/// The allow-list, when present.
#[derive(Debug)]
pub(crate) enum AllowList {
    Absent,
    Present(BTreeSet<String>),
}

fn dir_fd(path: &Path) -> std::io::Result<std::os::fd::OwnedFd> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    Ok(f.into())
}

/// Load the allow-list (older design §11.7 checks): canonicalized once,
/// every component from the trust root down owned by the expected owner and
/// not group/other-writable, no ACL, a regular file of at most 64 KiB whose
/// non-comment lines are age recipients. Absent → [`AllowList::Absent`];
/// present but unusable → refused.
pub(crate) fn load_allow_list(src: &AllowListSource) -> Result<AllowList> {
    match std::fs::symlink_metadata(&src.path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(AllowList::Absent),
        Err(_) => {
            return Err(usage(
                "the recipient allow-list cannot be inspected; refusing (fail closed)",
            ))
        }
        Ok(_) => {}
    }
    let bad = |what: &str| usage(format!("the recipient allow-list is refused: {}", what));
    let canon = std::fs::canonicalize(&src.path).map_err(|_| bad("cannot be resolved"))?;
    let start = match &src.trust_from {
        Some(t) => std::fs::canonicalize(t).map_err(|_| bad("cannot be resolved"))?,
        None => PathBuf::from("/"),
    };
    if !canon.starts_with(&start) {
        return Err(bad("outside the trusted directory"));
    }
    // Components from the trust root down to the file itself.
    let mut chain: Vec<PathBuf> = canon
        .ancestors()
        .filter(|a| a.starts_with(&start))
        .map(Path::to_path_buf)
        .collect();
    chain.reverse();
    for (i, comp) in chain.iter().enumerate() {
        let md =
            std::fs::symlink_metadata(comp).map_err(|_| bad("a component cannot be inspected"))?;
        let last = i + 1 == chain.len();
        if md.file_type().is_symlink() {
            return Err(bad("a component is a symbolic link"));
        }
        if last && !md.file_type().is_file() {
            return Err(bad("not a regular file"));
        }
        if !last && !md.file_type().is_dir() {
            return Err(bad("a component is not a directory"));
        }
        if md.uid() != src.owner {
            return Err(bad("a component is not owned by the expected owner"));
        }
        if md.mode() & 0o022 != 0 {
            return Err(bad("a component is writable by group or others"));
        }
        // ACL: checked on the descriptor of the parent (or of `/`).
        let acl = match comp.parent() {
            Some(parent) if comp != Path::new("/") => {
                let name = comp
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| bad("a component name is not UTF-8"))?;
                let fd = dir_fd(parent).map_err(|_| bad("a component cannot be opened"))?;
                let d = crate::operate::fsx::Dir::from_fd(fd, shown(parent));
                crate::operate::fsx::has_acl(&d, Some(name))
            }
            _ => {
                let fd = dir_fd(comp).map_err(|_| bad("a component cannot be opened"))?;
                let d = crate::operate::fsx::Dir::from_fd(fd, shown(comp));
                crate::operate::fsx::has_acl(&d, None)
            }
        };
        match acl {
            Ok(false) => {}
            Ok(true) => return Err(bad("a component carries an ACL")),
            Err(_) => return Err(bad("the ACL of a component cannot be read")),
        }
    }
    let (bytes, md) =
        secrets_cli::read_regular(&canon, secrets_cli::Follow::No, MAX_ALLOW_LIST_BYTES)
            .map_err(|_| bad("cannot be read"))?;
    if md.uid() != src.owner || md.mode() & 0o022 != 0 || md.nlink() != 1 {
        return Err(bad("the opened file is not the checked one"));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| bad("not UTF-8"))?;
    let mut set = BTreeSet::new();
    for l in text.lines() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let mut r =
            secrets::parse_recipients(l).map_err(|_| bad("a line is not an age recipient"))?;
        if r.len() != 1 {
            return Err(bad("a line is not a single age recipient"));
        }
        set.insert(r.remove(0).to_text());
    }
    Ok(AllowList::Present(set))
}

// ---------------------------------------------------------------------------
// Target path rules
// ---------------------------------------------------------------------------

const SHADOW_BASES: &[&str] = &["shadow", "gshadow", "nshadow", "ngshadow"];
const SHADOW_SUFFIXES: &[&str] = &[
    "-",
    "~",
    ".bak",
    ".old",
    ".orig",
    ".save",
    ".sav",
    ".tmp",
    ".lock",
    ".rpmsave",
    ".rpmnew",
    ".rpmorig",
    ".dpkg-old",
    ".dpkg-new",
    ".dpkg-dist",
    ".dpkg-bak",
    ".cfsaved",
    ".ucf-old",
    ".ucf-dist",
];

fn shadow_suffix_ok(rest: &str) -> bool {
    if rest.is_empty() || SHADOW_SUFFIXES.contains(&rest) {
        return true;
    }
    if let Some(d) = rest.strip_prefix('.') {
        if !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
    }
    false
}

/// A shadow-family name (design §6.1 path rule): restore never writes one,
/// under any name mapping (minimal local copy of the collection rule; to be
/// merged with the collection's class module).
pub(crate) fn forbidden_shadow_path(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    if base == "opasswd" || base.starts_with("opasswd.") {
        return true;
    }
    if cf::is_at_or_below(path, "/var/backups") && base.contains("shadow") {
        return true;
    }
    if matches!(base, "passdb.tdb" | "secrets.tdb") {
        return true;
    }
    let mut b = base;
    for z in [".gz", ".xz", ".bz2", ".zst"] {
        if let Some(s) = b.strip_suffix(z) {
            b = s;
            break;
        }
    }
    SHADOW_BASES
        .iter()
        .any(|s| b.strip_prefix(s).is_some_and(shadow_suffix_ok))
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
    let base = path.rsplit('/').next().unwrap_or(path);
    if base.starts_with("authorized_keys") {
        return true;
    }
    for r in [
        "/root",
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
            return true;
        }
    }
    // /etc/cron* and /etc/ld.so.* (prefix of the component below /etc).
    if let Some(rest) = path.strip_prefix("/etc/") {
        let first = rest.split('/').next().unwrap_or("");
        if first.starts_with("cron") || first.starts_with("ld.so.") {
            return true;
        }
    }
    false
}

/// Path-based class at restore (fail closed: the stricter of the recorded
/// class and this one is used).
fn path_class(path: &str) -> Class {
    let base = path.rsplit('/').next().unwrap_or(path);
    if (cf::is_at_or_below(path, "/etc/ssh")
        && base.starts_with("ssh_host_")
        && base.ends_with("_key"))
        || path == "/etc/krb5.keytab"
    {
        return Class::HostIdentity;
    }
    let comps: Vec<&str> = path[1..].split('/').collect();
    let in_keydir = comps[..comps.len().saturating_sub(1)]
        .iter()
        .any(|c| *c == ".ssh" || *c == ".gnupg");
    let public = matches!(
        base,
        "authorized_keys"
            | "authorized_keys2"
            | "known_hosts"
            | "known_hosts.old"
            | "config"
            | "environment"
            | "rc"
    ) || base.ends_with(".pub");
    if in_keydir && !public {
        return Class::PrivateKey;
    }
    if base.starts_with("id_") && !base.ends_with(".pub") {
        return Class::PrivateKey;
    }
    for ext in [
        ".key",
        ".pem",
        ".p8",
        ".der",
        ".p12",
        ".pfx",
        ".jks",
        ".keystore",
    ] {
        if base.ends_with(ext) {
            return Class::PrivateKey;
        }
    }
    Class::Plain
}

/// Content markers of a private key (a subset of the collection's content
/// rules, used at restore to fail closed on a mislabelled entry).
fn content_is_private_key(data: &[u8]) -> bool {
    fn find(h: &[u8], n: &[u8]) -> bool {
        h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
    }
    (find(data, b"-----BEGIN") && find(data, b"PRIVATE KEY-----"))
        || find(data, b"-----BEGIN PGP PRIVATE KEY BLOCK-----")
        || find(data, b"PuTTY-User-Key-File-")
        || find(data, b"AGE-SECRET-KEY-1")
        || find(data, b"AGE-PLUGIN-")
        || data.starts_with(&[0x05, 0x02])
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

fn check_interrupted() -> Result<()> {
    if INTERRUPTED.load(Ordering::SeqCst) {
        return Err(failure(
            "interrupted; the staging directory was removed and nothing was published",
        ));
    }
    Ok(())
}

/// The staging directory; removed on drop unless published.
struct Staging {
    path: PathBuf,
    armed: bool,
}

impl Drop for Staging {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.path);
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
        let class = stricter(e.class, path_class(&e.path));
        let (target, mapped) = self.paths.apply(&e.path);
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
                if p.mapped {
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
pub(crate) fn restore_recipe_with(
    args: &RestoreArgs,
    io: &mut Io<'_>,
    allow: &AllowListSource,
) -> Result<u8> {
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
    let allow_list = load_allow_list(allow)?;
    if let AllowList::Present(set) = &allow_list {
        if let Some(i) = recipients.iter().position(|r| !set.contains(&r.to_text())) {
            return Err(usage(format!(
                "re-encryption recipient #{} is not in the recipient allow-list",
                i + 1
            )));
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
                    // Content rule: a mislabelled private key fails closed.
                    if planned[i].class == Class::Plain && content_is_private_key(&d) {
                        planned[i].class = Class::PrivateKey;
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
                if c.purpose == Purpose::Restore && !existing_only {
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
    let ctx = ctx.ok_or_else(|| usage("the artifact is invalid: no header"))?;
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
    let kept_users: Vec<&PlannedUser> = if purpose == Purpose::Restore && !existing_only {
        users.iter().collect()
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
        if let Some(m) = &header.source.machine_id {
            let mut v = Zeroizing::new(m.as_bytes().to_vec());
            v.push(b'\n');
            let rel = "secrets/source-machine-id.age".to_string();
            encrypt_to(&v, &rel, &mut secret_digests)?;
            machine_ref = Some(rel);
        }
    }

    // Allow-list mandatory for key, host identity and hash entries (R1 L-7).
    let needs_allow = planned
        .iter()
        .any(|p| p.dropped.is_none() && matches!(p.class, Class::PrivateKey | Class::HostIdentity))
        || kept_users.iter().any(|u| u.secret.is_some());
    if needs_allow && matches!(allow_list, AllowList::Absent) {
        return Err(usage(format!(
            "the root-owned recipient allow-list {} is required to re-encrypt private keys, host identity or password hashes; nothing was written",
            ALLOW_LIST_PATH
        )));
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
                y.push_str(&format!("      password_hash: {{ secret: {} }}\n", q(s)));
                y.push_str(&format!("      password_locked: {}\n", a.locked));
                y.push_str(&format!(
                    "      password_aging: {{ last_change: {}, min_days: {}, max_days: {}, warn_days: {}, inactive_days: {}, expire_date: {} }}\n",
                    v(ag.last_change),
                    v(ag.min_days),
                    v(ag.max_days),
                    v(ag.warn_days),
                    v(ag.inactive_days),
                    v(ag.expire_date)
                ));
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
            if p.class == Class::HostIdentity {
                let fp = self
                    .header
                    .source
                    .ssh_host_key_sha256
                    .as_deref()
                    .unwrap_or("");
                y.push_str(&format!(
                    "      source_host: {{ ssh_host_key_sha256: {}, machine_id: {} }}\n",
                    q(fp),
                    self.machine_ref.map(q).unwrap_or_else(|| "null".into())
                ));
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
                y.push_str(&format!(
                    "  - id: relabel_{}\n    type: command\n    depends_on: [{}]\n    with:\n      program: \"/usr/sbin/restorecon\"\n      args: [\"-R\", \"-v\", \"--\", {}]\n      changed_when: 'result.stdout != \"\"'\n",
                    i,
                    deps.join(", "),
                    q(r)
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
            .enumerate()
            .map(|(i, u)| {
                let a = &u.account;
                let emitted = self.users.iter().any(|k| std::ptr::eq(*k, u));
                serde_json::json!({
                    "name": a.name,
                    "uid": a.uid,
                    "resource": if emitted { Some(format!("user_{}", i)) } else { None },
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
                "a restored file whose resource gains backup.paths: ".to_string() + BACKUP_SECRET_WARNING,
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
