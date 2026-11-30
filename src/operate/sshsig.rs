//! SSH signatures for approvals and cancellations (ADR 0005 §4.2, §10 M-3,
//! §11 H-2, L-4).
//!
//! Sinter parses the armored SSHSIG itself, strictly: exact armor lines,
//! the standard base64 alphabet with correct padding, a size cap, no
//! trailing data; magic `SSHSIG`, version 1, the expected namespace, an
//! empty reserved field, hash `sha512` or `sha256`, a signature type that
//! matches the key type, and for `sk-*` keys the flags byte (user presence
//! 0x01, user verified 0x04) and counter. The public key inside the blob
//! must be exactly a key of `allowed_signers`, whose line must allow the
//! namespace; that line's single principal is the signer. The
//! cryptographic check is `ssh-keygen -Y verify` (absolute path, cleared
//! environment) over the same bytes that were parsed, written to a private
//! directory; its output is parsed strictly. RSA keys and certificate
//! authorities are refused.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use super::err;
use crate::error::Result;

const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";
const MAX_ARMOR: usize = 16 * 1024;

/// Key types accepted for approvers.
const KEY_TYPES: &[(&str, &str)] = &[
    ("ssh-ed25519", "ssh-ed25519"),
    ("sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519@openssh.com"),
    ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256"),
    ("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384"),
    ("ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521"),
    (
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    ),
];

pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;

/// A parsed signature.
#[derive(Debug, Clone)]
pub struct Sig {
    /// The exact armored bytes that were parsed (passed to ssh-keygen).
    pub armored: Vec<u8>,
    pub pubkey: Vec<u8>,
    pub key_type: String,
    pub namespace: String,
    pub hash_alg: String,
    pub sk_flags: Option<u8>,
}

impl Sig {
    pub fn is_sk(&self) -> bool {
        self.key_type.starts_with("sk-")
    }
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.pubkey)
    }
}

/// SHA-256 (hex) of a public key blob.
pub fn fingerprint(blob: &[u8]) -> String {
    super::sha256_hex(blob)
}

/// Strict standard base64 (with padding).
pub fn b64decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(4) {
        return None;
    }
    fn val(c: u8) -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    }
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    let chunks = b.len() / 4;
    for (i, ch) in b.chunks(4).enumerate() {
        let last = i + 1 == chunks;
        let pad = ch.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && !last) || ch[..4 - pad].contains(&b'=') {
            return None;
        }
        let mut n: u32 = 0;
        for (j, c) in ch.iter().enumerate() {
            let v = if j >= 4 - pad { 0 } else { val(*c)? };
            n = (n << 6) | v;
        }
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        // Non-canonical padding bits are refused.
        if pad == 1 && bytes[2] != 0 || pad == 2 && (bytes[1] != 0 || bytes[2] != 0) {
            return None;
        }
        out.extend_from_slice(&bytes[..3 - pad]);
    }
    Some(out)
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn u32(&mut self) -> Option<u32> {
        if self.b.len() < 4 {
            return None;
        }
        let v = u32::from_be_bytes([self.b[0], self.b[1], self.b[2], self.b[3]]);
        self.b = &self.b[4..];
        Some(v)
    }
    fn u8(&mut self) -> Option<u8> {
        let (&v, rest) = self.b.split_first()?;
        self.b = rest;
        Some(v)
    }
    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        if self.b.len() < n {
            return None;
        }
        let (s, rest) = self.b.split_at(n);
        self.b = rest;
        Some(s)
    }
    fn text(&mut self) -> Option<String> {
        String::from_utf8(self.string()?.to_vec()).ok()
    }
    fn done(&self) -> bool {
        self.b.is_empty()
    }
}

/// The key type named at the start of a public key blob.
pub fn blob_type(blob: &[u8]) -> Option<String> {
    Reader { b: blob }.text()
}

/// Parse an armored signature strictly; `ns` is the expected namespace.
pub fn parse(armored: &[u8], ns: &str) -> Result<Sig> {
    let bad = |why: &str| err(format!("signature refused: {}", why));
    if armored.len() > MAX_ARMOR {
        return Err(bad("larger than the size cap"));
    }
    let text = std::str::from_utf8(armored).map_err(|_| bad("not ASCII"))?;
    if !text.is_ascii() || text.contains('\r') {
        return Err(bad("not plain ASCII lines"));
    }
    let body = text.strip_suffix('\n').unwrap_or(text);
    let lines: Vec<&str> = body.split('\n').collect();
    if lines.len() < 3 || lines[0] != BEGIN || lines[lines.len() - 1] != END {
        return Err(bad("not an SSH signature armor"));
    }
    let mut b64 = String::new();
    for l in &lines[1..lines.len() - 1] {
        if l.is_empty() || l.len() > 76 {
            return Err(bad("bad armor line length"));
        }
        b64.push_str(l);
    }
    let blob = b64decode(&b64).ok_or_else(|| bad("invalid base64"))?;
    let mut r = Reader { b: &blob };
    if r.b.len() < 6 || &r.b[..6] != b"SSHSIG" {
        return Err(bad("no SSHSIG magic"));
    }
    r.b = &r.b[6..];
    if r.u32() != Some(1) {
        return Err(bad("unsupported version"));
    }
    let pubkey = r.string().ok_or_else(|| bad("truncated"))?.to_vec();
    let namespace = r.text().ok_or_else(|| bad("truncated"))?;
    let reserved = r.string().ok_or_else(|| bad("truncated"))?;
    let hash_alg = r.text().ok_or_else(|| bad("truncated"))?;
    let sig = r.string().ok_or_else(|| bad("truncated"))?;
    if !r.done() {
        return Err(bad("trailing data"));
    }
    if namespace != ns {
        return Err(bad(&format!("wrong namespace (expected {})", ns)));
    }
    if !reserved.is_empty() {
        return Err(bad("reserved field is not empty"));
    }
    if hash_alg != "sha512" && hash_alg != "sha256" {
        return Err(bad("unsupported hash algorithm"));
    }
    let key_type = blob_type(&pubkey).ok_or_else(|| bad("bad public key"))?;
    let Some((_, sig_type_want)) = KEY_TYPES.iter().find(|(k, _)| *k == key_type) else {
        return Err(bad(&format!("key type {} is not accepted", key_type)));
    };
    let mut s = Reader { b: sig };
    let sig_type = s.text().ok_or_else(|| bad("bad signature"))?;
    if sig_type != *sig_type_want {
        return Err(bad("signature type does not match the key type"));
    }
    let _sig_bytes = s.string().ok_or_else(|| bad("bad signature"))?;
    let sk_flags = if key_type.starts_with("sk-") {
        let f = s.u8().ok_or_else(|| bad("sk signature without flags"))?;
        let _counter = s.u32().ok_or_else(|| bad("sk signature without counter"))?;
        Some(f)
    } else {
        None
    };
    if !s.done() {
        return Err(bad("trailing data in the signature"));
    }
    Ok(Sig {
        armored: armored.to_vec(),
        pubkey,
        key_type,
        namespace,
        hash_alg,
        sk_flags,
    })
}

/// One line of `allowed_signers`.
#[derive(Debug, Clone)]
pub struct Signer {
    pub principal: String,
    pub key_type: String,
    pub blob: Vec<u8>,
    pub namespaces: Vec<String>,
}

/// A parsed `allowed_signers` and the exact bytes that were parsed.
#[derive(Debug, Clone)]
pub struct Signers {
    pub lines: Vec<Signer>,
    pub bytes: Vec<u8>,
}

/// Strict `allowed_signers`: one principal per line, the only option is
/// `namespaces="..."` (required), no `cert-authority`, no validity options,
/// no duplicate key.
pub fn parse_signers(bytes: &[u8]) -> Result<Signers> {
    let text = std::str::from_utf8(bytes).map_err(|_| err("allowed_signers is not UTF-8"))?;
    let mut lines = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let bad = |why: &str| err(format!("allowed_signers line {}: {}", i + 1, why));
        let fields: Vec<&str> = l.split_whitespace().collect();
        if fields.len() < 3 {
            return Err(bad(
                "expected: principal namespaces=\"...\" key-type base64 [comment]",
            ));
        }
        let principal = fields[0];
        if !super::policy::principal_ok(principal) {
            return Err(bad("invalid or multiple principals (one per line)"));
        }
        let opt = fields[1];
        let Some(ns) = opt
            .strip_prefix("namespaces=\"")
            .and_then(|s| s.strip_suffix('"'))
        else {
            return Err(bad(
                "the only option is namespaces=\"...\" and it is required",
            ));
        };
        let namespaces: Vec<String> = ns.split(',').map(str::to_string).collect();
        if namespaces
            .iter()
            .any(|n| n.is_empty() || n.contains('*') || n.contains('?'))
        {
            return Err(bad("namespaces must be exact names"));
        }
        let key_type = fields[2];
        if !KEY_TYPES.iter().any(|(k, _)| *k == key_type) {
            return Err(bad(&format!("key type {} is not accepted", key_type)));
        }
        let b64 = fields.get(3).ok_or_else(|| bad("missing key"))?;
        let blob = b64decode(b64).ok_or_else(|| bad("invalid base64 key"))?;
        if blob_type(&blob).as_deref() != Some(key_type) {
            return Err(bad("key type does not match the key"));
        }
        if lines.iter().any(|s: &Signer| s.blob == blob) {
            return Err(bad("the same key appears twice"));
        }
        lines.push(Signer {
            principal: principal.to_string(),
            key_type: key_type.to_string(),
            blob,
            namespaces,
        });
    }
    Ok(Signers {
        lines,
        bytes: bytes.to_vec(),
    })
}

impl Signers {
    /// The principal whose key is exactly `pubkey` and whose line allows `ns`.
    pub fn principal_for(&self, pubkey: &[u8], ns: &str) -> Result<&Signer> {
        let s = self
            .lines
            .iter()
            .find(|s| s.blob == pubkey)
            .ok_or_else(|| err("signature refused: the key is not in allowed_signers"))?;
        if !s.namespaces.iter().any(|n| n == ns) {
            return Err(err(format!(
                "signature refused: allowed_signers does not allow namespace {} for this key",
                ns
            )));
        }
        Ok(s)
    }
}

fn private_dir() -> Result<tempfile::TempDir> {
    let d = tempfile::Builder::new()
        .prefix("sinter-sig-")
        .tempdir()
        .map_err(|e| err(format!("cannot create a private directory: {}", e)))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700))
        .map_err(|e| err(format!("cannot secure a private directory: {}", e)))?;
    Ok(d)
}

fn write_private(dir: &Path, name: &str, data: &[u8]) -> Result<std::path::PathBuf> {
    use std::os::unix::fs::OpenOptionsExt;
    let p = dir.join(name);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&p)
        .map_err(|e| err(format!("cannot write {}: {}", name, e)))?;
    f.write_all(data)
        .map_err(|e| err(format!("cannot write {}: {}", name, e)))?;
    Ok(p)
}

/// `ssh-keygen -Y verify` over `msg` (stdin) with the exact parsed bytes.
pub fn keygen_verify(
    keygen: &Path,
    signers: &Signers,
    principal: &str,
    ns: &str,
    sig: &Sig,
    msg: &[u8],
) -> Result<()> {
    if !super::policy::principal_ok(principal) {
        return Err(err("invalid principal"));
    }
    let d = private_dir()?;
    let sf = write_private(d.path(), "allowed_signers", &signers.bytes)?;
    let sigf = write_private(d.path(), "msg.sig", &sig.armored)?;
    let mut child = Command::new(keygen)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .arg("-Y")
        .arg("verify")
        .arg("-f")
        .arg(&sf)
        .arg("-I")
        .arg(principal)
        .arg("-n")
        .arg(ns)
        .arg("-s")
        .arg(&sigf)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| err(format!("cannot run {}: {}", keygen.display(), e)))?;
    {
        let mut stdin = child.stdin.take().ok_or_else(|| err("no stdin"))?;
        stdin
            .write_all(msg)
            .map_err(|e| err(format!("cannot pass the message to ssh-keygen: {}", e)))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| err(format!("ssh-keygen: {}", e)))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let want = format!("Good \"{}\" signature for {} with ", ns, principal);
    let first = stdout.lines().next().unwrap_or("");
    if !out.status.success() || !first.starts_with(&want) {
        return Err(err(
            "signature refused: ssh-keygen -Y verify did not accept it",
        ));
    }
    Ok(())
}

/// `ssh-keygen -Y sign` of `msg` with `key` (the approver's own key; an
/// `sk-*` key asks for a touch on the terminal). Returns the armored
/// signature.
pub fn keygen_sign(keygen: &Path, key: &Path, ns: &str, msg: &[u8]) -> Result<Vec<u8>> {
    let d = private_dir()?;
    let mf = write_private(d.path(), "message", msg)?;
    let mut cmd = Command::new(keygen);
    cmd.env_clear().env("PATH", "/usr/bin:/bin");
    for k in ["SSH_AUTH_SOCK", "SSH_SK_PROVIDER", "HOME"] {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    let st = cmd
        .arg("-Y")
        .arg("sign")
        .arg("-f")
        .arg(key)
        .arg("-n")
        .arg(ns)
        .arg(&mf)
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|e| err(format!("cannot run {}: {}", keygen.display(), e)))?;
    if !st.success() {
        return Err(err("ssh-keygen -Y sign failed"));
    }
    let mut sigp = mf.into_os_string();
    sigp.push(".sig");
    let bytes =
        std::fs::read(&sigp).map_err(|e| err(format!("cannot read the signature: {}", e)))?;
    Ok(bytes)
}

/// The public key blob of a private key file (`ssh-keygen -y`).
pub fn public_blob_of(keygen: &Path, key: &Path) -> Result<Vec<u8>> {
    let out = Command::new(keygen)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .arg("-y")
        .arg("-f")
        .arg(key)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| err(format!("cannot run {}: {}", keygen.display(), e)))?;
    if !out.status.success() {
        return Err(err("cannot read the public half of the write key"));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let b64 = text
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| err("unexpected ssh-keygen -y output"))?;
    b64decode(b64).ok_or_else(|| err("unexpected ssh-keygen -y output"))
}

/// The OpenSSH version (`ssh -V`), as (major, minor).
pub fn openssh_version() -> Result<(u32, u32)> {
    let out = Command::new("/usr/bin/ssh")
        .env_clear()
        .arg("-V")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| err(format!("cannot run /usr/bin/ssh -V: {}", e)))?;
    let text =
        String::from_utf8_lossy(&out.stderr).to_string() + &String::from_utf8_lossy(&out.stdout);
    let v = text
        .split("OpenSSH_")
        .nth(1)
        .ok_or_else(|| err("cannot read the OpenSSH version"))?;
    let digits: String = v
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut it = digits.split('.');
    let major = it
        .next()
        .and_then(|x| x.parse().ok())
        .ok_or_else(|| err("bad OpenSSH version"))?;
    let minor = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
    Ok((major, minor))
}

/// Minimum OpenSSH for `-Y verify` with namespaces (8.2).
pub const MIN_OPENSSH: (u32, u32) = (8, 2);

/// Who signed, as verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub principal: String,
    pub fingerprint: String,
    pub key_type: String,
    pub up: bool,
    pub uv: bool,
}

/// The policy check of a set of signatures over `msg` (§4.2, §10 M-3,
/// §11 H-2): every signature parses, verifies and belongs to a principal
/// allowed for every target; `sk-*` with user presence when required, user
/// verification when required; two distinct principals and keys when any
/// target is `two_person`.
#[allow(clippy::too_many_arguments)]
pub fn check(
    keygen: &Path,
    policy: &super::policy::Policy,
    signers: &Signers,
    sigs: &[Vec<u8>],
    ns: &str,
    msg: &[u8],
    targets: &[String],
    high: bool,
) -> Result<Vec<Verified>> {
    if sigs.is_empty() {
        return Err(err(
            "refused: no signature (unsigned approvals are never accepted)",
        ));
    }
    let mut out: Vec<Verified> = Vec::new();
    for raw in sigs {
        let s = parse(raw, ns)?;
        let signer = signers.principal_for(&s.pubkey, ns)?;
        for t in targets {
            let tp = policy.target(t)?;
            if !tp.principals.iter().any(|p| p == &signer.principal) {
                return Err(err(format!(
                    "signature refused: principal {} may not approve for target {}",
                    signer.principal, t
                )));
            }
        }
        let flags = s.sk_flags.unwrap_or(0);
        let up = s.is_sk() && flags & FLAG_UP != 0;
        let uv = s.is_sk() && flags & FLAG_UV != 0;
        if policy.needs_sk(high) && !s.is_sk() {
            return Err(err(
                "signature refused: the policy requires an sk-* (FIDO2) approver key (require_sk)",
            ));
        }
        if s.is_sk() && !up && policy.needs_sk(high) {
            return Err(err(
                "signature refused: the sk signature lacks the user-presence flag",
            ));
        }
        // Checked from the flags inside the signature, not the key type: a
        // non-sk signature never carries user verification.
        if policy.needs_uv(high) && !uv {
            return Err(err(
                "signature refused: the policy requires user verification (sk-* key with PIN) for this class (require_verify_required)",
            ));
        }
        keygen_verify(keygen, signers, &signer.principal, ns, &s, msg)?;
        let v = Verified {
            principal: signer.principal.clone(),
            fingerprint: s.fingerprint(),
            key_type: s.key_type.clone(),
            up,
            uv,
        };
        if out
            .iter()
            .any(|o| o.fingerprint == v.fingerprint || o.principal == v.principal)
        {
            return Err(err(
                "signature refused: two signatures from the same principal or the same key",
            ));
        }
        out.push(v);
    }
    let two = targets
        .iter()
        .any(|t| policy.targets.get(t).map(|p| p.two_person).unwrap_or(false));
    if two && out.len() < 2 {
        return Err(err(
            "refused: two_person needs signatures from two different principals with two different keys",
        ));
    }
    if !two && out.len() > 1 {
        return Err(err("refused: more signatures than the policy expects"));
    }
    Ok(out)
}
