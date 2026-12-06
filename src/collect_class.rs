//! Classes, forbidden objects and exclusion globs of encrypted collection
//! (v1.18.0 MIG-E2, design `docs/design/v1.18.0/migration-collect-restore.md`
//! §6.1, §6.2, §9.1).
//!
//! Everything here is pure: path rules, content rules on a buffered entry and
//! the controller-side glob matcher. The rules fail closed: any match gives
//! the stricter class, and the shadow-family rules are a pre-filter in front
//! of the inode rule and the content rules of [`crate::collect`].

use crate::collect_format::Class;

/// Base names shadow-utils uses for the live and the lock/temporary copies.
const SHADOW_BASES: &[&str] = &["shadow", "gshadow", "nshadow", "ngshadow"];

/// Suffixes of package managers, editors and rotations (design §6.1).
const SHADOW_SUFFIXES: &[&str] = &[
    "",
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

const COMPRESSED: &[&str] = &[".gz", ".xz", ".bz2", ".zst"];

/// Fixed objects whose (device, inode) is part of the forbidden set.
pub const FORBIDDEN_FIXED: &[&str] = &[
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/shadow-",
    "/etc/gshadow-",
    "/etc/security/opasswd",
];

/// The directory whose `*shadow*` entries are forbidden (Debian/Ubuntu
/// `cron.daily` backups).
pub const BACKUPS_DIR: &str = "/var/backups";

/// The directory of the SSH host keys.
pub const SSH_DIR: &str = "/etc/ssh";

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn digits(d: &str) -> bool {
    !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())
}

fn shadow_suffix_ok(rest: &str) -> bool {
    if SHADOW_SUFFIXES.contains(&rest) {
        return true;
    }
    // `.<digits>` rotations.
    if rest.strip_prefix('.').is_some_and(digits) {
        return true;
    }
    // P0 audit LOW-1: a rotation of a suffixed copy (`shadow.bak.1`,
    // `shadow-.2`) and a date-stamped copy (`shadow-20261206`,
    // `shadow-2026-12-06`, `shadow.20261206`, optionally rotated).
    if let Some((head, tail)) = rest.rsplit_once('.') {
        if digits(tail) && !head.is_empty() && SHADOW_SUFFIXES.contains(&head) {
            return true;
        }
    }
    let stamp = |d: &str| {
        d.bytes().next().is_some_and(|b| b.is_ascii_digit()) && d.split(['-', '_']).all(digits)
    };
    match rest.split_once('.') {
        Some((h, t)) if h.starts_with('-') => stamp(&h[1..]) && (t.is_empty() || digits(t)),
        _ => rest.strip_prefix('-').is_some_and(stamp),
    }
}

/// A shadow-family file by path (design §6.1, first row): a basename of the
/// shadow family with an accepted suffix (optionally compressed), `opasswd`
/// and `opasswd.*` anywhere, and every entry below `/var/backups` whose
/// basename contains `shadow`. Case-sensitive on the final component.
pub fn forbidden_shadow_path(path: &str) -> bool {
    let base = basename(path);
    if base == "opasswd" || base.starts_with("opasswd.") {
        return true;
    }
    if path.starts_with("/var/backups/") && base.contains("shadow") {
        return true;
    }
    let mut candidates = vec![base];
    for c in COMPRESSED {
        if let Some(s) = base.strip_suffix(c) {
            candidates.push(s);
        }
    }
    candidates.iter().any(|b| {
        SHADOW_BASES
            .iter()
            .any(|sb| b.strip_prefix(sb).is_some_and(shadow_suffix_ok))
    })
}

/// A Samba password database (refused; Samba is deferred).
pub fn password_database_path(path: &str) -> bool {
    matches!(basename(path), "passdb.tdb" | "secrets.tdb")
}

/// At or below `/proc`, `/sys`, `/dev` or `/run`.
pub fn pseudo_filesystem_path(path: &str) -> bool {
    ["/proc", "/sys", "/dev", "/run"]
        .iter()
        .any(|p| path == *p || path.starts_with(&format!("{}/", p)))
}

/// A host identity by path: `/etc/ssh/ssh_host_*_key` (not `.pub`, not
/// `-cert.pub`) and `/etc/krb5.keytab`.
pub fn host_identity_path(path: &str) -> bool {
    if path == "/etc/krb5.keytab" {
        return true;
    }
    match path.strip_prefix("/etc/ssh/") {
        Some(name) if !name.contains('/') => {
            name.starts_with("ssh_host_") && name.ends_with("_key") && name.len() > 13
        }
        _ => false,
    }
}

const PUBLIC_SSH_NAMES: &[&str] = &[
    "authorized_keys",
    "authorized_keys2",
    "known_hosts",
    "known_hosts.old",
    "config",
    "environment",
    "rc",
];

const KEY_EXTENSIONS: &[&str] = &[
    ".key",
    ".pem",
    ".p8",
    ".der",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
];

fn public_name(base: &str) -> bool {
    PUBLIC_SSH_NAMES.contains(&base) || base.ends_with(".pub")
}

/// A private key by path (design §6.2): a file below a component named
/// `.ssh` or `.gnupg` that is not in the public set, `id_*` (not `.pub`), or
/// a key extension.
pub fn private_key_path(path: &str) -> bool {
    let base = basename(path);
    let comps: Vec<&str> = path.split('/').collect();
    let below_key_dir = comps
        .iter()
        .take(comps.len().saturating_sub(1))
        .any(|c| *c == ".ssh" || *c == ".gnupg");
    if below_key_dir && !public_name(base) {
        return true;
    }
    if base.starts_with("id_") && !base.ends_with(".pub") {
        return true;
    }
    let lower = base.to_ascii_lowercase();
    KEY_EXTENSIONS.iter().any(|e| lower.ends_with(e))
}

/// The class decided by path rules alone (stricter class wins).
pub fn path_class(path: &str) -> Class {
    if host_identity_path(path) {
        Class::HostIdentity
    } else if private_key_path(path) {
        Class::PrivateKey
    } else {
        Class::Plain
    }
}

fn find_ci(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    hay.windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// `-----BEGIN <label>PRIVATE KEY-----` of any type (encrypted too).
fn pem_private_key(b: &[u8]) -> bool {
    let mut rest = b;
    while let Some(i) = find(rest, b"-----BEGIN ") {
        let after = &rest[i + 11..];
        let window = &after[..after.len().min(80)];
        if let Some(end) = find(window, b"-----") {
            let label = &window[..end];
            if label.ends_with(b"PRIVATE KEY") {
                return true;
            }
        }
        rest = after;
    }
    false
}

/// A WireGuard `PrivateKey =` line.
fn wireguard_private_key(b: &[u8]) -> bool {
    b.split(|c| *c == b'\n').any(|line| {
        let t = line.trim_ascii_start();
        t.strip_prefix(b"PrivateKey")
            .is_some_and(|r| r.trim_ascii_start().starts_with(b"="))
    })
}

/// One DER TLV with a definite length: (tag, value, rest).
fn der_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&l0, b) = b.split_first()?;
    let (len, b) = if l0 < 0x80 {
        (l0 as usize, b)
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 || b.len() < n {
            return None;
        }
        let len = b[..n].iter().fold(0usize, |a, x| (a << 8) | *x as usize);
        // Minimal length encoding only (DER).
        if len < 0x80 || b[0] == 0 {
            return None;
        }
        (len, &b[n..])
    };
    (b.len() >= len).then(|| (tag, &b[..len], &b[len..]))
}

/// A DER private key without PEM armour (P0 audit LOW-2): the whole buffer
/// is exactly one SEQUENCE whose inner structure is that of PKCS#1 RSA
/// (`INTEGER 0, INTEGER …`), PKCS#8 (`INTEGER 0|1, SEQUENCE { OID … }`),
/// SEC1 EC (`INTEGER 1, OCTET STRING`) or PKCS#8 encrypted
/// (`SEQUENCE { OID PBES2 | PKCS#12 PBE }, OCTET STRING`). An X.509
/// certificate (`SEQUENCE { SEQUENCE …`) or a public key does not match;
/// the exact-length and nested-shape conditions keep other binary formats
/// out.
pub fn der_private_key(b: &[u8]) -> bool {
    let Some((0x30, body, rest)) = der_tlv(b) else {
        return false;
    };
    if !rest.is_empty() || body.len() < 8 {
        return false;
    }
    let Some((t1, v1, r1)) = der_tlv(body) else {
        return false;
    };
    let Some((t2, v2, _)) = der_tlv(r1) else {
        return false;
    };
    match (t1, v1, t2) {
        // PKCS#1 RSAPrivateKey: version 0 then the modulus.
        (0x02, [0], 0x02) => r1.len() > 64,
        // PKCS#8 PrivateKeyInfo / OneAsymmetricKey: version, AlgorithmIdentifier.
        (0x02, [0] | [1], 0x30) => v2.first() == Some(&0x06),
        // SEC1 ECPrivateKey: version 1 then the private key octets.
        (0x02, [1], 0x04) => !v2.is_empty(),
        // EncryptedPrivateKeyInfo: { algorithm { OID … }, OCTET STRING }.
        (0x30, _, 0x04) => matches!(
            der_tlv(v1),
            Some((0x06, oid, _)) if oid == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d]
                || oid.starts_with(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01])
        ),
        _ => false,
    }
}

/// Private key material by content (design §6.2): PEM/OpenSSH private keys,
/// PGP private key blocks, PuTTY key files, age identities and plugin
/// identities (any case), a WireGuard private key line, keytab magic.
pub fn private_key_content(b: &[u8]) -> bool {
    pem_private_key(b)
        || find(b, b"-----BEGIN PGP PRIVATE KEY BLOCK-----").is_some()
        || find(b, b"PuTTY-User-Key-File-").is_some()
        || find_ci(b, b"AGE-SECRET-KEY-1")
        || find_ci(b, b"AGE-PLUGIN-")
        || wireguard_private_key(b)
        || b.starts_with(&[0x05, 0x02])
        || der_private_key(b)
}

/// The class of a read entry: its path class, raised by its content (and an
/// OpenSSH/PEM private key anywhere under `/etc/ssh` is a host identity).
pub fn content_class(path: &str, b: &[u8]) -> Class {
    let by_path = path_class(path);
    if by_path == Class::HostIdentity {
        return by_path;
    }
    if private_key_content(b) {
        if path.starts_with("/etc/ssh/") && pem_private_key(b) {
            return Class::HostIdentity;
        }
        return Class::PrivateKey;
    }
    by_path
}

fn is_crypt_string(f: &[u8]) -> bool {
    if let Some(rest) = f.strip_prefix(b"$") {
        // `$id$…`: an identifier and a second `$`.
        if let Some(i) = rest.iter().position(|c| *c == b'$') {
            return i > 0
                && rest[..i]
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
                && rest.len() > i + 1;
        }
        return false;
    }
    // 13-character DES.
    f.len() == 13
        && f.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'.' || *c == b'/')
}

fn lines(b: &[u8]) -> impl Iterator<Item = &[u8]> {
    b.split(|c| *c == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
}

/// A text line (design §6.1 "a text line"): valid UTF-8 without C0 control
/// characters other than tab and without DEL. A shadow or gshadow line is
/// always one; a line of binary data (random bytes, compiled databases)
/// practically never is, so binary files are not refused by the format
/// rules. A shadow line embedded in an uncompressed archive is still a text
/// line of its own and still matches.
fn text_line(l: &[u8]) -> bool {
    std::str::from_utf8(l).is_ok() && l.iter().all(|&c| c == b'\t' || (c >= 0x20 && c != 0x7f))
}

/// The name field of a shadow or gshadow line: non-empty, without blanks.
fn db_name(f: &[u8]) -> bool {
    !f.is_empty() && !f.iter().any(|c| c.is_ascii_whitespace())
}

/// A lock form of the password field: `!` or `*` first (`!`, `!!`, `*`,
/// `!*`, `!$6$…`), without blanks.
fn lock_form(f: &[u8]) -> bool {
    (f.starts_with(b"!") || f.starts_with(b"*")) && !f.iter().any(|c| c.is_ascii_whitespace())
}

/// A numeric shadow field (fields 3 to 9: dates, ages, the reserved field):
/// empty, or decimal digits with an optional leading `-` (`-1` as written by
/// some tools for "never").
fn numeric_field(f: &[u8]) -> bool {
    let d = f.strip_prefix(b"-").unwrap_or(f);
    f.is_empty() || (!d.is_empty() && d.iter().all(u8::is_ascii_digit))
}

/// A gshadow member list (fields 3 and 4): empty, or comma-separated names
/// without blanks.
fn name_list(f: &[u8]) -> bool {
    f.is_empty() || f.split(|c| *c == b',').all(db_name)
}

/// One shadow line (design §6.1, R3 F-4): a text line of 3 to 9
/// colon-separated fields; the name is non-empty without blanks; the second
/// field is a crypt string, a lock form, or empty while the line has 9
/// fields; every field from the third on is numeric or empty.
fn shadow_line(line: &[u8]) -> bool {
    if !text_line(line) {
        return false;
    }
    // Trailing blanks (a hand-edited copy) do not hide a shadow line.
    let end = line
        .iter()
        .rposition(|c| *c != b' ' && *c != b'\t')
        .map_or(0, |i| i + 1);
    let line = &line[..end];
    let f: Vec<&[u8]> = line.split(|c| *c == b':').collect();
    if !(3..=9).contains(&f.len()) || !db_name(f[0]) {
        return false;
    }
    let pw = f[1];
    (is_crypt_string(pw) || lock_form(pw) || (pw.is_empty() && f.len() == 9))
        && f[2..].iter().all(|x| numeric_field(x))
}

/// Shadow format (design §6.1, R3 F-4): any shadow line ([`shadow_line`]).
/// A plain-text copy of `/etc/shadow` (or its `shadow-` backup) matches,
/// LF or CRLF: every line of such a file is a shadow line. The rule is line
/// based and does not decode containers or encodings (P0 audit LOW-1, design
/// §12.4): a copy inside an archive whose first record shares its line with
/// the archive header, a compressed copy, or a UTF-16 copy is not detected
/// by content; the path rules and the explicit include list still apply.
pub fn shadow_content(b: &[u8]) -> bool {
    lines(b).any(shadow_line)
}

/// One gshadow line (R3 F-4): exactly 4 fields; the name is non-empty
/// without blanks; the second field is a crypt string, a lock form or
/// empty; fields 3 and 4 are member lists.
fn gshadow_line(line: &[u8]) -> Option<&[u8]> {
    if !text_line(line) {
        return None;
    }
    let f: Vec<&[u8]> = line.split(|c| *c == b':').collect();
    let ok = f.len() == 4
        && db_name(f[0])
        && (f[1].is_empty() || is_crypt_string(f[1]) || lock_form(f[1]))
        && name_list(f[2])
        && name_list(f[3]);
    ok.then(|| f[1])
}

/// gshadow format (design §6.1, R3 F-4): any gshadow line whose second field
/// is a crypt string; or every non-empty line is a gshadow line and at least
/// one second field starts with `$`, `!` or `*`.
pub fn gshadow_content(b: &[u8]) -> bool {
    let mut all = true;
    let mut marker = false;
    let mut any = false;
    for line in lines(b) {
        if line.is_empty() {
            continue;
        }
        any = true;
        match gshadow_line(line) {
            Some(pw) => {
                if is_crypt_string(pw) {
                    return true;
                }
                if pw.starts_with(b"$") || pw.starts_with(b"!") || pw.starts_with(b"*") {
                    marker = true;
                }
            }
            None => all = false,
        }
    }
    any && all && marker
}

/// Forbidden content (shadow or gshadow format).
pub fn forbidden_content(b: &[u8]) -> bool {
    shadow_content(b) || gshadow_content(b)
}

// ---------------------------------------------------------------------------
// Exclusion globs (design §9.1)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Lit(char),
    Any,
    One,
    Class { neg: bool, items: Vec<(char, char)> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Comp {
    /// `**`: zero or more whole components.
    Deep,
    Toks(Vec<Tok>),
}

/// One `--exclude-secret` pattern, matched on the controller against the
/// path relative to its root. Never passed to a shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Glob {
    comps: Vec<Comp>,
}

fn parse_comp(c: &str) -> Result<Comp, &'static str> {
    if c == "**" {
        return Ok(Comp::Deep);
    }
    if c.contains("**") {
        return Err("`**` is allowed only as a whole path component");
    }
    if c == "." || c == ".." {
        return Err("`.` and `..` components are not allowed");
    }
    let chars: Vec<char> = c.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => toks.push(Tok::Any),
            '?' => toks.push(Tok::One),
            '[' => {
                let mut j = i + 1;
                let neg = matches!(chars.get(j), Some('!') | Some('^'));
                if neg {
                    j += 1;
                }
                let mut items = Vec::new();
                let mut first = true;
                loop {
                    let Some(&ch) = chars.get(j) else {
                        return Err("an unterminated `[` class");
                    };
                    if ch == ']' && !first {
                        break;
                    }
                    first = false;
                    if chars.get(j + 1) == Some(&'-') && chars.get(j + 2).is_some_and(|c| *c != ']')
                    {
                        let hi = chars[j + 2];
                        if hi < ch {
                            return Err("a reversed range in a `[` class");
                        }
                        items.push((ch, hi));
                        j += 3;
                    } else {
                        items.push((ch, ch));
                        j += 1;
                    }
                }
                toks.push(Tok::Class { neg, items });
                i = j;
            }
            '\\' => return Err("backslash escapes are not supported"),
            ch => toks.push(Tok::Lit(ch)),
        }
        i += 1;
    }
    Ok(Comp::Toks(toks))
}

fn match_toks(t: &[Tok], s: &[char]) -> bool {
    match t.first() {
        None => s.is_empty(),
        Some(Tok::Any) => (0..=s.len()).any(|k| match_toks(&t[1..], &s[k..])),
        Some(Tok::One) => !s.is_empty() && match_toks(&t[1..], &s[1..]),
        Some(Tok::Lit(c)) => s.first() == Some(c) && match_toks(&t[1..], &s[1..]),
        Some(Tok::Class { neg, items }) => match s.first() {
            Some(c) => {
                let inside = items.iter().any(|(lo, hi)| lo <= c && c <= hi);
                inside != *neg && match_toks(&t[1..], &s[1..])
            }
            None => false,
        },
    }
}

fn match_comps(p: &[Comp], s: &[&str]) -> bool {
    match p.first() {
        None => s.is_empty(),
        Some(Comp::Deep) => (0..=s.len()).any(|k| match_comps(&p[1..], &s[k..])),
        Some(Comp::Toks(t)) => match s.first() {
            Some(c) => {
                let chars: Vec<char> = c.chars().collect();
                match_toks(t, &chars) && match_comps(&p[1..], &s[1..])
            }
            None => false,
        },
    }
}

impl Glob {
    /// Parse a pattern: relative (no leading `/`), no empty component,
    /// `*`, `?` and `[…]` within a component, `**` only as a whole component,
    /// at most 4096 bytes, no control characters.
    pub fn parse(p: &str) -> Result<Glob, &'static str> {
        if p.is_empty() || p.len() > crate::collect_format::MAX_PATH_BYTES {
            return Err("empty or too long");
        }
        if p.starts_with('/') {
            return Err("must be relative to the selected roots");
        }
        if p.chars().any(|c| c.is_control()) {
            return Err("control characters are not allowed");
        }
        let mut comps = Vec::new();
        for c in p.split('/') {
            if c.is_empty() {
                return Err("an empty path component");
            }
            comps.push(parse_comp(c)?);
        }
        Ok(Glob { comps })
    }

    /// Whether the root-relative path `rel` (no leading `/`, never empty)
    /// matches.
    pub fn matches(&self, rel: &str) -> bool {
        if rel.is_empty() {
            return false;
        }
        let s: Vec<&str> = rel.split('/').collect();
        match_comps(&self.comps, &s)
    }
}

/// The path of `path` relative to `root` (empty for the root itself).
pub fn relative_to<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    if path == root {
        return Some("");
    }
    path.strip_prefix(root)?.strip_prefix('/')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DER TLV with a definite length (test helper, synthetic structure).
    fn tlv(tag: u8, v: &[u8]) -> Vec<u8> {
        let mut o = vec![tag];
        match v.len() {
            n if n < 0x80 => o.push(n as u8),
            n if n < 0x100 => o.extend_from_slice(&[0x81, n as u8]),
            n => o.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
        }
        o.extend_from_slice(v);
        o
    }

    /// P0 audit LOW-2: armour-less DER private keys by structure. All bytes
    /// are synthetic shapes (no key material).
    #[test]
    fn der_private_keys_by_structure() {
        let int0 = tlv(0x02, &[0]);
        let int1 = tlv(0x02, &[1]);
        let big = tlv(0x02, &[0x5a; 129]);
        let oid = tlv(0x06, &[0x2b, 0x65, 0x70]);
        let alg = tlv(0x30, &oid);
        let pbes2 = tlv(
            0x30,
            &tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d],
            ),
        );
        let oct = tlv(0x04, &[0x11; 34]);
        let seq = |parts: &[&[u8]]| tlv(0x30, &parts.concat());
        // PKCS#1, PKCS#8, PKCS#8 v2, SEC1, encrypted PKCS#8.
        for k in [
            seq(&[&int0, &big, &big, &int1]),
            seq(&[&int0, &alg, &oct]),
            seq(&[&int1, &alg, &oct]),
            seq(&[&int1, &oct]),
            seq(&[&pbes2, &oct]),
        ] {
            assert!(der_private_key(&k), "{k:02x?}");
            assert_eq!(content_class("/srv/app/k", &k), Class::PrivateKey);
        }
        // Not keys: a certificate shape, a SubjectPublicKeyInfo, a trailing
        // byte, a truncated buffer, a non-minimal length, a short RSA-like
        // sequence, random bytes and an empty buffer.
        let cert = seq(&[&seq(&[&int0, &big]), &alg, &tlv(0x03, &[0; 9])]);
        let spki = seq(&[&alg, &tlv(0x03, &[0; 33])]);
        let mut trailing = seq(&[&int0, &alg, &oct]);
        trailing.push(0);
        let full = seq(&[&int0, &alg, &oct]);
        let mut nonmin = vec![0x30, 0x81, 0x05];
        nonmin.extend_from_slice(&[0x02, 0x01, 0x00, 0x02, 0x00]);
        for b in [
            cert,
            spki,
            trailing,
            full[..full.len() - 1].to_vec(),
            nonmin,
            seq(&[&int0, &tlv(0x02, &[7])]),
            (0..200u8).collect::<Vec<u8>>(),
            Vec::new(),
        ] {
            assert!(!der_private_key(&b), "{b:02x?}");
        }
    }

    #[test]
    fn shadow_family_paths() {
        for p in [
            "/etc/shadow",
            "/etc/gshadow",
            "/etc/shadow-",
            "/etc/gshadow-",
            "/etc/nshadow",
            "/etc/ngshadow",
            "/etc/shadow.rpmsave",
            "/etc/shadow~",
            "/etc/shadow.1",
            "/etc/shadow.1.gz",
            "/etc/gshadow.dpkg-old.xz",
            "/srv/copy/shadow.bak",
            "/etc/security/opasswd",
            "/etc/opasswd.old",
            "/var/backups/gshadow.bak",
            "/var/backups/x-shadow-y",
            "/var/backups/sub/my.shadowcopy",
            // P0 audit LOW-1.
            "/srv/copy/shadow.bak.1",
            "/srv/copy/gshadow.old.12.gz",
            "/etc/shadow-.2",
            "/srv/copy/shadow-20261206",
            "/srv/copy/shadow-2026-12-06",
            "/srv/copy/shadow-20261206.1",
            "/srv/copy/nshadow-20261206.gz",
        ] {
            assert!(forbidden_shadow_path(p), "{}", p);
        }
        for p in [
            "/etc/shadowsocks.json",
            "/etc/Shadow",
            "/etc/shadow.conf",
            "/etc/shadow.1a",
            "/srv/backups/shadowy",
            "/etc/shadow.bak.x",
            "/etc/shadow.conf.1",
            "/etc/shadow-utils",
            "/etc/shadow-1a",
            "/etc/shadow-2026-",
            "/etc/shadow-.conf",
            "/etc/shadow.d",
            "/etc/passwd",
        ] {
            assert!(!forbidden_shadow_path(p), "{}", p);
        }
    }

    #[test]
    fn classes_by_path() {
        assert_eq!(
            path_class("/etc/ssh/ssh_host_ed25519_key"),
            Class::HostIdentity
        );
        assert_eq!(
            path_class("/etc/ssh/ssh_host_ed25519_key.pub"),
            Class::Plain
        );
        assert_eq!(
            path_class("/etc/ssh/ssh_host_rsa_key-cert.pub"),
            Class::Plain
        );
        assert_eq!(path_class("/etc/krb5.keytab"), Class::HostIdentity);
        assert_eq!(path_class("/home/u/.ssh/id_ed25519"), Class::PrivateKey);
        assert_eq!(path_class("/home/u/.ssh/deploy"), Class::PrivateKey);
        assert_eq!(path_class("/home/u/.ssh/authorized_keys"), Class::Plain);
        assert_eq!(path_class("/home/u/.ssh/known_hosts"), Class::Plain);
        assert_eq!(path_class("/home/u/.ssh/config"), Class::Plain);
        assert_eq!(path_class("/home/u/.ssh/id_ed25519.pub"), Class::Plain);
        assert_eq!(path_class("/home/u/.gnupg/pubring.kbx"), Class::PrivateKey);
        assert_eq!(
            path_class("/etc/pki/tls/private/web.KEY"),
            Class::PrivateKey
        );
        assert_eq!(path_class("/etc/app/cert.p12"), Class::PrivateKey);
        assert_eq!(path_class("/etc/app/app.conf"), Class::Plain);
        assert!(password_database_path("/var/lib/samba/private/passdb.tdb"));
        assert!(pseudo_filesystem_path("/proc"));
        assert!(pseudo_filesystem_path("/run/user/1000/x"));
        assert!(!pseudo_filesystem_path("/running"));
    }

    #[test]
    fn content_markers() {
        let pem = b"x\n-----BEGIN OPENSSH PRIVATE KEY-----\nsinter-synthetic-test\n";
        assert_eq!(content_class("/srv/a.txt", pem), Class::PrivateKey);
        assert_eq!(content_class("/etc/ssh/other", pem), Class::HostIdentity);
        assert!(private_key_content(
            b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
        ));
        assert!(private_key_content(
            b"-----BEGIN PGP PRIVATE KEY BLOCK-----"
        ));
        assert!(private_key_content(b"PuTTY-User-Key-File-3: ssh-ed25519"));
        assert!(private_key_content(b"# x\nage-secret-key-1qqqq"));
        assert!(private_key_content(b"AGE-PLUGIN-YUBIKEY-1"));
        assert!(private_key_content(b"[Interface]\n  PrivateKey = abc\n"));
        assert!(private_key_content(&[0x05, 0x02, 0, 0]));
        assert!(!private_key_content(
            b"-----BEGIN CERTIFICATE-----\n-----BEGIN PUBLIC KEY-----"
        ));
        assert!(!private_key_content(b"PublicKey = abc\n"));
        assert_eq!(content_class("/srv/a.txt", b"hello"), Class::Plain);
    }

    #[test]
    fn shadow_and_gshadow_content() {
        assert!(shadow_content(b"root:$6$salt$abc:19000:0:99999:7:::\n"));
        assert!(shadow_content(b"daemon:*:19000:0:99999:7:::"));
        assert!(shadow_content(b"u:!:1:2"));
        assert!(shadow_content(b"u::1:2:3:4:5:6:7"));
        assert!(shadow_content(b"u:abcdefghijklm:1"));
        assert!(!shadow_content(b"user:$apr1"));
        assert!(
            !shadow_content(b"user:$6$salt$hash"),
            "htpasswd: two fields"
        );
        assert!(!shadow_content(b"a:b:c\nkey: value\n"));
        assert!(gshadow_content(b"wheel:!::root\nusers:*::\n"));
        assert!(gshadow_content(b"x:$6$s$h::\n"));
        assert!(!gshadow_content(b"a:b:c:d\n"));
        assert!(!gshadow_content(b"a:!:c:d\nother line\n"));
        assert!(forbidden_content(b"g:!::\n"));
    }

    #[test]
    fn content_rules_apply_to_text_lines_only() {
        // Binary data with a colon pattern inside a line of control bytes
        // (seen on a real host: random data, hwdb.bin, policy files).
        let bin = b"\x00\x01x:!y:z\x02\xff\n\x10a:*:b\x00\n";
        assert!(!shadow_content(bin));
        assert!(!gshadow_content(bin));
        // Invalid UTF-8 in the line.
        assert!(!shadow_content(b"u:!\xff:1:2\n"));
        // A shadow line embedded in an uncompressed archive is its own text
        // line and still matches; CRLF and tabs are text.
        let mut tarlike = vec![0u8; 512];
        tarlike.extend_from_slice(b"\nroot:$6$salt$abc:19000:0:99999:7:::\n\x00\x00");
        assert!(shadow_content(&tarlike));
        assert!(shadow_content(b"daemon:*:19000:0:99999:7:::\r\n"));
        assert!(shadow_content(b"daemon:*:19000:0:99999:7:::  \t\n"));
        assert!(
            !shadow_content(b"daemon:*:19000\t:0\n"),
            "a blank inside a numeric field is not the shadow form (R3 F-4)"
        );
        assert!(gshadow_content(b"wheel:!::root\r\nusers:*::\r\n"));
    }

    #[test]
    fn real_shadow_forms_still_match_and_config_lines_do_not() {
        // R3 F-4. Synthetic copies of the real file layouts (Rocky 10 /
        // Ubuntu): every form of /etc/shadow, shadow- and a backup copy.
        let shadow: &[u8] = b"root:$6$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:20000:0:99999:7:::\n\
bin:*:19820:0:99999:7:::\n\
daemon:*:19820:0:99999:7:::\n\
sshd:!!:20000::::::\n\
alice:$y$j9T$c2FsdA$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:20001:0:99999:7:::\n\
bob:!$6$s$h:20001:0:99999:7:-1:20500:\n\
nopw::20002:0:99999:7:::\n";
        assert!(shadow_content(shadow));
        for line in shadow.split(|c| *c == b'\n').filter(|l| !l.is_empty()) {
            assert!(shadow_content(line), "{}", String::from_utf8_lossy(line));
        }
        let mut backup = b"# saved by hand\n".to_vec();
        backup.extend_from_slice(shadow);
        assert!(shadow_content(&backup), "a commented backup copy");
        let gshadow: &[u8] = b"root:::\nwheel:::alice,bob\nusers:!::\n\
adm:!:root:root,daemon\nsecret:$6$s$h:alice:bob\nlocked:!!::\n";
        assert!(gshadow_content(gshadow));
        assert!(
            gshadow_content(b"root:::\nwheel:!::alice,bob\n"),
            "gshadow-"
        );
        assert!(gshadow_content(b"secret:$6$s$h:alice:bob\n# note\n"));
        // Configuration lines of the kinds refused on the real host
        // (openssl.cnf, bash completion scripts): no longer the form.
        let config: &[&[u8]] = &[
            b"authorityKeyIdentifier=keyid:always,issuer:always\n",
            b"authorityKeyIdentifier = keyid:always,issuer\n",
            b"subjectKeyIdentifier=hash\nissuerAltName=issuer:copy\n",
            b"        *:*:*)\n            COMPREPLY=( $(compgen -W \"$words\" -- ${cur}) )\n",
            b"    !:*:x) ;;\n",
            b"a:*:b c:d\n",
            b"  *:!:*\n",
            b"key:!value:with words\n",
            b"x:*:-:-:\n",
        ];
        for c in config {
            assert!(!shadow_content(c), "{}", String::from_utf8_lossy(c));
            assert!(!gshadow_content(c), "{}", String::from_utf8_lossy(c));
        }
    }

    #[test]
    fn globs() {
        let g = Glob::parse("*.log").unwrap();
        assert!(g.matches("a.log"));
        assert!(!g.matches("d/a.log"));
        let g = Glob::parse("**/*.log").unwrap();
        assert!(g.matches("a.log"));
        assert!(g.matches("d/e/a.log"));
        let g = Glob::parse("cache/**").unwrap();
        assert!(g.matches("cache"));
        assert!(g.matches("cache/x/y"));
        let g = Glob::parse("f[0-9]?.txt").unwrap();
        assert!(g.matches("f1a.txt"));
        assert!(!g.matches("fxa.txt"));
        let g = Glob::parse("[!a]*").unwrap();
        assert!(g.matches("b"));
        assert!(!g.matches("abc"));
        let g = Glob::parse("日本語 *").unwrap();
        assert!(g.matches("日本語 ファイル"));
        assert!(!g.matches(""));
        for bad in [
            "", "/abs", "a//b", "a**", "**x/y", ".", "a/../b", "[abc", "[z-a]", "a\\b", "a\u{7}",
        ] {
            assert!(Glob::parse(bad).is_err(), "{:?}", bad);
        }
        assert_eq!(relative_to("/a/b/c", "/a/b"), Some("c"));
        assert_eq!(relative_to("/a/b", "/a/b"), Some(""));
        assert_eq!(relative_to("/a/bc", "/a/b"), None);
    }
}
