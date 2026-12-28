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

/// Extensions of private keys and key stores (design §6.2; MIG-R1 CA-1 adds
/// the Java, Bouncy Castle, PKCS#12, PVK, PuTTY and keytab names). Compared
/// case-insensitively on the final component.
const KEY_EXTENSIONS: &[&str] = &[
    ".key",
    ".pem",
    ".p8",
    ".pk8",
    ".der",
    ".p12",
    ".pfx",
    ".pkcs12",
    ".jks",
    ".jceks",
    ".ks",
    ".keystore",
    ".bks",
    ".bcfks",
    ".uber",
    ".pvk",
    ".ppk",
    ".keytab",
];

/// Whole base names of key stores without a key extension (MIG-R1 CA-1):
/// a Java `keystore`, the NSS key databases and the GnuPG 1 secret rings.
const KEY_BASENAMES: &[&str] = &[
    "keystore",
    "key3.db",
    "key4.db",
    "secring.gpg",
    "secring.skr",
];

fn public_name(base: &str) -> bool {
    PUBLIC_SSH_NAMES.contains(&base) || base.ends_with(".pub")
}

/// A private key by path (design §6.2): a file below a component named
/// `.ssh` or `.gnupg` that is not in the public set, `id_*` (not `.pub`), a
/// key extension or a key store base name.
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
    KEY_BASENAMES.contains(&lower.as_str()) || KEY_EXTENSIONS.iter().any(|e| lower.ends_with(e))
}

/// The class decided by path rules alone (stricter class wins). The one
/// path rule of collection and of restore-recipe (MIG-R1 CA-1/CA-2): restore
/// applies it to the recorded source path and to the mapped target path.
pub fn path_class(path: &str) -> Class {
    path_class_inner(path)
}

/// Extensions that name a private key only by convention and also name
/// public certificates and keys (v1.21.1 G2-PEM): `.pem` (text) and `.der`
/// (binary). A file whose path is a private key only because of one of them
/// is classed by its content ([`class_from_facts`]).
const CONTENT_DECIDED_EXTENSIONS: &[&str] = &[".pem", ".der"];

/// Whether `path` is a private key path ([`private_key_path`]) only because
/// of a [`CONTENT_DECIDED_EXTENSIONS`] extension: not below `.ssh` or
/// `.gnupg`, not `id_*`, not a key store base name, not a host identity
/// path, and no `private` directory component (the conventional place of
/// TLS private keys stays a private key path whatever the content).
pub fn content_decided_key_path(path: &str) -> bool {
    let base = basename(path);
    let lower = base.to_ascii_lowercase();
    if host_identity_path(path)
        || !CONTENT_DECIDED_EXTENSIONS
            .iter()
            .any(|e| lower.ends_with(e))
        || base.starts_with("id_")
        || KEY_BASENAMES.contains(&lower.as_str())
    {
        return false;
    }
    let comps: Vec<&str> = path.split('/').collect();
    !comps
        .iter()
        .take(comps.len().saturating_sub(1))
        .any(|c| *c == ".ssh" || *c == ".gnupg" || c.eq_ignore_ascii_case("private"))
}

/// The path class of a regular file whose content will be read before it
/// is kept (collection, restore-recipe): [`path_class`], except that a
/// [`content_decided_key_path`] starts as `Plain` and gets its class from
/// its content ([`class_from_facts`]): a private key, or anything that is
/// not only public certificates or public keys, is still a private key.
pub fn path_class_before_content(path: &str) -> Class {
    if content_decided_key_path(path) {
        Class::Plain
    } else {
        path_class(path)
    }
}

fn path_class_inner(path: &str) -> Class {
    if host_identity_path(path) {
        Class::HostIdentity
    } else if private_key_path(path) {
        Class::PrivateKey
    } else {
        Class::Plain
    }
}

fn find_ci_pos(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

fn find_ci(hay: &[u8], needle: &[u8]) -> bool {
    find_ci_pos(hay, needle).is_some()
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// An armoured private key of any type and dialect (MIG-R1 CA-1): a `BEGIN`
/// (any case) preceded by at least four dashes, optionally with one space
/// between (`-----BEGIN` of PEM/OpenSSH/PGP, `---- BEGIN SSH2 ENCRYPTED
/// PRIVATE KEY ----` of ssh.com), whose label up to the next dash or line
/// end contains `PRIVATE KEY` (any case). A missing END line, CRLF line ends
/// or extra blanks in the label do not hide it.
fn armour_private_key(b: &[u8]) -> bool {
    let mut from = 0;
    while let Some(off) = find_ci_pos(&b[from..], b"BEGIN") {
        let i = from + off;
        from = i + 5;
        let mut j = i;
        if j > 0 && b[j - 1] == b' ' {
            j -= 1;
        }
        let dashes = b[..j].iter().rev().take_while(|c| **c == b'-').count();
        if dashes < 4 {
            continue;
        }
        let after = &b[i + 5..];
        let window = &after[..after.len().min(100)];
        let end = window
            .iter()
            .position(|c| matches!(*c, b'-' | b'\n' | b'\r'))
            .unwrap_or(window.len());
        if find_ci(&window[..end], b"PRIVATE KEY") {
            return true;
        }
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

/// One BER identifier and length (definite or indefinite): (tag, the bytes
/// after the length octets). The value is not bounded: PKCS#12 files of
/// some producers use indefinite lengths, and only their leading shape is
/// examined.
fn ber_header(b: &[u8]) -> Option<(u8, &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&l0, b) = b.split_first()?;
    if l0 <= 0x80 {
        return Some((tag, b));
    }
    let n = (l0 & 0x7f) as usize;
    if n > 4 || b.len() < n {
        return None;
    }
    Some((tag, &b[n..]))
}

/// The OID prefix of PKCS#5 (1.2.840.113549.1.5: PBES1 schemes, PBES2,
/// PBMAC1) and of the PKCS#12 PBE schemes (1.2.840.113549.1.12.1).
const OID_PKCS5: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05];
const OID_PKCS12_PBE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01];
/// The OID prefix of PKCS#7 content types (1.2.840.113549.1.7).
const OID_PKCS7: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07];

/// A DER private key without PEM armour (P0 audit LOW-2, MIG-R1 CA-1): the
/// buffer starts with one SEQUENCE whose inner structure is that of PKCS#1
/// RSA / DSA (`INTEGER 0, INTEGER …`), PKCS#8 (`INTEGER 0|1, SEQUENCE { OID
/// … }`), SEC1 EC (`INTEGER 1, OCTET STRING`) or PKCS#8 encrypted
/// (`SEQUENCE { OID PKCS#5 (PBES1 or PBES2) | PKCS#12 PBE }, OCTET STRING`).
/// Bytes after the SEQUENCE do not hide it (a key with appended data). An
/// X.509 certificate (`SEQUENCE { SEQUENCE …`) or a public key does not
/// match; the nested-shape conditions keep other binary formats out.
pub fn der_private_key(b: &[u8]) -> bool {
    let Some((0x30, body, _rest)) = der_tlv(b) else {
        return false;
    };
    if body.len() < 8 {
        return false;
    }
    let Some((t1, v1, r1)) = der_tlv(body) else {
        return false;
    };
    let Some((t2, v2, _)) = der_tlv(r1) else {
        return false;
    };
    match (t1, v1, t2) {
        // PKCS#1 RSAPrivateKey / DSA: version 0 then the modulus.
        (0x02, [0], 0x02) => r1.len() > 64,
        // PKCS#8 PrivateKeyInfo / OneAsymmetricKey: version, AlgorithmIdentifier.
        (0x02, [0] | [1], 0x30) => v2.first() == Some(&0x06),
        // SEC1 ECPrivateKey: version 1 then the private key octets.
        (0x02, [1], 0x04) => !v2.is_empty(),
        // EncryptedPrivateKeyInfo: { algorithm { OID … }, OCTET STRING }.
        (0x30, _, 0x04) => matches!(
            der_tlv(v1),
            Some((0x06, oid, _)) if oid.starts_with(OID_PKCS5) || oid.starts_with(OID_PKCS12_PBE)
        ),
        _ => false,
    }
}

/// A PKCS#12 PFX (MIG-R1 CA-1): `SEQUENCE { INTEGER 3, SEQUENCE { OID
/// 1.2.840.113549.1.7.* …` with definite (DER) or indefinite (BER) lengths.
pub fn pkcs12_pfx(b: &[u8]) -> bool {
    let Some((0x30, r)) = ber_header(b) else {
        return false;
    };
    let Some(r) = r.strip_prefix(&[0x02, 0x01, 0x03]) else {
        return false;
    };
    let Some((0x30, r)) = ber_header(r) else {
        return false;
    };
    r.len() > 2 + OID_PKCS7.len()
        && r[0] == 0x06
        && r[1] as usize == OID_PKCS7.len() + 1
        && r[2..].starts_with(OID_PKCS7)
}

/// A Kerberos keytab (MIG-R1 audit A-05): version 0x0501 or 0x0502 and a
/// first entry whose shape is a keytab entry (positive length within the
/// file, 1–32 principal components, a non-empty printable realm), so two
/// bytes alone never make an ordinary file a key.
fn keytab(b: &[u8]) -> bool {
    if !(b.starts_with(&[0x05, 0x02]) || b.starts_with(&[0x05, 0x01])) || b.len() < 12 {
        return false;
    }
    let size = i32::from_be_bytes([b[2], b[3], b[4], b[5]]);
    // A first entry shorter than its own header (two counts) is not a
    // keytab entry; never index past it (MIG-R1 recheck R-01).
    if size < 4 || 6 + size as usize > b.len() {
        return false;
    }
    let e = &b[6..6 + size as usize];
    let comps = u16::from_be_bytes([e[0], e[1]]);
    let realm = u16::from_be_bytes([e[2], e[3]]) as usize;
    (1..=32).contains(&comps)
        && realm >= 1
        && 4 + realm <= e.len()
        && e[4..4 + realm].iter().all(|c| c.is_ascii_graphic())
}

/// Binary key stores and key files recognised by their magic numbers
/// (MIG-R1 CA-1): JKS (`FEEDFEED`), JCEKS (`CECECECE`), Microsoft PVK
/// (`0xB0B5F11E` little-endian), the SSH 1 private key file, a Kerberos
/// keytab (version 0x0501 or 0x0502), the NSS `key4.db` (SQLite with the
/// `nssPrivate` table) and `key3.db` (Berkeley DB with the NSS password
/// check entries).
fn key_store_magic(b: &[u8]) -> bool {
    if b.starts_with(&[0xfe, 0xed, 0xfe, 0xed])
        || b.starts_with(&[0xce, 0xce, 0xce, 0xce])
        || b.starts_with(&[0x1e, 0xf1, 0xb5, 0xb0])
        || b.starts_with(b"SSH PRIVATE KEY FILE FORMAT")
        || keytab(b)
    {
        return true;
    }
    if b.starts_with(b"SQLite format 3\0") {
        let head = &b[..b.len().min(1 << 20)];
        return find(head, b"nssPrivate").is_some();
    }
    // Berkeley DB hash magic 0x00061561 at offset 12, either byte order.
    if b.len() > 16
        && (b[12..16] == [0x00, 0x06, 0x15, 0x61] || b[12..16] == [0x61, 0x15, 0x06, 0x00])
    {
        return find(b, b"global-salt").is_some() || find(b, b"password-check").is_some();
    }
    false
}

/// The rules on the bytes as they are (no decoding).
fn raw_private_key(b: &[u8]) -> bool {
    armour_private_key(b)
        || find_ci(b, b"PuTTY-User-Key-File-")
        || find_ci(b, b"AGE-SECRET-KEY-1")
        || find_ci(b, b"AGE-PLUGIN-")
        || wireguard_private_key(b)
        || key_store_magic(b)
        || der_private_key(b)
        || pkcs12_pfx(b)
}

fn b64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decode 6-bit values from `phase` on (whole groups; a trailing partial
/// group gives its whole bytes). The output is secret material: zeroized.
fn b64_bytes(vals: &[u8], phase: usize) -> zeroize::Zeroizing<Vec<u8>> {
    let v = &vals[phase.min(vals.len())..];
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(v.len() / 4 * 3 + 3));
    for g in v.chunks(4) {
        let n = g
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, x)| a | ((*x as u32) << (18 - 6 * i)));
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&bytes[..g.len().saturating_sub(1)]);
    }
    out
}

/// The shortest base64 segment examined (about 48 bytes decoded).
const B64_MIN_SEGMENT: usize = 64;

/// Base64-wrapped key material (MIG-R1 CA-1): a kubeconfig
/// `client-key-data`, a Kubernetes Secret, a base64 property or a wrapped
/// DER key. Every base64 segment (runs of the base64 alphabet, with blanks
/// and line ends inside allowed, ended by `=` or any other byte) of at least
/// [`B64_MIN_SEGMENT`] characters is decoded at its four phases and examined
/// with the plain rules (one level: base64 inside base64 is not decoded).
/// A segment is also decoded from each of its first [`B64_MAX_STARTS`] word
/// starts (after a blank or line end within its first [`B64_START_WINDOW`]
/// characters), so a leading word (`sslkey <base64>`, `secret <body>`, a
/// broken header line) does not shift the decoding (MIG-R1 audit A-02).
/// Linear in the entry size (at most `4 × (1 + B64_MAX_STARTS)` decodes of
/// each segment; only the used part of the buffer is zeroized, audit A-01);
/// the decoded copies are zeroized.
fn base64_wrapped_private_key(b: &[u8]) -> bool {
    let mut vals = zeroize::Zeroizing::new(Vec::new());
    let mut starts: Vec<usize> = Vec::new();
    let check = |vals: &mut zeroize::Zeroizing<Vec<u8>>, starts: &mut Vec<usize>| -> bool {
        let hit = vals.len() >= B64_MIN_SEGMENT
            && std::iter::once(0).chain(starts.iter().copied()).any(|s| {
                let v = &vals[s..];
                v.len() >= B64_MIN_SEGMENT && (0..4).any(|ph| raw_private_key(&b64_bytes(v, ph)))
            });
        zeroize::Zeroize::zeroize(vals.as_mut_slice());
        vals.clear();
        starts.clear();
        hit
    };
    let mut after_blank = false;
    for &c in b {
        if let Some(v) = b64_value(c) {
            if after_blank
                && !vals.is_empty()
                && vals.len() <= B64_START_WINDOW
                && starts.len() < B64_MAX_STARTS
            {
                starts.push(vals.len());
            }
            after_blank = false;
            vals.push(v);
        } else if matches!(c, b'\n' | b'\r' | b' ' | b'\t') {
            after_blank = true;
            continue;
        } else {
            after_blank = false;
            if check(&mut vals, &mut starts) {
                return true;
            }
        }
    }
    check(&mut vals, &mut starts)
}

/// Word starts of one base64 segment that are tried as decoding origins.
const B64_MAX_STARTS: usize = 8;
/// Only word starts within this many characters of a segment's start.
const B64_START_WINDOW: usize = 512;

/// A UTF-16 text (BOM, or every other byte NUL in the first 256 bytes),
/// narrowed to its low bytes for the text rules (MIG-R1 CA-1). Zeroized.
fn utf16_narrowed(b: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    if b.len() < 4 {
        return None;
    }
    let head = &b[..b.len().min(256) & !1];
    let le = b.starts_with(&[0xff, 0xfe]) || head.chunks(2).all(|p| p[1] == 0 && p[0] != 0);
    let be = b.starts_with(&[0xfe, 0xff]) || head.chunks(2).all(|p| p[0] == 0 && p[1] != 0);
    if !le && !be {
        return None;
    }
    let pick = usize::from(be);
    Some(zeroize::Zeroizing::new(
        b.chunks(2).filter_map(|p| p.get(pick).copied()).collect(),
    ))
}

/// Private key material by content (design §6.2, MIG-R1 CA-1): the plain
/// rules ([`raw_private_key`]: armoured keys of every dialect, PuTTY key
/// files, age identities, WireGuard keys, key stores by magic number, DER
/// keys and PKCS#12 by structure), the same on a UTF-16 text, and
/// base64-wrapped keys. The one content rule of collection and of
/// restore-recipe. Formats it does not know (a proprietary store, an
/// OpenPGP binary secret packet, a compressed key, base64 inside base64)
/// are not detected: design §22 records the boundary.
pub fn private_key_content(b: &[u8]) -> bool {
    raw_private_key(b)
        || utf16_narrowed(b).is_some_and(|n| raw_private_key(&n) || base64_wrapped_private_key(&n))
        || base64_wrapped_private_key(b)
}

/// The OpenSSH fingerprint (`SHA256:…`) of the public key embedded in an
/// unencrypted header of an `openssh-key-v1` private key (the public half
/// is stored in clear even when the private half is encrypted). `None` for
/// any other format.
pub fn openssh_public_fingerprint(b: &[u8]) -> Option<String> {
    const BEGIN: &[u8] = b"-----BEGIN OPENSSH PRIVATE KEY-----";
    let i = find(b, BEGIN)?;
    let body = &b[i + BEGIN.len()..];
    let end = find(body, b"-----END").unwrap_or(body.len());
    let mut vals = zeroize::Zeroizing::new(Vec::new());
    for &c in &body[..end] {
        match b64_value(c) {
            Some(v) => vals.push(v),
            None if c == b'=' => break,
            None => {}
        }
    }
    let raw = b64_bytes(&vals, 0);
    let mut r: &[u8] = raw.strip_prefix(b"openssh-key-v1\0")?;
    take_string(&mut r)?; // cipher name
    take_string(&mut r)?; // kdf name
    take_string(&mut r)?; // kdf options
    if take_u32(&mut r)? != 1 {
        return None;
    }
    let public = take_string(&mut r)?;
    use sha2::Digest;
    let d = sha2::Sha256::digest(public);
    let hex: String = d.iter().map(|x| format!("{:02x}", x)).collect();
    crate::collect_format::ssh_fingerprint_from_hex(&hex)
}

fn take_u32(r: &mut &[u8]) -> Option<u32> {
    if r.len() < 4 {
        return None;
    }
    let n = u32::from_be_bytes([r[0], r[1], r[2], r[3]]);
    *r = &r[4..];
    Some(n)
}

/// One SSH wire-format `string` (u32 length, bytes).
fn take_string<'a>(r: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = take_u32(r)? as usize;
    if r.len() < n {
        return None;
    }
    let s = &r[..n];
    *r = &r[n..];
    Some(s)
}

// ---------------------------------------------------------------------------
// Public key material (v1.21.1 G2-PEM)
// ---------------------------------------------------------------------------

/// PEM labels whose blocks carry only public material: X.509 certificates
/// (also OpenSSL's `TRUSTED CERTIFICATE` with its trust settings), CRLs,
/// SubjectPublicKeyInfo and PKCS#1 RSA public keys. Not listed, so never
/// public: every private key label, encrypted or not, `CERTIFICATE REQUEST`
/// (a CSR may carry a PKCS#9 `challengePassword` in clear), `PKCS7`/`CMS`
/// (may hold enveloped data), parameters and any unknown label.
pub const PUBLIC_PEM_LABELS: &[&str] = &[
    "CERTIFICATE",
    "TRUSTED CERTIFICATE",
    "X509 CRL",
    "PUBLIC KEY",
    "RSA PUBLIC KEY",
];

/// OpenSSH public key and certificate types a public key line may name.
const SSH_PUBLIC_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ssh-dss",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-ed25519-cert-v01@openssh.com",
    "ssh-rsa-cert-v01@openssh.com",
    "ssh-dss-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
];

/// Strict base64 (RFC 4648 alphabet, `=` padding only at the end, a length
/// that is a multiple of four, no blanks). `None` for anything else.
fn b64_strict(s: &[u8]) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(4) {
        return None;
    }
    let pad = s.iter().rev().take_while(|c| **c == b'=').count();
    if pad > 2 {
        return None;
    }
    let mut vals = Vec::with_capacity(s.len());
    for &c in &s[..s.len() - pad] {
        vals.push(b64_value(c)?);
    }
    // A trailing partial group gives its whole bytes: what the padding
    // stands for.
    Some(b64_bytes(&vals, 0).to_vec())
}

/// One DER element: its tag and value.
type DerElement<'a> = (u8, &'a [u8]);

/// The children of the DER SEQUENCE `b` starts with, and the bytes after it.
fn der_seq_children(b: &[u8]) -> Option<(Vec<DerElement<'_>>, &[u8])> {
    let (0x30, mut body, rest) = der_tlv(b)? else {
        return None;
    };
    let mut kids = Vec::new();
    while !body.is_empty() {
        let (t, v, r) = der_tlv(body)?;
        kids.push((t, v));
        body = r;
    }
    Some((kids, rest))
}

/// `AlgorithmIdentifier`: `SEQUENCE { OID, [parameters] }`.
fn algorithm_identifier(v: &[u8]) -> bool {
    matches!(der_tlv(v), Some((0x06, oid, _)) if !oid.is_empty())
}

/// A non-empty `BIT STRING` with a valid unused-bits octet.
fn bit_string(v: &[u8]) -> bool {
    matches!(v, [u, _, ..] if *u < 8)
}

/// `Time`: UTCTime or GeneralizedTime.
fn time_tag(t: u8) -> bool {
    matches!(t, 0x17 | 0x18)
}

/// `SubjectPublicKeyInfo`: `SEQUENCE { AlgorithmIdentifier, BIT STRING }`
/// (the children of the SEQUENCE).
fn spki_shape(kids: &[DerElement<'_>]) -> bool {
    matches!(kids, [(0x30, alg), (0x03, bits)] if algorithm_identifier(alg) && bit_string(bits))
}

/// `TBSCertificate` (RFC 5280 §4.1): `[0] version` (optional), serial
/// INTEGER, signature AlgorithmIdentifier, issuer Name, validity
/// `SEQUENCE { Time, Time }`, subject Name, SubjectPublicKeyInfo, then only
/// `[1]`, `[2]`, `[3]` in this order.
fn tbs_certificate(v: &[u8]) -> bool {
    let Some((kids, [])) = der_seq_children(v) else {
        return false;
    };
    let mut k: &[DerElement<'_>] = &kids;
    if let [(0xa0, _), r @ ..] = k {
        k = r;
    }
    let [(0x02, serial), (0x30, alg), (0x30, _issuer), (0x30, validity), (0x30, _subject), (0x30, spki), ext @ ..] =
        k
    else {
        return false;
    };
    let validity_ok = {
        let mut r: &[u8] = validity;
        let a = der_tlv(r)
            .filter(|(t, _, _)| time_tag(*t))
            .map(|(_, _, x)| x);
        r = a.unwrap_or(&[0xff]);
        a.is_some() && matches!(der_tlv(r), Some((t, _, [])) if time_tag(t))
    };
    let spki_ok = {
        let mut body = Vec::new();
        let mut r: &[u8] = spki;
        let mut ok = true;
        while !r.is_empty() {
            match der_tlv(r) {
                Some((t, val, rest)) => {
                    body.push((t, val));
                    r = rest;
                }
                None => {
                    ok = false;
                    break;
                }
            }
        }
        ok && spki_shape(&body)
    };
    let mut last = 0u8;
    let ext_ok = ext.iter().all(|(t, _)| {
        let ok = matches!(*t, 0xa1..=0xa3) && *t > last;
        last = *t;
        ok
    });
    !serial.is_empty() && algorithm_identifier(alg) && validity_ok && spki_ok && ext_ok
}

/// `TBSCertList` (RFC 5280 §5.1): version INTEGER (optional), signature
/// AlgorithmIdentifier, issuer Name, thisUpdate Time, nextUpdate Time
/// (optional), revokedCertificates SEQUENCE (optional), `[0]` extensions
/// (optional), in this order.
fn tbs_cert_list(v: &[u8]) -> bool {
    let Some((kids, [])) = der_seq_children(v) else {
        return false;
    };
    let mut k: &[DerElement<'_>] = &kids;
    if let [(0x02, _), r @ ..] = k {
        k = r;
    }
    let [(0x30, alg), (0x30, _issuer), (t, _), rest @ ..] = k else {
        return false;
    };
    if !algorithm_identifier(alg) || !time_tag(*t) {
        return false;
    }
    let mut rest = rest;
    if let [(t, _), r @ ..] = rest {
        if time_tag(*t) {
            rest = r;
        }
    }
    if let [(0x30, _), r @ ..] = rest {
        rest = r;
    }
    if let [(0xa0, _), r @ ..] = rest {
        rest = r;
    }
    rest.is_empty()
}

/// A signed X.509 object: `SEQUENCE { tbs, AlgorithmIdentifier, BIT STRING }`
/// whose `tbs` satisfies `tbs_ok`.
fn signed_object(kids: &[DerElement<'_>], tbs_ok: fn(&[u8]) -> bool) -> bool {
    match kids {
        [(0x30, tbs), (0x30, alg), (0x03, sig)] => {
            algorithm_identifier(alg) && bit_string(sig) && tbs_ok(&rewrap(0x30, tbs))
        }
        _ => false,
    }
}

/// The DER encoding of one element (tag, definite length, value).
fn rewrap(tag: u8, v: &[u8]) -> Vec<u8> {
    let mut o = vec![tag];
    let n = v.len();
    if n < 0x80 {
        o.push(n as u8);
    } else {
        let bytes = n.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        o.push(0x80 | (bytes.len() - skip) as u8);
        o.extend_from_slice(&bytes[skip..]);
    }
    o.extend_from_slice(v);
    o
}

/// The deepest nesting [`nested_secret`] follows.
const NESTED_MAX_DEPTH: usize = 16;

/// Whether any element of the DER sequence of elements `b`, at any depth,
/// is or holds private key material: an element that the DER private key
/// or PKCS#12 rules match, or an OCTET STRING / BIT STRING whose value the
/// content rules ([`private_key_content`]) match or that is itself such a
/// DER. A certificate cannot carry a key in an extension or in an odd field
/// and still count as public. Undecodable nesting is not followed (the
/// caller has already required a strict outer structure).
fn nested_secret(b: &[u8], depth: usize) -> bool {
    if depth > NESTED_MAX_DEPTH {
        return true;
    }
    let mut r = b;
    while !r.is_empty() {
        let Some((tag, v, rest)) = der_tlv(r) else {
            return false;
        };
        let elem = &r[..r.len() - rest.len()];
        // A TBSCertList (`INTEGER 1, AlgorithmIdentifier, Name …`) starts
        // like PKCS#8 (`INTEGER 0|1, AlgorithmIdentifier, OCTET STRING …`);
        // an element that is a valid TBS structure is not a key.
        let tbs = tag == 0x30 && (tbs_cert_list(elem) || tbs_certificate(elem));
        if (der_private_key(elem) && !tbs) || pkcs12_pfx(elem) {
            return true;
        }
        let inner: Option<&[u8]> = match tag {
            0x04 => Some(v),
            0x03 => v.get(1..),
            _ if tag & 0x20 != 0 => {
                if nested_secret(v, depth + 1) {
                    return true;
                }
                None
            }
            _ => None,
        };
        if let Some(inner) = inner {
            if private_key_content(inner)
                || (der_tlv(inner).is_some() && nested_secret(inner, depth + 1))
            {
                return true;
            }
        }
        r = rest;
    }
    false
}

/// The DER of one PEM block (or a whole binary DER file) has the structure
/// of its public label, and no element of it, at any depth, is or holds a
/// private key ([`nested_secret`]). Checked: X.509 certificate (TBSCertificate
/// fields in order, a SubjectPublicKeyInfo), CRL (TBSCertList fields in
/// order), OpenSSL trusted certificate (a certificate and one trust
/// SEQUENCE), SubjectPublicKeyInfo, PKCS#1 RSAPublicKey. Validity, the
/// signature and the trust of a certificate are not judged: public is not
/// trusted.
fn public_der_shape(label: &str, der: &[u8]) -> bool {
    if der_private_key(der) || pkcs12_pfx(der) || nested_secret(der, 0) {
        return false;
    }
    let Some((kids, rest)) = der_seq_children(der) else {
        return false;
    };
    match label {
        "CERTIFICATE" => rest.is_empty() && signed_object(&kids, tbs_certificate),
        "X509 CRL" => rest.is_empty() && signed_object(&kids, tbs_cert_list),
        // The certificate, then optionally OpenSSL's trust settings (one
        // SEQUENCE) and nothing else.
        "TRUSTED CERTIFICATE" => {
            signed_object(&kids, tbs_certificate)
                && (rest.is_empty()
                    || matches!(der_tlv(rest), Some((0x30, _, tail)) if tail.is_empty()))
        }
        "PUBLIC KEY" => rest.is_empty() && spki_shape(&kids),
        // RSAPublicKey: { modulus INTEGER, publicExponent INTEGER }.
        "RSA PUBLIC KEY" => {
            rest.is_empty()
                && matches!(&kids[..], [(0x02, n), (0x02, e)] if !n.is_empty() && !e.is_empty())
        }
        _ => false,
    }
}

/// A whole binary file that is one DER X.509 certificate, CRL or
/// SubjectPublicKeyInfo ([`public_der_shape`]), as a `.der` or `.cer` file
/// holds it. Nothing before or after it.
pub fn public_der_material(b: &[u8]) -> bool {
    ["CERTIFICATE", "X509 CRL", "PUBLIC KEY"]
        .iter()
        .any(|l| public_der_shape(l, b))
}

/// One OpenSSH public key line, `type base64 [comment]`: a listed type whose
/// decoded blob starts with the same type string. Returns the comment.
fn ssh_public_line(line: &str) -> Option<&str> {
    let line = line.trim_matches([' ', '\t']);
    let mut it = line.splitn(2, [' ', '\t']);
    let kind = it.next()?;
    if !SSH_PUBLIC_TYPES.contains(&kind) {
        return None;
    }
    let rest = it.next()?.trim_start_matches([' ', '\t']);
    let (blob, comment) = match rest.find([' ', '\t']) {
        Some(i) => (&rest[..i], rest[i..].trim_matches([' ', '\t'])),
        None => (rest, ""),
    };
    let raw = b64_strict(blob.as_bytes())?;
    let mut r: &[u8] = &raw;
    let named = take_string(&mut r)?;
    (named == kind.as_bytes() && !r.is_empty()).then_some(comment)
}

/// Public key material (v1.21.1 G2-PEM): the whole buffer is public
/// certificates or public keys and nothing that could hold a secret.
/// Returns the free text it holds (comment lines and SSH key comments, one
/// per line) for a caller that screens free text, or `None`.
///
/// Accepted, line by line (LF or CRLF line ends): blank lines; comment lines
/// (`#` first, after optional blanks) outside PEM blocks; PEM blocks whose
/// label is in [`PUBLIC_PEM_LABELS`], with `-----BEGIN L-----` and the
/// matching `-----END L-----` on lines of their own, a body of strict base64
/// lines only (no RFC 1421 headers, no blank line) that decodes to DER with
/// the outer shape of that label; OpenSSH public key lines
/// (`type base64 [comment]`, a listed type, a blob naming the same type).
/// At least one block or key line. Everything else (any other text, a
/// non-ASCII or control byte, an unknown or private label, an unterminated
/// or corrupt block, a body that decodes to a private key) gives `None`,
/// and so does any buffer the private key content rules
/// ([`private_key_content`]) match: a certificate mixed with a private key
/// is not public. The extension or the file name is never consulted.
pub fn public_key_material(b: &[u8]) -> Option<String> {
    if b.is_empty()
        || !b
            .iter()
            .all(|c| matches!(*c, b'\n' | b'\r' | b'\t') || (0x20..0x7f).contains(c))
        || private_key_content(b)
    {
        return None;
    }
    let text = std::str::from_utf8(b).ok()?;
    let mut free = String::new();
    let mut items = 0usize;
    let mut block: Option<(&str, String)> = None;
    let body = text.strip_suffix('\n').unwrap_or(text);
    for raw in body.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.contains('\r') {
            return None;
        }
        match block.as_mut() {
            Some((label, acc)) => {
                let t = line.trim_end_matches([' ', '\t']);
                if let Some(l) = t
                    .strip_prefix("-----END ")
                    .and_then(|r| r.strip_suffix("-----"))
                {
                    if l != *label {
                        return None;
                    }
                    let der = b64_strict(acc.as_bytes())?;
                    if !public_der_shape(label, &der) {
                        return None;
                    }
                    items += 1;
                    block = None;
                } else if !t.is_empty()
                    && t.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
                {
                    acc.push_str(t);
                } else {
                    return None;
                }
            }
            None => {
                let t = line.trim_matches([' ', '\t']);
                if t.is_empty() {
                    continue;
                }
                if t.starts_with('#') {
                    free.push_str(t);
                    free.push('\n');
                    continue;
                }
                if let Some(l) = line
                    .trim_end_matches([' ', '\t'])
                    .strip_prefix("-----BEGIN ")
                    .and_then(|r| r.strip_suffix("-----"))
                {
                    let label = PUBLIC_PEM_LABELS.iter().copied().find(|p| *p == l)?;
                    block = Some((label, String::new()));
                    continue;
                }
                let comment = ssh_public_line(t)?;
                if !comment.is_empty() {
                    free.push_str(comment);
                    free.push('\n');
                }
                items += 1;
            }
        }
    }
    (block.is_none() && items > 0).then_some(free)
}

/// [`public_key_material`] as a yes/no.
pub fn is_public_key_material(b: &[u8]) -> bool {
    public_key_material(b).is_some()
}

/// The class of a read entry (MIG-R1 CA-1/CA-2/F-07; one function for
/// collection and for restore-recipe, which applies it to the recorded
/// source path and to the mapped target path): the path class, raised by
/// the content. Private key material anywhere under `/etc/ssh` (any format,
/// DER included) is a host identity, and so is an OpenSSH private key whose
/// embedded public key is the source host key the collector connected to
/// (`host_key`, `SHA256:…`), wherever it lies.
pub fn content_class(path: &str, b: &[u8], host_key: Option<&str>) -> Class {
    if path_class(path) == Class::HostIdentity {
        return Class::HostIdentity;
    }
    class_from_facts(path, content_facts(b, host_key))
}

/// What the content rule sees in a buffer, without the bytes: whether it is
/// private key content, and whether its embedded OpenSSH public key is the
/// source host key. Kept for a hard-link head so its members (which carry
/// no data) are classified by the same rule (MIG-R1 audit A-08 / B-02).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContentFacts {
    pub private_key: bool,
    pub source_host_key: bool,
    /// The whole content is public certificates or public keys (PEM text,
    /// [`public_key_material`], or one binary DER, [`public_der_material`]),
    /// and the private key rules see nothing (v1.21.1 G2-PEM).
    pub public_material: bool,
}

/// The facts of [`content_class`] for `b`.
pub fn content_facts(b: &[u8], host_key: Option<&str>) -> ContentFacts {
    let private_key = private_key_content(b);
    let source_host_key = private_key
        && matches!((host_key, openssh_public_fingerprint(b)), (Some(hk), Some(fp)) if hk == fp);
    let public_material = !private_key && (is_public_key_material(b) || public_der_material(b));
    ContentFacts {
        private_key,
        source_host_key,
        public_material,
    }
}

/// The class of a file at `path` whose content has `facts` (the one rule
/// behind [`content_class`]).
pub fn class_from_facts(path: &str, facts: ContentFacts) -> Class {
    let by_path = path_class(path);
    if by_path == Class::HostIdentity {
        return by_path;
    }
    if facts.private_key {
        if path.starts_with("/etc/ssh/") || facts.source_host_key {
            return Class::HostIdentity;
        }
        return Class::PrivateKey;
    }
    // v1.21.1 G2-PEM: a `.pem` / `.der` name is a private key path by
    // convention only; a content that is only public certificates or public
    // keys makes it an ordinary file. Anything else keeps the path class.
    if by_path == Class::PrivateKey && facts.public_material && content_decided_key_path(path) {
        return Class::Plain;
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
            assert_eq!(content_class("/srv/app/k", &k, None), Class::PrivateKey);
        }
        // Not keys: a certificate shape, a SubjectPublicKeyInfo, a trailing
        // byte, a truncated buffer, a non-minimal length, a short RSA-like
        // sequence, random bytes and an empty buffer.
        let cert = seq(&[&seq(&[&int0, &big]), &alg, &tlv(0x03, &[0; 9])]);
        let spki = seq(&[&alg, &tlv(0x03, &[0; 33])]);
        // MIG-R1 CA-1: appended bytes no longer hide a key.
        let mut trailing = seq(&[&int0, &alg, &oct]);
        trailing.push(0);
        assert!(der_private_key(&trailing));
        let full = seq(&[&int0, &alg, &oct]);
        let mut nonmin = vec![0x30, 0x81, 0x05];
        nonmin.extend_from_slice(&[0x02, 0x01, 0x00, 0x02, 0x00]);
        for b in [
            cert,
            spki,
            full[..full.len() - 1].to_vec(),
            nonmin,
            seq(&[&int0, &tlv(0x02, &[7])]),
            (0..200u8).collect::<Vec<u8>>(),
            Vec::new(),
        ] {
            assert!(!der_private_key(&b), "{b:02x?}");
        }
    }

    /// Standard base64 with padding (test helper).
    fn b64(data: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut o = String::new();
        for c in data.chunks(3) {
            let n = (c[0] as u32) << 16
                | (*c.get(1).unwrap_or(&0) as u32) << 8
                | *c.get(2).unwrap_or(&0) as u32;
            o.push(T[(n >> 18) as usize & 63] as char);
            o.push(T[(n >> 12) as usize & 63] as char);
            o.push(if c.len() > 1 {
                T[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            o.push(if c.len() > 2 {
                T[n as usize & 63] as char
            } else {
                '='
            });
        }
        o
    }

    fn ssh_string(v: &[u8]) -> Vec<u8> {
        let mut o = (v.len() as u32).to_be_bytes().to_vec();
        o.extend_from_slice(v);
        o
    }

    /// A synthetic `openssh-key-v1` file whose public half is `public` (the
    /// private half is filler: no key material).
    fn openssh_file(public: &[u8]) -> Vec<u8> {
        let mut raw = b"openssh-key-v1\0".to_vec();
        raw.extend(ssh_string(b"none"));
        raw.extend(ssh_string(b"none"));
        raw.extend(ssh_string(b""));
        raw.extend(1u32.to_be_bytes());
        raw.extend(ssh_string(public));
        raw.extend(ssh_string(&[0x42; 40]));
        let body = b64(&raw);
        let mut f = b"-----BEGIN OPENSSH PRIVATE KEY-----\n".to_vec();
        for line in body.as_bytes().chunks(70) {
            f.extend_from_slice(line);
            f.push(b'\n');
        }
        f.extend_from_slice(b"-----END OPENSSH PRIVATE KEY-----\n");
        f
    }

    /// MIG-R1 CA-1: the formats the audit (F-01) found undetected, by name
    /// and by content. Every byte string is a synthetic shape.
    #[test]
    fn mig_r1_known_key_formats_are_detected() {
        // Names.
        for p in [
            "/srv/app/server.ks",
            "/srv/app/a.jceks",
            "/srv/app/a.BKS",
            "/srv/app/a.bcfks",
            "/srv/app/a.uber",
            "/srv/app/a.pkcs12",
            "/srv/app/a.pvk",
            "/srv/app/a.ppk",
            "/srv/app/a.pk8",
            "/srv/app/http.keytab",
            "/srv/app/keystore",
            "/home/u/.mozilla/firefox/p/key4.db",
            "/etc/pki/nssdb/key3.db",
            "/home/u/old/secring.gpg",
        ] {
            assert_eq!(path_class(p), Class::PrivateKey, "{}", p);
        }
        for p in ["/srv/app/keys.txt", "/srv/app/cert9.db", "/srv/app/monkey"] {
            assert_eq!(path_class(p), Class::Plain, "{}", p);
        }
        let seq = |parts: &[&[u8]]| tlv(0x30, &parts.concat());
        let oct = tlv(0x04, &[0x11; 34]);
        // PBES1 (pbeWithSHA1AndDES-CBC 1.2.840.113549.1.5.10) and a PKCS#12
        // PBE scheme, encrypted PKCS#8.
        let pbes1 = seq(&[&tlv(
            0x06,
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0a],
        )]);
        let p12pbe = seq(&[&tlv(
            0x06,
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03],
        )]);
        let enc1 = seq(&[&pbes1, &oct]);
        let enc12 = seq(&[&p12pbe, &oct]);
        // PKCS#12 PFX: DER and BER (indefinite lengths).
        let data_oid = tlv(
            0x06,
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01],
        );
        let pfx = seq(&[&tlv(0x02, &[3]), &seq(&[&data_oid, &tlv(0xa0, &[0; 8])])]);
        let mut pfx_ber = vec![0x30, 0x80, 0x02, 0x01, 0x03, 0x30, 0x80];
        pfx_ber.extend_from_slice(&data_oid);
        pfx_ber.extend_from_slice(&[0xa0, 0x80, 0, 0, 0, 0, 0, 0]);
        let mut key4 = b"SQLite format 3\0".to_vec();
        key4.extend_from_slice(&[0; 84]);
        key4.extend_from_slice(
            b"CREATE TABLE nssPrivate (id PRIMARY KEY UNIQUE ON CONFLICT ABORT)",
        );
        let mut key3 = vec![0u8; 12];
        key3.extend_from_slice(&[0x00, 0x06, 0x15, 0x61]);
        key3.extend_from_slice(&[0; 32]);
        key3.extend_from_slice(b"global-salt");
        let pem = b"-----BEGIN RSA PRIVATE KEY-----\nsinter-synthetic-test\n-----END RSA PRIVATE KEY-----\n";
        let kubeconfig = format!(
            "apiVersion: v1\nusers:\n- name: u\n  user:\n    client-key-data: {}\n",
            b64(pem)
        );
        let mut wrapped_der = b"key=".to_vec();
        wrapped_der.extend_from_slice(b64(&enc1).as_bytes());
        // A base64 value wrapped at 64 columns and indented (YAML block).
        let mut block = b"tls.key: |\n".to_vec();
        for l in b64(pem).as_bytes().chunks(64) {
            block.extend_from_slice(b"    ");
            block.extend_from_slice(l);
            block.push(b'\n');
        }
        // A misaligned base64 run ("x " glued in front by a blank).
        let misaligned = format!("k {}", b64(pem));
        let utf16: Vec<u8> = [0xff, 0xfe]
            .into_iter()
            .chain(pem.iter().flat_map(|c| [*c, 0]))
            .collect();
        let mut der_tail = enc1.clone();
        der_tail.extend_from_slice(b"\ntrailing garbage");
        // A keytab entry: realm EXAMPLE.TEST, one component, a key.
        let keytab = |v: u8| {
            let mut e = vec![0x00, 0x01, 0x00, 0x0c];
            e.extend_from_slice(b"EXAMPLE.TEST");
            e.extend_from_slice(&[0x00, 0x04]);
            e.extend_from_slice(b"host");
            e.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0x12, 0, 4, 1, 2, 3, 4]);
            let mut k = vec![0x05, v];
            k.extend_from_slice(&(e.len() as i32).to_be_bytes());
            k.extend_from_slice(&e);
            k
        };
        // MIG-R1 audit A-02: a leading word glued by a blank.
        let sslkey = format!("sslkey {}", b64(&enc1));
        let secret_body = format!("secret {}\n", b64(&enc12));
        let broken_header = format!("---- BEGIN KEY\n{}\n", b64(&enc1));
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("pbes1", enc1.clone()),
            ("pkcs12-pbe", enc12),
            ("pfx-der", pfx),
            ("pfx-ber", pfx_ber),
            ("jks", [0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 2].to_vec()),
            ("jceks", [0xce, 0xce, 0xce, 0xce, 0, 0, 0, 2].to_vec()),
            ("pvk", [0x1e, 0xf1, 0xb5, 0xb0, 0, 0, 0, 0].to_vec()),
            ("nss-key4", key4),
            ("nss-key3", key3),
            ("keytab-v1", keytab(1)),
            ("keytab-v2", keytab(2)),
            ("property-word", sslkey.into_bytes()),
            ("secret-word", secret_body.into_bytes()),
            ("broken-header", broken_header.into_bytes()),
            (
                "ssh.com",
                b"---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nComment: x\n".to_vec(),
            ),
            ("ssh1", b"SSH PRIVATE KEY FILE FORMAT 1.1\n\0".to_vec()),
            ("ppk-lower", b"putty-user-key-file-2: ssh-rsa\n".to_vec()),
            ("pem-lower", b"-----begin ec private key-----\n".to_vec()),
            (
                "pem-crlf",
                b"-----BEGIN PRIVATE KEY-----\r\nAAAA\r\n".to_vec(),
            ),
            ("pem-4-dashes", b"----BEGIN PRIVATE KEY----\n".to_vec()),
            ("kubeconfig", kubeconfig.into_bytes()),
            ("base64-der", wrapped_der),
            ("yaml-block", block),
            ("misaligned", misaligned.into_bytes()),
            ("utf16", utf16),
            ("der-trailing", der_tail),
        ];
        for (name, b) in &cases {
            assert!(private_key_content(b), "{} not detected", name);
            assert_eq!(
                content_class("/srv/app/x.dat", b, None),
                Class::PrivateKey,
                "{}",
                name
            );
        }
    }

    /// MIG-R1 CA-1: what must stay plain (false positives would exclude
    /// ordinary migration files).
    #[test]
    fn mig_r1_ordinary_files_stay_plain() {
        let cert =
            b"-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU\n-----END CERTIFICATE-----\n";
        let kubeconfig_ca = format!(
            "clusters:\n- cluster:\n    certificate-authority-data: {}\n    server: https://k.example.invalid\n",
            b64(&[cert.as_slice(), &[b'A'; 200]].concat())
        );
        let mut sqlite = b"SQLite format 3\0".to_vec();
        sqlite.extend_from_slice(b"CREATE TABLE nssPublic (id)");
        let prose =
            "the private key of this host is kept elsewhere; begin here and read on ".repeat(20);
        let b64_noise = b64(&(0..=255u8).cycle().take(4096).collect::<Vec<u8>>());
        for (name, b) in [
            ("cert", cert.to_vec()),
            ("kubeconfig-ca-only", kubeconfig_ca.into_bytes()),
            (
                "public",
                b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n".to_vec(),
            ),
            (
                "openssh-public",
                b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA x@example.invalid\n".to_vec(),
            ),
            ("sqlite-cert9", sqlite),
            ("prose", prose.into_bytes()),
            ("base64-noise", b64_noise.into_bytes()),
            (
                "json",
                br#"{"key": "value", "private_key_path": "/etc/x"}"#.to_vec(),
            ),
            ("empty", Vec::new()),
            ("random", (0..=255u8).rev().collect()),
            ("begin-without-dashes", b"BEGIN RSA PRIVATE KEY\n".to_vec()),
        ] {
            assert!(!private_key_content(&b), "{} falsely detected", name);
        }
    }

    /// MIG-R1 F-07: key material under /etc/ssh in any format is a host
    /// identity, and so is an OpenSSH key whose public half is the source
    /// host key, wherever it lies.
    #[test]
    fn mig_r1_host_identity_by_content_and_fingerprint() {
        let seq = |parts: &[&[u8]]| tlv(0x30, &parts.concat());
        let der = seq(&[&tlv(0x02, &[1]), &tlv(0x04, &[0x11; 32])]);
        assert_eq!(
            content_class("/etc/ssh/hostkey.der", &der, None),
            Class::HostIdentity
        );
        let public = [ssh_string(b"ssh-ed25519"), ssh_string(&[0x33; 32])].concat();
        let file = openssh_file(&public);
        use sha2::Digest;
        let hex: String = sha2::Sha256::digest(&public)
            .iter()
            .map(|x| format!("{:02x}", x))
            .collect();
        let fp = crate::collect_format::ssh_fingerprint_from_hex(&hex).unwrap();
        assert_eq!(
            openssh_public_fingerprint(&file).as_deref(),
            Some(fp.as_str())
        );
        assert_eq!(
            content_class("/srv/keys/hk", &file, Some(&fp)),
            Class::HostIdentity
        );
        assert_eq!(
            content_class(
                "/srv/keys/hk",
                &file,
                Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            ),
            Class::PrivateKey
        );
        assert_eq!(
            content_class("/srv/keys/hk", &file, None),
            Class::PrivateKey
        );
        assert_eq!(
            openssh_public_fingerprint(b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n"),
            None
        );
    }

    /// Whether `b` carries a key-format marker, in plain text or in base64
    /// text. Written without the product's own scan, which it judges.
    fn carries_key_marker(b: &[u8]) -> bool {
        let marked = |b: &[u8]| {
            let markers: [&[u8]; 6] = [
                b"PRIVATE KEY",
                b"PuTTY-User-Key",
                b"AGE-SECRET-KEY",
                b"AGE-PLUGIN-",
                b"SSH PRIVATE KEY FILE",
                b"PrivateKey",
            ];
            markers
                .iter()
                .any(|m| find(&b.to_ascii_uppercase(), &m.to_ascii_uppercase()).is_some())
        };
        if marked(b) {
            return true;
        }
        let digit = |c: u8| match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        };
        // Runs of base64 digits; one goes on after a line break and its
        // indentation.
        let mut runs: Vec<Vec<u8>> = vec![Vec::new()];
        let mut at = 0;
        while at < b.len() {
            if let Some(d) = digit(b[at]) {
                runs.last_mut().unwrap().push(d);
                at += 1;
                continue;
            }
            let blank = b[at..]
                .iter()
                .take_while(|c| b" \t\r\n".contains(c))
                .count();
            if !b[at..at + blank].contains(&b'\n') {
                runs.push(Vec::new());
            }
            at += blank.max(1);
        }
        // Text before it may have shifted the start of the encoded part.
        runs.iter().filter(|r| r.len() >= 16).any(|r| {
            (0..4).any(|skip| {
                let bytes: Vec<u8> = r[skip..]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .flat_map(|q| {
                        let n = q.iter().fold(0u32, |n, d| n << 6 | u32::from(*d));
                        n.to_be_bytes()[1..].to_vec()
                    })
                    .collect();
                marked(&bytes)
            })
        })
    }

    /// The corpus test accepts a match for its marker only: base64 text by
    /// itself is none.
    #[test]
    fn a_key_marker_is_found_in_plain_and_in_base64_text_only() {
        let b64 = crate::targetfs::b64_encode;
        // Synthetic: the body is not a key.
        let pem = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----\n",
            "QUJD".repeat(40)
        );
        let one = b64(pem.as_bytes());
        let wrapped: String = one
            .as_bytes()
            .chunks(60)
            .map(|l| format!("    {}\n", std::str::from_utf8(l).unwrap()))
            .collect();
        for yes in [
            pem.clone(),
            format!("ssh_keys:\n  rsa_private: {one}\n"),
            format!("- encoding: b64\n  content: |\n{wrapped}  path: /x\n"),
            format!("x{one}"),
        ] {
            assert!(carries_key_marker(yes.as_bytes()), "{yes}");
        }
        let public = pem.replace("PRIVATE", "PUBLIC");
        let noise: Vec<u8> = (0..4000u32).map(|n| (n * n % 251) as u8).collect();
        for no in [
            b"nothing at all\n".to_vec(),
            public.clone().into_bytes(),
            b64(public.as_bytes()).into_bytes(),
            b64(&noise).into_bytes(),
            noise,
            // The words are there, but not together.
            b64(b"PRIVATE and, elsewhere, a KEY").into_bytes(),
            Vec::new(),
        ] {
            assert!(
                !carries_key_marker(&no),
                "{:?}",
                String::from_utf8_lossy(&no)
            );
        }
    }

    /// MIG-R1 CA-1 negative corpus (ignored by default): every regular file
    /// listed in `$SINTER_TEST_KEY_CORPUS` (one path per line; system files
    /// only) is classified and the matches are printed (names only).
    #[test]
    #[ignore]
    fn mig_r1_negative_corpus() {
        let list = std::env::var("SINTER_TEST_KEY_CORPUS").expect("SINTER_TEST_KEY_CORPUS");
        let text = std::fs::read_to_string(list).unwrap();
        let (mut n, mut hits, mut bytes) = (0usize, 0usize, 0u64);
        let mut marker_misses: Vec<String> = Vec::new();
        let started = std::time::Instant::now();
        for p in text.lines().filter(|l| !l.is_empty()) {
            let Ok(m) = std::fs::symlink_metadata(p) else {
                continue;
            };
            if !m.is_file() || m.len() > 16 * 1024 * 1024 {
                continue;
            }
            let Ok(b) = std::fs::read(p) else { continue };
            n += 1;
            bytes += b.len() as u64;
            if private_key_content(&b) {
                hits += 1;
                println!("MATCH {}", p);
                if !carries_key_marker(&b) {
                    marker_misses.push(p.to_string());
                }
            }
        }
        println!(
            "CORPUS files={} bytes={} matches={} seconds={:.1}",
            n,
            bytes,
            hits,
            started.elapsed().as_secs_f64()
        );
        // MIG-R1 audit A-06: every match must carry a key-format marker, as it
        // is or in base64 text (no DER or binary false positive). cloud-init
        // ships an example with a base64-encoded key (register M-01).
        assert!(n > 0, "empty corpus");
        assert!(
            marker_misses.is_empty(),
            "matches without a key-format marker: {:?}",
            marker_misses
        );
    }

    /// MIG-R1 audit A-01: the base64 scan is linear. Many delimiters after
    /// a long base64 run used to zeroize the whole buffer capacity each time
    /// (quadratic); this input took minutes then.
    #[test]
    fn mig_r1_base64_scan_is_linear() {
        let mut b = vec![b'A'; 512 * 1024];
        for _ in 0..200_000 {
            b.extend_from_slice(b",x");
        }
        let started = std::time::Instant::now();
        assert!(!private_key_content(&b));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );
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
        assert_eq!(content_class("/srv/a.txt", pem, None), Class::PrivateKey);
        assert_eq!(
            content_class("/etc/ssh/other", pem, None),
            Class::HostIdentity
        );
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
        // A keytab needs the entry shape, not two bytes (audit A-05).
        assert!(!private_key_content(&[0x05, 0x02, 0, 0]));
        // A first entry of 0..=3 bytes is shorter than its own header and
        // must be rejected without indexing past it (recheck R-01).
        for v in [1u8, 2] {
            for size in 0u8..=4 {
                let mut b = vec![0x05, v, 0, 0, 0, size];
                b.extend_from_slice(&[0x01; 8]);
                assert!(!private_key_content(&b), "v{} size {}", v, size);
            }
        }
        assert!(!private_key_content(
            b"\x05\x02 ordinary data, not a keytab"
        ));
        assert!(!private_key_content(
            b"-----BEGIN CERTIFICATE-----\n-----BEGIN PUBLIC KEY-----"
        ));
        assert!(!private_key_content(b"PublicKey = abc\n"));
        assert_eq!(content_class("/srv/a.txt", b"hello", None), Class::Plain);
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

/// Synthetic certificates and keys for the G2-PEM tests (v1.21.1): DER with
/// the outer shape of each public object and filler bytes inside. No real
/// key, signature or name; never a private key.
#[cfg(test)]
pub(crate) mod pem_fixtures {
    pub fn tlv(tag: u8, v: &[u8]) -> Vec<u8> {
        let mut o = vec![tag];
        let n = v.len();
        if n < 0x80 {
            o.push(n as u8);
        } else if n < 0x100 {
            o.extend_from_slice(&[0x81, n as u8]);
        } else {
            o.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
        }
        o.extend_from_slice(v);
        o
    }

    pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }

    fn oid() -> Vec<u8> {
        tlv(0x06, &[0x2b, 0x65, 0x70])
    }

    fn name(cn: &str) -> Vec<u8> {
        let atv = seq(&[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, cn.as_bytes())]);
        seq(&[tlv(0x31, &atv)])
    }

    pub fn spki(fill: u8) -> Vec<u8> {
        let mut bits = vec![0u8];
        bits.extend_from_slice(&[fill; 32]);
        seq(&[seq(&[oid()]), tlv(0x03, &bits)])
    }

    fn signed(tbs: Vec<u8>) -> Vec<u8> {
        let mut sig = vec![0u8];
        sig.extend_from_slice(&[0x5a; 64]);
        seq(&[tbs, seq(&[oid()]), tlv(0x03, &sig)])
    }

    pub fn cert(serial: u8) -> Vec<u8> {
        signed(seq(&[
            tlv(0xa0, &tlv(0x02, &[2])),
            tlv(0x02, &[serial]),
            seq(&[oid()]),
            name("sinter-synthetic-test-ca"),
            seq(&[tlv(0x17, b"260101000000Z"), tlv(0x17, b"360101000000Z")]),
            name("sinter-synthetic-test-server"),
            spki(serial),
        ]))
    }

    pub fn crl() -> Vec<u8> {
        signed(seq(&[
            tlv(0x02, &[1]),
            seq(&[oid()]),
            name("sinter-synthetic-test-ca"),
            tlv(0x17, b"260101000000Z"),
        ]))
    }

    pub fn rsa_public() -> Vec<u8> {
        let mut n = vec![0u8];
        n.extend_from_slice(&[0xc3; 128]);
        seq(&[tlv(0x02, &n), tlv(0x02, &[1, 0, 1])])
    }

    pub fn b64(data: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in data.chunks(3) {
            let n = c
                .iter()
                .enumerate()
                .fold(0u32, |a, (i, x)| a | ((*x as u32) << (16 - 8 * i)));
            for i in 0..4 {
                if i <= c.len() {
                    s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
                } else {
                    s.push('=');
                }
            }
        }
        s
    }

    pub fn pem(label: &str, der: &[u8]) -> String {
        let body = b64(der);
        let mut s = format!("-----BEGIN {label}-----\n");
        for chunk in body.as_bytes().chunks(64) {
            s.push_str(std::str::from_utf8(chunk).unwrap());
            s.push('\n');
        }
        s.push_str(&format!("-----END {label}-----\n"));
        s
    }

    pub fn ssh_blob(kind: &str) -> Vec<u8> {
        let mut blob = Vec::new();
        for part in [kind.as_bytes(), &[0x11; 32]] {
            blob.extend_from_slice(&(part.len() as u32).to_be_bytes());
            blob.extend_from_slice(part);
        }
        blob
    }

    pub fn ssh_line() -> String {
        format!(
            "ssh-ed25519 {} sinter-synthetic-test\n",
            b64(&ssh_blob("ssh-ed25519"))
        )
    }

    /// Named public samples: certificate, chain, SPKI public key, PKCS#1 RSA
    /// public key, OpenSSL trusted certificate, CRL.
    pub fn all_public() -> Vec<(&'static str, String)> {
        let mut trusted = cert(4);
        trusted.extend_from_slice(&seq(&[seq(&[tlv(0x06, &[0x2b, 0x06, 0x01])])]));
        vec![
            ("cert", pem("CERTIFICATE", &cert(1))),
            (
                "chain",
                format!(
                    "{}{}",
                    pem("CERTIFICATE", &cert(1)),
                    pem("CERTIFICATE", &cert(2))
                ),
            ),
            ("spki", pem("PUBLIC KEY", &spki(7))),
            ("rsa-public", pem("RSA PUBLIC KEY", &rsa_public())),
            ("trusted", pem("TRUSTED CERTIFICATE", &trusted)),
            ("crl", pem("X509 CRL", &crl())),
        ]
    }
}

/// v1.21.1 G2-PEM: the public key material classifier.
#[cfg(test)]
mod public_material_tests {
    use super::pem_fixtures::*;
    use super::*;

    const PRIVATE_LABELS: &[&str] = &[
        "PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "DSA PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
    ];

    fn garbage_block(label: &str) -> String {
        format!("-----BEGIN {label}-----\nsinter-synthetic-test\n-----END {label}-----\n")
    }

    #[test]
    fn public_samples_are_public() {
        for (name, s) in all_public() {
            assert_eq!(
                public_key_material(s.as_bytes()),
                Some(String::new()),
                "{name}"
            );
        }
        // SSH public keys and SSH certificates, one or several lines.
        assert_eq!(
            public_key_material(ssh_line().as_bytes()).as_deref(),
            Some("sinter-synthetic-test\n")
        );
        let k = "ssh-ed25519-cert-v01@openssh.com";
        let line = format!("{k} {}\n", b64(&ssh_blob(k)));
        assert!(is_public_key_material(line.as_bytes()));
        let two = format!(
            "{}{}",
            ssh_line(),
            ssh_line().replace(" sinter-synthetic-test", "")
        );
        assert!(is_public_key_material(two.as_bytes()));
    }

    #[test]
    fn comments_blank_lines_and_crlf_outside_blocks() {
        let c = pem("CERTIFICATE", &cert(1));
        let s = format!("# Issuer: synthetic\n\n{c}\n  # second\n{c}");
        assert_eq!(
            public_key_material(s.as_bytes()).as_deref(),
            Some("# Issuer: synthetic\n# second\n")
        );
        assert!(is_public_key_material(c.replace('\n', "\r\n").as_bytes()));
        // No final line end, trailing blanks after the armour.
        assert!(is_public_key_material(c.trim_end().as_bytes()));
        assert!(is_public_key_material(
            c.replace("CERTIFICATE-----\n", "CERTIFICATE-----  \n")
                .as_bytes()
        ));
    }

    #[test]
    fn private_keys_are_never_public() {
        for l in PRIVATE_LABELS {
            assert!(!is_public_key_material(garbage_block(l).as_bytes()), "{l}");
            let mixed = format!("{}{}", pem("CERTIFICATE", &cert(1)), garbage_block(l));
            assert!(!is_public_key_material(mixed.as_bytes()), "cert + {l}");
            let first = format!("{}{}", garbage_block(l), pem("CERTIFICATE", &cert(1)));
            assert!(!is_public_key_material(first.as_bytes()), "{l} + cert");
        }
        for s in [
            "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n",
            "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nAAAA\n---- END SSH2 ENCRYPTED PRIVATE KEY ----\n",
            // A private key hidden in a comment line is still a private key.
            "# -----BEGIN PRIVATE KEY-----\n",
        ] {
            let with_cert = format!("{}{}", pem("CERTIFICATE", &cert(1)), s);
            assert!(!is_public_key_material(with_cert.as_bytes()), "{s}");
        }
        // A PKCS#8 private key DER under a public label.
        let p8 = seq(&[
            tlv(0x02, &[0]),
            seq(&[tlv(0x06, &[0x2b, 0x65, 0x70])]),
            tlv(0x04, &[0x22; 34]),
        ]);
        for l in ["PUBLIC KEY", "CERTIFICATE", "RSA PUBLIC KEY", "X509 CRL"] {
            assert!(!is_public_key_material(pem(l, &p8).as_bytes()), "{l}");
        }
        // A PKCS#1 RSA private key DER under RSA PUBLIC KEY.
        let mut n = vec![0u8];
        n.extend_from_slice(&[0xc3; 128]);
        let rsa_priv = seq(&[tlv(0x02, &[0]), tlv(0x02, &n), tlv(0x02, &[1, 0, 1])]);
        assert!(!is_public_key_material(
            pem("RSA PUBLIC KEY", &rsa_priv).as_bytes()
        ));
    }

    #[test]
    fn other_labels_and_binary_stores_are_not_public() {
        for l in [
            "CERTIFICATE REQUEST",
            "NEW CERTIFICATE REQUEST",
            "PKCS7",
            "CMS",
            "DH PARAMETERS",
            "SINTER TEST",
            "certificate",
        ] {
            assert!(!is_public_key_material(pem(l, &cert(1)).as_bytes()), "{l}");
        }
        // PKCS#12 and JKS bytes, NUL, non-ASCII, empty, comments only.
        let pfx = seq(&[
            tlv(0x02, &[3]),
            seq(&[tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01],
            )]),
        ]);
        for b in [
            pfx,
            vec![0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 2],
            cert(1),
            b"\0".to_vec(),
            "# \u{e9}\n".as_bytes().to_vec(),
            Vec::new(),
            b"# only a comment\n\n".to_vec(),
        ] {
            assert!(!is_public_key_material(&b), "{b:?}");
        }
    }

    #[test]
    fn corrupt_or_ambiguous_pem_is_not_public() {
        let c = pem("CERTIFICATE", &cert(1));
        let lines: Vec<&str> = c.lines().collect();
        let body_line = lines[1];
        let cases: Vec<(&str, String)> = vec![
            ("no END", lines[..lines.len() - 1].join("\n")),
            (
                "END label differs",
                c.replace("-----END CERTIFICATE-----", "-----END PUBLIC KEY-----"),
            ),
            (
                "bad base64 char",
                c.replacen(body_line, &body_line.replacen('A', "*", 1), 1),
            ),
            (
                "cut body",
                format!("{}\n{}\n{}\n", lines[0], lines[1], lines[lines.len() - 1]),
            ),
            (
                "empty body",
                "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n".into(),
            ),
            (
                "blank line in block",
                c.replacen(body_line, &format!("{body_line}\n"), 1),
            ),
            (
                "RFC 1421 header",
                c.replacen(
                    "-----\n",
                    "-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n",
                    1,
                ),
            ),
            ("text outside", format!("subject=CN = synthetic\n{c}")),
            ("leading blank before armour", format!(" {c}")),
            (
                "nested BEGIN",
                c.replacen(body_line, "-----BEGIN CERTIFICATE-----", 1),
            ),
            ("bare CR", c.replacen('\n', "\r", 1)),
            (
                "tab inside body",
                c.replacen(body_line, &format!("\t{body_line}"), 1),
            ),
            (
                "trailing DER",
                pem("CERTIFICATE", &[cert(1), vec![0x05, 0x00]].concat()),
            ),
            (
                "bad padding",
                "-----BEGIN PUBLIC KEY-----\nMA===\n-----END PUBLIC KEY-----\n".into(),
            ),
        ];
        for (name, s) in cases {
            assert!(!is_public_key_material(s.as_bytes()), "{name}");
        }
    }

    #[test]
    fn ssh_lines_must_be_well_formed() {
        let good = b64(&ssh_blob("ssh-ed25519"));
        for s in [
            format!("ssh-ed25519 {}", b64(&ssh_blob("ssh-rsa"))),
            format!("ssh-foo {}", b64(&ssh_blob("ssh-foo"))),
            "ssh-ed25519 \n".to_string(),
            format!("ssh-ed25519 {}*", good),
            format!("from=\"x\" ssh-ed25519 {good}"),
            format!("ssh-ed25519 {}", b64(b"\0\0\0\x0bssh-ed25519")),
            format!("ssh-ed25519 {good}\nnot a key\n"),
        ] {
            assert!(!is_public_key_material(s.as_bytes()), "{s}");
        }
    }

    /// v1.21.1 G2-PEM: `.pem` stays a private-key path by name, but a
    /// regular file's class is decided by its content: public material under
    /// a `.pem` / `.der` name is an ordinary file; a private key, garbage, or
    /// a key directory (`.ssh`, `private`, `id_*`) keeps the key class.
    #[test]
    fn content_decides_pem_and_der_names() {
        let c = pem("CERTIFICATE", &cert(1));
        let crlf = c.replace('\n', "\r\n");
        assert_eq!(path_class("/etc/pki/tls/certs/site.pem"), Class::PrivateKey);
        assert_eq!(
            path_class_before_content("/etc/pki/tls/certs/site.pem"),
            Class::Plain
        );
        for (path, body, want) in [
            (
                "/etc/pki/tls/certs/site.pem",
                c.as_bytes().to_vec(),
                Class::Plain,
            ),
            (
                "/etc/pki/tls/certs/site.pem",
                crlf.as_bytes().to_vec(),
                Class::Plain,
            ),
            ("/srv/site.crt", c.as_bytes().to_vec(), Class::Plain),
            ("/srv/CA.PEM", c.as_bytes().to_vec(), Class::Plain),
            ("/srv/site.der", cert(1), Class::Plain),
            ("/srv/key.der", spki(3), Class::Plain),
            (
                "/srv/site.pem",
                b"not a certificate\n".to_vec(),
                Class::PrivateKey,
            ),
            ("/srv/site.pem", Vec::new(), Class::PrivateKey),
            (
                "/srv/site.der",
                vec![0x30, 0x03, 0x02, 0x01, 0x00],
                Class::PrivateKey,
            ),
            (
                "/etc/pki/tls/private/site.pem",
                c.as_bytes().to_vec(),
                Class::PrivateKey,
            ),
            (
                "/home/u/.ssh/site.pem",
                c.as_bytes().to_vec(),
                Class::PrivateKey,
            ),
            ("/srv/id_site.pem", c.as_bytes().to_vec(), Class::PrivateKey),
            ("/srv/site.key", c.as_bytes().to_vec(), Class::PrivateKey),
            ("/srv/site.p12", c.as_bytes().to_vec(), Class::PrivateKey),
        ] {
            assert_eq!(content_class(path, &body, None), want, "{path}");
        }
        let mut p8 = vec![
            0x30, 0x20, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
        ];
        p8.extend_from_slice(&[0x04, 0x17, 0x04, 0x15]);
        p8.extend_from_slice(&[0x42; 21]);
        for path in ["/srv/site.pem", "/srv/site.der", "/srv/site.crt"] {
            assert_eq!(content_class(path, &p8, None), Class::PrivateKey, "{path}");
        }
        let mixed = format!(
            "{c}-----BEGIN PRIVATE KEY-----\nsinter-synthetic-test\n-----END PRIVATE KEY-----\n"
        );
        assert_eq!(
            content_class("/srv/site.pem", mixed.as_bytes(), None),
            Class::PrivateKey
        );
        assert!(!private_key_content(c.as_bytes()));
    }

    /// v1.21.1 G2-PEM (DER validity): the outer `SEQUENCE { SEQUENCE,
    /// SEQUENCE, BIT STRING }` alone is not a certificate, and no element of
    /// a certificate, at any depth, may be or hold a private key.
    #[test]
    fn der_structure_is_checked_and_nested_keys_are_found() {
        let alg = seq(&[tlv(0x06, &[0x2b, 0x65, 0x70])]);
        let sig = tlv(0x03, &[0, 1, 2, 3]);
        // Outer shape only: an empty TBS, a TBS of junk, fields out of order.
        for tbs in [
            seq(&[]),
            seq(&[tlv(0x04, &[0x41; 40])]),
            seq(&[tlv(0x02, &[1]), alg.clone()]),
        ] {
            let der = seq(&[tbs, alg.clone(), sig.clone()]);
            assert!(!is_public_key_material(pem("CERTIFICATE", &der).as_bytes()));
            assert!(!public_der_material(&der));
        }
        // A PKCS#8 key hidden in an extension value (OCTET STRING) and as
        // a constructed element inside the subject Name.
        let mut p8 = vec![
            0x30, 0x20, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
        ];
        p8.extend_from_slice(&[0x04, 0x17, 0x04, 0x15]);
        p8.extend_from_slice(&[0x42; 21]);
        let name = |extra: Vec<u8>| {
            let atv = seq(&[
                tlv(0x06, &[0x55, 0x04, 0x03]),
                tlv(0x0c, b"sinter-synthetic-test"),
            ]);
            seq(&[tlv(0x31, &[atv, extra].concat())])
        };
        let tbs = |subject: Vec<u8>, ext: Option<Vec<u8>>| {
            let mut f = vec![
                tlv(0xa0, &tlv(0x02, &[2])),
                tlv(0x02, &[9]),
                alg.clone(),
                name(Vec::new()),
                seq(&[tlv(0x17, b"260101000000Z"), tlv(0x17, b"360101000000Z")]),
                subject,
                spki(9),
            ];
            if let Some(e) = ext {
                f.push(tlv(0xa3, &e));
            }
            seq(&f)
        };
        let ext = seq(&[seq(&[tlv(0x06, &[0x55, 0x1d, 0x0e]), tlv(0x04, &p8)])]);
        for t in [
            tbs(name(Vec::new()), Some(ext)),
            tbs(name(p8.clone()), None),
        ] {
            let der = seq(&[t, alg.clone(), sig.clone()]);
            assert!(!is_public_key_material(pem("CERTIFICATE", &der).as_bytes()));
            assert!(!public_der_material(&der));
        }
        // The same certificate without the key is public (control).
        let ok = seq(&[tbs(name(Vec::new()), None), alg.clone(), sig.clone()]);
        assert!(is_public_key_material(pem("CERTIFICATE", &ok).as_bytes()));
        assert!(public_der_material(&ok));
        // Bytes after a binary DER certificate are not public.
        assert!(!public_der_material(&[ok.clone(), vec![0]].concat()));
        // A PEM CRLF chain is public.
        let chain = format!(
            "{}{}",
            pem("CERTIFICATE", &cert(1)),
            pem("CERTIFICATE", &cert(2))
        )
        .replace('\n', "\r\n");
        assert!(is_public_key_material(chain.as_bytes()));
    }

    /// v1.21.1 R1 (P1-F03): nesting deeper than the analysis follows is not
    /// public (safe side), even with no key in it; the same certificate with
    /// shallow nesting in the same place is public (control).
    #[test]
    fn nesting_beyond_the_analysis_limit_is_not_public() {
        let alg = seq(&[tlv(0x06, &[0x2b, 0x65, 0x70])]);
        let sig = tlv(0x03, &[0, 1, 2, 3]);
        let cn = seq(&[tlv(
            0x31,
            &seq(&[
                tlv(0x06, &[0x55, 0x04, 0x03]),
                tlv(0x0c, b"sinter-synthetic-test"),
            ]),
        )]);
        let nested = |n: usize| {
            let mut v = tlv(0x0c, b"x");
            for _ in 0..n {
                v = seq(&[v]);
            }
            v
        };
        let cert_with = |n: usize| {
            let ext = seq(&[seq(&[tlv(0x06, &[0x55, 0x1d, 0x0e]), nested(n)])]);
            let tbs = seq(&[
                tlv(0xa0, &tlv(0x02, &[2])),
                tlv(0x02, &[9]),
                alg.clone(),
                cn.clone(),
                seq(&[tlv(0x17, b"260101000000Z"), tlv(0x17, b"360101000000Z")]),
                cn.clone(),
                spki(9),
                tlv(0xa3, &ext),
            ]);
            seq(&[tbs, alg.clone(), sig.clone()])
        };
        let shallow = cert_with(2);
        assert!(is_public_key_material(
            pem("CERTIFICATE", &shallow).as_bytes()
        ));
        assert!(public_der_material(&shallow));
        let deep = cert_with(NESTED_MAX_DEPTH + 4);
        assert!(!is_public_key_material(
            pem("CERTIFICATE", &deep).as_bytes()
        ));
        assert!(!public_der_material(&deep));
    }
}
