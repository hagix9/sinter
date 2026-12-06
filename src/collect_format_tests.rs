//! Tests of the `sinter-collect/1` container, the streaming age wrappers and
//! the no-clobber publication (MIG-E1). Synthetic data only: identities are
//! generated at test time; no real key, hash or identity is read.

use super::*;
use crate::secrets::{self, GeneratedIdentity, Keys};

fn ident() -> GeneratedIdentity {
    secrets::generate_identity()
}

fn keys(g: &GeneratedIdentity) -> Keys {
    let mut k = Keys::new();
    k.add_identity_file(g.identity_file.expose()).unwrap();
    k
}

fn header(roots: &[&str], users: &[&str], recipient: &str) -> Header {
    Header {
        schema: FORMAT.to_string(),
        artifact_id: "0123456789abcdef0123456789abcdef".to_string(),
        created_at: "2026-12-06T00:00:00Z".to_string(),
        sinter_version: "1.17.1".to_string(),
        source: Source {
            host_label: "web1".to_string(),
            host_label_generic: false,
            ssh_host_key_sha256: Some(
                ssh_fingerprint_from_hex(
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                )
                .unwrap(),
            ),
            ssh_host_key_algorithm: Some("ssh-ed25519".to_string()),
            machine_id: Some("00112233445566778899aabbccddeeff".to_string()),
            os_id: Some("rocky".to_string()),
            os_version: Some("10".to_string()),
            arch: Some("aarch64".to_string()),
            connected_as_root: true,
            sudo: false,
        },
        purpose: Purpose::Restore,
        permissions: Permissions {
            private_keys: false,
            host_keys: false,
        },
        selections: Selections {
            roots: roots.iter().map(|s| s.to_string()).collect(),
            excludes: vec![],
            users: users.iter().map(|s| s.to_string()).collect(),
        },
        recipients: vec![recipient.to_string()],
        limits: Limits::v1(),
    }
}

fn entry(index: u64, path: &str, kind: Kind, size: Option<u64>) -> Entry {
    Entry {
        index,
        root: 0,
        path: path.to_string(),
        kind,
        mode: match kind {
            Kind::Dir => "0755".to_string(),
            Kind::File => "0600".to_string(),
            Kind::Symlink => "0777".to_string(),
        },
        uid: 1000,
        gid: 1000,
        owner: Some("alice".to_string()),
        group: Some("alice".to_string()),
        size,
        mtime: Mtime { sec: 1, nsec: 2 },
        link_target: (kind == Kind::Symlink).then(|| "target".to_string()),
        hardlink_of: None,
        class: Class::Plain,
        acl_access: None,
        acl_default: None,
        xattrs: BTreeMap::new(),
        selinux: None,
        capability_present: false,
    }
}

fn aging() -> ShadowAging {
    ShadowAging {
        last_change: Some(20000),
        min_days: Some(0),
        max_days: Some(99999),
        warn_days: Some(7),
        inactive_days: None,
        expire_date: None,
        reserved: None,
    }
}

/// A synthetic sha512crypt-shaped hash (not derived from any password).
fn synthetic_hash() -> String {
    let b: String = "A1./".chars().cycle().take(86).collect();
    format!("$6$synthsalt${}", b)
}

fn account(name: &str, state: AccountState) -> Account {
    Account {
        name: name.to_string(),
        uid: 1001,
        gid: 1001,
        group: Some(name.to_string()),
        home: format!("/home/{}", name),
        shell: "/bin/bash".to_string(),
        state,
        format: (state == AccountState::Hash).then(|| "sha512crypt".to_string()),
        locked: false,
        shadow_aging: aging(),
    }
}

/// A complete valid container (plaintext) with a directory tree, binary and
/// empty files, Japanese and space names, a link, a hard link, an account
/// with a hash and exclusions.
fn sample(recipient: &str) -> (Vec<u8>, Trailer) {
    let root = "/home/alice/設定 dir";
    let h = header(&[root], &["alice"], recipient);
    let mut w = ContainerWriter::new(Vec::new(), &h).unwrap();
    w.entry(&entry(0, root, Kind::Dir, None)).unwrap();
    let bin: Vec<u8> = (0..=255u8).collect();
    w.entry(&entry(
        1,
        &format!("{}/バイナリ.bin", root),
        Kind::File,
        Some(256),
    ))
    .unwrap();
    w.data(&bin).unwrap();
    w.entry(&entry(
        2,
        &format!("{}/empty file", root),
        Kind::File,
        Some(0),
    ))
    .unwrap();
    w.data(&[]).unwrap();
    w.entry(&entry(3, &format!("{}/sub", root), Kind::Dir, None))
        .unwrap();
    let mut l = entry(4, &format!("{}/sub/link", root), Kind::Symlink, None);
    l.link_target = Some("../../outside/target".to_string());
    w.entry(&l).unwrap();
    let mut hl = entry(5, &format!("{}/sub/hard", root), Kind::File, Some(256));
    hl.hardlink_of = Some(1);
    w.entry(&hl).unwrap();
    w.account(&account("alice", AccountState::Hash)).unwrap();
    w.hash(synthetic_hash().as_bytes()).unwrap();
    w.exclusion(&Exclusion {
        kind: ExclusionKind::Path,
        path: Some(format!("{}/fifo", root)),
        user: None,
        class: None,
        reason: Reason::SpecialFile,
        failed: false,
    })
    .unwrap();
    let (out, t) = w.finish().unwrap();
    (out, t)
}

fn read(bytes: &[u8]) -> Result<(Header, Trailer, Vec<String>), FormatError> {
    let mut kinds = Vec::new();
    let (h, t) = read_all(bytes, |r| kinds.push(format!("{:?}", r)))?;
    Ok((h, t, kinds))
}

#[test]
fn container_round_trip_through_streaming_age() {
    let g = ident();
    let rtext = g.recipient.to_text();
    let (plain, trailer) = sample(&rtext);
    assert_eq!(trailer.status, Status::Complete);
    assert_eq!(trailer.counts.entries, 6);
    assert_eq!(trailer.counts.data, 2);
    assert_eq!(trailer.counts.hashes, 1);
    assert_eq!(trailer.excluded_count, 1);
    // Encrypt in a stream into a digesting sink.
    let sink = DigestWriter::new(Vec::new());
    let mut enc =
        secrets::encrypt_stream_to_recipients(std::slice::from_ref(&g.recipient), sink).unwrap();
    for chunk in plain.chunks(1000) {
        enc.write_all(chunk).unwrap();
    }
    let (ct, digest, n) = enc.finish().unwrap().finish();
    assert_eq!(n as usize, ct.len());
    assert_eq!(sha256_reader(&ct[..]).unwrap(), (digest, n));
    assert!(
        ct.starts_with(b"age-encryption.org/v1\n"),
        "a binary age v1 file"
    );
    // The plaintext never appears in the ciphertext.
    assert!(!ct.windows(MAGIC.len()).any(|w| w == MAGIC));
    // The buffer decryption of the standard age format opens it too.
    let whole = secrets::decrypt(&ct, &keys(&g)).unwrap();
    assert_eq!(whole.expose(), &plain[..]);
    // Streaming decryption into the strict reader.
    let dec = secrets::decrypt_stream(&ct[..], &keys(&g), max_plaintext_bytes()).unwrap();
    let mut data = Vec::new();
    let mut r = ContainerReader::new(dec);
    while let Some(rec) = r.next_record().unwrap() {
        if let Record::Data(d) = rec {
            data.push(d.to_vec());
        }
    }
    let t2 = r.finish().unwrap();
    assert_eq!(t2, trailer);
    assert_eq!(data[0], (0..=255u8).collect::<Vec<u8>>());
    assert!(data[1].is_empty());
}

#[test]
fn wrong_identity_bad_recipient_and_passphrase_files_are_refused() {
    let g = ident();
    let other = ident();
    let (plain, _) = sample(&g.recipient.to_text());
    let mut enc =
        secrets::encrypt_stream_to_recipients(std::slice::from_ref(&g.recipient), Vec::new())
            .unwrap();
    enc.write_all(&plain).unwrap();
    let ct = enc.finish().unwrap();
    assert_eq!(
        secrets::decrypt_stream(&ct[..], &keys(&other), u64::MAX).unwrap_err(),
        secrets::SecretError::NoMatchingKey
    );
    assert_eq!(
        secrets::decrypt_stream(&ct[..], &Keys::new(), u64::MAX).unwrap_err(),
        secrets::SecretError::NeedsIdentity
    );
    assert!(secrets::encrypt_stream_to_recipients(&[], Vec::new()).is_err());
    for bad in [
        "AGE1QQQ",
        "age1notarecipient",
        "age1QYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQS3290GQ",
    ] {
        assert!(secrets::parse_recipients(bad).is_err(), "{bad}");
    }
    // Armored and passphrase files are not artifacts.
    let armored = b"-----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n-----END AGE ENCRYPTED FILE-----\n";
    assert!(secrets::decrypt_stream(&armored[..], &keys(&g), u64::MAX).is_err());
    assert!(secrets::decrypt_stream(&b"not age at all"[..], &keys(&g), u64::MAX).is_err());
}

fn encrypt(plain: &[u8], g: &GeneratedIdentity) -> Vec<u8> {
    let mut enc =
        secrets::encrypt_stream_to_recipients(std::slice::from_ref(&g.recipient), Vec::new())
            .unwrap();
    enc.write_all(plain).unwrap();
    enc.finish().unwrap()
}

fn read_ciphertext(ct: &[u8], g: &GeneratedIdentity) -> Result<Trailer, String> {
    let dec =
        secrets::decrypt_stream(ct, &keys(g), max_plaintext_bytes()).map_err(|e| e.to_string())?;
    let mut r = ContainerReader::new(dec);
    while r.next_record().map_err(|e| e.to_string())?.is_some() {}
    r.finish().map_err(|e| e.to_string())
}

#[test]
fn truncated_and_tampered_ciphertext_is_refused_at_every_offset() {
    let g = ident();
    // Large enough to span several 64 KiB age chunks.
    let root = "/srv/data";
    let h = header(&[root], &[], &g.recipient.to_text());
    let mut w = ContainerWriter::new(Vec::new(), &h).unwrap();
    w.entry(&entry(0, root, Kind::Dir, None)).unwrap();
    let big: Vec<u8> = (0..200_000u32).map(|i| (i * 7) as u8).collect();
    w.entry(&entry(
        1,
        "/srv/data/big",
        Kind::File,
        Some(big.len() as u64),
    ))
    .unwrap();
    w.data(&big).unwrap();
    let (plain, _) = w.finish().unwrap();
    let ct = encrypt(&plain, &g);
    assert!(read_ciphertext(&ct, &g).is_ok());
    let chunk = 64 * 1024 + 16;
    let header_len = ct.len() - (plain.len() + plain.len().div_ceil(64 * 1024) * 16 + 16);
    let mut offsets = vec![1, 30, header_len, header_len + 16, header_len + 16 + chunk];
    offsets.push(header_len + 16 + chunk + 100);
    offsets.push(ct.len() - 17);
    offsets.push(ct.len() - 1);
    for off in offsets {
        let r = read_ciphertext(&ct[..off], &g);
        assert!(r.is_err(), "truncated at {off} must be refused");
    }
    for pos in [header_len + 20, header_len + 16 + chunk + 5, ct.len() - 3] {
        let mut t = ct.clone();
        t[pos] ^= 0x01;
        assert!(read_ciphertext(&t, &g).is_err(), "bit flip at {pos}");
    }
    // The header MAC protects the recipient stanzas.
    let mut t = ct.clone();
    t[40] ^= 0x01;
    assert!(read_ciphertext(&t, &g).is_err());
}

#[test]
fn plaintext_truncation_is_refused_before_the_trailer() {
    let g = ident();
    let (plain, _) = sample(&g.recipient.to_text());
    for cut in (0..plain.len()).step_by(7) {
        let mut r = ContainerReader::new(&plain[..cut]);
        let mut err = false;
        loop {
            match r.next_record() {
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(_) => {
                    err = true;
                    break;
                }
            }
        }
        assert!(err, "cut at {cut}");
    }
    // Trailing bytes after the trailer.
    let mut extra = plain.clone();
    extra.push(0);
    let mut r = ContainerReader::new(&extra[..]);
    while r.next_record().unwrap().is_some() {}
    assert!(r.finish().is_err());
}

// --- crafted containers ----------------------------------------------------

fn rec(t: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![t];
    v.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn js<T: Serialize>(v: &T) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

/// Magic + records + a trailer that matches them (so that the specific rule
/// under test is what refuses).
fn crafted(records: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut body = MAGIC.to_vec();
    let mut c = Counts::default();
    let (mut failed, mut excluded, mut data) = (0u64, 0u64, 0u64);
    for (t, p) in records {
        body.extend_from_slice(&rec(*t, p));
        match *t {
            REC_ENTRY => c.entries += 1,
            REC_DATA => {
                c.data += 1;
                data += p.len() as u64;
            }
            REC_ACCOUNT => c.accounts += 1,
            REC_HASH => c.hashes += 1,
            REC_EXCLUSION => {
                c.exclusions += 1;
                let v: J = serde_json::from_slice(p).unwrap_or(J::Null);
                if v["failed"] == J::Bool(true) {
                    failed += 1
                } else {
                    excluded += 1
                }
            }
            _ => {}
        }
    }
    let t = Trailer {
        status: if failed > 0 {
            Status::Partial
        } else {
            Status::Complete
        },
        failed_count: failed,
        excluded_count: excluded,
        counts: c,
        data_bytes: data,
        sha256: hex(&Sha256::digest(&body)),
    };
    body.extend_from_slice(&rec(REC_TRAILER, &js(&t)));
    body
}

fn refuse(records: &[(u8, Vec<u8>)], why: &str) {
    let bytes = crafted(records);
    let e = read(&bytes).unwrap_err();
    assert!(
        e.what.contains(why),
        "expected a refusal containing {why:?}, got {e}"
    );
}

#[test]
fn crafted_containers_are_refused_by_each_rule() {
    let g = ident();
    let rt = g.recipient.to_text();
    let h = js(&header(&["/etc/app"], &["alice"], &rt));
    let d = |i, p: &str| js(&entry(i, p, Kind::Dir, None));
    let f = |i, p: &str, n| js(&entry(i, p, Kind::File, Some(n)));
    // Valid baseline.
    assert!(read(&crafted(&[
        (REC_HEADER, h.clone()),
        (REC_ENTRY, d(0, "/etc/app"))
    ]))
    .is_ok());
    refuse(
        &[(REC_ENTRY, d(0, "/etc/app"))],
        "first record is not the header",
    );
    refuse(
        &[(REC_HEADER, h.clone()), (REC_HEADER, h.clone())],
        "second header",
    );
    refuse(
        &[(REC_HEADER, h.clone()), (REC_DATA, b"x".to_vec())],
        "data without a file entry",
    );
    refuse(
        &[
            (REC_HEADER, h.clone()),
            (REC_ENTRY, d(0, "/etc/app")),
            (REC_ENTRY, f(1, "/etc/app/a", 1)),
        ],
        "without its data",
    );
    refuse(
        &[
            (REC_HEADER, h.clone()),
            (REC_ENTRY, d(0, "/etc/app")),
            (REC_ENTRY, f(1, "/etc/app/a", 2)),
            (REC_DATA, b"x".to_vec()),
        ],
        "data length differs",
    );
    refuse(
        &[(REC_HEADER, h.clone()), (0x42, b"{}".to_vec())],
        "unknown record type",
    );
    refuse(
        &[(REC_HEADER, h.clone()), (REC_ENTRY, d(0, "/etc/other"))],
        "not below its root",
    );
    refuse(
        &[
            (REC_HEADER, h.clone()),
            (REC_ENTRY, d(0, "/etc/app/../shadow")),
        ],
        "bad entry path",
    );
    refuse(
        &[(REC_HEADER, h.clone()), (REC_ENTRY, d(0, "/etc/app/x/"))],
        "bad entry path",
    );
    refuse(
        &[(REC_HEADER, h.clone()), (REC_ENTRY, f(0, "/etc/app/a", 0))],
        "parent directory was not listed",
    );
    refuse(
        &[
            (REC_HEADER, h.clone()),
            (REC_ENTRY, d(0, "/etc/app")),
            (REC_ENTRY, d(1, "/etc/app")),
        ],
        "duplicate entry path",
    );
    refuse(
        &[
            (REC_HEADER, h.clone()),
            (REC_ENTRY, d(0, "/etc/app")),
            (REC_ENTRY, d(2, "/etc/app/b")),
        ],
        "index out of sequence",
    );
    let mut link = entry(1, "/etc/app/l", Kind::Symlink, None);
    link.link_target = Some("/etc".to_string());
    refuse(
        &[
            (REC_HEADER, h.clone()),
            (REC_ENTRY, d(0, "/etc/app")),
            (REC_ENTRY, js(&link)),
            (REC_ENTRY, d(2, "/etc/app/l/child")),
        ],
        "below a non-directory",
    );
    let mut fwd = entry(1, "/etc/app/h", Kind::File, Some(0));
    fwd.hardlink_of = Some(5);
    refuse(
        &[
            (REC_HEADER, h.clone()),
            (REC_ENTRY, d(0, "/etc/app")),
            (REC_ENTRY, js(&fwd)),
        ],
        "pointing forward",
    );
    let mut diff = entry(2, "/etc/app/h", Kind::File, Some(3));
    diff.hardlink_of = Some(1);
    refuse(
        &[
            (REC_HEADER, h.clone()),
            (REC_ENTRY, d(0, "/etc/app")),
            (REC_ENTRY, f(1, "/etc/app/a", 1)),
            (REC_DATA, b"x".to_vec()),
            (REC_ENTRY, js(&diff)),
        ],
        "missing or different file entry",
    );
    let mut key = entry(1, "/etc/app/id_ed25519", Kind::File, Some(1));
    key.class = Class::PrivateKey;
    refuse(
        &[
            (REC_HEADER, h.clone()),
            (REC_ENTRY, d(0, "/etc/app")),
            (REC_ENTRY, js(&key)),
            (REC_DATA, b"k".to_vec()),
        ],
        "private key entry without its permission",
    );
    let mut setid = entry(1, "/etc/app/x", Kind::File, Some(1));
    setid.mode = "47555".to_string();
    refuse(
        &[
            (REC_HEADER, h.clone()),
            (REC_ENTRY, d(0, "/etc/app")),
            (REC_ENTRY, js(&setid)),
        ],
        "bad entry mode",
    );
    let mut over = entry(1, "/etc/app/x", Kind::File, Some(MAX_FILE_BYTES + 1));
    over.mode = "0600".to_string();
    refuse(
        &[
            (REC_HEADER, h.clone()),
            (REC_ENTRY, d(0, "/etc/app")),
            (REC_ENTRY, js(&over)),
        ],
        "over the size limit",
    );
    // Accounts and hashes.
    let acc = js(&account("alice", AccountState::Hash));
    refuse(
        &[(REC_HEADER, h.clone()), (REC_ACCOUNT, acc.clone())],
        "account without its hash",
    );
    refuse(
        &[
            (REC_HEADER, h.clone()),
            (REC_HASH, synthetic_hash().into_bytes()),
        ],
        "hash without an account",
    );
    refuse(
        &[
            (REC_HEADER, h.clone()),
            (REC_ACCOUNT, acc.clone()),
            (REC_HASH, format!("!{}", synthetic_hash()).into_bytes()),
        ],
        "lock prefix",
    );
    refuse(
        &[
            (REC_HEADER, h.clone()),
            (REC_ACCOUNT, acc.clone()),
            (REC_HASH, b"$1$abc$def".to_vec()),
        ],
        "not an accepted hash format",
    );
    refuse(
        &[
            (REC_HEADER, h.clone()),
            (REC_ACCOUNT, js(&account("bob", AccountState::NoPassword))),
        ],
        "not selected",
    );
    let mut bad_aging = account("alice", AccountState::NoPassword);
    bad_aging.shadow_aging.max_days = Some(-1);
    refuse(
        &[(REC_HEADER, h.clone()), (REC_ACCOUNT, js(&bad_aging))],
        "out of range",
    );
    // Exclusions: a failure reason cannot be a policy exclusion.
    let x = Exclusion {
        kind: ExclusionKind::Path,
        path: Some("/etc/app/x".to_string()),
        user: None,
        class: None,
        reason: Reason::ChangedDuringRead,
        failed: false,
    };
    refuse(
        &[(REC_HEADER, h.clone()), (REC_EXCLUSION, js(&x))],
        "failure reason recorded as a policy exclusion",
    );
}

#[test]
fn json_keys_are_closed_and_duplicates_refused() {
    let g = ident();
    let rt = g.recipient.to_text();
    let mut h: J = serde_json::to_value(header(&["/etc/app"], &[], &rt)).unwrap();
    // Unknown key.
    let mut u = h.clone();
    u["extra"] = J::Bool(true);
    refuse(&[(REC_HEADER, js(&u))], "unknown or missing keys");
    // Missing optional key.
    let mut m = h.clone();
    m["source"].as_object_mut().unwrap().remove("machine_id");
    refuse(&[(REC_HEADER, js(&m))], "unknown or missing keys");
    // Unknown nested key.
    h["limits"]["max_depth_extra"] = J::from(1);
    refuse(&[(REC_HEADER, js(&h))], "unknown or missing keys");
    // Duplicate key (raw text: serde would merge it).
    let good = String::from_utf8(js(&header(&["/etc/app"], &[], &rt))).unwrap();
    let dup = good.replacen("\"schema\":", "\"schema\":\"x\",\"schema\":", 1);
    refuse(&[(REC_HEADER, dup.into_bytes())], "strict JSON");
    // Floats are refused.
    let fl = good.replacen("\"max_depth\":16", "\"max_depth\":16.0", 1);
    refuse(&[(REC_HEADER, fl.into_bytes())], "strict JSON");
    // Limits other than v1.
    let mut l = header(&["/etc/app"], &[], &rt);
    l.limits.max_file_bytes += 1;
    refuse(&[(REC_HEADER, js(&l))], "unknown limits");
    // Host keys without private keys / purpose restore.
    let mut hk = header(&["/etc/ssh"], &[], &rt);
    hk.permissions.host_keys = true;
    refuse(&[(REC_HEADER, js(&hk))], "host key permission");
    hk.permissions.private_keys = true;
    hk.purpose = Purpose::Deploy;
    refuse(&[(REC_HEADER, js(&hk))], "host key permission");
    // Overlapping roots.
    refuse(
        &[(REC_HEADER, js(&header(&["/etc", "/etc/app"], &[], &rt)))],
        "overlapping",
    );
}

#[test]
fn trailer_must_match_and_partial_must_have_failures() {
    let g = ident();
    let (plain, t) = sample(&g.recipient.to_text());
    // Replace the trailer with a modified one (counts off by one).
    let tr_len = 5 + js(&t).len();
    let body = &plain[..plain.len() - tr_len];
    for mutate in 0..4 {
        let mut t2 = t.clone();
        match mutate {
            0 => t2.counts.entries += 1,
            1 => t2.status = Status::Partial,
            2 => t2.sha256 = "0".repeat(64),
            _ => t2.data_bytes += 1,
        }
        let mut bytes = body.to_vec();
        bytes.extend_from_slice(&rec(REC_TRAILER, &js(&t2)));
        assert!(read(&bytes).is_err(), "mutation {mutate}");
    }
    // A failure makes the status partial.
    let h = header(&["/etc/app"], &[], &g.recipient.to_text());
    let mut w = ContainerWriter::new(Vec::new(), &h).unwrap();
    w.exclusion(&Exclusion {
        kind: ExclusionKind::Path,
        path: Some("/etc/app".to_string()),
        user: None,
        class: None,
        reason: Reason::Unreadable,
        failed: true,
    })
    .unwrap();
    let (bytes, t) = w.finish().unwrap();
    assert_eq!(t.status, Status::Partial);
    assert_eq!(t.failed_count, 1);
    assert_eq!(read(&bytes).unwrap().1.status, Status::Partial);
}

#[test]
fn writer_refuses_out_of_order_and_over_limit_records() {
    let g = ident();
    let h = header(&["/etc/app"], &["alice"], &g.recipient.to_text());
    let mut w = ContainerWriter::new(Vec::new(), &h).unwrap();
    assert!(w.data(b"x").is_err());
    assert!(w.hash(synthetic_hash().as_bytes()).is_err());
    w.entry(&entry(0, "/etc/app", Kind::Dir, None)).unwrap();
    w.entry(&entry(1, "/etc/app/f", Kind::File, Some(3)))
        .unwrap();
    assert!(w.entry(&entry(2, "/etc/app/g", Kind::Dir, None)).is_err());
    assert!(w.data(b"toolong").is_err());
    w.data(b"abc").unwrap();
    assert!(w.entry(&entry(5, "/etc/app/g", Kind::Dir, None)).is_err());
    assert!(w.entry(&entry(2, "/elsewhere", Kind::Dir, None)).is_err());
    let mut acc = account("alice", AccountState::Hash);
    w.account(&acc).unwrap();
    assert!(w.hash(b"!$6$x").is_err());
    w.hash(synthetic_hash().as_bytes()).unwrap();
    acc.state = AccountState::Empty;
    acc.format = None;
    acc.locked = true;
    assert!(w.account(&acc).is_err(), "an empty field cannot be locked");
    let mut bad = header(&["/etc/app"], &[], &g.recipient.to_text());
    bad.recipients = vec![];
    assert!(ContainerWriter::new(Vec::new(), &bad).is_err());
    bad.recipients = (0..17).map(|_| g.recipient.to_text()).collect();
    assert!(ContainerWriter::new(Vec::new(), &bad).is_err());
}

#[test]
fn path_rule_accepts_unicode_and_spaces_and_refuses_the_rest() {
    for ok in [
        "/etc/nginx",
        "/home/user/.ssh/id_ed25519",
        "/home/user/設定 ファイル.conf",
        "/opt/my app/config.toml",
    ] {
        assert!(valid_path(ok), "{ok}");
    }
    let long_comp = format!("/a/{}", "x".repeat(256));
    let long_path = format!("/{}", "a/".repeat(2049));
    for bad in [
        "",
        "/",
        "relative/path",
        "/etc/",
        "/etc//nginx",
        "/etc/./nginx",
        "/etc/../shadow",
        "/etc/a\nb",
        "/etc/a\u{7f}",
        "/etc/a\u{85}",
        "/etc/a\u{200b}b",
        "/etc/a\u{202e}b",
        "/etc/a\u{feff}",
        "/etc/a\\b",
        long_comp.as_str(),
        long_path.as_str(),
    ] {
        assert!(!valid_path(bad), "{bad:?}");
    }
    assert!(is_at_or_below("/etc/app/x", "/etc/app"));
    assert!(is_at_or_below("/etc/app", "/etc/app"));
    assert!(!is_at_or_below("/etc/apple", "/etc/app"));
    assert_eq!(parent_of("/etc"), "/");
    assert_eq!(parent_of("/etc/app/x"), "/etc/app");
}

/// Fuzz-style: random mutations of a valid container and random bytes never
/// panic the reader, and a mutated container is never accepted with a
/// different content.
#[test]
fn reader_survives_random_mutations() {
    let g = ident();
    let (plain, _) = sample(&g.recipient.to_text());
    let mut x: u64 = 0x2545_F491_4F6C_DD1D;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..3000 {
        let mut m = plain.clone();
        let edits = 1 + (next() % 4) as usize;
        for _ in 0..edits {
            let pos = (next() as usize) % m.len();
            match next() % 3 {
                0 => m[pos] ^= 1 << (next() % 8),
                1 => {
                    m.remove(pos);
                }
                _ => m.insert(pos, next() as u8),
            }
        }
        if let Ok((_, t, _)) = read(&m) {
            // Only a mutation inside a JSON string that stays valid could
            // pass, and then the trailer digest would differ: never accepted.
            panic!("a mutated container was accepted: {:?}", t.status);
        }
    }
    for len in [0usize, 1, 7, 8, 13, 100] {
        let junk: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        assert!(read(&junk).is_err());
        let mut with_magic = MAGIC.to_vec();
        with_magic.extend_from_slice(&junk);
        assert!(read(&with_magic).is_err());
    }
}

#[test]
fn sidecar_is_strict_and_holds_no_secret_metadata() {
    let g = ident();
    let h = header(&["/home/alice/.ssh"], &["alice"], &g.recipient.to_text());
    let s = Sidecar::new(&h, "a".repeat(64), 1234);
    let text = s.to_text();
    assert_eq!(Sidecar::parse(text.as_bytes()).unwrap(), s);
    for forbidden in ["/home", "alice", "web1", "entries"] {
        assert!(!text.contains(forbidden), "{forbidden} in sidecar");
    }
    let extra = text.replacen('{', "{\"host\":\"x\",", 1);
    assert!(Sidecar::parse(extra.as_bytes()).is_err());
    let dup = text.replacen("\"schema\"", "\"schema\":\"x\",\"schema\"", 1);
    assert!(Sidecar::parse(dup.as_bytes()).is_err());
    assert_eq!(
        sidecar_path(std::path::Path::new("/x/a.age")),
        std::path::PathBuf::from("/x/a.age.meta.json")
    );
}

#[test]
fn fingerprint_and_artifact_id_forms() {
    assert_eq!(
        ssh_fingerprint_from_hex(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
        .unwrap(),
        "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
    );
    assert!(ssh_fingerprint_from_hex("xyz").is_none());
    let a = new_artifact_id().unwrap();
    let b = new_artifact_id().unwrap();
    assert!(hex_ok(&a, 32) && a != b);
}

#[test]
fn streaming_decrypt_enforces_the_plaintext_cap() {
    let g = ident();
    let ct = encrypt(&[7u8; 1000], &g);
    let mut d = secrets::decrypt_stream(&ct[..], &keys(&g), 1000).unwrap();
    let mut out = Vec::new();
    d.read_to_end(&mut out).unwrap();
    assert_eq!(out.len(), 1000);
    let mut d = secrets::decrypt_stream(&ct[..], &keys(&g), 999).unwrap();
    let mut out = Vec::new();
    assert!(d.read_to_end(&mut out).is_err());
}

// --- publication -------------------------------------------------------------

fn names(dir: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    v.sort();
    v
}

#[test]
fn stream_temp_publishes_without_replacing_and_cleans_up() {
    use crate::securefile::{PublishMethod, StreamTemp};
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let out = d.path().join("a.age");
    let mut t = StreamTemp::create(&out).unwrap();
    assert!(t
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with(".sinter-tmp-"));
    t.file().write_all(b"ciphertext").unwrap();
    let m = t.publish_noreplace(&out).unwrap();
    assert!(matches!(
        m,
        PublishMethod::RenameExcl | PublishMethod::RenameNoReplace
    ));
    assert_eq!(std::fs::read(&out).unwrap(), b"ciphertext");
    assert_eq!(
        std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(names(d.path()), vec!["a.age"]);
    // An existing final name is never replaced, and the temp goes away.
    let mut t = StreamTemp::create(&out).unwrap();
    t.file().write_all(b"other").unwrap();
    let e = t.publish_noreplace(&out).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&out).unwrap(), b"ciphertext");
    assert_eq!(names(d.path()), vec!["a.age"]);
    // A symbolic link at the final name is never followed or replaced.
    let victim = d.path().join("victim");
    std::fs::write(&victim, b"keep").unwrap();
    let link = d.path().join("l.age");
    std::os::unix::fs::symlink(&victim, &link).unwrap();
    let mut t = StreamTemp::create(&link).unwrap();
    t.file().write_all(b"x").unwrap();
    assert!(t.publish_noreplace(&link).is_err());
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    // Dropping without publishing removes the temporary file.
    let mut t = StreamTemp::create(&d.path().join("b.age")).unwrap();
    t.file().write_all(b"partial").unwrap();
    drop(t);
    assert_eq!(names(d.path()), vec!["a.age", "l.age", "victim"]);
}

#[test]
fn stream_temp_hard_link_fallback_never_replaces() {
    use crate::securefile::{PublishMethod, StreamTemp, FORCE_LINK_FALLBACK};
    let d = tempfile::tempdir().unwrap();
    let out = d.path().join("a.age");
    let mut t = StreamTemp::create(&out).unwrap();
    t.file().write_all(b"ct").unwrap();
    FORCE_LINK_FALLBACK.with(|c| c.set(true));
    assert_eq!(t.publish_noreplace(&out).unwrap(), PublishMethod::HardLink);
    assert_eq!(names(d.path()), vec!["a.age"]);
    let mut t = StreamTemp::create(&out).unwrap();
    t.file().write_all(b"other").unwrap();
    FORCE_LINK_FALLBACK.with(|c| c.set(true));
    assert!(t.publish_noreplace(&out).is_err());
    assert_eq!(std::fs::read(&out).unwrap(), b"ct");
    assert_eq!(names(d.path()), vec!["a.age"]);
}

#[test]
fn free_space_check_uses_the_planned_size() {
    let d = tempfile::tempdir().unwrap();
    let avail = crate::securefile::available_bytes(d.path()).unwrap();
    assert!(avail > 0);
    assert!(
        crate::securefile::check_free_space(d.path(), 0).unwrap() == (avail >= FREE_SPACE_MARGIN)
    );
    assert!(!crate::securefile::check_free_space(d.path(), u64::MAX / 2).unwrap());
}

#[test]
fn record_debug_never_shows_content() {
    let r = Record::Hash(Zeroizing::new(synthetic_hash().into_bytes()));
    assert_eq!(format!("{:?}", r), "Hash([redacted])");
    let r = Record::Data(Zeroizing::new(b"secret-canary".to_vec()));
    assert!(!format!("{:?}", r).contains("canary"));
    let e = FormatError::at("x", 3);
    assert_eq!(e.to_string(), "invalid collection artifact: x (record 3)");
}

// --- secret sink (executor) -------------------------------------------------

#[test]
fn secret_sink_never_reallocates_and_detects_growth() {
    use crate::executor::SecretSink;
    let mut s = SecretSink::new(4, 16).unwrap();
    assert!(SecretSink::new(17, 16).is_err());
    let cap = s.bytes().as_ptr();
    assert!(!format!("{:?}", s).contains("abcd"));
    // Served through the scripted target: the content lands in the sink
    // only, the command record is redacted, nothing else holds it.
    let target = crate::executor::FakeTarget::rocky10()
        .with_fake_fs()
        .with_fs_file("/etc/app/secret.conf", "abcdef");
    let mut ex =
        crate::executor::Executor::Fake(Box::new(crate::executor::FakeExecutor::new(target, true)));
    let req = crate::executor::ExecRequest::new("/usr/bin/dd")
        .args([
            "if=/etc/app/secret.conf",
            "iflag=nofollow,nonblock",
            "bs=5",
            "count=1",
            "status=none",
        ])
        .sensitive(true);
    let run = ex.run_secret(&req, &mut s).unwrap();
    assert!(run.is_success());
    assert_eq!(s.bytes(), b"abcde");
    assert!(s.grew(), "5 bytes for an expected 4");
    assert_eq!(s.bytes().as_ptr(), cap, "the sink never reallocates");
    assert!(!format!("{:?}", run).contains("abc"));
    let log = ex.log();
    let last = log.last().unwrap();
    assert!(last.sensitive && last.program == "[redacted]");
    assert!(!format!("{:?}", log).contains("secret.conf"));
    // A non-sensitive or stdin-carrying request is refused.
    let plain = crate::executor::ExecRequest::new("/usr/bin/dd");
    assert!(ex.run_secret(&plain, &mut s).is_err());
    let with_in = crate::executor::ExecRequest::new("/usr/bin/dd")
        .sensitive(true)
        .stdin(b"x".to_vec());
    assert!(ex.run_secret(&with_in, &mut s).is_err());
    // A local target refuses secret reads.
    // (The local executor needs `getent`; macOS has none, Linux runs it.)
    if let Ok(l) = crate::executor::LocalExecutor::new(false) {
        let mut local = crate::executor::Executor::Local(l);
        let req = crate::executor::ExecRequest::new("/bin/echo").sensitive(true);
        assert!(local.run_secret(&req, &mut s).is_err());
    }
}

/// An entry whose JSON is close to the 64 KiB record limit.
fn wide_entry(index: u64) -> Entry {
    let mut e = entry(index, &format!("/etc/app/d{index:05}"), Kind::Dir, None);
    e.xattrs
        .insert("user.pad".to_string(), "A".repeat(MAX_ENTRY_JSON - 1024));
    e
}

/// P0 audit LOW-4: the ENTRY / ACCOUNT / EXCLUSION payloads of one artifact
/// share a 64 MiB budget (design §12.1), so the decrypted metadata a reader
/// keeps is bounded well below the old ~1 GB worst case.
#[test]
fn metadata_total_is_bounded_in_the_writer_and_the_reader() {
    let g = ident();
    let h = header(&["/etc/app"], &[], &g.recipient.to_text());
    let mut w = ContainerWriter::new(Vec::new(), &h).unwrap();
    w.entry(&entry(0, "/etc/app", Kind::Dir, None)).unwrap();
    let per = js(&wide_entry(1)).len();
    assert!(per <= MAX_ENTRY_JSON && per > MAX_ENTRY_JSON - 2048);
    let fit = (MAX_METADATA_TOTAL - 1024) / per;
    assert!(
        fit < MAX_ENTRIES,
        "the budget must bind before the entry count"
    );
    for i in 1..=fit as u64 {
        w.entry(&wide_entry(i)).unwrap();
    }
    let next = wide_entry(fit as u64 + 1);
    let e = w.entry_fits(&next).unwrap_err();
    assert!(e.what.contains("metadata over the artifact limit"), "{e}");
    assert!(w.entry(&next).is_err());
    // A small record still fits; the refused one left nothing behind.
    w.entry(&entry(fit as u64 + 1, "/etc/app/s", Kind::Dir, None))
        .unwrap();

    // The reader refuses a crafted container over the budget even though
    // every record is within its own limit and the trailer matches.
    let mut recs = vec![
        (REC_HEADER, js(&h)),
        (REC_ENTRY, js(&entry(0, "/etc/app", Kind::Dir, None))),
    ];
    for i in 1..=fit as u64 + 2 {
        recs.push((REC_ENTRY, js(&wide_entry(i))));
    }
    let bytes = crafted(&recs);
    let e = read(&bytes).unwrap_err();
    assert!(e.what.contains("metadata over the artifact limit"), "{e}");
    // ... and accepts the same shape inside the budget.
    recs.truncate(fit + 1);
    read(&crafted(&recs)).unwrap();
}
