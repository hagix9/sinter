//! Password hashes for `user.password_hash`.
//!
//! A hash is **secret material** (offline-crackable); it is never printed or
//! logged. This module only decides what a hash looks like and how a stored
//! shadow field relates to a desired hash. Sinter does not generate or verify
//! passwords and never sees a plaintext password: the operator produces a hash
//! with their own tooling (`mkpasswd`, `openssl passwd -6`, ...) and keeps it
//! as an encrypted secret.
//!
//! The accepted formats are a subset of what shadow 4.19's `chkhash.c`
//! accepts, so a later shadow-utils will not reject what Sinter accepted:
//!
//! * `$y$<params>$<salt>$<43 chars>` (yescrypt),
//! * `$6$[rounds=N$]<1-16 chars>$<86 chars>` (sha512crypt, N in 1000..=999999999),
//!
//! with every field drawn from `[./0-9A-Za-z]`. DES, bigcrypt, `$1$`, `$5$`,
//! bcrypt and the like are refused, and so is anything that could be a
//! plaintext password.

use zeroize::Zeroizing;

/// Longest accepted secret file content.
const MAX_HASH_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    Yescrypt,
    Sha512,
}

/// Why a secret is not an acceptable hash. The text is fixed and never
/// contains the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rejected;

impl Rejected {
    pub(crate) const TEXT: &'static str =
        "the secret is not an accepted password hash (one $y$ yescrypt or $6$ sha512crypt hash, \
         optionally followed by a single newline)";
}

fn b64(c: u8) -> bool {
    c == b'.' || c == b'/' || c.is_ascii_alphanumeric()
}

fn all_b64(s: &str) -> bool {
    s.bytes().all(b64)
}

/// `$6$[rounds=N$]salt$hash`, after the `$6$` prefix.
fn sha512_ok(rest: &str) -> bool {
    let mut parts: Vec<&str> = rest.split('$').collect();
    if parts.len() == 3 {
        // `rounds=N`, `salt`, `hash`
        let rounds = parts.remove(0);
        let Some(n) = rounds.strip_prefix("rounds=") else {
            return false;
        };
        if n.is_empty()
            || n.starts_with('0')
            || !n.bytes().all(|b| b.is_ascii_digit())
            || n.len() > 9
        {
            return false;
        }
        match n.parse::<u32>() {
            Ok(v) if (1000..=999_999_999).contains(&v) => {}
            _ => return false,
        }
    }
    parts.len() == 2
        && (1..=16).contains(&parts[0].len())
        && all_b64(parts[0])
        && parts[1].len() == 86
        && all_b64(parts[1])
}

/// `$y$params$salt$hash`, after the `$y$` prefix.
fn yescrypt_ok(rest: &str) -> bool {
    let parts: Vec<&str> = rest.split('$').collect();
    parts.len() == 3
        && !parts[0].is_empty()
        && parts[0].len() <= 16
        && all_b64(parts[0])
        && (1..=86).contains(&parts[1].len())
        && all_b64(parts[1])
        && parts[2].len() == 43
        && all_b64(parts[2])
}

/// The format of an exact hash text, or `None`.
fn format_of(hash: &str) -> Option<Format> {
    if hash.len() > MAX_HASH_BYTES {
        return None;
    }
    if let Some(rest) = hash.strip_prefix("$6$") {
        return sha512_ok(rest).then_some(Format::Sha512);
    }
    if let Some(rest) = hash.strip_prefix("$y$") {
        return yescrypt_ok(rest).then_some(Format::Yescrypt);
    }
    None
}

/// Read a hash from decrypted secret bytes: UTF-8, at most one trailing
/// newline removed, the rest exactly one allowed hash with no whitespace.
pub(crate) fn parse_secret(bytes: &[u8]) -> Result<(Format, Zeroizing<String>), Rejected> {
    if bytes.len() > MAX_HASH_BYTES + 1 {
        return Err(Rejected);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Rejected)?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let kind = format_of(text).ok_or(Rejected)?;
    Ok((kind, Zeroizing::new(text.to_string())))
}

/// What a stored shadow password field holds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Stored<'a> {
    /// No usable password: empty, `!`, `!!`, `*`, `!*`, ...
    NoPassword,
    /// A password hash, possibly locked by a leading `!` (`usermod -L`).
    Hash { locked: bool, value: &'a str },
}

pub(crate) fn classify(field: &str) -> Stored<'_> {
    let rest = field.trim_start_matches('!');
    if rest.is_empty() || rest.starts_with('*') {
        Stored::NoPassword
    } else {
        Stored::Hash {
            locked: field.starts_with('!'),
            value: rest,
        }
    }
}

/// The format class of a hash text (without any lock prefix), for reports
/// and the collection's ACCOUNT record (v1.18.0 MIG-E3, design
/// `migration-collect-restore.md` §7.1). Only the method identifier is
/// looked at; the result is a fixed name and never contains any part of
/// the value. Sinter never analyses, guesses or converts a hash (O§6).
pub fn format_class(hash: &str) -> &'static str {
    if format_of(hash) == Some(Format::Yescrypt) {
        return "yescrypt";
    }
    if format_of(hash) == Some(Format::Sha512) {
        return "sha512crypt";
    }
    let id = hash
        .strip_prefix('$')
        .and_then(|r| r.split('$').next())
        .unwrap_or("");
    match id {
        "y" => "yescrypt_malformed",
        "6" => "sha512crypt_malformed",
        "5" => "sha256crypt",
        "1" => "md5crypt",
        "2a" | "2b" | "2x" | "2y" => "bcrypt",
        "gy" => "gost_yescrypt",
        "7" => "scrypt",
        "sha1" => "sha1crypt",
        "md5" => "sunmd5",
        _ if !hash.starts_with('$') && hash.len() == 13 && all_b64(hash) => "descrypt",
        _ if hash.starts_with('_') && hash.len() == 20 && all_b64(&hash[1..]) => "bsdicrypt",
        _ => "unknown",
    }
}

/// A stored shadow password field (field 2) as the encrypted collection
/// records it (design §7.1). The lock prefix is split off: a carried hash
/// never contains `!`, and the lock is a separate, non-secret flag.
// Consumed by the collection side (MIG-E2); restore uses `stored_lock`.
#[allow(dead_code)]
#[derive(PartialEq, Eq)]
pub(crate) enum Collected<'a> {
    /// `$y$`/`$6$` accepted by [`parse_secret`], possibly locked (`!`/`!!`).
    Hash {
        locked: bool,
        format: Format,
        value: &'a str,
    },
    /// Another crypt format (never carried); `class` is [`format_class`].
    Unsupported { locked: bool, class: &'static str },
    /// `!`, `!!`, `*`, `!*`, `*LK*`, ...: no usable password.
    NoPassword,
    /// An empty field.
    Empty,
}

impl std::fmt::Debug for Collected<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Collected::Hash { locked, format, .. } => write!(
                f,
                "Hash {{ locked: {}, format: {:?}, value: [redacted] }}",
                locked, format
            ),
            Collected::Unsupported { locked, class } => {
                write!(f, "Unsupported {{ locked: {}, class: {} }}", locked, class)
            }
            Collected::NoPassword => f.write_str("NoPassword"),
            Collected::Empty => f.write_str("Empty"),
        }
    }
}

/// Classify a stored field 2 for collection (design §7.1 table).
#[allow(dead_code)]
pub(crate) fn classify_for_collection(field: &str) -> Collected<'_> {
    if field.is_empty() {
        return Collected::Empty;
    }
    match classify(field) {
        Stored::NoPassword => Collected::NoPassword,
        Stored::Hash { locked, value } => match format_of(value) {
            Some(format) => Collected::Hash {
                locked,
                format,
                value,
            },
            None => Collected::Unsupported {
                locked,
                class: format_class(value),
            },
        },
    }
}

/// The lock state of a stored field: `Some(true)` when it starts with `!`
/// (`usermod -L`, `!!` of shadow-utils), `Some(false)` for a usable hash,
/// `None` when the field holds no password at all (empty, `!`, `*`, ...).
pub(crate) fn stored_lock(field: &str) -> Option<bool> {
    match classify(field) {
        Stored::Hash { locked, .. } => Some(locked),
        Stored::NoPassword => None,
    }
}

/// How the stored field relates to the desired hash.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Relation {
    /// Same hash (a lock marker is ignored: a locked account stays locked).
    Same,
    /// Different, and setting the desired hash is a normal change.
    Differs,
    /// Different, but the account is locked with a real hash: `chpasswd -e`
    /// would replace the field and silently unlock it.
    DiffersLocked,
}

pub(crate) fn relate(field: &str, desired: &str) -> Relation {
    match classify(field) {
        Stored::Hash { value, .. } if value == desired => Relation::Same,
        Stored::Hash { locked: true, .. } => Relation::DiffersLocked,
        _ => Relation::Differs,
    }
}

/// The exact `chpasswd -e` input: `name:hash\n`. The name is a validated
/// account name and the hash contains no `:`, so one line is one record.
pub(crate) fn chpasswd_input(name: &str, hash: &str) -> Zeroizing<Vec<u8>> {
    debug_assert!(
        !name.contains([':', '\n', '\r', '\0']) && !hash.contains([':', '\n', '\r', '\0']),
        "chpasswd input must be one record"
    );
    let mut v = Zeroizing::new(Vec::with_capacity(name.len() + hash.len() + 2));
    v.extend_from_slice(name.as_bytes());
    v.push(b':');
    v.extend_from_slice(hash.as_bytes());
    v.push(b'\n');
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(n: usize) -> String {
        "A1./".chars().cycle().take(n).collect()
    }

    fn sha(salt: &str) -> String {
        format!("$6${}${}", salt, b(86))
    }

    fn yes() -> String {
        format!("$y$j9T${}${}", b(22), b(43))
    }

    #[test]
    fn accepts_the_two_formats_and_one_trailing_newline() {
        assert_eq!(
            parse_secret(sha("saltsalt").as_bytes()).unwrap().0,
            Format::Sha512
        );
        assert_eq!(parse_secret(yes().as_bytes()).unwrap().0, Format::Yescrypt);
        let with_nl = format!("{}\n", sha("s"));
        assert_eq!(&**parse_secret(with_nl.as_bytes()).unwrap().1, &sha("s"));
        let rounds = format!("$6$rounds=5000${}${}", b(8), b(86));
        assert!(parse_secret(rounds.as_bytes()).is_ok());
    }

    #[test]
    fn refuses_everything_else_without_echoing_it() {
        let long_salt = sha(&b(17));
        let bad_rounds = [
            format!("$6$rounds=999${}${}", b(8), b(86)),
            format!("$6$rounds=0500000${}${}", b(8), b(86)),
            format!("$6$rounds=1000000000${}${}", b(8), b(86)),
            format!("$6$rounds=${}${}", b(8), b(86)),
        ];
        let mut cases: Vec<String> = vec![
            String::new(),
            "\n".into(),
            "hunter2".into(),
            "hunter2hunt2".into(), // looks like DES
            format!("{}\n\n", sha("s")),
            format!(" {}", sha("s")),
            format!("{} ", sha("s")),
            format!("{}\r\n", sha("s")),
            format!("!{}", sha("s")),
            format!("*{}", sha("s")),
            format!("{}:x", sha("s")),
            long_salt,
            sha(""),
            format!("$6$s${}", b(85)),
            format!("$6$s${}", b(87)),
            format!("$5$s${}", b(43)),
            format!("$1$salt${}", b(22)),
            format!("$2b$12${}", b(53)),
            format!("$y$j9T${}${}", b(22), b(42)),
            format!("$y$${}${}", b(22), b(43)),
            format!("$y$j9T$${}", b(43)),
            "$y$".into(),
            "$6$".into(),
            format!("{}é", sha("s")),
        ];
        cases.extend(bad_rounds);
        for c in cases {
            assert!(parse_secret(c.as_bytes()).is_err(), "accepted {:?}", c);
        }
        assert!(parse_secret(&[0xff, 0xfe]).is_err());
        assert!(parse_secret(&vec![b'a'; 300]).is_err());
        assert_eq!(
            format!("{:?}", Rejected),
            "Rejected",
            "the rejection carries no value"
        );
    }

    #[test]
    fn stored_fields_are_classified_and_compared() {
        let h = sha("salt");
        assert_eq!(relate(&h, &h), Relation::Same);
        assert_eq!(
            relate(&format!("!{}", h), &h),
            Relation::Same,
            "lock ignored"
        );
        assert_eq!(relate(&format!("!!{}", h), &h), Relation::Same);
        for none in ["", "!", "!!", "*", "!*", "*LK*"] {
            assert_eq!(classify(none), Stored::NoPassword, "{:?}", none);
            assert_eq!(relate(none, &h), Relation::Differs, "{:?}", none);
        }
        assert_eq!(relate(&sha("other"), &h), Relation::Differs);
        assert_eq!(
            relate(&format!("!{}", sha("other")), &h),
            Relation::DiffersLocked
        );
    }

    #[test]
    fn collection_split_keeps_the_hash_without_the_lock_prefix() {
        let h = sha("salt");
        let y = yes();
        assert_eq!(
            classify_for_collection(&h),
            Collected::Hash {
                locked: false,
                format: Format::Sha512,
                value: &h
            }
        );
        for locked in [format!("!{}", y), format!("!!{}", y)] {
            match classify_for_collection(&locked) {
                Collected::Hash {
                    locked: true,
                    format: Format::Yescrypt,
                    value,
                } => {
                    assert_eq!(value, y);
                    assert!(!value.starts_with('!'));
                    assert!(parse_secret(value.as_bytes()).is_ok());
                }
                other => panic!("{:?}", other),
            }
        }
        assert_eq!(classify_for_collection(""), Collected::Empty);
        for none in ["!", "!!", "*", "!*", "*LK*"] {
            assert_eq!(classify_for_collection(none), Collected::NoPassword);
        }
        let md5 = format!("$1$salt${}", b(22));
        assert_eq!(
            classify_for_collection(&format!("!{}", md5)),
            Collected::Unsupported {
                locked: true,
                class: "md5crypt"
            }
        );
        assert_eq!(
            classify_for_collection(&format!("$5$s${}", b(43))),
            Collected::Unsupported {
                locked: false,
                class: "sha256crypt"
            }
        );
        assert_eq!(format_class("abcdefghijklm"), "descrypt");
        assert_eq!(format_class(&format!("$2b$12${}", b(53))), "bcrypt");
        assert_eq!(format_class("$6$short"), "sha512crypt_malformed");
        assert_eq!(format_class(&y), "yescrypt");
        assert_eq!(format_class("plain text"), "unknown");
        // Debug never shows the value.
        let dbg = format!("{:?}", classify_for_collection(&h));
        assert!(!dbg.contains(&h[3..]), "{}", dbg);
        assert_eq!(stored_lock(&h), Some(false));
        assert_eq!(stored_lock(&format!("!{}", h)), Some(true));
        assert_eq!(stored_lock("!"), None);
        assert_eq!(stored_lock(""), None);
    }

    #[test]
    fn chpasswd_input_is_one_record() {
        let v = chpasswd_input("app", "$6$x$y");
        assert_eq!(&v[..], b"app:$6$x$y\n");
    }
}
