//! `file` with `url` (v1.25.0): content the managed host downloads itself,
//! accepted only with the SHA-256 the recipe names. This module holds the
//! fields, their rules and the words of a failure; the transfer is the
//! operation `fetch` of the staging script (`fsstage.sh`), and everything
//! else is the ordinary `file`.
//! Design: `docs/design/v1.25.0/r1-features-fetch-unpack.md`.

use crate::error::{Result, SinterError};
use crate::expressions::EvalVal;
use crate::resources::{ev_int, ev_str};
use crate::value::Value;
use std::collections::BTreeMap;

/// The fields of a `file` that belong to a download.
pub const FIELDS: &[&str] = &["url", "sha256", "max_bytes", "timeout_seconds"];

/// The program that downloads, on the managed host.
pub const CURL: &str = "/usr/bin/curl";

const DEFAULT_MAX_BYTES: i64 = 100 * 1024 * 1024;
const LIMIT_MAX_BYTES: i64 = 8 * 1024 * 1024 * 1024;
const DEFAULT_SECONDS: i64 = 300;
const LIMIT_SECONDS: i64 = 3600;
const MAX_URL: usize = 2048;

/// One download, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetch {
    pub url: String,
    /// 64 lower-case hexadecimal digits.
    pub sha256: String,
    pub max_bytes: u64,
    pub seconds: u64,
}

impl Fetch {
    /// What plan shows as the content to come.
    pub fn describe(&self) -> String {
        format!(
            "download {} (sha256 {}, at most {} bytes)",
            self.url, self.sha256, self.max_bytes
        )
    }
}

fn written(v: Option<&Value>) -> bool {
    !matches!(v, None | Some(Value::Null))
}

/// Whether a resource declares a download, also one that is incomplete.
pub fn declares(with: &BTreeMap<String, Value>) -> bool {
    FIELDS.iter().any(|k| with.contains_key(*k))
}

/// The rules of the declaration: what goes together, and the values that are
/// written as literals. Values of expressions are checked by [`of_values`].
pub fn check_declaration(with: &BTreeMap<String, Value>, ctx: &str) -> Result<()> {
    let bad = |m: String| Err(SinterError::schema(format!("{ctx}: {m}")));
    if !declares(with) {
        return Ok(());
    }
    if !written(with.get("url")) {
        return bad("sha256, max_bytes and timeout_seconds of a file need url".to_string());
    }
    if !written(with.get("sha256")) {
        return bad(
            "url needs sha256: only content whose SHA-256 the recipe names is accepted".to_string(),
        );
    }
    if with.contains_key("content") || with.contains_key("source") {
        return bad("url, content and source are mutually exclusive".to_string());
    }
    for key in FIELDS {
        let checked = match with.get(*key) {
            None | Some(Value::Null) => Ok(()),
            Some(Value::Str(s)) if crate::expressions::has_interpolation(s) => Ok(()),
            Some(Value::Str(s)) if *key == "url" => check_url(s),
            Some(Value::Str(s)) if *key == "sha256" => digest(s).map(|_| ()),
            Some(Value::Int(n)) if *key == "max_bytes" => bytes(*n).map(|_| ()),
            Some(Value::Int(n)) if *key == "timeout_seconds" => seconds(*n).map(|_| ()),
            Some(_) => Err(match *key {
                "url" => "url must be a string".to_string(),
                "sha256" => "sha256 must be a quoted string".to_string(),
                _ => format!("{key} must be an integer"),
            }),
        };
        if let Err(m) = checked {
            return bad(m);
        }
    }
    Ok(())
}

/// The download of the evaluated fields; `None` when the resource has none.
/// No message holds a value: a URL that is refused may hold a password.
pub fn of_values(id: &str, vals: &BTreeMap<String, EvalVal>) -> Result<Option<Fetch>> {
    let bad = |m: String| SinterError::schema(format!("{id}: {m}"));
    let Some((url, sensitive)) = ev_str(vals, "url")? else {
        return match FIELDS.iter().any(|k| {
            vals.get(*k)
                .is_some_and(|v| !matches!(v.val, Some(Value::Null)))
        }) {
            true => Err(bad(
                "url has no value, but other download fields have one".to_string()
            )),
            false => Ok(None),
        };
    };
    if sensitive {
        return Err(bad(SENSITIVE_URL.to_string()));
    }
    check_url(&url).map_err(bad)?;
    let Some((sha, _)) = ev_str(vals, "sha256")? else {
        return Err(bad("url needs sha256".to_string()));
    };
    Ok(Some(Fetch {
        url,
        sha256: digest(&sha).map_err(bad)?,
        max_bytes: bytes(ev_int(vals, "max_bytes")?.unwrap_or(DEFAULT_MAX_BYTES)).map_err(bad)?,
        seconds: seconds(ev_int(vals, "timeout_seconds")?.unwrap_or(DEFAULT_SECONDS))
            .map_err(bad)?,
    }))
}

pub const SENSITIVE_URL: &str = "url may not use a sensitive value: a URL is visible in the process list of the managed host and in outputs (download it on the controller and use source)";

/// A path whose content Sinter judges before it is written: plan could not
/// say what a file it has not seen weakens.
pub fn check_path(id: &str, path: &str) -> Result<()> {
    if crate::pkgtrust::format_of(path).is_some() {
        return Err(SinterError::schema(format!(
            "{id}: url cannot write a package manager configuration file: its content decides which packages are trusted and must be known before the change (use content or source)"
        )));
    }
    Ok(())
}

pub(crate) fn digest(s: &str) -> std::result::Result<String, String> {
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(s.to_ascii_lowercase())
    } else {
        Err("sha256 must be 64 hexadecimal digits".to_string())
    }
}

fn bytes(n: i64) -> std::result::Result<u64, String> {
    match n {
        1..=LIMIT_MAX_BYTES => Ok(n as u64),
        _ => Err(format!("max_bytes must be 1 to {LIMIT_MAX_BYTES}")),
    }
}

fn seconds(n: i64) -> std::result::Result<u64, String> {
    match n {
        1..=LIMIT_SECONDS => Ok(n as u64),
        _ => Err(format!(
            "timeout_seconds of a download must be 1 to {LIMIT_SECONDS}"
        )),
    }
}

/// `https://host[:port]/path`, printable ASCII, without user name, query or
/// fragment.
pub(crate) fn check_url(url: &str) -> std::result::Result<(), String> {
    let no = |m: &str| Err(format!("url {m}"));
    let Some(rest) = url.strip_prefix("https://") else {
        return no("must begin with https://");
    };
    if url.len() > MAX_URL {
        return no("is too long");
    }
    if !url
        .bytes()
        .all(|b| b.is_ascii_graphic() && !b"\"<>\\^`{|}".contains(&b))
    {
        return no("may hold only the ASCII characters of a URL (write others as %XX)");
    }
    if url.contains('?') {
        return no("may not have a query (`?`): tokens and signatures are written there, and a URL is visible in the process list and in outputs (use an address without one, or download it on the controller and use source)");
    }
    if url.contains('#') {
        return no("may not have a fragment (`#`)");
    }
    let Some((authority, _)) = rest.split_once('/') else {
        return no("must name a file: https://host/path");
    };
    if authority.contains('@') {
        return no("may not hold a user name or password");
    }
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => match v6.split_once(']') {
            Some((h, p)) if h.parse::<std::net::Ipv6Addr>().is_ok() => (h, p.strip_prefix(':')),
            _ => return no("has no valid host"),
        },
        None => match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        },
    };
    let name = |b: u8| b.is_ascii_alphanumeric() || b == b'.' || b == b'-';
    if host.is_empty() || (!authority.starts_with('[') && !host.bytes().all(name)) {
        return no("has no valid host");
    }
    let end = authority.len() - port.map_or(0, |p| p.len() + 1);
    if authority.starts_with('[') && !authority[..end].ends_with(']') {
        return no("has no valid host");
    }
    match port {
        Some(p)
            if !p.bytes().all(|b| b.is_ascii_digit()) || !matches!(p.parse::<u16>(), Ok(1..)) =>
        {
            no("has no valid port")
        }
        _ => Ok(()),
    }
}

/// Why nothing was downloaded, from the script's `FETCH:` line. Only fixed
/// words, numbers and a digest: nothing the server or curl wrote.
pub fn failure(answer: &str, f: &Fetch) -> String {
    let number = |s: &str| s.parse::<u32>().ok();
    if let Some(rest) = answer.strip_prefix("digest:") {
        if let Some((got, size)) = rest.split_once(':') {
            if digest(got).is_ok() && size.parse::<u64>().is_ok() {
                return format!(
                    "the content is not the one the recipe names: {size} bytes with sha256 {got}, expected {}",
                    f.sha256
                );
            }
        }
    }
    if let Some((code, http)) = answer
        .strip_prefix("curl:")
        .and_then(|r| r.split_once(':'))
        .and_then(|(c, h)| Some((number(c)?, number(h)?)))
    {
        let why = match code {
            1 => "a redirect led to an address that is not https",
            5 | 6 => "the name of the server could not be resolved",
            7 => "no connection to the server",
            18 => "the server ended the transfer early",
            22 if http != 0 => return format!("the server answered with HTTP status {http}"),
            22 => "the server answered with an error status",
            28 | 124 | 137 => return format!("not finished within {} seconds", f.seconds),
            35 => "no TLS connection (TLS 1.2 or later is required)",
            47 => "more than 5 redirects",
            51 | 60 => "the certificate of the server is not trusted by the managed host",
            52 | 55 | 56 | 92 | 95 => "the connection to the server was lost",
            77 => "the certificate store of the managed host could not be read",
            _ => return format!("curl ended with exit code {code}"),
        };
        return why.to_string();
    }
    match answer {
        "no-curl" => {
            format!("{CURL} is not on the managed host (install the package curl there first)")
        }
        "size" => format!("larger than max_bytes ({})", f.max_bytes),
        "write" => "the content could not be written (is the file system full?)".to_string(),
        _ => "the answer was not understood".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn urls() {
        for ok in [
            "https://example.com/a.tar.gz",
            "https://example.com:8443/",
            "https://192.0.2.1/x/%20y;v=1,2",
            "https://[2001:db8::1]/x",
            "https://[2001:db8::1]:444/x",
        ] {
            assert_eq!(check_url(ok), Ok(()), "{ok}");
        }
        for bad in [
            "",
            "http://example.com/a",
            "HTTPS://example.com/a",
            "file:///etc/passwd",
            "https://example.com",
            "https:///a",
            "https://user@example.com/a",
            "https://user:CANARY@example.com/a",
            "https://example.com/a?token=CANARY",
            "https://example.com/a#b",
            "https://example.com/a b",
            "https://example.com/a\nb",
            "https://example.com/é",
            "https://exa_mple.com/a",
            "https://example.com:/a",
            "https://example.com:0/a",
            "https://example.com:99999/a",
            "https://example.com:+443/a",
            "https://[::1/a",
            "https://[::1]x/a",
            "https://[::1]x:44/a",
            "https://[example.com]/a",
            "https://example.com/{a,b}",
        ] {
            let e = check_url(bad).expect_err(bad);
            assert!(!e.contains("CANARY"), "{e}");
        }
        assert!(check_url(&format!("https://example.com/{}", "a".repeat(2048))).is_err());
    }

    #[test]
    fn a_failure_holds_only_known_words() {
        let f = Fetch {
            url: "https://example.com/a".into(),
            sha256: SHA.into(),
            max_bytes: 10,
            seconds: 5,
        };
        for (answer, want) in [
            ("curl:22:404", "HTTP status 404"),
            ("curl:22:0", "error status"),
            ("curl:28:0", "within 5 seconds"),
            ("curl:60:0", "not trusted"),
            ("curl:56:0", "connection to the server was lost"),
            ("curl:99:0", "exit code 99"),
            ("size", "max_bytes (10)"),
            ("no-curl", "package curl"),
            ("write", "file system"),
            ("curl:CANARY:0", "not understood"),
            ("digest:CANARY:3", "not understood"),
            ("CANARY", "not understood"),
        ] {
            let got = failure(answer, &f);
            assert!(got.contains(want) && !got.contains("CANARY"), "{got}");
        }
        assert!(failure(&format!("digest:{}:3", "a".repeat(64)), &f).contains("3 bytes"));
    }
}
