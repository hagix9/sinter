//! Import-time screening of skill files (ADR 0004 §3.3).
//!
//! Fail closed: a file that cannot be classified as clean is refused. Reports
//! name the file, the line and the rule class, never the matched value
//! (AGENTS hygiene item 12).
//!
//! The credential rules follow the project detector
//! (`release/check_acceptance_manifest.py`, RULES: private key, access token,
//! JWT, authorization header, bearer/basic credential, cookie, credential
//! key/value) plus Stripe keys and Slack webhooks. Base64-looking tokens are
//! decoded and scanned again (two levels); a third level of encoding is
//! refused as unclassifiable. Host names, e-mail addresses and paths, which
//! that detector also reports, are not screened here: published Skills
//! legitimately contain public documentation hosts and example addresses,
//! and none of them is a credential.

use super::{err, SkillError};

/// Zero-width, bidi-control and other invisible formatting characters.
pub fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{00AD}'
            | '\u{180E}'
    )
}

/// Render a string for an error message: control and invisible characters
/// escaped, length capped.
pub fn printable(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i >= 80 {
            out.push('…');
            break;
        }
        if c.is_control() || is_invisible(c) {
            out.push_str(&format!("\\u{{{:04x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

fn is_known_binary(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.starts_with(b"\xff\xd8\xff")
        || bytes.starts_with(b"GIF87a")
        || bytes.starts_with(b"GIF89a")
}

/// Screen one file. Text files must be UTF-8 without invisible or control
/// characters (other than tab, LF, CR) and without credential-like tokens.
/// Binary files are accepted only for known image formats, and are still
/// scanned for credential-like ASCII tokens.
pub fn screen_file(rel: &str, bytes: &[u8]) -> Result<(), SkillError> {
    if is_known_binary(bytes) {
        return scan_lines(rel, &String::from_utf8_lossy(bytes), true);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| {
        err(format!(
            "{rel}: not UTF-8 text and not a known image format"
        ))
    })?;
    for (n, line) in text.lines().enumerate() {
        for c in line.chars() {
            if is_invisible(c) {
                return Err(err(format!(
                    "{rel}:{}: invisible or bidi control character",
                    n + 1
                )));
            }
            if c.is_control() && c != '\t' && c != '\r' {
                return Err(err(format!("{rel}:{}: control character", n + 1)));
            }
        }
    }
    scan_lines(rel, text, false)
}

fn scan_lines(rel: &str, text: &str, binary: bool) -> Result<(), SkillError> {
    for (n, line) in text.lines().enumerate() {
        let at = if binary {
            String::new()
        } else {
            format!(":{}", n + 1)
        };
        match classify_line(line, 0) {
            Verdict::Clean => {}
            Verdict::Credential(class) => {
                return Err(err(format!("{rel}{at}: possible credential ({class})")))
            }
            Verdict::Unclassifiable => {
                return Err(err(format!(
                    "{rel}{at}: nested encoding that cannot be classified"
                )))
            }
        }
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Clean,
    Credential(&'static str),
    Unclassifiable,
}

/// Single-line entry point (used by tests).
pub fn credential_class(line: &str) -> Option<&'static str> {
    match classify_line(line, 0) {
        Verdict::Credential(c) => Some(c),
        Verdict::Unclassifiable => Some("nested encoding"),
        Verdict::Clean => None,
    }
}

fn printable_bytes(d: &[u8]) -> bool {
    d.iter()
        .all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
}

fn classify_line(line: &str, depth: u8) -> Verdict {
    if let Some(c) = direct_class(line) {
        return Verdict::Credential(c);
    }
    // Base64-looking tokens: decode and scan again.
    for tok in base64_tokens(line) {
        let Some(decoded) = decode_base64(tok) else {
            continue;
        };
        if !printable_bytes(&decoded) {
            continue;
        }
        let text = String::from_utf8_lossy(&decoded).to_string();
        if depth >= 1
            && base64_tokens(&text).any(|t| decode_base64(t).is_some_and(|d| printable_bytes(&d)))
        {
            // A third level of encoding: refuse rather than guess.
            return Verdict::Unclassifiable;
        }
        match classify_line(&text, depth + 1) {
            Verdict::Clean => {}
            v => return v,
        }
    }
    Verdict::Clean
}

fn token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn boundary_before(line: &[u8], i: usize) -> bool {
    i == 0 || !token_char(line[i - 1])
}

fn run_len(s: &[u8], pred: impl Fn(u8) -> bool) -> usize {
    s.iter().take_while(|&&b| pred(b)).count()
}

/// Values that are placeholders, not secrets (project detector filter, plus
/// common documentation placeholders).
fn placeholder(v: &str) -> bool {
    let l = v
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .to_ascii_lowercase();
    l.len() < 6
        || matches!(
            l.as_str(),
            "true"
                | "false"
                | "null"
                | "none"
                | "[redacted]"
                | "<redacted>"
                | "redacted"
                | "[filtered]"
                | "required"
                | "optional"
                | "string"
        )
        || l.starts_with(['<', '$', '%', '{', '(', '[', '*', '`'])
        || l.contains("example")
        || l.contains("your")
        || l.contains("placeholder")
        || l.contains("xxxx")
        || l.contains("...")
}

/// A value that refers to something else (a file, a variable, an
/// expression, a template) rather than being a secret itself.
fn is_reference(v: &str) -> bool {
    let lv = v.to_ascii_lowercase();
    (v.contains('/') && !v.contains("//"))
        || v.ends_with(".age")
        || v.ends_with(".pem")
        // code that reads a value from elsewhere
        || v.contains('(')
        || lv.contains("environ")
        || lv.contains("getenv")
        || lv.starts_with("process.env")
        || lv.starts_with("os.")
        || lv.starts_with("self.")
        || lv.starts_with("args.")
        || lv.starts_with("ref:")
        || lv.starts_with("arn:aws:secretsmanager")
        || lv.starts_with("resolve:")
        // templates and patterns
        || v.contains(['{', '}', '*', '[', ']', '<', '>', '@'])
        // an identifier without digits names a variable or a
        // field (`apiKeyId`, `secret_arn`), not a secret value
        || v.bytes().all(|c| c.is_ascii_alphabetic() || c == b'_' || c == b'.')
}

const CREDENTIAL_KEYS: [&str; 14] = [
    "password",
    "passphrase",
    "secret",
    "token",
    "api_key",
    "api-key",
    "apikey",
    "access_key",
    "access-key",
    "private_key",
    "private-key",
    "client_secret",
    "credential",
    "session_id",
];

/// Value after a `key: value` / `key=value` separator, JSON or shell style.
fn value_after(rest: &str) -> Option<&str> {
    let r = rest.trim_start_matches(['"', '\'']).trim_start();
    let r = r.strip_prefix(':').or_else(|| r.strip_prefix('='))?;
    let r = r.trim_start().trim_start_matches(['"', '\'']);
    let end = r
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
        .unwrap_or(r.len());
    Some(&r[..end])
}

fn direct_class(line: &str) -> Option<&'static str> {
    let b = line.as_bytes();
    if line.contains("PRIVATE KEY-----")
        || line.contains("PRIVATE KEY BLOCK-----")
        || line.contains("PuTTY-User-Key-File-")
        || line.contains("b3BlbnNzaC1rZXktdjE")
    {
        return Some("private key");
    }
    if line.contains("\"private_key_id\"")
        || (line.contains("\"type\"") && line.contains("\"service_account\""))
    {
        return Some("service account key");
    }
    if line.contains("hooks.slack.com/services/T") {
        return Some("Slack webhook");
    }
    let mut i = 0;
    while i < b.len() {
        let rest = &b[i..];
        if boundary_before(b, i) {
            for prefix in [&b"AKIA"[..], b"ASIA", b"AGPA", b"AIDA", b"AROA", b"ANPA"] {
                if rest.starts_with(prefix)
                    && run_len(&rest[4..], |c| c.is_ascii_uppercase() || c.is_ascii_digit()) == 16
                {
                    let tok = &rest[..20];
                    if !tok.ends_with(b"EXAMPLE") && !tok.windows(4).any(|w| w == b"XXXX") {
                        return Some("AWS access key id");
                    }
                }
            }
            if rest.len() > 4
                && rest.starts_with(b"gh")
                && b"pousr".contains(&rest[2])
                && rest[3] == b'_'
                && run_len(&rest[4..], |c| c.is_ascii_alphanumeric()) >= 20
            {
                return Some("GitHub token");
            }
            if rest.starts_with(b"github_pat_") && run_len(&rest[11..], token_char) >= 20 {
                return Some("GitHub token");
            }
            if rest.starts_with(b"xox")
                && rest.len() > 4
                && b"abprs".contains(&rest[3])
                && rest[4] == b'-'
                && run_len(&rest[5..], |c| c.is_ascii_alphanumeric() || c == b'-') >= 10
            {
                return Some("Slack token");
            }
            if rest.starts_with(b"AIza") && run_len(&rest[4..], token_char) >= 35 {
                return Some("Google API key");
            }
            if rest.starts_with(b"ya29.") && run_len(&rest[5..], token_char) >= 20 {
                return Some("Google OAuth token");
            }
            if rest.starts_with(b"glpat-") && run_len(&rest[6..], token_char) >= 20 {
                return Some("GitLab token");
            }
            for p in [&b"sk_live_"[..], b"rk_live_", b"sk_test_", b"rk_test_"] {
                if rest.starts_with(p)
                    && run_len(&rest[p.len()..], |c| c.is_ascii_alphanumeric()) >= 16
                {
                    return Some("Stripe key");
                }
            }
            if rest.starts_with(b"sk-")
                && !rest.starts_with(b"sk-ssh-")
                && !rest.starts_with(b"sk-ecdsa-")
            {
                let n = run_len(&rest[3..], token_char);
                let tok = &rest[3..3 + n];
                if n >= 20
                    && tok.iter().any(u8::is_ascii_digit)
                    && !placeholder(&String::from_utf8_lossy(tok))
                {
                    return Some("API secret key");
                }
            }
            if rest.starts_with(b"eyJ") {
                // header.payload.signature
                let seg1 = run_len(&rest[3..], token_char);
                let after1 = 3 + seg1;
                if seg1 >= 8 && rest.get(after1) == Some(&b'.') {
                    let seg2 = run_len(&rest[after1 + 1..], token_char);
                    let after2 = after1 + 1 + seg2;
                    if seg2 >= 8
                        && rest.get(after2) == Some(&b'.')
                        && run_len(&rest[after2 + 1..], token_char) >= 4
                    {
                        return Some("JWT");
                    }
                }
            }
        }
        i += 1;
    }
    let lower = line.to_ascii_lowercase();
    let mut from = 0;
    while let Some(pos) = lower[from..].find("authorization") {
        let at = from + pos;
        if let Some(v) = value_after(&line[at + "authorization".len()..]) {
            if !placeholder(v) && !is_reference(v) {
                return Some("authorization header");
            }
        }
        from = at + "authorization".len();
    }
    // A cookie is flagged when any of its values looks like a session token
    // (the bearer/basic rule: 12+ token characters including a digit); a
    // short word such as `theme=dark` in prose or an example is not one.
    let mut from = 0;
    while let Some(pos) = lower[from..].find("cookie") {
        let at = from + pos;
        let rest = line[at + "cookie".len()..]
            .trim_start_matches(['"', '\'', ' ', '\t'])
            .strip_prefix([':', '=']);
        if let Some(rest) = rest {
            for part in rest.split([';', ',', ' ', '\t', '"', '\'', '`']) {
                let v = part.rsplit_once('=').map_or(part, |(_, v)| v);
                let n = v
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || "._~+/-%".contains(*c))
                    .count();
                if n == v.len()
                    && n >= 12
                    && v.chars().any(|c| c.is_ascii_digit())
                    && !placeholder(v)
                    && !is_reference(v)
                {
                    return Some("cookie");
                }
            }
        }
        from = at + "cookie".len();
    }
    for scheme in ["bearer ", "basic "] {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(scheme) {
            let at = from + pos + scheme.len();
            let v: String = line[at..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || "._~+/-=".contains(*c))
                .collect();
            if v.len() >= 12 && !placeholder(&v) && v.chars().any(|c| c.is_ascii_digit()) {
                return Some("bearer/basic credential");
            }
            from = at;
        }
    }
    for key in CREDENTIAL_KEYS {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(key) {
            let at = from + pos;
            // the key must start a word (not `...:secret:...` inside an ARN)
            if at > 0
                && !matches!(
                    line.as_bytes()[at - 1],
                    b' ' | b'\t' | b'"' | b'\'' | b'_' | b'-' | b'.' | b'{' | b',' | b'('
                )
            {
                from = at + key.len();
                continue;
            }
            let mut tail = at + key.len();
            while tail < line.len() && line.as_bytes()[tail].is_ascii_alphanumeric() {
                tail += 1;
            }
            if let Some(v) = value_after(&line[tail..]) {
                // A value that names a file is a reference, not a secret.
                if !placeholder(v) && !is_reference(v) && v.len() >= 8 {
                    return Some("credential value");
                }
            }
            from = at + key.len();
        }
    }
    if let Some(pos) = lower.find("aws_secret_access_key") {
        let after = &line[pos + "aws_secret_access_key".len()..];
        let after = after.trim_start_matches([' ', '"', '\'', ':', '=']);
        let n = after
            .bytes()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == b'/' || *c == b'+')
            .count();
        if n == 40 && !after[..n].contains("EXAMPLE") {
            return Some("AWS secret access key");
        }
    }
    None
}

/// Tokens of at least 24 base64 characters (standard or URL-safe), possibly
/// padded.
fn base64_tokens(line: &str) -> impl Iterator<Item = &str> {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_')))
        .filter(|t| t.trim_end_matches('=').len() >= 24)
}

fn decode_base64(tok: &str) -> Option<Vec<u8>> {
    let t = tok.trim_end_matches('=');
    let mut out = Vec::with_capacity(t.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in t.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}
