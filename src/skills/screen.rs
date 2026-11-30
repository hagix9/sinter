//! Import-time screening of skill files (ADR 0004 §3.3).
//!
//! Fail closed: a file that cannot be classified as clean is refused. Reports
//! name the file, the line and the rule class, never the matched value
//! (AGENTS hygiene item 12).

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
        return scan_tokens(rel, &String::from_utf8_lossy(bytes), true);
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
    scan_tokens(rel, text, false)
}

fn scan_tokens(rel: &str, text: &str, binary: bool) -> Result<(), SkillError> {
    for (n, line) in text.lines().enumerate() {
        if let Some(class) = credential_class(line) {
            let at = if binary {
                String::new()
            } else {
                format!(":{}", n + 1)
            };
            return Err(err(format!("{rel}{at}: possible credential ({class})")));
        }
    }
    Ok(())
}

fn run_len(s: &[u8], pred: impl Fn(u8) -> bool) -> usize {
    s.iter().take_while(|&&b| pred(b)).count()
}

fn upper_digit(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

fn alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn boundary_before(line: &[u8], i: usize) -> bool {
    i == 0 || !token_char(line[i - 1])
}

/// Return a credential class name when the line contains a credential-like
/// token. Deliberately conservative patterns; documentation placeholders
/// such as `AKIAIOSFODNN7EXAMPLE` and `<secret>` are allowed.
pub fn credential_class(line: &str) -> Option<&'static str> {
    let b = line.as_bytes();
    if line.contains("PRIVATE KEY-----") {
        return Some("private key block");
    }
    let mut i = 0;
    while i < b.len() {
        let rest = &b[i..];
        if boundary_before(b, i) {
            for prefix in [&b"AKIA"[..], b"ASIA", b"AGPA", b"AIDA", b"AROA", b"ANPA"] {
                if rest.starts_with(prefix) && run_len(&rest[4..], upper_digit) == 16 {
                    let tok = &rest[..20];
                    if !tok.ends_with(b"EXAMPLE") && !tok.windows(4).any(|w| w == b"XXXX") {
                        return Some("AWS access key id");
                    }
                }
            }
            if (rest.starts_with(b"ghp_")
                || rest.starts_with(b"gho_")
                || rest.starts_with(b"ghs_")
                || rest.starts_with(b"ghu_"))
                && run_len(&rest[4..], alnum) >= 36
            {
                return Some("GitHub token");
            }
            if rest.starts_with(b"github_pat_") && run_len(&rest[11..], token_char) >= 40 {
                return Some("GitHub token");
            }
            if rest.starts_with(b"xox")
                && rest.len() > 4
                && b"baprs".contains(&rest[3])
                && rest.get(4) == Some(&b'-')
                && run_len(&rest[5..], token_char) >= 20
            {
                return Some("Slack token");
            }
            if rest.starts_with(b"AIza") && run_len(&rest[4..], token_char) >= 35 {
                return Some("Google API key");
            }
            if rest.starts_with(b"sk-")
                && !rest.starts_with(b"sk-ssh-")
                && !rest.starts_with(b"sk-ecdsa-")
            {
                let n = run_len(&rest[3..], |c| {
                    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
                });
                let tok = &rest[3..3 + n];
                if n >= 32
                    && tok.iter().any(u8::is_ascii_digit)
                    && tok.iter().any(u8::is_ascii_uppercase)
                {
                    return Some("API secret key");
                }
            }
        }
        i += 1;
    }
    let lower = line.to_ascii_lowercase();
    if let Some(pos) = lower.find("aws_secret_access_key") {
        let after = &line[pos + "aws_secret_access_key".len()..];
        let after = after.trim_start_matches(|c: char| {
            c == ' ' || c == '"' || c == '\'' || c == ':' || c == '='
        });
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
