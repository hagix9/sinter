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
    if let Some(class) = credential_store_name(rel) {
        return Err(err(format!(
            "{rel}: file name of a credential store ({class})"
        )));
    }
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

/// Files whose name says they hold credentials (or a private key) are
/// refused whatever their content: their formats (`.netrc`, `.pgpass`,
/// `.htpasswd`, key stores) are not all covered by the line rules, and a
/// published Skill has no reason to ship one. Public keys (`*.pub`) and
/// `.env` files are screened by content like any other file.
pub fn credential_store_name(rel: &str) -> Option<&'static str> {
    let base = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    match base.as_str() {
        ".netrc" | "_netrc" => return Some("netrc"),
        ".pgpass" => return Some("PostgreSQL password file"),
        ".git-credentials" => return Some("git credentials"),
        ".htpasswd" => return Some("htpasswd"),
        "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519" | "id_ecdsa_sk" | "id_ed25519_sk" => {
            return Some("SSH private key")
        }
        _ => {}
    }
    let ext = base.rsplit_once('.').map(|(_, e)| e)?;
    match ext {
        "p12" | "pfx" | "jks" | "keystore" | "kdbx" | "ppk" => Some("key store"),
        _ => None,
    }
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
    // Percent-encoding and `\uXXXX` / `\xXX` escapes: the same rules over
    // the unescaped text (`password%3D…`, `\u0041KIA…`).
    if let Some(c) = unescaped(line).as_deref().and_then(direct_class) {
        return Verdict::Credential(c);
    }
    // Base64- or hex-looking tokens: decode and scan again.
    for decoded in decoded_tokens(line) {
        let text = String::from_utf8_lossy(&decoded).to_string();
        if depth >= 1 && decoded_tokens(&text).next().is_some() {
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

/// `line` with `%XX` (ASCII punctuation and space only), `\uXXXX` and `\xXX`
/// escapes decoded, when it has any.
fn unescaped(line: &str) -> Option<String> {
    if !line.contains(['%', '\\']) {
        return None;
    }
    let b = line.as_bytes();
    let hex = |s: &[u8]| -> Option<u32> {
        if !s.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        u32::from_str_radix(std::str::from_utf8(s).ok()?, 16).ok()
    };
    let mut out = String::with_capacity(line.len());
    let mut changed = false;
    let mut i = 0;
    while i < b.len() {
        let decoded = match b[i] {
            // Only ASCII punctuation and space: what URL and form encoding
            // escapes (`%3D`, `%3A`, `%40`, `%22`). `%DB_PASSWORD%` stays a
            // placeholder.
            b'%' if i + 3 <= b.len() => hex(&b[i + 1..i + 3])
                .filter(|v| *v < 0x80 && !(*v as u8).is_ascii_alphanumeric())
                .map(|v| (v, 3)),
            b'\\' if b.get(i + 1) == Some(&b'u') && i + 6 <= b.len() => {
                hex(&b[i + 2..i + 6]).map(|v| (v, 6))
            }
            b'\\' if b.get(i + 1) == Some(&b'x') && i + 4 <= b.len() => {
                hex(&b[i + 2..i + 4]).map(|v| (v, 4))
            }
            _ => None,
        };
        match decoded.and_then(|(v, n)| char::from_u32(v).map(|c| (c, n))) {
            Some((c, n)) => {
                out.push(c);
                i += n;
                changed = true;
            }
            None => {
                let ch = line[i..].chars().next().expect("char boundary");
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    changed.then_some(out)
}

/// Printable decodings of the base64 tokens (24+ characters) and hex tokens
/// (32+ hex digits, an even count) of a line.
fn decoded_tokens(line: &str) -> impl Iterator<Item = Vec<u8>> + '_ {
    let b64 = base64_tokens(line).filter_map(decode_base64);
    let hex = line
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() >= 32 && t.len() % 2 == 0 && t.bytes().all(|c| c.is_ascii_hexdigit()))
        .map(decode_hex);
    b64.chain(hex).filter(|d| printable_bytes(d))
}

fn decode_hex(tok: &str) -> Vec<u8> {
    tok.as_bytes()
        .chunks(2)
        .map(|p| {
            let h = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
            (h(p[0]) << 4) | h(p[1])
        })
        .collect()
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
    let l = v.trim().trim_matches(QUOTES).to_ascii_lowercase();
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
        // the project detector's filter: `<…>`, `$…`, `{{…}}`, `%…`
        || l.starts_with(['<', '$', '%'])
        || l.starts_with("{{")
        // a whole value wrapped as a label (`[string]`, `(optional)`,
        // `{name}`) without a digit
        || (wrapped(&l) && !l.bytes().any(|c| c.is_ascii_digit()))
        || l.bytes().all(|c| c == b'*')
        || l.contains("example")
        || l.contains("your")
        || l.contains("placeholder")
        || l.contains("xxxx")
        || l.contains("...")
}

const QUOTES: [char; 3] = ['"', '\'', '`'];

/// `(…)`, `[…]` or `{…}` around the whole value.
fn wrapped(v: &str) -> bool {
    let b = v.as_bytes();
    b.len() >= 2
        && matches!(
            (b[0], b[b.len() - 1]),
            (b'(', b')') | (b'[', b']') | (b'{', b'}')
        )
}

/// A whole value that refers to something else (a file, a variable, an
/// expression, a template, a URL without credentials) rather than being a
/// secret itself. Only whole-value forms count: a value that merely
/// contains `@`, `*`, `/` or brackets can be a generated secret, so those
/// broad rules apply to short values (under 12 characters) only.
fn is_reference(v: &str) -> bool {
    let lv = v.to_ascii_lowercase();
    if lv.starts_with(['$', '<', '%'])
        || lv.starts_with("{{")
        || abs_path(v)
        || lv.starts_with("./")
        || lv.starts_with("../")
        || lv.starts_with("~/")
        || lv.starts_with("arn:")
        || v.ends_with(".age")
        || v.ends_with(".pem")
    {
        return true;
    }
    // code that reads a value from elsewhere
    for p in [
        "os.environ",
        "environ[",
        "environ.get",
        "os.getenv",
        "getenv(",
        "process.env",
        "os.",
        "self.",
        "args.",
        "ref:",
        "resolve:",
    ] {
        if lv.starts_with(p) {
            return true;
        }
    }
    if call_or_index(v) || unbalanced_call(v) || url_without_userinfo(v) || sigil_template(v) {
        return true;
    }
    // a member access without digits (`options.clientToken`, `cl.session_id`)
    if v.contains('.')
        && v.split('.').all(|w| {
            w.bytes()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
                && w.bytes().all(|c| c.is_ascii_alphabetic() || c == b'_')
        })
    {
        return true;
    }
    v.len() < 12
        && (v.contains(['{', '}', '*', '[', ']', '<', '>', '@', '(', ')', '/'])
            // an identifier without digits names a variable or a field
            || v.bytes().all(|c| c.is_ascii_alphabetic() || matches!(c, b'_' | b'.' | b'-'))
            // `sess-123`, `user_01`: a label with a sequence number
            || short_label(v))
}

/// `/run/secrets/token`: an absolute path, not a base64 value that happens
/// to start with `/` (`+` or `=`, a single component, or a long mixed-case
/// component with digits).
fn abs_path(v: &str) -> bool {
    v.starts_with('/')
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'~' | b'/'))
        && (v[1..].contains('/') || v.contains('.'))
        && !v.split('/').any(|w| {
            w.len() >= 16
                && w.bytes().any(|c| c.is_ascii_uppercase())
                && w.bytes().any(|c| c.is_ascii_lowercase())
                && w.bytes().any(|c| c.is_ascii_digit())
        })
}

/// `!{name}`, `#{name}`, `@{name}`: a template expression of another tool.
fn sigil_template(v: &str) -> bool {
    let b = v.as_bytes();
    b.len() >= 3 && matches!(b[0], b'!' | b'#' | b'@' | b'&') && b[1] == b'{' && v.ends_with('}')
}

/// `word-123` / `word_123`, lowercase.
fn short_label(v: &str) -> bool {
    let Some(i) = v.find(['-', '_']) else {
        return false;
    };
    let (w, n) = (&v[..i], &v[i + 1..]);
    !w.is_empty()
        && !n.is_empty()
        && w.bytes().all(|c| c.is_ascii_lowercase())
        && n.bytes().all(|c| c.is_ascii_digit())
}

/// `name(…` or `name[…` at the start: a call or a subscript, either cut off
/// by the value scanner (`get_secret(`) or closed at the end of the value
/// (`read_secret(path)`, `Optional[str]`). `abc(def)123456` is not one.
fn call_or_index(v: &str) -> bool {
    let b = v.as_bytes();
    if b.is_empty() || !(b[0].is_ascii_alphabetic() || b[0] == b'_') {
        return false;
    }
    let n = run_len(b, |c| c.is_ascii_alphanumeric() || c == b'_' || c == b'.');
    match b.get(n) {
        Some(b'(') => unbalanced_call(v) || v.ends_with(')'),
        Some(b'[') => !v[n..].contains(']') || v.ends_with(']'),
        _ => unbalanced_call(v),
    }
}

/// More `(` than `)` with a call (`name(`) inside: code that the value
/// scanner cut off (`json.loads(client.get(x)[`, `(cfg.get(`).
fn unbalanced_call(v: &str) -> bool {
    v.matches('(').count() > v.matches(')').count()
        && v.as_bytes()
            .windows(2)
            .any(|w| w[1] == b'(' && (w[0].is_ascii_alphanumeric() || w[0] == b'_'))
}

/// `scheme://host/…` without a user-info part.
fn url_without_userinfo(v: &str) -> bool {
    let Some(i) = v.find("://") else {
        return false;
    };
    let scheme = &v[..i];
    !scheme.is_empty()
        && scheme
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-'))
        && url_password(v).is_none()
        && !v[i + 3..]
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("")
            .contains('@')
}

/// The password of `scheme://user:password@host`, if any.
fn url_password(v: &str) -> Option<&str> {
    let i = v.find("://")?;
    let rest = &v[i + 3..];
    let end = rest
        .find(|c: char| matches!(c, '/' | '?' | '#') || c.is_whitespace() || QUOTES.contains(&c))
        .unwrap_or(rest.len());
    let (userinfo, _host) = rest[..end].rsplit_once('@')?;
    let (_user, pw) = userinfo.split_once(':')?;
    (!pw.is_empty()).then_some(pw)
}

/// A URL password that is a template or a documentation placeholder.
fn url_password_placeholder(pw: &str) -> bool {
    let l = pw.to_ascii_lowercase();
    l.starts_with(['<', '$', '%', '{', '[', '*'])
        || l.contains("example")
        || l.contains("your")
        || l.contains("placeholder")
        || l.contains("xxx")
        || l.contains("...")
        || l.contains('\u{2026}')
        // the credential word itself (`user:password@host`)
        || matches!(l.as_str(), "password" | "passwd" | "pwd" | "secret" | "changeme")
}

/// An identifier-shaped value (`auth_token`, `cache-credentials`,
/// `strong-password-here`) whose `_`/`-`/`.`-separated words name what the
/// value is, rather than being a secret: a credential word, a user name or
/// a documentation marker. CamelCase is not split, so a value such as
/// `MyPassword2024` is still a finding.
fn names_a_value(v: &str) -> bool {
    // a SQL or shell bind variable (`@UserPassword`, `:password`)
    let v = v.strip_prefix(['@', ':']).unwrap_or(v);
    if !v
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
    {
        return false;
    }
    let digit = v.bytes().any(|c| c.is_ascii_digit());
    let lower = v.to_ascii_lowercase();
    // a variable or type named after what it holds, without a digit
    // (`walletPassword`, `ClientCredentials`)
    if !digit
        && [
            "password",
            "passwd",
            "secret",
            "token",
            "credential",
            "apikey",
        ]
        .iter()
        .any(|k| lower.contains(k))
    {
        return true;
    }
    // a constant name (`PAYMENT_SESSION_ID`)
    if !digit && v.contains('_') && v.bytes().all(|c| c.is_ascii_uppercase() || c == b'_') {
        return true;
    }
    // a label with an ISO date (`orders-2026-10-29`)
    if iso_date_label(v) {
        return true;
    }
    let words: Vec<String> = v
        .split(['_', '-', '.'])
        .map(str::to_ascii_lowercase)
        .collect();
    // A long word that mixes letters and digits is random material, not a
    // name, whatever words surround it (`key-<32 hex>`, `prod_key_<random>`;
    // re-audit R-1b).
    if words.iter().any(|w| {
        w.len() >= 16
            && w.bytes().any(|c| c.is_ascii_alphabetic())
            && w.bytes().any(|c| c.is_ascii_digit())
    }) {
        return false;
    }
    words.len() >= 2
        && words.iter().any(|w| {
            matches!(
                w.as_str(),
                "password"
                    | "passwd"
                    | "pwd"
                    | "secret"
                    | "secrets"
                    | "token"
                    | "tokens"
                    | "credential"
                    | "credentials"
                    | "creds"
                    | "apikey"
                    | "key"
                    | "user"
                    | "username"
                    | "here"
                    | "changeme"
                    | "dummy"
                    | "sample"
                    | "fake"
                    | "mock"
                    | "test"
                    | "demo"
            )
        })
}

/// Lowercase words and an ISO date joined by `-`/`_`.
fn iso_date_label(v: &str) -> bool {
    let b = v.as_bytes();
    let has_date = b.windows(10).any(|w| {
        w[..4].iter().all(u8::is_ascii_digit)
            && w[4] == b'-'
            && w[5..7].iter().all(u8::is_ascii_digit)
            && w[7] == b'-'
            && w[8..].iter().all(u8::is_ascii_digit)
    });
    has_date
        && v.split(['-', '_']).all(|w| {
            !w.is_empty()
                && (w.bytes().all(|c| c.is_ascii_lowercase())
                    || w.bytes().all(|c| c.is_ascii_digit()))
        })
}

/// Drop closing brackets that the value did not open (`auth_token)` in a
/// call's argument list).
fn trim_unbalanced(v: &str) -> &str {
    let mut v = v;
    loop {
        let Some(last) = v.chars().last() else {
            return v;
        };
        let open = match last {
            ')' => '(',
            ']' => '[',
            '}' => '{',
            _ => return v,
        };
        if v.matches(last).count() > v.matches(open).count() {
            v = &v[..v.len() - 1];
        } else {
            return v;
        }
    }
}

const CREDENTIAL_KEYS: [&str; 17] = [
    "password",
    "passphrase",
    "secret",
    "token",
    "api_key",
    "api-key",
    "apikey",
    "access_key",
    "access-key",
    "accesskey",
    "private_key",
    "private-key",
    "privatekey",
    "credential",
    "session_id",
    "session-id",
    "sessionid",
];

/// Words that, as the last part of a key (`secretName`, `SecretId`,
/// `TokenUrl`, `passwordSecretRef`), make the key name a reference to a
/// secret rather than hold one. A `password_hash` holds a one-way hash
/// (`$6$…`) and a `password_verifier` a SCRAM verifier, not the password.
const REFERENCE_SUFFIXES: [&str; 19] = [
    "name", "names", "id", "ids", "arn", "arns", "ref", "url", "uri", "path", "file", "class",
    "type", "provider", "endpoint", "ttl", "manager", "hash", "verifier",
];

/// The part of the key after the credential word: empty, a plural `s`, or a
/// new word (`_key`, `-prod`, `Key`). A credential word inside a longer word
/// (`tokenizer`, `passwordless`) is not a key. Returns `None` for those and
/// `Some(true)` when the key names a reference.
fn key_suffix(suffix: &str) -> Option<bool> {
    let s = suffix.strip_prefix(['s', 'S']).unwrap_or(suffix);
    if s.is_empty() {
        return Some(false);
    }
    let first = s.as_bytes()[0];
    if !(first == b'_' || first == b'-' || first.is_ascii_uppercase()) {
        return None;
    }
    // last word: after the last separator or lowercase-to-uppercase step
    let b = s.as_bytes();
    let mut start = 0;
    for i in 1..b.len() {
        if b[i] == b'_' || b[i] == b'-' {
            start = i + 1;
        } else if b[i].is_ascii_uppercase() && b[i - 1].is_ascii_lowercase() {
            start = i;
        }
    }
    let last = s[start..]
        .trim_start_matches(['_', '-'])
        .to_ascii_lowercase();
    Some(REFERENCE_SUFFIXES.contains(&last.as_str()))
}

/// A value after a `key: value` / `key=value` separator, JSON or shell
/// style.
struct Value<'a> {
    text: &'a str,
    quoted: bool,
    after: &'a str,
}

fn value_after(rest: &str) -> Option<Value<'_>> {
    let r = rest.trim_start_matches(QUOTES).trim_start();
    let r = r.strip_prefix(':').or_else(|| r.strip_prefix('='))?;
    let r = r.trim_start();
    let unq = r.trim_start_matches(QUOTES);
    let quoted = unq.len() < r.len();
    let end = unq
        .find(|c: char| c.is_whitespace() || QUOTES.contains(&c) || matches!(c, ',' | ';'))
        .unwrap_or(unq.len());
    Some(Value {
        text: &unq[..end],
        quoted,
        after: &unq[end..],
    })
}

/// Whether a `key: value` value is a secret.
fn credential_value(val: &Value<'_>) -> bool {
    let v = trim_unbalanced(val.text);
    if v.len() < 8 || placeholder(v) || is_reference(v) || names_a_value(v) {
        return false;
    }
    // Prose: an unquoted word without a digit that the sentence continues
    // after (`Not for secrets: command-line values land in …`).
    let prose = !val.quoted
        && !v.bytes().any(|c| c.is_ascii_digit())
        && val
            .after
            .trim_start_matches([',', ';'])
            .strip_prefix(' ')
            .is_some_and(|a| a.starts_with(|c: char| c.is_ascii_lowercase()));
    !prose
}

/// Authorization schemes whose credential is the following token.
const AUTH_SCHEMES: [&str; 6] = [
    "bearer",
    "basic",
    "token",
    "digest",
    "apikey",
    "aws4-hmac-sha256",
];

/// Whether an `Authorization:` value carries a credential.
fn authorization_value(val: &Value<'_>) -> bool {
    let v = trim_unbalanced(val.text);
    if AUTH_SCHEMES.contains(&v.to_ascii_lowercase().as_str()) {
        // the credential after the scheme: any 12+ token characters, with
        // or without a digit
        let t = val.after.trim_start_matches(QUOTES).trim_start();
        let end = t
            .find(|c: char| c.is_whitespace() || QUOTES.contains(&c) || matches!(c, ',' | ';'))
            .unwrap_or(t.len());
        let t = trim_unbalanced(&t[..end]);
        return t.len() >= 12 && !placeholder(t) && !is_reference(t) && !names_a_value(t);
    }
    // a bare credential: 8+ characters including a digit (a heading such
    // as `Authorization: system-table rows …` is not one)
    v.len() >= 8
        && v.bytes().any(|c| c.is_ascii_digit())
        && !placeholder(v)
        && !is_reference(v)
        && !names_a_value(v)
}

/// The whitespace- or quote-delimited token around byte `i` starts with
/// `arn:` (`arn:aws:secretsmanager:…:secret:name`).
fn inside_arn(line: &str, i: usize) -> bool {
    let start = line[..i]
        .char_indices()
        .rev()
        .find(|&(_, c)| c.is_whitespace() || QUOTES.contains(&c) || matches!(c, '=' | '(' | ','))
        .map_or(0, |(p, c)| p + c.len_utf8());
    line[start..].to_ascii_lowercase().starts_with("arn:")
}

/// Session-token test shared by the cookie rule: 12+ token characters
/// including a digit.
fn session_token(v: &str) -> bool {
    let v = trim_unbalanced(v.trim_matches(QUOTES));
    let n = v
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "._~+/-%".contains(*c))
        .count();
    n == v.len()
        && n >= 12
        && v.chars().any(|c| c.is_ascii_digit())
        && !placeholder(v)
        && !is_reference(v)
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
            if authorization_value(&v) {
                return Some("authorization header");
            }
        }
        from = at + "authorization".len();
    }
    // A cookie is flagged when its value looks like a session token (12+
    // token characters including a digit). The value is the first token
    // after the `:`/`=` separator, plus every `name=value` pair that
    // follows; a word in prose (`cookie: \`region\``, `theme=dark`) is not
    // one.
    let mut from = 0;
    while let Some(pos) = lower[from..].find("cookie") {
        let at = from + pos;
        let rest = line[at + "cookie".len()..]
            .trim_start_matches(['"', '\'', '`', ' ', '\t'])
            .strip_prefix([':', '=']);
        if let Some(rest) = rest {
            let parts: Vec<&str> = rest
                .split(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '"' | '\'' | '`'))
                .filter(|p| !p.is_empty())
                .collect();
            for (k, part) in parts.iter().enumerate() {
                let pair = part.split_once('=').filter(|(name, _)| {
                    !name.is_empty()
                        && name
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
                });
                let value = match pair {
                    Some((_, v)) => v,
                    None if k == 0 => part,
                    None => continue,
                };
                if session_token(value) {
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
    // `scheme://user:password@host`
    let mut from = 0;
    while let Some(pos) = line[from..].find("://") {
        let at = from + pos;
        let start = line[..at]
            .char_indices()
            .rev()
            .find(|&(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')))
            .map_or(0, |(p, c)| p + c.len_utf8());
        if start == at {
            // `://user:pass@` in prose names the pattern, not a URL
            from = at + 3;
            continue;
        }
        if let Some(pw) = url_password(&line[start..]) {
            if !url_password_placeholder(pw) {
                return Some("URL credentials");
            }
        }
        from = at + 3;
    }
    // `.netrc` syntax: `machine <host> login <user> password <value>`.
    let words: Vec<&str> = line.split_whitespace().collect();
    if words.iter().any(|w| {
        matches!(
            w.to_ascii_lowercase().as_str(),
            "machine" | "login" | "default"
        )
    }) {
        for (k, w) in words.iter().enumerate() {
            if !w.eq_ignore_ascii_case("password") {
                continue;
            }
            if let Some(v) = words.get(k + 1) {
                let val = Value {
                    text: v.trim_matches(QUOTES),
                    quoted: true,
                    after: "",
                };
                if credential_value(&val) {
                    return Some("netrc password");
                }
            }
        }
    }
    // `.pgpass` syntax: `host:port:database:user:password`.
    let t = line.trim();
    let fields: Vec<&str> = t.split(':').collect();
    if fields.len() == 5
        && !t.contains(char::is_whitespace)
        && !fields[0].is_empty()
        && (fields[1] == "*"
            || (!fields[1].is_empty() && fields[1].bytes().all(|c| c.is_ascii_digit())))
    {
        let val = Value {
            text: fields[4],
            quoted: true,
            after: "",
        };
        if credential_value(&val) {
            return Some("pgpass password");
        }
    }
    // `key: value` with a credential word anywhere in the key
    // (`mypassword`, `DB_PASSWORD`, `secret_key`, `db_password_prod`).
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
    for key in CREDENTIAL_KEYS {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(key) {
            let at = from + pos;
            from = at + key.len();
            let end = at + key.len() + run_len(&b[at + key.len()..], word);
            let Some(names_reference) = key_suffix(&line[at + key.len()..end]) else {
                continue;
            };
            if names_reference || inside_arn(line, at) {
                continue;
            }
            if let Some(v) = value_after(&line[end..]) {
                if credential_value(&v) {
                    return Some("credential value");
                }
            }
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
