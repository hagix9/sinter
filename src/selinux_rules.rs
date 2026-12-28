//! `selinux_fcontext` and `selinux_port`: one local file context rule and one
//! local port rule of the SELinux policy, changed with `semanage`.
//!
//! Everything here is pure: the grammars, the declared specs, the fixed argv
//! and the strict parsers of what is observed:
//!
//! - the local rules: `file_contexts.local` and `ports.local` in the policy
//!   store `/var/lib/selinux/<type>/active` (libsemanage writes them);
//! - the policy's own file rules, which a local rule may cover
//!   (`selinux_cover`): `/etc/selinux/<type>/contexts/files/file_contexts`;
//! - the equivalences `file_contexts.subs_dist` and `file_contexts.subs`;
//! - the ports of the whole policy: `semanage port -l -n`;
//! - what `restorecon -n` would relabel.
//!
//! The engine part is `selinux_rules_engine`. Design:
//! `docs/design/v1.25.0/r1-features-accounts-selinux.md` §2.

use std::collections::BTreeMap;

use crate::error::{Result, SinterError};
use crate::selinux_cover::{effect, Effect, Pattern};
use crate::value::Value;

/// `with` fields of a `selinux_fcontext`.
pub const FCONTEXT_FIELDS: &[&str] = &["target", "setype", "file_type", "relabel", "state"];
/// `with` fields of a `selinux_port`.
pub const PORT_FIELDS: &[&str] = &["port", "protocol", "setype", "state"];

/// Adds, changes, deletes and (ports) lists rules.
pub const SEMANAGE: &str = "/usr/sbin/semanage";
/// Applies the contexts of the policy to files.
pub const RESTORECON: &str = "/usr/sbin/restorecon";

/// Seconds one `semanage` change may take: it rebuilds and reloads the policy.
pub const CHANGE_TIMEOUT_SECS: u64 = 300;
/// Seconds one `restorecon` run may take.
pub const RELABEL_TIMEOUT_SECS: u64 = 900;

/// Longest accepted target, in bytes.
pub const MAX_TARGET: usize = 1024;

/// Trees whose labels are not managed: the policy itself, and file systems
/// whose labels are not in files.
const NO_RULES_BELOW: &[&str] = &["/etc/selinux", "/var/lib/selinux", "/proc", "/sys", "/dev"];

/// Whole trees of the operating system that `relabel` does not walk.
const NO_RELABEL_OF: &[&str] = &[
    "/etc/systemd",
    "/usr/bin",
    "/usr/lib",
    "/usr/lib64",
    "/usr/libexec",
    "/usr/local",
    "/usr/sbin",
    "/usr/share",
    "/var/cache",
    "/var/lib",
    "/var/log",
    "/var/spool",
];

static HOME_TREE_BYTES: [u8; 6] = *b"/home\0";

/// The tree of the home directories of users.
///
/// Its own object with a closing NUL, for the reason given at
/// [`crate::paths::ROOT_HOME`]: the linker may put a constant that starts with
/// `/` (`/lib64`) right after a plain literal, and the two then read as a path
/// below `/home`, which the release check B-9 refuses.
pub(crate) static HOME_TREE: &str = match std::str::from_utf8(HOME_TREE_BYTES.split_at(5).0) {
    Ok(s) => s,
    Err(_) => panic!("not UTF-8"),
};

/// Directories no local rule is for, reaches or stands above: a directory and
/// what follows it, so that root's `.ssh` is written with
/// [`crate::paths::ROOT_HOME`].
static PROTECTED: &[(&str, &str)] = &[
    ("/boot", ""),
    ("/etc/pam.d", ""),
    ("/etc/security", ""),
    ("/etc/ssh", ""),
    ("/etc/systemd", ""),
    (crate::paths::ROOT_HOME, "/.ssh"),
    ("/usr/lib/systemd", ""),
];

/// Trees of the operating system that no local rule covers as a whole. A
/// target in one of them is judged by the rules of the policy.
static OS_TREES: &[&str] = &[
    "/bin",
    "/etc",
    HOME_TREE,
    "/lib",
    "/lib64",
    crate::paths::ROOT_HOME,
    "/run",
    "/sbin",
    "/usr",
    "/usr/bin",
    "/usr/lib",
    "/usr/lib64",
    "/usr/libexec",
    "/usr/local",
    "/usr/sbin",
    "/usr/share",
    "/var",
    "/var/cache",
    "/var/lib",
    "/var/log",
    "/var/run",
    "/var/spool",
];

/// The kinds of file a rule is for: the declared word, the letter of
/// `semanage -f` and the field of a `file_contexts` line.
const FILE_TYPES: &[(&str, &str, &str)] = &[
    ("any", "a", ""),
    ("file", "f", "--"),
    ("directory", "d", "-d"),
    ("link", "l", "-l"),
    ("socket", "s", "-s"),
    ("pipe", "p", "-p"),
    ("char", "c", "-c"),
    ("block", "b", "-b"),
];

/// Port types that only say "no other rule": the policy gives them whole
/// ranges, so a local rule inside such a range conflicts with nothing.
const DEFAULT_PORT_TYPES: &[&str] = &[
    "reserved_port_t",
    "hi_reserved_port_t",
    "unreserved_port_t",
    "ephemeral_port_t",
];

/// The port type `sshd` listens on.
pub const SSH_PORT_TYPE: &str = "ssh_port_t";

fn err(type_: &str, ctx: &str, msg: &str) -> SinterError {
    SinterError::schema(format!("{}: {} {}", ctx, type_, msg))
}

/// An SELinux type name: a letter, then letters, digits and `_`.
pub fn valid_type(s: &str) -> bool {
    crate::selinux_boolean::valid_name(s)
}

/// `state` as a literal; `true` for present.
fn present(type_: &str, with: &BTreeMap<String, Value>, ctx: &str) -> Result<bool> {
    match with.get("state") {
        None | Some(Value::Null) => Ok(true),
        Some(Value::Str(s)) if s == "present" => Ok(true),
        Some(Value::Str(s)) if s == "absent" => Ok(false),
        Some(_) => Err(err(
            type_,
            ctx,
            "state must be the literal present or absent",
        )),
    }
}

/// `setype` for `present`; refused for `absent`, which removes the local rule
/// whatever its type is.
fn setype(
    type_: &str,
    with: &BTreeMap<String, Value>,
    ctx: &str,
    present: bool,
    redact: bool,
) -> Result<Option<String>> {
    match (with.get("setype"), present) {
        (None | Some(Value::Null), false) => Ok(None),
        (None | Some(Value::Null), true) => Err(err(type_, ctx, "setype is required")),
        (Some(_), false) => Err(err(
            type_,
            ctx,
            "setype cannot be combined with state: absent (the local rule is removed whatever its type is)",
        )),
        (Some(Value::Str(s)), true) if valid_type(s) => Ok(Some(s.clone())),
        (Some(Value::Str(s)), true) => Err(err(
            type_,
            ctx,
            &if redact {
                "setype is not an SELinux type name (value redacted)".to_string()
            } else {
                format!("setype {:?} is not an SELinux type name such as httpd_sys_content_t", s)
            },
        )),
        (Some(_), true) => Err(err(type_, ctx, "setype must be a string")),
    }
}

// ---------------------------------------------------------------------------
// selinux_fcontext
// ---------------------------------------------------------------------------

const FC: &str = "selinux_fcontext";

/// A fully checked `selinux_fcontext` declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FcontextSpec {
    /// The path pattern, as `semanage fcontext` takes it.
    pub target: String,
    /// Index into [`FILE_TYPES`].
    kind: usize,
    pub setype: Option<String>,
    /// Apply the policy's contexts at and below [`fixed_path`].
    pub relabel: bool,
    pub present: bool,
}

/// The part of a pattern that is the same in every path it matches: whole
/// path components only. `/srv/app(/.*)?` gives `/srv/app`, `/srv/a[12]/x`
/// gives `/srv`. A dot that no quantifier follows counts as itself.
pub fn fixed_path(target: &str) -> String {
    let b = target.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    let end = loop {
        let Some(&c) = b.get(i) else { break true };
        match c {
            b'\\' => {
                let Some(&n) = b.get(i + 1) else { break false };
                if n.is_ascii_alphanumeric() {
                    break false; // a class such as \d
                }
                out.push(n as char);
                i += 2;
            }
            b'.' if !matches!(b.get(i + 1), Some(b'*' | b'+' | b'?' | b'{')) => {
                out.push('.');
                i += 1;
            }
            b'(' => break target[i..].starts_with("(/"),
            b'.' | b'*' | b'+' | b'?' | b'[' | b']' | b'{' | b'}' | b')' | b'|' | b'^' | b'$' => {
                break false
            }
            _ => {
                out.push(c as char);
                i += 1;
            }
        }
    };
    if !end {
        out.truncate(out.rfind('/').unwrap_or(0));
    }
    while out.ends_with('/') {
        out.pop();
    }
    out
}

/// Why `s` is not an accepted target.
fn target_fault(s: &str) -> Option<&'static str> {
    if !s.starts_with('/') {
        return Some("must be an absolute path pattern (it starts with /)");
    }
    if s.len() > MAX_TARGET || !s.bytes().all(|b| (0x21..0x7f).contains(&b)) {
        return Some("must be printable ASCII without spaces, at most 1024 bytes");
    }
    if s.len() > 1 && s.ends_with('/') {
        return Some("must not end with / (use DIR(/.*)? for a directory and everything below it)");
    }
    if s.contains("//") || s.split('/').any(|c| c == "." || c == ".." || c == "\\.\\.") {
        return Some("must not hold //, . or .. as a path component");
    }
    // An alternative outside parentheses would match paths elsewhere.
    let (mut depth, mut set, mut skip) = (0i32, false, false);
    for c in s.bytes() {
        if std::mem::take(&mut skip) {
            continue;
        }
        match c {
            b'\\' => skip = true,
            b'[' if !set => set = true,
            b']' if set => set = false,
            _ if set => {}
            b'(' => depth += 1,
            b')' => depth -= 1,
            b'|' if depth == 0 => return Some("must not hold | outside parentheses"),
            _ => {}
        }
        if depth < 0 {
            return Some("has unbalanced parentheses");
        }
    }
    if depth != 0 || set || skip {
        return Some("has unbalanced parentheses or brackets");
    }
    let fixed = fixed_path(s);
    if fixed.is_empty() {
        return Some("must begin with at least one fixed directory: a rule for the whole file system is not accepted");
    }
    if NO_RULES_BELOW.iter().any(|d| below(&fixed, d)) {
        return Some("is in a tree whose labels Sinter does not manage (/etc/selinux, /var/lib/selinux, /proc, /sys, /dev)");
    }
    None
}

/// Whether `path` is `dir` or below it.
pub fn below(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|r| r.is_empty() || r.starts_with('/'))
}

/// Why `relabel` is not accepted for a target with this fixed part.
fn relabel_fault(fixed: &str) -> Option<&'static str> {
    if fixed.matches('/').count() < 2 || NO_RELABEL_OF.contains(&fixed) {
        return Some("relabel needs a target that begins with a directory of its own, at least two levels deep and not a whole tree of the operating system (for example /srv/app(/.*)?)");
    }
    None
}

impl FcontextSpec {
    /// Load-time check of the written `with` map. A `target` or `setype` that
    /// still holds an interpolation is judged once resolved.
    pub fn check_literals(with: &BTreeMap<String, Value>, ctx: &str, redact: bool) -> Result<()> {
        let mut probe = with.clone();
        for (k, v) in [("target", "/srv/x/x"), ("setype", "x")] {
            if matches!(with.get(k), Some(Value::Str(s)) if crate::expressions::has_interpolation(s))
            {
                probe.insert(k.to_string(), Value::Str(v.to_string()));
            }
        }
        Self::from_values(&probe, ctx, redact).map(|_| ())
    }

    /// The spec of an evaluated (or resolved) resource.
    pub fn from_values(vals: &BTreeMap<String, Value>, ctx: &str, redact: bool) -> Result<Self> {
        let present = present(FC, vals, ctx)?;
        let target = match vals.get("target") {
            Some(Value::Str(s)) => s.clone(),
            None | Some(Value::Null) => return Err(err(FC, ctx, "target is required")),
            Some(_) => return Err(err(FC, ctx, "target must be a string")),
        };
        if let Some(why) = target_fault(&target) {
            return Err(err(FC, ctx, &format!("target {}", why)));
        }
        let kind = match vals.get("file_type") {
            None | Some(Value::Null) => 0,
            Some(Value::Str(s)) => FILE_TYPES.iter().position(|t| t.0 == s).ok_or_else(|| {
                err(
                    FC,
                    ctx,
                    "file_type must be any, file, directory, link, socket, pipe, char or block",
                )
            })?,
            Some(_) => return Err(err(FC, ctx, "file_type must be a string")),
        };
        let relabel = match vals.get("relabel") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(err(FC, ctx, "relabel must be a literal true or false")),
        };
        let spec = FcontextSpec {
            setype: setype(FC, vals, ctx, present, redact)?,
            target,
            kind,
            relabel,
            present,
        };
        // Removing a rule gives everything back to the policy.
        if present {
            if let Some(why) = protected_fault(&spec.target) {
                return Err(err(FC, ctx, &why));
            }
        }
        if relabel {
            if let Some(why) = relabel_fault(&spec.fixed()) {
                return Err(err(FC, ctx, why));
            }
        }
        Ok(spec)
    }

    pub fn fixed(&self) -> String {
        fixed_path(&self.target)
    }

    pub fn file_type(&self) -> &'static str {
        FILE_TYPES[self.kind].0
    }

    /// `semanage fcontext -a|-m|-d -f F [-t TYPE] -- TARGET` without the `--`:
    /// the target starts with `/`, so it cannot be an option.
    pub fn args(&self, action: &str) -> Vec<String> {
        let mut v = vec!["fcontext", action, "-f", FILE_TYPES[self.kind].1];
        if let (Some(t), true) = (&self.setype, action != "-d") {
            v.extend(["-t", t]);
        }
        v.push(&self.target);
        v.iter().map(|s| s.to_string()).collect()
    }

    /// The type of the rule for this target and kind in `text`, the content of
    /// a `file_contexts` file. The last one counts, as in libselinux.
    pub fn rule_in(&self, text: &str) -> std::result::Result<Option<String>, String> {
        let mut found = None;
        for r in file_rules(text)? {
            if r.path == self.target && r.kind == FILE_TYPES[self.kind].2 {
                found = Some(r.setype.to_string());
            }
        }
        Ok(found)
    }

    /// What a local rule of this declaration does to the rules of the policy
    /// in `text`; `home`: they are the ones for home directories.
    pub fn cover(&self, text: &str, home: bool) -> std::result::Result<Cover, String> {
        let own = Pattern::parse(&self.target).ok_or(NOT_COMPARED)?;
        let mine = FILE_TYPES[self.kind].2;
        let mut c = Cover::default();
        for r in file_rules(text)? {
            if Some(r.setype) == self.setype.as_deref()
                || !(mine.is_empty() || r.kind.is_empty() || mine == r.kind)
            {
                continue;
            }
            let list = match effect(&own, r.path, home) {
                Effect::None => continue,
                Effect::GivesWay => &mut c.gives_way,
                Effect::Covered => &mut c.covered,
                Effect::CoveredByDot => &mut c.by_dot,
            };
            list.0 += 1;
            list.1
                .get_or_insert_with(|| format!("{} ({})", r.path, r.setype));
        }
        Ok(c)
    }

    /// Whether the target reaches the `.ssh` directory of the home `home`,
    /// something in it, or a directory above it.
    pub fn reaches_ssh_of(&self, home: &str) -> bool {
        let home = home.trim_end_matches('/');
        !home.is_empty() && reaches(&self.target, &format!("{home}/.ssh"))
    }
}

/// How many rules, and the first of them.
pub type Counted = (usize, Option<String>);

/// The rules of the policy, of another type, that a local rule changes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cover {
    pub covered: Counted,
    /// Only because a `.` of the target is any character.
    pub by_dot: Counted,
    pub gives_way: Counted,
}

/// One line of a `file_contexts` file; `kind` as in [`FILE_TYPES`].
struct FileRule<'a> {
    path: &'a str,
    kind: &'a str,
    setype: &'a str,
}

fn file_rules(text: &str) -> std::result::Result<Vec<FileRule<'_>>, String> {
    let mut rules = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = l.split_ascii_whitespace().collect();
        let (path, kind, con) = match f.as_slice() {
            [p, c] => (*p, "", *c),
            [p, k, c] if FILE_TYPES.iter().any(|t| !t.2.is_empty() && t.2 == *k) => (*p, *k, *c),
            _ => return Err(format!("line {} is not a file context rule", i + 1)),
        };
        let setype =
            context_type(con).ok_or_else(|| format!("line {} has no SELinux context", i + 1))?;
        rules.push(FileRule { path, kind, setype });
    }
    Ok(rules)
}

/// Why a target is refused that Sinter cannot compare with the policy.
pub const NOT_COMPARED: &str = "is in a form that Sinter does not compare with the rules of the policy ({m,n}, ^, $, (?...), \\d and the like, or a possessive repetition)";

/// Whether `target` matches `dir`, is for something in it, or matches a
/// directory above it. A target that cannot be read does.
fn reaches(target: &str, dir: &str) -> bool {
    let Some(own) = Pattern::parse(target) else {
        return true;
    };
    let names = ["authorized_keys", "sshd_config", "ssh_host_rsa_key"];
    own.names_below(dir)
        || own.covers_tree(dir, &names)
        || dir
            .char_indices()
            .filter(|(i, c)| *c == '/' && *i > 0)
            .any(|(i, _)| own.matches(&dir[..i]))
}

/// Why a local rule for `target` is never set: it would decide about what
/// logins and the start of the host need, or about a whole tree of the
/// operating system.
fn protected_fault(target: &str) -> Option<String> {
    let fault = reaches_protected(target)?;
    let dots = with_dots(target);
    Some(if dots != target && reaches_protected(&dots).is_none() {
        format!("{fault}. {DOT_HINT}")
    } else {
        fault
    })
}

/// What to do about a `.` that stands for any character.
pub const DOT_HINT: &str = "A `.` in the target stands for any character: write `\\.` for a dot";

/// `target` with `\.` for each `.` outside brackets that has no quantifier.
fn with_dots(target: &str) -> String {
    let mut out = String::new();
    let (mut escaped, mut set) = (false, false);
    let mut chars = target.chars().peekable();
    while let Some(c) = chars.next() {
        let plain = !escaped && !set;
        if plain && c == '.' && !matches!(chars.peek(), Some('*' | '+' | '?')) {
            out.push('\\');
        }
        out.push(c);
        set = (plain && c == '[') || (set && (escaped || c != ']'));
        escaped = !escaped && c == '\\';
    }
    out
}

fn reaches_protected(target: &str) -> Option<String> {
    let Some(own) = Pattern::parse(target) else {
        return Some(format!("target {NOT_COMPARED}"));
    };
    let why = |d: &str| {
        format!("target reaches {d}: a local rule goes before every rule of the policy with a wildcard, also the more specific ones, so logins or the start of the host could fail. Declare a directory of its own, for example /srv/app(/.*)?")
    };
    let text = target.replace('\\', "");
    let ssh = text.match_indices("/.ssh").any(|(i, m)| {
        !text[i + m.len()..].starts_with(|c: char| c.is_alphanumeric() || "._-".contains(c))
    });
    if ssh || own.names_a(".ssh") {
        return Some(why("a .ssh directory"));
    }
    let mut protected = PROTECTED.iter().map(|(dir, rest)| format!("{dir}{rest}"));
    if let Some(d) = protected.find(|d| reaches(target, d)) {
        return Some(why(&d));
    }
    OS_TREES
        .iter()
        .find(|d| own.covers_tree(d, &[]))
        .map(|d| why(&format!("the whole of {d}")))
}

/// The type of a context `user:role:type[:level]`; `<<none>>` is itself.
fn context_type(c: &str) -> Option<&str> {
    if c == "<<none>>" {
        return Some(c);
    }
    let mut it = c.split(':');
    let (u, r, t) = (it.next()?, it.next()?, it.next()?);
    (!u.is_empty() && !r.is_empty() && valid_type(t)).then_some(t)
}

/// The equivalence of `subs` text that covers `path`: (alias, real tree).
pub fn substitution(
    text: &str,
    path: &str,
) -> std::result::Result<Option<(String, String)>, String> {
    for (i, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = l.split_ascii_whitespace().collect();
        let [from, to] = f.as_slice() else {
            return Err(format!("line {} is not an equivalence of two paths", i + 1));
        };
        if below(path, from) {
            return Ok(Some((from.to_string(), to.to_string())));
        }
    }
    Ok(None)
}

/// What `restorecon -n -v` says: the files it would relabel, in full only for
/// the count and the first one.
pub fn would_relabel(stdout: &str) -> (usize, Option<String>) {
    let mut lines = stdout.lines().filter(|l| l.starts_with("Would relabel "));
    let first = lines
        .next()
        .map(|l| l["Would relabel ".len()..].to_string());
    (usize::from(first.is_some()) + lines.count(), first)
}

// ---------------------------------------------------------------------------
// selinux_port
// ---------------------------------------------------------------------------

const PT: &str = "selinux_port";

/// A port or a range of ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ports {
    pub low: u16,
    pub high: u16,
}

impl Ports {
    pub fn parse(s: &str) -> Option<Ports> {
        let n = |s: &str| {
            (!s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))
                .then(|| s.parse::<u16>().ok())
                .flatten()
        };
        match s.split_once('-') {
            None => n(s).map(|p| Ports { low: p, high: p }),
            Some((a, b)) => {
                let (low, high) = (n(a)?, n(b)?);
                (low < high).then_some(Ports { low, high })
            }
        }
    }

    pub fn overlaps(self, o: Ports) -> bool {
        self.low <= o.high && o.low <= self.high
    }

    pub fn covers(self, o: Ports) -> bool {
        self.low <= o.low && o.high <= self.high
    }

    pub fn text(self) -> String {
        if self.low == self.high {
            self.low.to_string()
        } else {
            format!("{}-{}", self.low, self.high)
        }
    }
}

/// One rule of a port listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortRule {
    pub ports: Ports,
    pub setype: String,
}

/// A fully checked `selinux_port` declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortSpec {
    pub ports: Ports,
    pub protocol: String,
    pub setype: Option<String>,
    pub present: bool,
}

impl PortSpec {
    pub fn check_literals(with: &BTreeMap<String, Value>, ctx: &str, redact: bool) -> Result<()> {
        let mut probe = with.clone();
        for (k, v) in [("port", "1"), ("setype", "x")] {
            if matches!(with.get(k), Some(Value::Str(s)) if crate::expressions::has_interpolation(s))
            {
                probe.insert(k.to_string(), Value::Str(v.to_string()));
            }
        }
        Self::from_values(&probe, ctx, redact).map(|_| ())
    }

    pub fn from_values(vals: &BTreeMap<String, Value>, ctx: &str, redact: bool) -> Result<Self> {
        let present = present(PT, vals, ctx)?;
        let ports = match vals.get("port") {
            None | Some(Value::Null) => return Err(err(PT, ctx, "port is required")),
            Some(Value::Int(n)) => Ports::parse(&n.to_string()),
            Some(Value::Str(s)) => Ports::parse(s),
            Some(_) => None,
        }
        .ok_or_else(|| {
            err(
                PT,
                ctx,
                "port must be a port from 1 to 65535 or a range such as \"8100-8110\"",
            )
        })?;
        let protocol = match vals.get("protocol") {
            None | Some(Value::Null) => "tcp".to_string(),
            Some(Value::Str(s)) if s == "tcp" || s == "udp" => s.clone(),
            Some(_) => return Err(err(PT, ctx, "protocol must be the literal tcp or udp")),
        };
        Ok(PortSpec {
            ports,
            protocol,
            setype: setype(PT, vals, ctx, present, redact)?,
            present,
        })
    }

    pub fn args(&self, action: &str) -> Vec<String> {
        let mut v = vec!["port".to_string(), action.to_string()];
        if let (Some(t), true) = (&self.setype, action != "-d") {
            v.extend(["-t".to_string(), t.clone()]);
        }
        v.extend(["-p".to_string(), self.protocol.clone(), self.ports.text()]);
        v
    }

    /// The local rules of this protocol in `ports.local`. libsemanage writes a
    /// range with spaces: `portcon udp 28100 - 28110 CONTEXT`.
    pub fn local_rules(&self, text: &str) -> std::result::Result<Vec<PortRule>, String> {
        let mut out = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = l.split_ascii_whitespace().collect();
            let rule = match f.as_slice() {
                ["portcon", proto, ports @ .., con] => {
                    Ports::parse(&ports.join(" ").replace(" - ", "-"))
                        .zip(context_type(con))
                        .map(|(p, t)| (*proto, p, t.to_string()))
                }
                _ => None,
            };
            let Some((proto, ports, setype)) = rule else {
                return Err(format!("line {} is not a port rule", i + 1));
            };
            if proto == self.protocol {
                out.push(PortRule { ports, setype });
            }
        }
        Ok(out)
    }

    /// The rules of this protocol in `semanage port -l -n` (policy and local):
    /// `TYPE PROTO PORT[, PORT…]`.
    pub fn listed_rules(&self, text: &str) -> std::result::Result<Vec<PortRule>, String> {
        let mut out = Vec::new();
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let bad = || format!("line {} is not TYPE PROTOCOL PORTS", i + 1);
            let mut f = line.split_ascii_whitespace();
            let (Some(t), Some(proto)) = (f.next(), f.next()) else {
                return Err(bad());
            };
            let list: Vec<&str> = f
                .flat_map(|x| x.split(','))
                .filter(|x| !x.is_empty())
                .collect();
            if !valid_type(t) || list.is_empty() {
                return Err(bad());
            }
            for p in list {
                let ports = Ports::parse(p).ok_or_else(bad)?;
                if proto == self.protocol {
                    out.push(PortRule {
                        ports,
                        setype: t.to_string(),
                    });
                }
            }
        }
        if text.trim().is_empty() {
            return Err("it lists no port".to_string());
        }
        Ok(out)
    }
}

/// Whether a type is only the policy's default of a range.
pub fn default_port_type(t: &str) -> bool {
    DEFAULT_PORT_TYPES.contains(&t)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(pairs: &[(&str, &str)]) -> BTreeMap<String, Value> {
        let v = |s: &str| match s {
            "true" => Value::Bool(true),
            _ => s.parse().map(Value::Int).unwrap_or(Value::Str(s.into())),
        };
        pairs.iter().map(|(k, s)| (k.to_string(), v(s))).collect()
    }

    fn fc(pairs: &[(&str, &str)]) -> Result<FcontextSpec> {
        let w = with(pairs);
        let r = FcontextSpec::from_values(&w, "r", false);
        assert_eq!(
            FcontextSpec::check_literals(&w, "r", false).is_ok(),
            r.is_ok()
        );
        r
    }

    #[test]
    fn the_fixed_part_is_whole_components() {
        for (t, want) in [
            ("/srv/app(/.*)?", "/srv/app"),
            ("/srv/app/.*", "/srv/app"),
            ("/srv/app/conf\\.d(/.*)?", "/srv/app/conf.d"),
            ("/srv/app.d(/.*)?", "/srv/app.d"),
            ("/srv/app.*", "/srv"),
            ("/srv/ab?", "/srv"),
            ("/srv/a[12]/x", "/srv"),
            ("/srv/a(b|c)", "/srv"),
            ("/srv/(a|b)/x", "/srv"),
            ("/srv/a\\d/x", "/srv"),
            ("/srv/x", "/srv/x"),
            ("/(.*)?", ""),
            ("/.*", ""),
            ("/s.*", ""),
        ] {
            assert_eq!(fixed_path(t), want, "{t}");
        }
    }

    #[test]
    fn a_target_is_bounded() {
        for t in [
            "/srv/app(/.*)?",
            "/srv",
            "/srv/a[(]b",
            "/srv/(a|b)",
            "/srv/app/.*\\.sock",
        ] {
            fc(&[("target", t), ("setype", "var_t")])
                .unwrap_or_else(|e| panic!("{t}: {}", e.message));
        }
        for t in [
            "/",
            "/.*",
            "/(.*)?",
            "srv/x",
            "/srv/x/",
            "/srv//x",
            "/srv/../etc",
            "/srv/./x",
            "/srv/x y",
            "/srv/x\n",
            "/srv/a|/etc/shadow",
            "/srv/x((",
            "/srv/x)",
            "/srv/x[a",
            "/srv/x\\",
            "/proc/x",
            "/sys(/.*)?",
            "/dev/sda",
            "/etc/selinux(/.*)?",
            "/var/lib/selinux",
            "/srv/ä",
            "-a",
            "",
        ] {
            assert!(fc(&[("target", t), ("setype", "var_t")]).is_err(), "{t:?}");
        }
    }

    #[test]
    fn a_relabel_needs_a_tree_of_its_own() {
        for (t, ok) in [
            ("/srv/app(/.*)?", true),
            ("/var/lib/app(/.*)?", true),
            ("/srv(/.*)?", false),
            ("/srv/a[12](/.*)?", false),
            ("/var/lib(/.*)?", false),
            ("/usr/bin/.*", false),
        ] {
            let r = fc(&[("target", t), ("setype", "var_t"), ("relabel", "true")]);
            assert_eq!(r.is_ok(), ok, "{t}");
        }
    }

    #[test]
    fn declarations_and_argv() {
        let s = fc(&[
            ("target", "/srv/a"),
            ("setype", "var_t"),
            ("file_type", "socket"),
        ])
        .unwrap();
        assert_eq!(
            s.args("-a"),
            ["fcontext", "-a", "-f", "s", "-t", "var_t", "/srv/a"]
        );
        let s = fc(&[("target", "/srv/a"), ("state", "absent")]).unwrap();
        assert_eq!(s.args("-d"), ["fcontext", "-d", "-f", "a", "/srv/a"]);
        for bad in [
            &[("target", "/srv/a")][..],
            &[("setype", "var_t")],
            &[
                ("target", "/srv/a"),
                ("setype", "var_t"),
                ("state", "absent"),
            ],
            &[("target", "/srv/a"), ("setype", "-t")],
            &[("target", "/srv/a"), ("setype", "<<none>>")],
            &[("target", "/srv/a"), ("setype", "u:r:var_t:s0")],
            &[
                ("target", "/srv/a"),
                ("setype", "var_t"),
                ("file_type", "f"),
            ],
            &[
                ("target", "/srv/a"),
                ("setype", "var_t"),
                ("relabel", "yes"),
            ],
            &[("target", "/srv/a"), ("setype", "var_t"), ("state", "gone")],
        ] {
            assert!(fc(bad).is_err(), "{bad:?}");
        }
        let p = |pairs: &[(&str, &str)]| PortSpec::from_values(&with(pairs), "r", false);
        let s = p(&[("port", "8181"), ("setype", "http_port_t")]).unwrap();
        assert_eq!(
            s.args("-m"),
            ["port", "-m", "-t", "http_port_t", "-p", "tcp", "8181"]
        );
        let s = p(&[
            ("port", "8100-8110"),
            ("protocol", "udp"),
            ("state", "absent"),
        ])
        .unwrap();
        assert_eq!(s.args("-d"), ["port", "-d", "-p", "udp", "8100-8110"]);
        for port in [
            "0",
            "65536",
            "-1",
            "8110-8100",
            "80-80",
            "80,81",
            "1-",
            "x",
            "",
        ] {
            assert!(p(&[("port", port), ("setype", "a_t")]).is_err(), "{port}");
        }
        assert!(p(&[("port", "80"), ("protocol", "sctp"), ("setype", "a_t")]).is_err());
        for text in ["08", "+8", " 8", "8 ", "0x50", "1-02"] {
            assert_eq!(Ports::parse(text), None, "{text:?}");
        }
        // A value that is resolved later is judged then.
        let later = with(&[("port", "{{ vars.p }}"), ("setype", "{{ vars.t }}")]);
        PortSpec::check_literals(&later, "r", false).unwrap();
    }

    // The texts are what Rocky Linux 9 and 10 wrote (2026-12-26).
    const LOCAL: &str = "# This file is auto-generated by libsemanage\n# Do not edit directly.\n\n/srv/e1(/.*)?    system_u:object_r:var_log_t:s0\n/srv/e1/f -- system_u:object_r:httpd_config_t:s0\n/srv/x    <<none>>\n";

    #[test]
    fn file_context_rules_are_read_per_file_type() {
        let rule = |t: &str, k: &str| {
            fc(&[("target", t), ("setype", "a_t"), ("file_type", k)])
                .unwrap()
                .rule_in(LOCAL)
        };
        assert_eq!(rule("/srv/e1(/.*)?", "any"), Ok(Some("var_log_t".into())));
        assert_eq!(rule("/srv/e1(/.*)?", "file"), Ok(None));
        assert_eq!(rule("/srv/e1/f", "file"), Ok(Some("httpd_config_t".into())));
        assert_eq!(rule("/srv/x", "any"), Ok(Some("<<none>>".into())));
        assert_eq!(rule("/srv/y", "any"), Ok(None));
        let s = fc(&[("target", "/srv/a"), ("setype", "a_t")]).unwrap();
        for bad in [
            "/srv/a\n",
            "/srv/a -z u:r:t:s0\n",
            "/srv/a u:r\n",
            "a b c d\n",
        ] {
            assert!(s.rule_in(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn equivalences_cover_whole_components() {
        let subs = "# c\n/run /var/run\n/usr/lib64 /usr/lib\n";
        let hit = |p: &str| substitution(subs, p).unwrap().map(|x| x.1);
        assert_eq!(hit("/run/app"), Some("/var/run".into()));
        assert_eq!(hit("/usr/lib64"), Some("/usr/lib".into()));
        assert_eq!(hit("/running"), None);
        assert!(substitution("/run\n", "/x").is_err());
    }

    #[test]
    fn ports_are_read_from_both_forms() {
        let s = |p: &str| {
            PortSpec::from_values(&with(&[("port", p), ("setype", "a_t")]), "r", false).unwrap()
        };
        let local = "# x\n\nportcon tcp 28081 system_u:object_r:http_port_t:s0\nportcon udp 5 - 9 system_u:object_r:a_t:s0\n";
        let r = s("80").local_rules(local).unwrap();
        assert_eq!(
            (r.len(), r[0].ports.low, r[0].setype.as_str()),
            (1, 28081, "http_port_t")
        );
        for bad in ["x", "", "10 0", "5 - ", "9 - 5", "5 - 6 - 7"] {
            let line = format!("portcon tcp {bad} system_u:object_r:a_t:s0\n");
            assert!(s("80").local_rules(&line).is_err(), "{line}");
        }
        let list = "http_cache_port_t              tcp      8080, 8118, 10001-10010\nhttp_port_t                    udp      80, 443\nunreserved_port_t              sctp     1024-65535\n";
        let r = s("80").listed_rules(list).unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!(
            r[2].ports,
            Ports {
                low: 10001,
                high: 10010
            }
        );
        for bad in [
            "",
            "http_port_t tcp\n",
            "http_port_t tcp 80;81\n",
            "SELinux Port Type  Proto  Port Number\n",
        ] {
            assert!(s("80").listed_rules(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_dry_run_is_counted() {
        let text = "Would relabel /srv/a from u:r:a_t:s0 to u:r:b_t:s0\nWould relabel /srv/a/b from u:r:a_t:s0 to u:r:b_t:s0\n";
        let (n, first) = would_relabel(text);
        assert_eq!(
            (n, first.as_deref()),
            (2, Some("/srv/a from u:r:a_t:s0 to u:r:b_t:s0"))
        );
        assert_eq!(would_relabel(""), (0, None));
    }
}
