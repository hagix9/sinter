//! Which file context rules of the policy a local rule would cover.
//!
//! Measured on Rocky Linux 9 (libselinux 3.6) and 10 (3.11): among patterns
//! the rule read last wins, whatever is more specific, and the local rules are
//! read last. So a local `/home/admin(/.*)?` also decides about
//! `/home/admin/.ssh`, and with `relabel` key login ends. Only a rule of the
//! policy without any wildcard wins against a local pattern.
//!
//! Everything here is pure. A pattern is followed along a path byte by byte;
//! what is left of it tells what it still names there. A pattern that cannot
//! be read counts as covered, never as harmless. Design:
//! `docs/design/v1.25.0/r1-features-accounts-selinux.md` §2.3.

/// One element of a pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    Byte(u8),
    Any,
    Set { not: bool, ranges: Vec<(u8, u8)> },
    Group(Vec<Vec<Item>>),
}

/// An element and how often it may stand (`max` `None`: any number).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Item {
    node: Node,
    min: u8,
    max: Option<u8>,
}

/// More ways to read one pattern than this: not compared.
const MAX_STATES: usize = 512;

/// A name that stands for every name nobody thought of.
const UNFORESEEN: &str = "%any name%";

/// Bytes of a path; `None` is any one character.
type Bytes = Vec<Option<u8>>;

fn bytes(s: &str) -> Bytes {
    s.bytes().map(Some).collect()
}

/// Whether `path` can begin with `start`.
fn agrees(start: &[Option<u8>], path: &[u8]) -> bool {
    start.len() <= path.len()
        && start
            .iter()
            .zip(path)
            .all(|(a, b)| a.is_none_or(|a| a == *b))
}

/// A pattern of a file context rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern(Vec<Item>);

fn parse_seq(b: &[u8], i: &mut usize, inner: bool) -> Option<Vec<Vec<Item>>> {
    let mut alts = vec![Vec::new()];
    while let Some(&c) = b.get(*i) {
        *i += 1;
        let node = match c {
            b')' if inner => return Some(alts),
            // An alternative of the whole pattern would begin anywhere.
            b'|' if inner => {
                alts.push(Vec::new());
                continue;
            }
            b'(' => {
                if b.get(*i) == Some(&b'?') {
                    return None;
                }
                Node::Group(parse_seq(b, i, true)?)
            }
            b'[' => parse_set(b, i)?,
            b'.' => Node::Any,
            b'\\' => {
                let e = *b.get(*i).filter(|e| !e.is_ascii_alphanumeric())?;
                *i += 1;
                Node::Byte(e)
            }
            b')' | b'|' | b'*' | b'+' | b'?' | b'{' | b'}' | b']' | b'^' | b'$' => return None,
            _ => Node::Byte(c),
        };
        let (min, max) = match b.get(*i) {
            Some(b'*') => (0, None),
            Some(b'+') => (1, None),
            Some(b'?') => (0, Some(1)),
            _ => (1, Some(1)),
        };
        if (min, max) != (1, Some(1)) {
            *i += 1;
            // Lazy: the same paths match.
            *i += usize::from(b.get(*i) == Some(&b'?'));
        }
        alts.last_mut()?.push(Item { node, min, max });
    }
    (!inner).then_some(alts)
}

fn parse_set(b: &[u8], i: &mut usize) -> Option<Node> {
    let not = b.get(*i) == Some(&b'^');
    *i += usize::from(not);
    let mut ranges = Vec::new();
    loop {
        let mut one = || {
            let c = *b.get(*i)?;
            *i += 1;
            match c {
                b'\\' => {
                    let e = *b.get(*i).filter(|e| !e.is_ascii_alphanumeric())?;
                    *i += 1;
                    Some((e, true))
                }
                b'[' => None,
                _ => Some((c, false)),
            }
        };
        let (low, escaped) = one()?;
        if low == b']' && !escaped {
            return (!ranges.is_empty()).then_some(Node::Set { not, ranges });
        }
        let range = b.get(*i) == Some(&b'-') && b.get(*i + 1).is_some_and(|c| *c != b']');
        let high = if range {
            *i += 1;
            let mut one = || {
                let c = *b.get(*i)?;
                *i += 1;
                (!matches!(c, b'\\' | b'[')).then_some(c)
            };
            one()?
        } else {
            low
        };
        ranges.push((low, high));
    }
}

fn empty_ok(seq: &[Item]) -> bool {
    seq.iter().all(|i| {
        i.min == 0 || matches!(&i.node, Node::Group(alts) if alts.iter().any(|a| empty_ok(a)))
    })
}

/// What can be left of `seq` after the byte `b`.
fn step(seq: &[Item], b: u8, out: &mut Vec<Vec<Item>>) {
    let Some((first, tail)) = seq.split_first() else {
        return;
    };
    if empty_ok(std::slice::from_ref(first)) {
        step(tail, b, out);
    }
    let after = || {
        let mut v = Vec::new();
        if first.max != Some(1) {
            v.push(Item {
                min: 0,
                ..first.clone()
            });
        }
        v.extend_from_slice(tail);
        v
    };
    let mut add = |v: Vec<Item>| {
        if !out.contains(&v) {
            out.push(v);
        }
    };
    match &first.node {
        Node::Byte(c) if *c == b => add(after()),
        Node::Any => add(after()),
        Node::Set { not, ranges }
            if *not != ranges.iter().any(|(low, high)| (*low..=*high).contains(&b)) =>
        {
            add(after())
        }
        Node::Group(alts) => {
            for a in alts {
                let mut inner = Vec::new();
                step(a, b, &mut inner);
                for mut v in inner {
                    v.extend(after());
                    add(v);
                }
            }
        }
        _ => {}
    }
}

/// After a `/`: whether the next name is given, at least in part.
fn name_given(seq: &[Item]) -> bool {
    let Some((first, tail)) = seq.split_first() else {
        return false;
    };
    match &first.node {
        Node::Byte(_) => true,
        Node::Any | Node::Set { .. } => first.max.is_some(),
        Node::Group(alts) => {
            alts.iter().any(|a| name_given(&[a, tail].concat()))
                || (first.min == 0 && name_given(tail))
        }
    }
}

/// Whether what is left names something below the place reached.
fn names_below(seq: &[Item]) -> bool {
    let Some((first, tail)) = seq.split_first() else {
        return false;
    };
    let skipped = first.min == 0 && names_below(tail);
    match &first.node {
        Node::Byte(b'/') => name_given(tail) || skipped,
        Node::Byte(_) => first.min > 0 || skipped,
        Node::Any if first.max.is_none() => false,
        Node::Any | Node::Set { .. } => names_below(tail),
        Node::Group(alts) => alts.iter().any(|a| names_below(&[a, tail].concat())) || skipped,
    }
}

/// Whether what is left holds no name at all, as `(/.*)?` or `/.+`.
fn nameless(seq: &[Item]) -> bool {
    seq.iter().all(|i| match &i.node {
        Node::Byte(c) => *c == b'/',
        Node::Any | Node::Set { .. } => true,
        Node::Group(alts) => alts.iter().all(|a| nameless(a)),
    })
}

impl Pattern {
    /// `None`: a form that is not compared.
    pub fn parse(s: &str) -> Option<Pattern> {
        let mut alts = parse_seq(s.as_bytes(), &mut 0, false)?;
        (alts.len() == 1).then(|| Pattern(alts.remove(0)))
    }

    /// The path of a pattern without any wildcard.
    pub fn literal(&self) -> Option<String> {
        let p = self.prefix();
        (p.len() == self.0.len()).then_some(p)
    }

    /// How many items at the start are plain names, with `.` read as a dot:
    /// `/etc/app.conf` is meant as that file.
    fn named_items(&self) -> usize {
        self.0
            .iter()
            .take_while(|i| {
                matches!(i.node, Node::Byte(_) | Node::Any) && (i.min, i.max) == (1, Some(1))
            })
            .count()
    }

    /// The part of the path that the pattern names, with `.` read as a dot.
    pub fn named(&self) -> String {
        self.0[..self.named_items()]
            .iter()
            .map(|i| match i.node {
                Node::Byte(b) => b as char,
                _ => '.',
            })
            .collect()
    }

    /// The same part; `any`: with `.` as any one character, as SELinux does.
    fn named_bytes(&self, any: bool) -> Bytes {
        self.0[..self.named_items()]
            .iter()
            .map(|i| match i.node {
                Node::Byte(b) => Some(b),
                _ => (!any).then_some(b'.'),
            })
            .collect()
    }

    /// Whether the target names something below `dir`.
    pub fn names_below(&self, dir: &str) -> bool {
        let mine = self.named_bytes(true);
        let dir = format!("{dir}/");
        mine.len() >= dir.len() && agrees(&mine[..dir.len()], dir.as_bytes())
    }

    /// Whether one of the named directories or files can be called `name`.
    pub fn names_a(&self, name: &str) -> bool {
        self.named_bytes(true)
            .split(|b| *b == Some(b'/'))
            .any(|c| c.len() == name.len() && agrees(c, name.as_bytes()))
    }

    /// The bytes every matching path begins with.
    pub fn prefix(&self) -> String {
        self.0
            .iter()
            .map_while(|i| match i.node {
                Node::Byte(b) if (i.min, i.max) == (1, Some(1)) => Some(b as char),
                _ => None,
            })
            .collect()
    }

    /// What can be left after `path`. `None`: too many ways.
    fn rests(&self, path: &str) -> Option<Vec<Vec<Item>>> {
        self.rests_on(&bytes(path))
    }

    fn rests_on(&self, path: &[Option<u8>]) -> Option<Vec<Vec<Item>>> {
        let mut now = vec![self.0.clone()];
        for b in path {
            let mut next = Vec::new();
            for s in &now {
                match b {
                    Some(b) => step(s, *b, &mut next),
                    None => (b' '..=b'~').for_each(|b| step(s, b, &mut next)),
                }
            }
            if next.len() > MAX_STATES {
                return None;
            }
            now = next;
        }
        Some(now)
    }

    /// Whether `path` matches; a pattern with too many ways does.
    pub fn matches(&self, path: &str) -> bool {
        self.rests(path)
            .is_none_or(|r| r.iter().any(|s| empty_ok(s)))
    }

    /// Whether the pattern matches `dir`, a name that nobody foresees in it,
    /// or one of `names` in it.
    pub fn covers_tree(&self, dir: &str, names: &[&str]) -> bool {
        self.matches(dir)
            || ["anyname", "others"]
                .iter()
                .all(|n| self.matches(&format!("{dir}/{n}")))
            || names.iter().any(|n| self.matches(&format!("{dir}/{n}")))
    }
}

/// What a local rule does to one rule of the policy of another type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// No path in common, or the rule of the policy still wins, or it is the
    /// general rule that every more specific one goes before.
    None,
    /// The rule of the policy names no place in the target, only a name at any
    /// place above it (`/srv/([^/]*/)?ftp(/.*)?`): it gives way here.
    GivesWay,
    /// The rule of the policy is for something in the target: refused.
    Covered,
    /// The same, but only because a `.` of the target stands for any
    /// character: refused with that hint.
    CoveredByDot,
}

/// The effect of the local pattern `own` on the rule `policy`; `home`: the
/// rule is one for home directories.
pub fn effect(own: &Pattern, policy: &str, home: bool) -> Effect {
    let Some(p) = Pattern::parse(policy) else {
        return Effect::Covered;
    };
    if let Some(path) = p.literal() {
        // It wins against a pattern. Between two without wildcards nothing
        // was measured.
        return if own.literal().as_deref() == Some(&path) {
            Effect::Covered
        } else {
            Effect::None
        };
    }
    let read = |any| effect_read(own, &p, home, any);
    match read(false) {
        Effect::None if read(true) != Effect::None => Effect::CoveredByDot,
        Effect::GivesWay if read(true) == Effect::Covered => Effect::CoveredByDot,
        e => e,
    }
}

/// [`effect`] on a rule with a wildcard, with a `.` in the named part of `own`
/// read as a dot, or (`any`) as any one character.
fn effect_read(own: &Pattern, p: &Pattern, home: bool, any: bool) -> Effect {
    let (mine, its) = (own.named_bytes(any), p.prefix());
    if agrees(&mine, p.named().as_bytes()) {
        return match own.rests(&p.named()) {
            Some(r) if r.is_empty() => Effect::None,
            _ => Effect::Covered,
        };
    }
    if mine.len() < its.len() || !agrees(&mine[..its.len()], its.as_bytes()) {
        return Effect::None;
    }
    // The name the target ends in: is the rule for just this name, or for
    // something in it?
    let slash = Some(b'/');
    let end = mine.iter().rposition(|b| *b != slash).map_or(0, |i| i + 1);
    let here = &mine[..end];
    let single = own.named_items() == own.0.len();
    let cut = here.iter().rposition(|b| *b == slash).unwrap_or(0);
    let other = [&here[..cut], &bytes(&format!("/{UNFORESEEN}"))].concat();
    let (Some(rests), Some(others)) = (p.rests_on(here), p.rests_on(&other)) else {
        return Effect::Covered;
    };
    let ends = |r: &[Vec<Item>]| r.iter().any(|s| empty_ok(s));
    if ends(&rests) && !ends(&others) {
        let top = its.rsplit_once('/').map_or("", |(d, _)| d);
        let moved = [&bytes(&format!("{top}/{UNFORESEEN}")), &here[cut..]].concat();
        let anywhere = p.rests_on(&moved).is_none_or(|r| ends(&r));
        return if single && anywhere && !home {
            Effect::GivesWay
        } else {
            Effect::Covered
        };
    }
    if !single && !rests.is_empty() && others.is_empty() {
        return Effect::Covered;
    }
    if single {
        return Effect::None;
    }
    match p.rests_on(&mine) {
        None => Effect::Covered,
        Some(r) if home && r.iter().any(|s| names_below(s)) => Effect::Covered,
        Some(r) if r.iter().all(|s| nameless(s)) => Effect::None,
        Some(_) => Effect::GivesWay,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eff(own: &str, policy: &str) -> Effect {
        effect(
            &Pattern::parse(own).unwrap(),
            policy,
            policy.starts_with("/home"),
        )
    }

    #[test]
    fn a_rule_for_something_in_the_target_is_covered() {
        for (own, policy) in [
            ("/etc(/.*)?", "/etc/ssh/ssh_host.*_key"),
            ("/etc(/.*)?", "/etc/.*"),
            ("/etc/.*", "/etc/shadow.*"),
            ("/etc/shadow", "/etc/shadow.*"),
            ("/etc/app\\.conf", "/etc/app\\.conf"),
            ("/usr(/.*)?", "/usr/.*\\.so(\\.[^/]*)*"),
            ("/var/www(/.*)?", "/var/www/[^/]*/cgi-bin(/.*)?"),
            ("/var/www/x", "/var/www/(x|y)?"),
            ("/var/lib/pgsql(/.*)?", "/var/lib/(pgsql|mysql)(/.*)?"),
            ("/var/lib/pgsql(/.*)?", "/var/lib/(pgsql|mysql)/data(/.*)?"),
            ("/srv/x.y(/.*)?", "/srv/x.y/data(/.*)?"),
            ("/etc/app.conf", "/etc/app.conf.*"),
            ("/etc/passwd-", "/etc/passwd[-\\+]?"),
            ("/srv/ftp(/.*)?", "/srv/([^/]*/)?ftp(/.*)?"),
            ("/home/admin/.k5login", "/home/[^/]+/\\.k5login"),
            ("/home/admin(/.*)?", "/home/[^/]+/\\.ssh(/.*)?"),
            ("/home/ad.*", "/home/[^/]+/\\.ssh(/.*)?"),
            ("/home/a/\\..*", "/home/[^/]+/\\.gnupg(/.+)?"),
            (
                "/home/admin/www(/.*)?",
                "/home/[^/]+/((www)|(web))/cgi-bin(/.+)?",
            ),
            ("/home/admin(/.*)?", "/home/[^/]+/a?quota\\.(user|group)"),
            ("/home/admin(/.*)?", "/home/[^/]+/.maildir(/.*)?"),
            // What cannot be compared.
            ("/srv/app(/.*)?", "/opt/x{2}"),
            ("/srv/app(/.*)?", "/opt|/srv"),
            ("/srv/app(/.*)?", "/opt/(?:a|b)"),
            ("/srv/app(/.*)?", "/opt/\\d+"),
            ("/srv/app(/.*)?", "/opt/[[:alpha:]]"),
            ("/srv/app(/.*)?", "/opt/(a"),
        ] {
            assert_eq!(eff(own, policy), Effect::Covered, "{own} {policy}");
        }
    }

    #[test]
    fn ordinary_targets_cover_nothing() {
        for (own, policy) in [
            ("/srv/www(/.*)?", "/srv/.*"),
            ("/srv/www(/.*)?", "/opt/Adobe(/.*?)/nppdf\\.so"),
            ("/var/lib/pgsql/16(/.*)?", "/var/lib/(pgsql|mysql)(/.*)?"),
            ("/srv/www(/.*)?", "/.*"),
            ("/srv/www(/.*)?", "/[^/]+"),
            ("/srv/www(/.*)?", "/a?quota\\.(user|group)"),
            ("/srv/www(/.*)?", "/srv/www2/.*"),
            ("/srv/app(/.*)?", "/srv/application(/.*)?"),
            ("/etc/app.conf", "/etc/apparmor.*"),
            ("/etc/app\\.conf", "/etc/app\\.conf\\.d(/.*)?"),
            ("/etc/app\\.conf", "/etc/.*"),
            ("/home/admin/app(/.*)?", "/home/[^/]+/.+"),
            ("/home/admin/app(/.*)?", "/home/[^/]+/\\.ssh(/.*)?"),
            ("/home/admin/app(/.*)?", "/home/[^/]+/((www)|(web))(/.+)?"),
            (
                "/home/admin/app(/.*)?",
                "/home/[^/]+/a?quota\\.(user|group)",
            ),
            ("/home/admin/app(/.*)?", "/home/[^/]+"),
            // Without a wildcard it wins against a pattern.
            ("/usr/lib/app(/.*)?", "/usr/lib/app/tool"),
        ] {
            assert_eq!(eff(own, policy), Effect::None, "{own} {policy}");
        }
        for (own, policy) in [
            ("/srv/www(/.*)?", "/srv/([^/]*/)?ftp(/.*)?"),
            ("/opt/app/data(/.*)?", "/opt/(.*/)?bin(/.*)?"),
            ("/opt/app/data(/.*)?", "/opt/.*\\.so(\\.[^/]*)*"),
            ("/var/lib/app(/.*)?", "/var/lib/[^/]+/\\.ssh(/.*)?"),
            ("/opt/app/x.cgi", "/opt/.*\\.cgi"),
            ("/home/admin/app(/.*)?", "/home/[^/]+/.*/plugins/x\\.so.*"),
        ] {
            assert_eq!(eff(own, policy), Effect::GivesWay, "{own} {policy}");
        }
    }

    /// Review finding L-5.
    #[test]
    fn a_dot_in_the_target_is_any_character() {
        for (own, policy) in [
            ("/etc/shado.", "/etc/shadow.*"),
            ("/etc/s.adow", "/etc/shadow.*"),
            ("/etc/passw.-", "/etc/passwd[-\\+]?"),
            ("/var/lib/pgsq.(/.*)?", "/var/lib/pgsql(/.*)?"),
            ("/var/lib/pgsq.(/.*)?", "/var/lib/(pgsql|mysql)(/.*)?"),
            ("/var/l.b/pg(/.*)?", "/var/lib/pg/data(/.*)?"),
            ("/usr/local/sbin/ssh.", "/usr/local/sbin/sshd.*"),
            ("/home/bob/.ss.(/.*)?", "/home/[^/]+/\\.ssh(/.*)?"),
            ("/srv/ft.(/.*)?", "/srv/([^/]*/)?ftp(/.*)?"),
        ] {
            assert_eq!(eff(own, policy), Effect::CoveredByDot, "{own} {policy}");
            // With a dot that is one it is another path.
            let dot = own
                .replace("(/.*)?", "#")
                .replace('.', "\\.")
                .replace('#', "(/.*)?");
            assert!(
                matches!(eff(&dot, policy), Effect::None | Effect::GivesWay),
                "{dot} {policy}"
            );
        }
        for own in ["/etc/app.conf", "/srv/app.d(/.*)?", "/home/a.b/app.d(/.*)?"] {
            for policy in [
                "/etc/.*",
                "/etc/apparmor.*",
                "/etc/app[0-9]+",
                "/srv/.*",
                "/srv/appl(/.*)?",
                "/home/[^/]+/.+",
                "/home/[^/]+/\\.ssh(/.*)?",
            ] {
                assert_eq!(eff(own, policy), Effect::None, "{own} {policy}");
            }
        }
    }

    #[test]
    fn patterns_are_matched_and_bounded() {
        let m = |p: &str, s: &str| Pattern::parse(p).unwrap().matches(s);
        assert!(m("/a(/.*)?", "/a") && m("/a(/.*)?", "/a/b/c") && !m("/a(/.*)?", "/ab"));
        assert!(m("/a[0-9]+", "/a12") && !m("/a[0-9]+", "/a") && !m("/a[^/]b", "/a/b"));
        assert!(m("/a(/.*?)/b", "/a/x/b") && !m("/a(/.*?)/b", "/a/x"));
        assert!(m("/(x|yz)*q", "/xyzxq") && !m("/(x|yz)*q", "/yq"));
        assert!(m("/a\\.b", "/a.b") && !m("/a\\.b", "/axb") && m("/a.b", "/axb"));
        assert!(m("/(a?)*b", "/aab") && m("/(a*)*b", "/b"));
        for bad in ["/a**", "/a)", "/[a", "/a\\", "^/a", "/a$", "/a{2}", "/a*+"] {
            assert!(Pattern::parse(bad).is_none(), "{bad}");
        }
        let p = Pattern::parse("/srv/a.c").unwrap();
        assert_eq!((p.prefix().as_str(), p.literal()), ("/srv/a", None));
        // A pattern with very many ways ends, and counts as a match.
        let many = format!("/{}", "(a|a?|(a|b)*)*".repeat(40));
        let _ = Pattern::parse(&many)
            .unwrap()
            .matches("/aaaaaaaaaaaaaaaaaaaaaaaab");
    }
}
