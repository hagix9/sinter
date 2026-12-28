//! Other ways to write the same task (design §4.5–§4.8): `key=value`
//! arguments, plain blocks, symbolic modes and conditions on the OS.

use super::*;

/// `key=value …` arguments as the map Ansible's `parse_kv` makes of them;
/// `None` when the text is not certainly read the same way (free text, a
/// backslash, a tab, quotes inside a value, a key given twice).
pub(super) fn key_value_arguments(text: &str, line: usize) -> Option<Node> {
    if text.contains(['\\', '\t', '\r', '\0']) || text.contains("{%") || text.contains("{#") {
        return None;
    }
    let mut entries: Vec<(String, Node)> = Vec::new();
    let mut rest = text.trim_matches([' ', '\n']);
    while !rest.is_empty() {
        let (key, after) = rest.split_once('=')?;
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            || entries.iter().any(|(k, _)| k == key)
        {
            return None;
        }
        let (value, after) = match after.chars().next() {
            Some(q @ ('"' | '\'')) => {
                let (v, after) = after[1..].split_once(q)?;
                (v, after)
            }
            _ => after.split_at(word_end(after)?),
        };
        // A quoted value ends its word.
        if value.contains('\n') || !(after.is_empty() || after.starts_with([' ', '\n'])) {
            return None;
        }
        // Every value is a text to Ansible. A mode keeps its quotes ("644" is
        // octal); a boolean or a number is refused where a text is needed.
        let style = match classify_plain(value) {
            Plain::Bool(_) | Plain::Decimal(_) if key != "mode" => Style::Plain,
            _ => Style::Quoted,
        };
        entries.push((
            key.to_string(),
            Node::Scalar {
                text: value.to_string(),
                style,
                tagged: false,
                line,
            },
        ));
        rest = after.trim_start_matches([' ', '\n']);
    }
    (!entries.is_empty()).then_some(Node::Map {
        entries,
        tagged: false,
        line,
    })
}

/// Where an unquoted value ends: at the first blank outside `{{ … }}`.
fn word_end(s: &str) -> Option<usize> {
    let mut at = 0;
    loop {
        let rest = &s[at..];
        let blank = rest.find([' ', '\n']).unwrap_or(rest.len());
        match rest.find("{{").filter(|i| *i < blank) {
            Some(i) => at += i + rest[i..].find("}}")? + 2,
            None => {
                // A quote inside a word joins it with what follows.
                let word = &rest[..blank];
                return (!word.contains(['"', '\''])).then_some(at + blank);
            }
        }
    }
}

/// A symbolic mode that sets user, group and others with `=` and so does not
/// depend on the mode a file has: `u=rw,g=r,o=r`, `a=rx`. `None`: any other
/// (`+`, `-`, `X`, a class left out).
pub(super) fn absolute_symbolic_mode(s: &str) -> Option<u32> {
    let mut bits: [Option<u32>; 3] = [None; 3];
    for part in s.split(',') {
        let (who, perms) = part.split_once('=')?;
        let who = if who == "a" { "ugo" } else { who };
        let mut v = 0;
        for p in perms.chars() {
            v |= match p {
                'r' => 4,
                'w' => 2,
                'x' => 1,
                _ => return None,
            };
        }
        if who.is_empty() {
            return None;
        }
        for w in who.chars() {
            bits["ugo".find(w)?] = Some(v);
        }
    }
    Some(bits[0]? << 6 | bits[1]? << 3 | bits[2]?)
}

/// The keywords a block hands to its tasks unchanged.
const BLOCK_INHERITED: &[&str] = &[
    "become",
    "become_user",
    "become_method",
    "ignore_errors",
    "no_log",
    "tags",
    "when",
];

/// The tasks of a block with only inherited keywords, each with those
/// keywords as Ansible applies them; `None` when the block has `rescue`,
/// `always` or any other keyword.
pub(super) fn block_tasks(m: &[(String, Node)]) -> Option<Vec<Node>> {
    let plain = |(k, v): &(String, Node)| {
        matches!(k.as_str(), "name" | "block")
            || (BLOCK_INHERITED.contains(&k.as_str()) && !v.any_tagged())
    };
    if !m.iter().all(plain) {
        return None;
    }
    let list = |n: &Node| match n {
        Node::Seq { items, .. } => items.clone(),
        n => vec![n.clone()],
    };
    get(m, "block")?
        .as_seq()?
        .iter()
        .map(|t| {
            let mut entries = t.as_map()?.to_vec();
            for (k, v) in m.iter().filter(|(k, _)| *k != "name" && *k != "block") {
                match entries.iter_mut().find(|(n, _)| n == k) {
                    None => entries.push((k.clone(), v.clone())),
                    // Both apply; the block's condition comes first.
                    Some((_, own)) if k == "when" || k == "tags" => {
                        let mut items = list(v);
                        items.extend(list(own));
                        *own = Node::Seq {
                            items,
                            tagged: own.any_tagged(),
                            line: own.line(),
                        };
                    }
                    Some(_) => {}
                }
            }
            Some(Node::Map {
                entries,
                tagged: false,
                line: t.line(),
            })
        })
        .collect()
}

/// `ansible_distribution` names whose `ID` in `/etc/os-release` is known.
const DISTRIBUTIONS: &[(&str, &str)] = &[
    ("AlmaLinux", "almalinux"),
    ("CentOS", "centos"),
    ("Debian", "debian"),
    ("Fedora", "fedora"),
    ("OracleLinux", "ol"),
    ("RedHat", "rhel"),
    ("Rocky", "rocky"),
    ("Ubuntu", "ubuntu"),
];

/// A `when` that only compares the OS family, the distribution or its major
/// version with a literal: one condition, or several joined with `and` and
/// `or`, or a list. Returns the Sinter expression and the note codes.
/// `None`: anything else.
pub(super) fn os_condition(n: &Node) -> Option<(String, Vec<&'static str>)> {
    let mut notes = Vec::new();
    let conditions = as_str_or_list(n)?;
    let mut out = Vec::new();
    for c in &conditions {
        let alternatives: Vec<String> = c
            .split(" or ")
            .map(|a| {
                let terms: Option<Vec<String>> = a
                    .split(" and ")
                    .map(|t| os_term(t.trim_matches(' '), &mut notes))
                    .collect();
                Some(terms?.join(" && "))
            })
            .collect::<Option<_>>()?;
        let s = alternatives.join(" || ");
        out.push(if alternatives.len() > 1 && conditions.len() > 1 {
            format!("({})", s)
        } else {
            s
        });
    }
    (!out.is_empty()).then(|| (out.join(" && "), notes))
}

fn os_term(t: &str, notes: &mut Vec<&'static str>) -> Option<String> {
    // The longer operators first.
    let (left, op, right) = ["==", "!=", ">=", "<=", ">", "<"]
        .iter()
        .find_map(|op| t.split_once(op).map(|(l, r)| (l, *op, r)))?;
    let (left, right) = (left.trim_matches(' '), right.trim_matches(' '));
    let (left, int) = match left.split_once('|') {
        Some((l, f)) if f.trim_matches(' ') == "int" => (l.trim_matches(' '), true),
        Some(_) => return None,
        None => (left, false),
    };
    let fact = left.strip_prefix("ansible_").and_then(|l| {
        l.strip_prefix("facts.")
            .or_else(|| l.strip_prefix("facts['")?.strip_suffix("']"))
            .or_else(|| l.strip_prefix("facts[\"")?.strip_suffix("\"]"))
            .or(Some(l))
    })?;
    let text = ['\'', '"']
        .iter()
        .find_map(|q| right.strip_prefix(*q)?.strip_suffix(*q));
    let equality = matches!(op, "==" | "!=");
    let mut note = |c| {
        if !notes.contains(&c) {
            notes.push(c)
        }
    };
    match (fact, int, text) {
        ("os_family", false, Some(f)) if equality => {
            let family = match f {
                "RedHat" => "redhat",
                "Debian" => "debian",
                _ => return None,
            };
            note("when_os_family");
            Some(format!("facts.os.family {} '{}'", op, family))
        }
        ("distribution", false, Some(d)) if equality => {
            let (_, id) = DISTRIBUTIONS.iter().find(|(n, _)| *n == d)?;
            note("when_os_release");
            Some(format!("facts.os.id {} '{}'", op, id))
        }
        // Ansible's value is a text: without `int` only the equality with a
        // text means what it says.
        ("distribution_major_version", _, _) => {
            let number = match (int, text) {
                (true, None) => right,
                (false, Some(v)) if equality => v,
                _ => return None,
            };
            let ok = (1..=4).contains(&number.len())
                && number.bytes().all(|b| b.is_ascii_digit())
                && !number.starts_with('0');
            note("when_os_release");
            ok.then(|| format!("facts.os.version_major {} {}", op, number))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(s: &str) -> Option<Vec<(String, String)>> {
        match key_value_arguments(s, 1)? {
            Node::Map { entries, .. } => Some(
                entries
                    .into_iter()
                    .map(|(k, v)| match v {
                        Node::Scalar { text, .. } => (k, text),
                        _ => unreachable!(),
                    })
                    .collect(),
            ),
            _ => None,
        }
    }

    #[test]
    fn key_value_arguments_are_split_as_ansible_splits_them() {
        let one = |k: &str, v: &str| (k.to_string(), v.to_string());
        assert_eq!(
            kv("name=httpd  state=present\n").unwrap(),
            [one("name", "httpd"), one("state", "present")]
        );
        assert_eq!(
            kv("dest=/etc/{{ item.name }}.conf mode='0644' line=\"a = b\"").unwrap(),
            [
                one("dest", "/etc/{{ item.name }}.conf"),
                one("mode", "0644"),
                one("line", "a = b")
            ]
        );
        assert_eq!(kv("line=a=b").unwrap(), [one("line", "a=b")]);
        assert_eq!(kv("line=").unwrap(), [one("line", "")]);
        for bad in [
            "",
            "httpd",
            "name=httpd extra",
            "extra name=httpd",
            "name=a name=b",
            "line='a' 'b'",
            "line='a'b",
            "line=a'b c'",
            "line='open",
            "path={{ open",
            r"line=a\=b",
            "line=a\tb=c",
            "line='a\nb'",
            "{% if x %}name=a{% endif %}",
            "Name=a",
        ] {
            assert!(kv(bad).is_none(), "{:?}", bad);
        }
    }

    #[test]
    fn only_absolute_symbolic_modes_have_one_value() {
        for (s, want) in [
            ("u=rw,g=r,o=r", 0o644),
            ("u=rwx,g=rx,o=", 0o750),
            ("a=rx", 0o555),
            ("ug=rw,o=r", 0o664),
            ("a=r,u=rw", 0o644),
        ] {
            assert_eq!(absolute_symbolic_mode(s), Some(want), "{}", s);
        }
        for s in [
            "u=rw,g=r",
            "u+rw,g=r,o=r",
            "u=rw,g-wx,o=r",
            "=r",
            "a=rX",
            "u=rws,g=r,o=r",
            "u=g,g=r,o=r",
            "u=rw+x,g=r,o=r",
            "x=r,a=r",
            "0644",
            "preserve",
            "",
        ] {
            assert_eq!(absolute_symbolic_mode(s), None, "{}", s);
        }
    }

    #[test]
    fn conditions_on_the_os_only() {
        let c = |s: &str| {
            os_condition(&Node::Scalar {
                text: s.into(),
                style: Style::Quoted,
                tagged: false,
                line: 1,
            })
            .map(|x| x.0)
        };
        assert_eq!(
            c("ansible_facts['distribution'] == 'CentOS' and ansible_distribution_major_version | int >= 8"),
            Some("facts.os.id == 'centos' && facts.os.version_major >= 8".into())
        );
        assert_eq!(
            c("ansible_facts.distribution_major_version != \"7\""),
            Some("facts.os.version_major != 7".into())
        );
        for s in [
            // A text is never equal to a number in Jinja2.
            "ansible_distribution_major_version == 7",
            "ansible_distribution_major_version >= '7'",
            "ansible_distribution_major_version|int == '7'",
            "ansible_distribution_major_version|int == 08",
            "ansible_distribution == 'Amazon'",
            "ansible_distribution|lower == 'centos'",
            "ansible_distribution > 'CentOS'",
            "ansible_distribution_version == '9.4'",
            "not ansible_distribution == 'CentOS'",
            "(ansible_distribution == 'CentOS')",
            "distribution == 'CentOS'",
            "",
        ] {
            assert_eq!(c(s), None, "{}", s);
        }
    }
}
