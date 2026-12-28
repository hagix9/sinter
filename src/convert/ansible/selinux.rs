//! SELinux rules (v1.25.0, design §5.24): `community.general.sefcontext` →
//! `selinux_fcontext`, `community.general.seport` → `selinux_port`, and a
//! `restorecon` command right after a file context rule → `relabel: true` of
//! that rule. No other command is ever converted.

use super::*;
use crate::selinux_rules::{fixed_path, Ports};

/// `ftype` of the module and `file_type` of the resource.
const FILE_TYPES: &[(&str, &str)] = &[
    ("a", "any"),
    ("f", "file"),
    ("d", "directory"),
    ("l", "link"),
    ("s", "socket"),
    ("p", "pipe"),
    ("c", "char"),
    ("b", "block"),
];

fn res(ty: &'static str, with: Vec<(&'static str, V)>, claim: String, slug: String) -> Res {
    Res {
        id: String::new(),
        ty,
        with,
        notify: Vec::new(),
        depends_on: Vec::new(),
        sensitive: false,
        claim,
        slug,
        implied: false,
        when: None,
    }
}

/// `setype`: a type name. `<<none>>` (no label at all) is none.
fn setype(a: &Args, out: &mut Out) -> Option<String> {
    let t = a
        .get("setype")
        .and_then(as_str)
        .filter(|t| crate::selinux_rules::valid_type(t));
    if a.get("setype").is_some() && t.is_none() {
        out.bad_value("setype");
    }
    t
}

/// The options both modules have: Sinter always loads the changed policy and
/// always looks at the state of SELinux.
fn common(a: &Args, out: &mut Out) {
    if opt_bool(a, "reload", out) == Some(false) {
        out.bad_value("reload");
    }
    if opt_bool(a, "ignore_selinux_state", out) == Some(true) {
        out.bad_value("ignore_selinux_state");
    }
}

pub(super) fn m_sefcontext(a: &Args, out: &mut Out) {
    a.only(
        &[
            "target",
            "path",
            "ftype",
            "setype",
            "state",
            "reload",
            "ignore_selinux_state",
            "substitute",
            "equal",
            "seuser",
            "selevel",
            "serange",
        ],
        out,
    );
    common(a, out);
    let equivalence = a.alias(&["substitute", "equal"], out).is_some();
    if equivalence {
        out.reasons.push(uncv(
            "selinux_equivalence",
            Some("substitute makes one path count as another; selinux_fcontext declares the type of a path pattern only"),
        ));
    }
    for k in ["seuser", "selevel", "serange"] {
        if a.get(k).is_some() {
            out.reasons.push(uncv(
                "selinux_type_only",
                Some(&format!(
                    "{}: selinux_fcontext declares the type, not the SELinux user or level",
                    k
                )),
            ));
        }
    }
    let target = match a.alias(&["target", "path"], out).map(as_str) {
        None => {
            out.missing("target");
            None
        }
        Some(None) => {
            out.bad_value("target");
            None
        }
        Some(t) => t,
    };
    let kind = match a.get("ftype").map(as_str) {
        None => Some("any"),
        Some(f) => {
            let k = FILE_TYPES
                .iter()
                .find(|(l, _)| f.as_deref() == Some(*l))
                .map(|(_, k)| *k);
            if k.is_none() {
                out.bad_value("ftype");
            }
            k
        }
    };
    let setype = setype(a, out);
    let state = present_absent(a, out);
    if state == Some("present") && a.get("setype").is_none() && !equivalence {
        out.missing("setype");
    }
    let (Some(target), Some(kind), Some(state), false) = (target, kind, state, out.failed()) else {
        return;
    };
    let mut with = vec![("target", V::S(target.clone()))];
    if kind != "any" {
        with.push(("file_type", V::S(kind.into())));
    }
    match setype {
        Some(t) if state == "present" => {
            with.push(("setype", V::S(t)));
            out.reasons.push(part(
                "selinux_target_of_policy_refused",
                Some("a local rule goes before the rules of the policy. When the policy has rules of another type for the target or something in it, or the target reaches a .ssh directory, Ansible covers them; Sinter refuses in plan and changes nothing. For a directory of its own, such as /srv/app(/.*)?, the result is the same"),
            ));
            out.note("selinux_existing_files");
        }
        // Ansible removes the rule whatever its type is, as Sinter does.
        t => {
            with.push(("state", V::S("absent".into())));
            if t.is_none() {
                out.reasons.push(part(
                    "selinux_equivalence_not_removed",
                    Some("without setype Ansible also removes a substitution (equivalence) of this path; Sinter removes the local rule only"),
                ));
            }
        }
    }
    let slug = fixed_path(&target);
    let claim = format!("selinux_fcontext:{}\n{}", target, kind);
    out.res.push(res("selinux_fcontext", with, claim, slug));
}

pub(super) fn m_seport(a: &Args, out: &mut Out) {
    a.only(
        &[
            "ports",
            "proto",
            "setype",
            "state",
            "reload",
            "ignore_selinux_state",
            "local",
        ],
        out,
    );
    common(a, out);
    let state = present_absent(a, out);
    let local = opt_bool(a, "local", out).unwrap_or(false);
    // With `present` Ansible would then repeat a rule of the policy locally.
    if local && state == Some("present") {
        out.bad_value("local");
    }
    let proto = match a.get("proto").map(as_str) {
        None => {
            out.missing("proto");
            None
        }
        Some(p) => match p.as_deref() {
            Some("tcp") => Some("tcp"),
            Some("udp") => Some("udp"),
            _ => {
                out.bad_value("proto");
                None
            }
        },
    };
    let setype = setype(a, out);
    if a.get("setype").is_none() {
        out.missing("setype");
    }
    // A number, a text with commas, or a list of both.
    let one = |n: &Node| match as_text_or_int(n) {
        Some(V::I(i)) => Some(i.to_string()),
        Some(V::S(s)) => Some(s),
        _ => None,
    };
    let texts: Option<Vec<String>> = match a.get("ports") {
        None => {
            out.missing("ports");
            return;
        }
        Some(Node::Seq {
            items,
            tagged: false,
            ..
        }) => items.iter().map(one).collect(),
        Some(n) => one(n).map(|s| s.split(',').map(str::to_string).collect()),
    };
    let ports: Option<Vec<Ports>> =
        texts.and_then(|l| l.iter().map(|p| Ports::parse(p)).collect::<Option<_>>());
    let ports = ports.filter(|l| !l.is_empty());
    if ports.is_none() {
        out.bad_value("ports");
    }
    let (Some(ports), Some(proto), Some(setype), Some(state), false) =
        (ports, proto, setype, state, out.failed())
    else {
        return;
    };
    if state == "present" {
        out.reasons.push(part(
            "selinux_port_of_policy_refused",
            Some("when the policy itself gives the port to another type (for example 8080 to http_cache_port_t), Ansible covers that with a local rule; Sinter refuses in plan and changes nothing. For any other port the result is the same"),
        ));
    } else {
        out.reasons.push(part(
            "selinux_port_absent_any_type",
            Some("Ansible removes the port only from the type the task names; Sinter removes the local rule of the port whatever its type is. Check it with semanage port -l -C"),
        ));
    }
    for p in ports {
        let text = p.text();
        let mut with = vec![
            (
                "port",
                if p.low == p.high {
                    V::I(p.low.into())
                } else {
                    V::S(text.clone())
                },
            ),
            ("protocol", V::S(proto.into())),
        ];
        with.push(if state == "present" {
            ("setype", V::S(setype.clone()))
        } else {
            ("state", V::S("absent".into()))
        });
        out.res.push(res(
            "selinux_port",
            with,
            format!("selinux_port:{}\n{}", proto, text),
            format!("{}-{}", proto, text),
        ));
    }
}

/// Said for a `restorecon` command that stays unconverted.
pub(super) const RESTORECON_HINT: &str = "a command is not converted. To label existing files, set relabel: true on the selinux_fcontext resource of the tree; the converter does it itself only for restorecon -R (with -i, -v, -x) of exactly the tree of the sefcontext task right before it";

/// The module and arguments of a task that runs `restorecon`, as words.
pub(super) fn restorecon_words(module: &str, args: &Node) -> Option<Vec<String>> {
    let m = module.strip_prefix("ansible.builtin.").unwrap_or(module);
    if m != "command" && m != "shell" {
        return None;
    }
    let split = |n: &Node| as_str(n).map(|s| s.split_whitespace().map(str::to_string).collect());
    let words: Vec<String> = match args {
        // Any argument beside the command itself (creates, chdir) changes it.
        Node::Map { entries, .. } => match entries.as_slice() {
            [(k, v)] if k == "cmd" => split(v),
            [(k, v)] if k == "argv" => as_str_list(v),
            _ => None,
        },
        n => split(n),
    }?;
    matches!(
        words.first()?.as_str(),
        "restorecon" | "/sbin/restorecon" | "/usr/sbin/restorecon"
    )
    .then_some(words)
}

/// The tree a recursive `restorecon` labels and whether it stays on one file
/// system; `None` for any option that does more or less than `relabel`.
pub(super) fn restorecon_tree(words: &[String]) -> Option<(String, bool)> {
    let (mut recursive, mut one_fs, mut path) = (false, false, None);
    for w in words.iter().skip(1) {
        match w.strip_prefix('-') {
            Some(o) if path.is_none() && !o.is_empty() => {
                for c in o.chars() {
                    match c {
                        'R' | 'r' => recursive = true,
                        'x' => one_fs = true,
                        'i' | 'v' => {}
                        _ => return None,
                    }
                }
            }
            _ if path.is_none() => path = Some(w),
            _ => return None,
        }
    }
    let path = path?.trim_end_matches('/');
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-');
    (recursive && path.starts_with('/') && path.bytes().all(plain))
        .then(|| (path.to_string(), one_fs))
}

/// `rule` with `relabel: true`, when `restorecon` ran on exactly its tree.
pub(super) fn with_relabel(rule: &Res, tree: &str) -> Option<Res> {
    let same = rule.ty == "selinux_fcontext"
        && !rule.with.iter().any(|(k, _)| *k == "relabel")
        && rule
            .with
            .iter()
            .any(|(k, v)| *k == "target" && matches!(v, V::S(t) if fixed_path(t) == tree));
    same.then(|| {
        let mut r = rule.clone();
        r.with.push(("relabel", V::B(true)));
        r
    })
}
