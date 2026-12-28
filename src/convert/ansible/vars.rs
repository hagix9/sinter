//! Literal references and loops (design §4.3): `{{ name }}`,
//! `{{ name.key }}` and `{{ name['key'] }}` where `name` is the loop variable
//! of a literal list or a literal play variable. This is a lookup in the
//! playbook text, not a Jinja2 evaluation: a filter, an operator, a call, a
//! test, a `{% %}` or `{# #}` and every name that is not certainly the literal
//! written in the playbook leave the task unconverted.
//!
//! A value is taken over only when every Ansible version reads the result the
//! same way (template results are text in ansible-core up to 2.18 and keep
//! their type from 2.19 on).

use super::*;

/// Most iterations of all loops of a playbook together.
pub(super) const MAX_ITERATIONS: usize = 2000;
/// Most text (bytes) and nodes that references may produce in a playbook.
const MAX_EXPANSION: usize = 4 * 1024 * 1024;
/// Deepest chain of variables that name each other.
const MAX_REF_DEPTH: usize = 8;

/// Names Ansible or Jinja2 give a meaning of their own.
const RESERVED: &[&str] = &[
    "true",
    "false",
    "none",
    "True",
    "False",
    "None",
    "and",
    "or",
    "not",
    "in",
    "is",
    "if",
    "else",
    "vars",
    "hostvars",
    "groups",
    "group_names",
    "play_hosts",
    "playbook_dir",
    "inventory_dir",
    "inventory_file",
    "inventory_hostname",
    "inventory_hostname_short",
    "role_name",
    "role_path",
    "omit",
    "environment",
    "lookup",
    "query",
    "q",
    "now",
    "undef",
    "range",
    "dict",
    "lipsum",
    "cycler",
    "joiner",
    "namespace",
];

/// Attributes of a Python dict: Jinja2 finds the method before the key.
const DICT_METHODS: &[&str] = &[
    "clear",
    "copy",
    "fromkeys",
    "get",
    "items",
    "keys",
    "pop",
    "popitem",
    "setdefault",
    "update",
    "values",
];

/// The names a reference can use, and what is left of the budget.
#[derive(Default)]
pub(super) struct Scope {
    play: BTreeMap<String, Node>,
    /// Why play variables are not resolved at all.
    blocked: Option<&'static str>,
    /// The loop variable of the current iteration.
    item: Option<(String, Node)>,
    used: usize,
    pub(super) iterations: usize,
    /// A play variable was resolved since this was last cleared.
    pub(super) used_play_var: bool,
    /// Every absolute path the play names, as written.
    paths: BTreeSet<String>,
}

fn ident(s: &str) -> bool {
    s.len() <= 128
        && s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// A name that says its value is a secret: never copied into a recipe.
fn secret_name(s: &str) -> bool {
    let s = s.to_ascii_lowercase();
    [
        "passw",
        "passphrase",
        "secret",
        "token",
        "credential",
        "private_key",
        "privatekey",
        "api_key",
        "apikey",
        "access_key",
        "vault",
    ]
    .iter()
    .any(|w| s.contains(w))
        || s.split('_').any(|w| w == "pass" || w == "pwd")
}

/// `name`, `name.key` and `name['key']`: the parts, and whether each was
/// written with a dot. `None`: anything else.
fn reference(expr: &str) -> Option<Vec<(String, bool)>> {
    let e = expr.trim_matches(' ');
    let end = e.find(['.', '[']).unwrap_or(e.len());
    let mut parts = vec![(e[..end].to_string(), false)];
    let mut rest = &e[end..];
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix('.') {
            let end = r.find(['.', '[']).unwrap_or(r.len());
            parts.push((r[..end].to_string(), true));
            rest = &r[end..];
        } else {
            let r = rest.strip_prefix('[')?;
            let quote = r.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
            let (key, after) = r[1..].split_once(quote)?;
            parts.push((key.to_string(), false));
            rest = after.strip_prefix(']')?;
        }
    }
    parts.iter().all(|(p, _)| ident(p)).then_some(parts)
}

/// Text and `{{ … }}` expressions, in order. `None`: other Jinja2 syntax.
fn segments(s: &str) -> Option<Vec<(bool, &str)>> {
    if s.contains("{%") || s.contains("{#") {
        return None;
    }
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find("{{") {
        if i > 0 {
            out.push((false, &rest[..i]));
        }
        let inner = &rest[i + 2..];
        let j = inner.find("}}")?;
        out.push((true, &inner[..j]));
        rest = &inner[j + 2..];
    }
    if !rest.is_empty() {
        out.push((false, rest));
    }
    Some(out)
}

/// Whether ansible-core up to 2.18 could read the text of a template result
/// as a Python literal instead of a string (it tries when the text starts
/// with `[` or `{` or is `True`/`False`). An INI text (`[section]` on the
/// first line and a setting below) is not one.
fn python_literal(s: &str) -> bool {
    let t = s.trim();
    if matches!(t, "True" | "False") {
        return true;
    }
    if !t.starts_with(['[', '{']) {
        return false;
    }
    let mut lines = t.lines();
    let first = lines.next().unwrap_or_default().trim_end();
    let header = first
        .strip_prefix('[')
        .and_then(|f| f.strip_suffix(']'))
        .is_some_and(|f| !f.contains(['[', ']', '{', '}', '#']));
    let more = lines.any(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'));
    !(header && more)
}

fn quoted(text: String, line: usize) -> Node {
    Node::Scalar {
        text,
        style: Style::Quoted,
        tagged: false,
        line,
    }
}

impl Scope {
    /// The literal variables of the converted play. `earlier_import`: an
    /// imported playbook runs before the play.
    pub(super) fn of_play(m: &[(String, Node)], earlier_import: bool) -> Scope {
        let mut s = Scope::default();
        if let Some(vm) = get(m, "vars").and_then(Node::as_map) {
            for (k, v) in vm {
                s.play.insert(k.clone(), v.clone());
            }
        }
        // Everything that sets a variable over play vars, or that is not
        // read here and might.
        if earlier_import {
            s.blocked = Some("an imported playbook that runs first can set variables");
        }
        if get(m, "vars_files").is_some() {
            s.blocked = Some("vars_files can override play vars");
        }
        if get(m, "roles").is_some_and(|r| r.as_seq().is_none_or(|l| !l.is_empty())) {
            s.blocked = Some("a role can override play vars");
        }
        for k in ["pre_tasks", "tasks", "post_tasks", "handlers"] {
            if let Some(l) = get(m, k) {
                s.scan(l);
                s.scan_paths(l);
            }
        }
        s
    }

    fn scan(&mut self, list: &Node) {
        for t in list.as_seq().unwrap_or(&[]) {
            for (k, v) in t.as_map().unwrap_or(&[]) {
                let short = k.rsplit('.').next().unwrap_or(k);
                if INCLUDE_KEYS.contains(&k.as_str()) {
                    self.blocked = Some("an included file or role can override play vars");
                } else if matches!(short, "set_fact" | "include_vars") {
                    self.blocked = Some("set_fact or include_vars can override play vars");
                } else if matches!(k.as_str(), "action" | "local_action") {
                    self.blocked = Some("an action that is not read can override play vars");
                } else if k == "register" {
                    match as_str(v) {
                        Some(n) => {
                            self.play.remove(&n);
                        }
                        None => self.blocked = Some("a registered name is not a plain name"),
                    }
                } else if matches!(k.as_str(), "block" | "rescue" | "always") {
                    self.scan(v);
                }
            }
        }
    }

    fn scan_paths(&mut self, n: &Node) {
        match n {
            Node::Scalar { text, .. } => {
                // Also the values of `key=value` arguments and words of a command.
                for w in text.split([' ', '\n', '\t', '=', '"', '\'']) {
                    if w.starts_with('/') {
                        self.paths.insert(w.to_string());
                    }
                }
            }
            Node::Seq { items, .. } => items.iter().for_each(|i| self.scan_paths(i)),
            Node::Map { entries, .. } => entries.iter().for_each(|(_, v)| self.scan_paths(v)),
        }
    }

    /// Whether the play names a path below `dir`, so that `dir` is a directory.
    pub(super) fn names_below(&self, dir: &str) -> bool {
        let below = format!("{}/", dir);
        self.paths.iter().any(|p| p.starts_with(&below))
    }

    pub(super) fn set_item(&mut self, item: Option<(String, Node)>) {
        self.item = item;
    }

    fn spend(&mut self, n: usize) -> std::result::Result<(), String> {
        self.used = self.used.saturating_add(n);
        if self.used > MAX_EXPANSION {
            return Err("the resolved values are too large".into());
        }
        Ok(())
    }

    /// The node with every reference replaced by its literal; `Err` holds
    /// why it cannot be (names only, never a value).
    pub(super) fn resolve(&mut self, n: &Node) -> std::result::Result<Node, String> {
        self.resolve_at(n, 0)
    }

    fn resolve_at(&mut self, n: &Node, depth: usize) -> std::result::Result<Node, String> {
        self.spend(1)?;
        if n.tagged() {
            return Err("a tagged value (for example !vault) is never read".into());
        }
        match n {
            Node::Scalar { text, line, .. } => {
                if !has_jinja(text) {
                    self.spend(text.len())?;
                    return Ok(n.clone());
                }
                let segs = segments(text)
                    .ok_or("a Jinja2 statement or comment is not evaluated".to_string())?;
                if let [(true, e)] = segs[..] {
                    return self.lookup(e, *line, depth);
                }
                let mut s = String::new();
                for (is_expr, t) in segs {
                    if !is_expr {
                        s.push_str(t);
                        continue;
                    }
                    match self.lookup(t, *line, depth)? {
                        // Jinja2 writes a boolean as Python does.
                        Node::Scalar { text, style, .. }
                            if style != Style::Plain
                                || !matches!(classify_plain(&text), Plain::Bool(_)) =>
                        {
                            s.push_str(&text)
                        }
                        _ => {
                            return Err(
                                "a list, map or boolean inside a text is not converted".into()
                            )
                        }
                    }
                    self.spend(s.len())?;
                    if s.len() > ayaml::MAX_SCALAR {
                        return Err("the resolved values are too large".into());
                    }
                }
                if python_literal(&s) {
                    return Err("the resolved text looks like a Python literal".into());
                }
                Ok(quoted(s, *line))
            }
            Node::Seq { items, line, .. } => Ok(Node::Seq {
                items: items
                    .iter()
                    .map(|i| self.resolve_at(i, depth))
                    .collect::<std::result::Result<_, _>>()?,
                tagged: false,
                line: *line,
            }),
            Node::Map { entries, line, .. } => {
                let mut out = Vec::with_capacity(entries.len());
                for (k, v) in entries {
                    if has_jinja(k) {
                        return Err("Jinja2 in a key is not converted".into());
                    }
                    out.push((k.clone(), self.resolve_at(v, depth)?));
                }
                Ok(Node::Map {
                    entries: out,
                    tagged: false,
                    line: *line,
                })
            }
        }
    }

    /// The literal one expression names: a text, a decimal integer, a
    /// boolean, or a list or map of such values.
    fn lookup(
        &mut self,
        expr: &str,
        line: usize,
        depth: usize,
    ) -> std::result::Result<Node, String> {
        let parts = reference(expr).ok_or(
            "only {{ name }}, {{ name.key }} and {{ name['key'] }} are resolved, no filter or expression"
                .to_string(),
        )?;
        let shown: String = parts
            .iter()
            .map(|(p, _)| p.as_str())
            .collect::<Vec<_>>()
            .join(".");
        let shown = format!("{{{{ {} }}}}", shown);
        if parts.iter().any(|(p, _)| secret_name(p)) {
            return Err(format!(
                "{} is named like a secret; use a Sinter secret instead",
                shown
            ));
        }
        if depth >= MAX_REF_DEPTH {
            return Err(format!("{} names other variables too deeply", shown));
        }
        let name = parts[0].0.as_str();
        let unknown = || format!("{} is not a literal of the play", shown);
        let (mut at, from_play) = match &self.item {
            Some((n, v)) if n == name => (v, false),
            _ if RESERVED.contains(&name) => return Err(unknown()),
            _ => match (self.play.get(name), self.blocked) {
                (Some(_), Some(why)) => return Err(format!("{}: {}", shown, why)),
                (Some(v), None) => (v, true),
                (None, _) => return Err(unknown()),
            },
        };
        let mut keys = parts[1..].iter();
        if parts[1..]
            .iter()
            .any(|(k, dotted)| *dotted && DICT_METHODS.contains(&k.as_str()))
        {
            return Err(format!("{} names a method in Jinja2", shown));
        }
        let mut rest = None;
        for (key, _) in keys.by_ref() {
            if matches!(at, Node::Scalar { .. }) {
                rest = Some(key);
                break;
            }
            at = at.as_map().and_then(|m| get(m, key)).ok_or_else(unknown)?;
        }
        let mut node = at.clone();
        // The value is itself a reference to a map: look the other keys up there.
        for (key, _) in rest
            .into_iter()
            .map(|k| (k, false))
            .chain(keys.map(|(k, _)| (k, false)))
        {
            node = self.resolve_at(&node, depth + 1)?;
            node = node
                .as_map()
                .and_then(|m| get(m, key))
                .cloned()
                .ok_or_else(unknown)?;
        }
        let v = self.resolve_at(&node, depth + 1)?;
        self.used_play_var |= from_play;
        match v {
            Node::Scalar { text, style, .. } => match (style, classify_plain(&text)) {
                (Style::Plain, Plain::Decimal(_) | Plain::Bool(_)) => Ok(Node::Scalar {
                    text,
                    style,
                    tagged: false,
                    line,
                }),
                (Style::Plain, Plain::Str) | (Style::Quoted | Style::Block, _) => {
                    if python_literal(&text) {
                        return Err(format!("{} looks like a Python literal", shown));
                    }
                    Ok(quoted(text, line))
                }
                _ => Err(format!(
                    "{} is neither a text, a decimal integer nor a boolean (quote it)",
                    shown
                )),
            },
            other => Ok(other),
        }
    }

    /// The text of a template whose every expression is a literal reference
    /// (`used_play_var` tells whether a play variable was used). `Err` lists
    /// what it needs besides: names only.
    pub(super) fn render(&mut self, text: &str) -> std::result::Result<String, String> {
        self.used_play_var = false;
        let mut needs: Vec<String> = Vec::new();
        let mut need = |s: String| {
            if !needs.contains(&s) {
                needs.push(s)
            }
        };
        if text.contains("{%") {
            need("statements ({% … %})".into());
        }
        if text.contains("{#") {
            need("comments ({# … #})".into());
        }
        let mut o = String::new();
        let mut rest = text;
        while let Some(i) = rest.find("{{") {
            o.push_str(&rest[..i]);
            let Some((expr, after)) = rest[i + 2..].split_once("}}") else {
                need("an expression without an end".into());
                break;
            };
            rest = after;
            match self.lookup(expr, 1, 0) {
                Ok(Node::Scalar { text, style, .. })
                    if style != Style::Plain
                        || !matches!(classify_plain(&text), Plain::Bool(_)) =>
                {
                    self.spend(text.len())?;
                    o.push_str(&text);
                }
                _ => need(match reference(expr) {
                    Some(p) => {
                        let p: Vec<String> = p.into_iter().map(|(p, _)| p).collect();
                        format!("{{{{ {} }}}}", p.join("."))
                    }
                    None => "expressions or filters".into(),
                }),
            }
        }
        o.push_str(rest);
        if needs.is_empty() {
            return Ok(o);
        }
        let more = needs.len().saturating_sub(8);
        needs.truncate(8);
        Err(format!(
            "the template uses {}{}; write a template resource with recipe variables",
            needs.join(", "),
            if more > 0 {
                format!(" and {} more", more)
            } else {
                String::new()
            }
        ))
    }

    /// The iterations of a task's loop: `None` without a loop, else the loop
    /// variable's name and its values.
    #[allow(clippy::type_complexity)]
    pub(super) fn iterations(
        &mut self,
        m: &[(String, Node)],
    ) -> std::result::Result<Option<(String, Vec<Node>)>, String> {
        let loops: Vec<&(String, Node)> = m
            .iter()
            .filter(|(k, _)| k == "loop" || k.starts_with("with_"))
            .collect();
        let (key, list) = match loops[..] {
            [] if get(m, "loop_control").is_some() => return Err("loop_control".into()),
            [] => return Ok(None),
            [(k, v)] => (k.as_str(), v),
            _ => return Err("more than one loop keyword".into()),
        };
        let mut var = "item".to_string();
        if let Some(c) = get(m, "loop_control") {
            for (k, v) in c.as_map().ok_or("loop_control")? {
                match k.as_str() {
                    "label" => {} // only what Ansible prints
                    "loop_var" => {
                        var = as_str(v)
                            .filter(|s| ident(s) && !RESERVED.contains(&s.as_str()))
                            .ok_or("loop_control.loop_var")?
                    }
                    _ => return Err("loop_control other than label and loop_var".into()),
                }
            }
        }
        self.item = None;
        // `{{ name | dict2items }}` is with_dict written with loop.
        let mut dict = key == "with_dict";
        let mut source = list.clone();
        if let ("loop", Node::Scalar { text, .. }) = (key, list) {
            if let Some([(true, e)]) = segments(text).as_deref() {
                if let Some((name, "dict2items")) =
                    e.split_once('|').map(|(a, b)| (a.trim(), b.trim()))
                {
                    dict = true;
                    source = quoted(format!("{{{{ {} }}}}", name), list.line());
                }
            }
        }
        if !dict && !matches!(key, "loop" | "with_items" | "with_list") {
            return Err(key.to_string());
        }
        let v = self
            .resolve(&source)
            .map_err(|e| format!("{}: {}", key, e))?;
        let items = if dict {
            let map = v
                .as_map()
                .ok_or_else(|| format!("{}: not a literal map", key))?;
            let mut out = Vec::new();
            for (k, val) in map {
                if classify_plain(k) != Plain::Str {
                    return Err(format!("{}: a key that is not a text", key));
                }
                out.push(Node::Map {
                    entries: vec![
                        ("key".into(), quoted(k.clone(), val.line())),
                        ("value".into(), val.clone()),
                    ],
                    tagged: false,
                    line: val.line(),
                });
            }
            out
        } else {
            let l = v
                .as_seq()
                .ok_or_else(|| format!("{}: not a literal list", key))?;
            let mut out = Vec::new();
            for i in l {
                match i {
                    // with_items flattens one level.
                    Node::Seq { items, .. } if key == "with_items" => out.extend(items.clone()),
                    i => out.push(i.clone()),
                }
            }
            out
        };
        if items.is_empty() {
            return Err(format!("{}: the list is empty, the task does nothing", key));
        }
        self.iterations += items.len();
        if self.iterations > MAX_ITERATIONS {
            return Err(format!(
                "{}: more than {} iterations in the playbook",
                key, MAX_ITERATIONS
            ));
        }
        Ok(Some((var, items)))
    }
}

/// `ini_file` resources of one task's iterations on the same file become one
/// resource with all settings: a recipe declares each file once. Only when
/// everything but the settings is equal; order is kept, and two settings of
/// the same key are left to the duplicate check.
pub(super) fn merge_ini(res: Vec<Res>, out: &mut Out) -> Vec<Res> {
    fn split(r: &Res) -> (Vec<&(&'static str, V)>, &[V]) {
        let rest = r.with.iter().filter(|(k, _)| *k != "settings").collect();
        let settings = r.with.iter().find_map(|(k, v)| match v {
            V::L(l) if *k == "settings" => Some(l.as_slice()),
            _ => None,
        });
        (rest, settings.unwrap_or(&[]))
    }
    fn names(l: &[V]) -> Vec<(Option<&V>, Option<&V>)> {
        l.iter()
            .map(|s| match s {
                V::M(m) => (
                    m.iter().find(|(k, _)| *k == "section").map(|x| &x.1),
                    m.iter().find(|(k, _)| *k == "key").map(|x| &x.1),
                ),
                _ => (None, None),
            })
            .collect()
    }
    let mut done: Vec<Res> = Vec::new();
    for r in res {
        let slot = (r.ty == "ini_file")
            .then(|| {
                done.iter().position(|d| {
                    let ((a, have), (b, new)) = (split(d), split(&r));
                    d.ty == r.ty
                        && a == b
                        && d.notify == r.notify
                        && names(new).iter().all(|n| !names(have).contains(n))
                })
            })
            .flatten();
        match slot {
            Some(i) => {
                let new = split(&r).1.to_vec();
                if let Some((_, V::L(l))) = done[i].with.iter_mut().find(|(k, _)| *k == "settings")
                {
                    l.extend(new);
                }
                out.note("ini_settings_merged");
            }
            None => done.push(r),
        }
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_are_plain_names_and_keys_only() {
        let p = |s: &str| {
            reference(s).map(|v| v.into_iter().map(|(p, _)| p).collect::<Vec<_>>().join("/"))
        };
        assert_eq!(p(" a "), Some("a".into()));
        assert_eq!(p("a.b['c'][\"d\"].e"), Some("a/b/c/d/e".into()));
        for bad in [
            "", " ", "a b", "a|upper", "a.b()", "a[0]", "a.0", "a['b", "a['b'", "a[b]", "a['b'c']",
            "a-b", "-a-", "a.", ".a", "'a'", "a + b", "a['x y']", "a\n", "a['b']c",
        ] {
            assert_eq!(p(bad), None, "{:?}", bad);
        }
    }

    #[test]
    fn python_literals_are_told_from_ini_texts() {
        for s in [
            "[1, 2]",
            " {'a': 1}",
            "True",
            "[a]",
            "[a]\n# x\n",
            "[[a]]\nb=1",
            "{\n}",
        ] {
            assert!(python_literal(s), "{:?}", s);
        }
        for s in ["", "a", "[main]\nkey=1\n", "true", "a [b]"] {
            assert!(!python_literal(s), "{:?}", s);
        }
    }

    #[test]
    fn secret_names_are_recognised() {
        for s in [
            "db_password",
            "API_TOKEN",
            "root_pass",
            "vault_x",
            "tls_private_key",
        ] {
            assert!(secret_name(s), "{}", s);
        }
        for s in [
            "name",
            "key",
            "pubkey",
            "compass",
            "bypass_proxy",
            "http_port",
        ] {
            assert!(!secret_name(s), "{}", s);
        }
    }
}
