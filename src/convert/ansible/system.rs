//! System data types of v1.22.0 Phase 2-B (design §5.14–§5.18): `hostname`,
//! `timezone`, `modprobe` and `kernel_blacklist` → `kernel_module`,
//! `yum_repository` → `dnf_repository`, `dnf` with `@module:stream` →
//! `dnf_module`, and (§5.18) `seboolean` → `selinux_boolean`.
//!
//! A field is mapped only when both tools give it the same meaning; every
//! other form is unconverted (or partial, naming the missing effect).

use super::*;

fn required_name(a: &Args, out: &mut Out) -> Option<String> {
    account_name(a, out)
}

fn simple_res(ty: &'static str, with: Vec<(&'static str, V)>, claim: String, slug: String) -> Res {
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

/// `hostname` → `hostname`. Ansible's systemd strategy (the one it uses on
/// every host Sinter supports) also sets the transient name when only it
/// differs, and the pretty name; Sinter declares the static name only.
pub(super) fn m_hostname(a: &Args, out: &mut Out) {
    a.only(&["name", "use"], out);
    let name = required_name(a, out);
    if let Some(n) = a.get("use") {
        if as_str(n).as_deref() != Some("systemd") {
            out.bad_value("use");
        }
    }
    let name = match name {
        Some(n) => n,
        None => return,
    };
    if out.failed() {
        return;
    }
    out.reasons.push(part(
        "hostname_static_only",
        Some("Sinter sets the static host name; Ansible's systemd strategy also sets the transient name when only it differs, and the pretty name"),
    ));
    out.res.push(simple_res(
        "hostname",
        vec![("name", V::S(name.clone()))],
        "hostname:".to_string(),
        name,
    ));
}

/// `timezone` (community.general) → `timezone`. Both run `timedatectl
/// set-timezone` on a systemd host; `hwclock` has no Sinter field.
pub(super) fn m_timezone(a: &Args, out: &mut Out) {
    a.only(&["name"], out);
    let name = required_name(a, out);
    let name = match name {
        Some(n) => n,
        None => return,
    };
    if out.failed() {
        return;
    }
    out.res.push(simple_res(
        "timezone",
        vec![("name", V::S(name.clone()))],
        "timezone:".to_string(),
        name,
    ));
}

/// The module name as Sinter compares it (`-` and `_` are the same).
fn kmod_claim(name: &str) -> String {
    format!("kernel_module:{}", name.replace('-', "_"))
}

/// `modprobe` (community.general) → `kernel_module`.
pub(super) fn m_modprobe(a: &Args, out: &mut Out) {
    a.only(&["name", "state", "params", "persistent"], out);
    let name = required_name(a, out);
    if let Some(n) = a.get("state") {
        match as_str(n).as_deref() {
            Some("present") => {}
            Some("absent") => out.reasons.push(uncv(
                "kernel_module_unload",
                Some("Ansible unloads the module (modprobe -r); Sinter never unloads one"),
            )),
            _ => out.bad_value("state"),
        }
    }
    if let Some(n) = a.get("params") {
        match as_str(n) {
            Some(p) if p.is_empty() => {}
            Some(_) => out.reasons.push(uncv(
                "kernel_module_params",
                Some("Sinter does not set module parameters"),
            )),
            None => out.bad_value("params"),
        }
    }
    let persist = match a.get("persistent").map(as_str) {
        None => false,
        Some(Some(p)) if p == "disabled" => false,
        Some(Some(p)) if p == "present" => {
            out.reasons.push(part(
                "kernel_module_file_differs",
                Some("Ansible writes /etc/modules-load.d/<name>.conf, Sinter its own /etc/modules-load.d/sinter-<name>.conf"),
            ));
            true
        }
        Some(Some(p)) if p == "absent" => {
            out.reasons.push(part(
                "kernel_module_file_differs",
                Some("Ansible removes its /etc/modules-load.d/<name>.conf; Sinter writes nothing for boot and leaves that file"),
            ));
            false
        }
        _ => {
            out.bad_value("persistent");
            false
        }
    };
    let name = match name {
        Some(n) => n,
        None => return,
    };
    if out.failed() {
        return;
    }
    if !persist {
        out.note("kernel_module_load_only");
    }
    out.res.push(simple_res(
        "kernel_module",
        vec![
            ("name", V::S(name.clone())),
            ("runtime", V::B(true)),
            ("persist", V::B(persist)),
        ],
        kmod_claim(&name),
        name,
    ));
}

/// `kernel_blacklist` (community.general) → `kernel_module` `blacklisted`.
pub(super) fn m_kernel_blacklist(a: &Args, out: &mut Out) {
    a.only(&["name", "state", "blacklist_file"], out);
    let name = required_name(a, out);
    if let Some(n) = a.get("state") {
        match as_str(n).as_deref() {
            Some("present") => {}
            Some("absent") => out.reasons.push(uncv(
                "kernel_blacklist_removal",
                Some("Ansible removes its blacklist line; Sinter has no state that removes a blacklist it did not write"),
            )),
            _ => out.bad_value("state"),
        }
    }
    if let Some(n) = a.get("blacklist_file") {
        if !as_str(n).is_some_and(|p| p.starts_with('/')) {
            out.bad_value("blacklist_file");
        }
    }
    let name = match name {
        Some(n) => n,
        None => return,
    };
    if out.failed() {
        return;
    }
    out.reasons.push(part(
        "blacklist_file_differs",
        Some("Ansible writes the blacklist line into its file (/etc/modprobe.d/blacklist-ansible.conf or blacklist_file), Sinter into its own /etc/modprobe.d/sinter-blacklist-<name>.conf"),
    ));
    out.res.push(simple_res(
        "kernel_module",
        vec![
            ("name", V::S(name.clone())),
            ("state", V::S("blacklisted".into())),
        ],
        kmod_claim(&name),
        name,
    ));
}

/// `yum_repository` → `dnf_repository`.
///
/// Ansible rewrites the whole section with the given options, so keys the
/// task does not declare disappear; Sinter manages only declared keys. The
/// task is therefore partial (`repo_section_not_replaced`) whenever it
/// creates or changes a section. `gpgcheck: false` and `repo_gpgcheck:
/// false` stay unconverted (`package_trust_allowance_required`, Owner
/// decision OD-P2B-5): Sinter accepts them only with the administrator's
/// allowance, which the converter never declares.
pub(super) fn m_yum_repository(a: &Args, out: &mut Out) {
    const STRINGS: &[&str] = &["description", "mirrorlist", "metalink", "proxy"];
    const LISTS: &[&str] = &["baseurl", "gpgkey", "includepkgs"];
    const BOOLS: &[&str] = &[
        "enabled",
        "module_hotfixes",
        "skip_if_unavailable",
        "countme",
    ];
    const INTS: &[&str] = &["priority", "cost", "timeout", "retries"];
    a.only(
        &[
            "name",
            "state",
            "file",
            "reposdir",
            "description",
            "baseurl",
            "mirrorlist",
            "metalink",
            "enabled",
            "gpgcheck",
            "repo_gpgcheck",
            "gpgkey",
            "exclude",
            "excludepkgs",
            "includepkgs",
            "priority",
            "cost",
            "module_hotfixes",
            "skip_if_unavailable",
            "metadata_expire",
            "countme",
            "timeout",
            "retries",
            "proxy",
        ],
        out,
    );
    let name = required_name(a, out);
    let state = present_absent(a, out);
    if let Some(n) = a.get("reposdir") {
        if as_str(n).as_deref() != Some("/etc/yum.repos.d") {
            out.bad_value("reposdir");
        }
    }
    let file = match a.get("file") {
        None => None,
        Some(n) => match as_str(n) {
            Some(f) if !f.is_empty() && !f.contains('/') => {
                Some(format!("/etc/yum.repos.d/{}.repo", f))
            }
            _ => {
                out.bad_value("file");
                None
            }
        },
    };
    let mut with: Vec<(&'static str, V)> = Vec::new();
    if state == Some("absent") {
        for (k, _) in a.m {
            if !matches!(k.as_str(), "name" | "state" | "file" | "reposdir") {
                out.reasons.push(uncv(
                    "unsupported_argument",
                    Some(&format!("{} with state absent", k)),
                ));
            }
        }
        out.note("repo_empty_file_kept");
    } else if state == Some("present") {
        // Ansible refuses a section without these; Sinter would not.
        if a.get("description").is_none() {
            out.missing("description");
        }
        if ["baseurl", "mirrorlist", "metalink"]
            .iter()
            .all(|k| a.get(k).is_none())
        {
            out.missing("baseurl");
        }
        for k in ["gpgcheck", "repo_gpgcheck"] {
            match opt_bool(a, k, out) {
                Some(false) => out.reasons.push(uncv(
                    "package_trust_allowance_required",
                    Some(&repo_trust_detail(k)),
                )),
                Some(true) => with.push((k, V::B(true))),
                None => {}
            }
        }
        if a.get("gpgcheck").is_none() {
            out.note("repo_gpgcheck_written");
        }
        // Arguments in a fixed order (the order of Sinter's fields).
        for (k, _) in a.m {
            let k = k.as_str();
            let n = match a.get(k) {
                Some(n) => n,
                None => continue,
            };
            if STRINGS.contains(&k) {
                match as_str(n) {
                    Some(s) => with.push((field(k), V::S(s))),
                    None => out.bad_value(k),
                }
            } else if LISTS.contains(&k) {
                match as_str_or_list(n) {
                    Some(l) if l.len() == 1 => with.push((field(k), V::S(l[0].clone()))),
                    Some(l) if !l.is_empty() => {
                        with.push((field(k), V::L(l.into_iter().map(V::S).collect())))
                    }
                    _ => out.bad_value(k),
                }
            } else if k == "exclude" || k == "excludepkgs" {
                if a.get("exclude").is_some() && a.get("excludepkgs").is_some() {
                    if k == "exclude" {
                        out.reasons.push(uncv(
                            "unsupported_argument",
                            Some("exclude given twice (aliases)"),
                        ));
                    }
                    continue;
                }
                out.note("repo_exclude_alias");
                match as_str_or_list(n) {
                    Some(l) if !l.is_empty() => {
                        with.push(("excludepkgs", V::L(l.into_iter().map(V::S).collect())))
                    }
                    _ => out.bad_value(k),
                }
            } else if BOOLS.contains(&k) {
                match as_bool(n) {
                    Some(b) => with.push((field(k), V::B(b))),
                    None => out.bad_value(k),
                }
            } else if INTS.contains(&k) {
                match as_int(n) {
                    Some(i) => with.push((field(k), V::I(i))),
                    None => out.bad_value(k),
                }
            } else if k == "metadata_expire" {
                match as_text_or_int(n) {
                    Some(v) => with.push(("metadata_expire", v)),
                    None => out.bad_value(k),
                }
            }
        }
        out.reasons.push(part(
            "repo_section_not_replaced",
            Some("Ansible rewrites the whole section, so keys the task does not give are removed; Sinter changes only the declared keys and keeps the others"),
        ));
    }
    // Every mapped argument must land in a field of the same name: an
    // argument would otherwise be dropped from the recipe without a reason.
    if with
        .iter()
        .any(|(k, _)| !crate::dnf_repository::FIELDS.contains(k))
    {
        out.reasons.push(uncv(
            "unsupported_argument",
            Some("an argument without a dnf_repository field"),
        ));
    }
    let name = match name {
        Some(n) => n,
        None => return,
    };
    if out.failed() || state.is_none() {
        return;
    }
    let mut w = vec![("name", V::S(name.clone()))];
    if state == Some("absent") {
        w.push(("state", V::S("absent".into())));
    }
    if let Some(f) = file {
        w.push(("file", V::S(f)));
    }
    // Sinter's field order, whatever the order of the task.
    for f in crate::dnf_repository::FIELDS {
        if let Some((_, v)) = with.iter().find(|(k, _)| k == f) {
            w.push((f, v.clone()));
        }
    }
    out.res.push(simple_res(
        "dnf_repository",
        w,
        format!("dnf_repository:{}", name),
        name,
    ));
}

/// The static name of a `dnf_repository` field.
fn field(k: &str) -> &'static str {
    crate::dnf_repository::FIELDS
        .iter()
        .find(|f| **f == k)
        .copied()
        // Not a field: refused below, never written under another name.
        .unwrap_or("")
}

/// `dnf` with `@module:stream` → `dnf_module` (design §5.1). Ansible enables
/// the stream and installs its default profile; Sinter enables the stream
/// only (`module_profile_not_installed`). A profile, a removal, a list that
/// mixes modules and packages, and a group (`@name` without a stream) stay
/// unconverted.
pub(super) fn dnf_module_spec(names: &[String], state: Option<&str>, out: &mut Out) {
    if names.len() != 1 {
        out.reasons.push(uncv(
            "package_name_spec",
            Some("a module or group together with other names"),
        ));
        return;
    }
    let spec = &names[0][1..];
    let (module, stream) = match spec.split_once(':') {
        Some((m, s)) if !m.is_empty() && !s.is_empty() && !s.contains([':', '/']) => (m, s),
        Some(_) => {
            out.reasons.push(uncv(
                "module_spec_unsupported",
                Some("a module profile or another form than @module:stream"),
            ));
            return;
        }
        None => {
            out.reasons
                .push(uncv("package_name_spec", Some("a package group (@name)")));
            return;
        }
    };
    match state {
        Some("present") => {}
        Some(_) => {
            out.reasons.push(uncv(
                "module_spec_unsupported",
                Some("removing a module's packages"),
            ));
            return;
        }
        None => return,
    }
    if out.failed() {
        return;
    }
    out.reasons.push(part(
        "module_profile_not_installed",
        Some("Ansible enables the stream and installs its default profile; Sinter enables the stream only: declare the packages with package resources"),
    ));
    out.res.push(simple_res(
        "dnf_module",
        vec![
            ("name", V::S(module.to_string())),
            ("stream", V::S(stream.to_string())),
            ("state", V::S("enabled".into())),
        ],
        format!("dnf_module:{}", module),
        module.to_string(),
    ));
}

/// The key types `authorized_keys` lines start their key with.
const KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// One public key line as Ansible writes it, or `None` when it is not
/// certainly one (a URL, a file name, a private key).
fn key_line(l: &str) -> Option<String> {
    if l.chars().any(char::is_control) {
        return None;
    }
    let words: Vec<&str> = l.split(' ').filter(|w| !w.is_empty()).collect();
    let at = words.iter().position(|w| KEY_TYPES.contains(w))?;
    let blob = words.get(at + 1)?;
    let ok = blob.len() >= 32
        && blob
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
    if !ok {
        return None;
    }
    // Options can hold quoted blanks: such a line stays as written.
    Some(if at == 0 {
        words.join(" ")
    } else {
        l.trim_matches(' ').to_string()
    })
}

/// `community.general.sudoers` (design §5.22) → the `file` with the text the
/// module writes, mode 0440, checked with `visudo`.
pub(super) fn m_sudoers(a: &Args, out: &mut Out) {
    a.only(
        &[
            "name",
            "user",
            "group",
            "commands",
            "defaults",
            "host",
            "runas",
            "nopassword",
            "noexec",
            "setenv",
            "sudoers_path",
            "state",
            "validation",
        ],
        out,
    );
    // Every text goes into one line of the rule.
    let text = |k: &str, out: &mut Out| {
        let n = a.get(k)?;
        let s = as_str(n).filter(|s| !s.is_empty() && !s.contains(char::is_control));
        if s.is_none() {
            out.bad_value(k);
        }
        s
    };
    let list = |k: &str, out: &mut Out| {
        let n = a.get(k)?;
        // A text with a comma is a list to Ansible.
        let l = as_str_or_list(n).filter(|l| {
            !l.is_empty()
                && l.iter()
                    .all(|s| !s.is_empty() && !s.contains(char::is_control))
                && (as_str(n).is_none() || !l[0].contains(','))
        });
        if l.is_none() {
            out.bad_value(k);
        }
        l
    };
    let state = present_absent(a, out);
    let dir = match a.get("sudoers_path") {
        None => Some("/etc/sudoers.d".to_string()),
        n => abs_path(n, "sudoers_path", out),
    };
    let name = match a.get("name").map(as_str) {
        None => {
            out.missing("name");
            None
        }
        // sudo skips a file whose name has a dot or ends in ~.
        Some(Some(n))
            if !n.is_empty()
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) =>
        {
            Some(n)
        }
        Some(_) => {
            out.bad_value("name");
            None
        }
    };
    let user = text("user", out);
    let group = text("group", out);
    let host = text("host", out);
    let runas = text("runas", out);
    let commands = list("commands", out);
    let defaults = list("defaults", out);
    let nopassword = opt_bool(a, "nopassword", out).unwrap_or(true);
    let noexec = opt_bool(a, "noexec", out).unwrap_or(false);
    let setenv = opt_bool(a, "setenv", out).unwrap_or(false);
    let check = match a.get("validation").map(as_str) {
        None => true,
        Some(Some(v)) if v == "detect" || v == "required" => true,
        Some(Some(v)) if v == "absent" => false,
        Some(_) => {
            out.bad_value("validation");
            false
        }
    };
    let (Some(dir), Some(name), Some(state), false) = (dir, name, state, out.failed()) else {
        return;
    };
    let path = format!("{}/{}", dir.trim_end_matches('/'), name);
    let mut with = vec![("path", V::S(path.clone()))];
    if state == "absent" {
        with.push(("state", V::S("absent".into())));
    } else {
        let who = match (user, group) {
            (Some(u), None) => u,
            (None, Some(g)) => format!("%{}", g),
            (None, None) => return out.missing("user"),
            _ => return out.bad_value("group"),
        };
        let Some(commands) = commands else {
            return out.missing("commands");
        };
        let mut content = String::new();
        for d in defaults.unwrap_or_default() {
            content.push_str(&format!("Defaults:{} {}\n", who, d));
        }
        content.push_str(&format!(
            "{} {}={}{}{}{} {}\n",
            who,
            host.unwrap_or("ALL".into()),
            runas.map(|r| format!("({})", r)).unwrap_or_default(),
            if noexec { "NOEXEC:" } else { "" },
            if nopassword { "NOPASSWD:" } else { "" },
            if setenv { "SETENV:" } else { "" },
            commands.join(", ")
        ));
        with.push(("content", V::S(content)));
        with.push(("mode", V::S("0440".into())));
        if check {
            with.push((
                "validate",
                V::M(vec![
                    ("program", V::S("/usr/sbin/visudo".into())),
                    ("args", V::L(vec![V::S("-cf".into())])),
                ]),
            ));
            out.note("sudoers_file");
        }
    }
    out.res.push(Res {
        id: String::new(),
        ty: "file",
        with,
        notify: Vec::new(),
        depends_on: Vec::new(),
        sensitive: false,
        claim: format!("path:{}", path),
        slug: path,
        implied: false,
        when: None,
    });
}

/// `authorized_key` (design §5.20): the `.ssh` directory and one exact line
/// per key. Only adding keys: Ansible removes a key whatever its comment and
/// options are, an exact line would leave such a key usable.
pub(super) fn m_authorized_key(a: &Args, out: &mut Out, accounts: &BTreeMap<String, Res>) {
    a.only(
        &["user", "key", "state", "path", "manage_dir", "exclusive"],
        out,
    );
    if present_absent(a, out) == Some("absent") {
        out.reasons.push(uncv(
            "authorized_key_removal",
            Some("Ansible removes the key whatever its comment and options are; Sinter removes only an exact line, and a key left behind would still give access"),
        ));
    }
    if opt_bool(a, "exclusive", out) == Some(true) {
        out.reasons.push(uncv(
            "authorized_key_exclusive",
            Some("exclusive removes every other key; declare the whole file with a file resource"),
        ));
    }
    let manage_dir = opt_bool(a, "manage_dir", out).unwrap_or(true);
    let user = match a.get("user").map(as_account) {
        None => {
            out.missing("user");
            None
        }
        // The name becomes a part of a path.
        Some(Some(u))
            if !u.starts_with(['.', '-'])
                && u.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) =>
        {
            Some(u)
        }
        Some(_) => {
            out.bad_value("user");
            None
        }
    };
    let lines = match a.get("key") {
        None => {
            out.missing("key");
            None
        }
        Some(n) => {
            let l: Option<Vec<String>> = as_str(n).and_then(|t| {
                t.lines()
                    .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
                    .map(key_line)
                    .collect()
            });
            match l {
                Some(l) if !l.is_empty() => Some(l),
                _ => {
                    out.reasons.push(uncv(
                        "unsupported_value",
                        Some("key: only public key lines are converted, no URL or lookup"),
                    ));
                    None
                }
            }
        }
    };
    let path = match a.get("path") {
        Some(n) => abs_path(Some(n), "path", out),
        None => user.as_ref().map(|u| {
            let home = accounts
                .get(&format!("user:{}", u))
                .and_then(|r| r.with.iter().find(|(k, _)| *k == "home"))
                .and_then(|(_, v)| match v {
                    V::S(h) => Some(h.trim_end_matches('/').to_string()),
                    _ => None,
                });
            let home = match home {
                Some(h) => h,
                None if u == "root" => crate::paths::ROOT_HOME.to_string(),
                None => {
                    out.reasons.push(part(
                        "authorized_key_home_assumed",
                        Some("Ansible asks the host for the home directory; the recipe assumes it below /home. Check the path"),
                    ));
                    format!("{}/{}", crate::selinux_rules::HOME_TREE, u)
                }
            };
            format!("{}/.ssh/authorized_keys", home)
        }),
    };
    let (user, lines, path) = match (user, lines, path) {
        (Some(u), Some(l), Some(p)) => (u, l, p),
        _ => return,
    };
    if manage_dir {
        match path.rsplit_once('/') {
            Some((dir, _)) if dir.ends_with("/.ssh") => {
                let mut r = simple_res(
                    "directory",
                    vec![
                        ("path", V::S(dir.to_string())),
                        ("owner", V::S(user.clone())),
                        ("mode", V::S("0700".into())),
                    ],
                    format!("path:{}", dir),
                    dir.to_string(),
                );
                r.implied = true;
                out.res.push(r);
            }
            _ => out.reasons.push(uncv(
                "authorized_key_manage_dir",
                Some("with a path outside a .ssh directory, set manage_dir: false: Ansible changes the owner and mode of the directory otherwise"),
            )),
        }
    }
    out.note("authorized_key_exact_line");
    out.note("file_merge_strict_reader");
    for l in lines {
        out.res.push(simple_res(
            "file_merge",
            vec![
                ("path", V::S(path.clone())),
                ("merge", V::S("line".into())),
                ("line", V::S(l.clone())),
                ("create", V::B(true)),
                ("owner", V::S(user.clone())),
                ("mode", V::S("0600".into())),
            ],
            format!("file_merge:{}\n{}", path, l),
            path.clone(),
        ));
    }
}

/// `ansible.posix.seboolean` → `selinux_boolean` (design §5.18). Ansible's
/// `persistent` defaults to false, Sinter's `persist` to true: `persist` is
/// always written, so the recipe says what runs.
pub(super) fn m_seboolean(a: &Args, out: &mut Out) {
    a.only(
        &["name", "state", "persistent", "ignore_selinux_state"],
        out,
    );
    let name = required_name(a, out);
    let value = match a.get("state") {
        None => {
            out.missing("state");
            None
        }
        Some(n) => match as_bool(n) {
            Some(b) => Some(b),
            None => {
                out.bad_value("state");
                None
            }
        },
    };
    let persist = opt_bool(a, "persistent", out).unwrap_or(false);
    // Ansible then skips its SELinux state check; Sinter always refuses a
    // host without SELinux or with SELinux disabled.
    if opt_bool(a, "ignore_selinux_state", out) == Some(true) {
        out.bad_value("ignore_selinux_state");
    }
    let (name, value) = match (name, value) {
        (Some(n), Some(v)) => (n, v),
        _ => return,
    };
    if !crate::selinux_boolean::valid_name(&name) {
        out.bad_value("name");
    }
    if out.failed() {
        return;
    }
    out.note(if persist {
        "selinux_boolean_local_customization"
    } else {
        "selinux_boolean_runtime_only"
    });
    out.res.push(simple_res(
        "selinux_boolean",
        vec![
            ("name", V::S(name.clone())),
            ("value", V::B(value)),
            ("persist", V::B(persist)),
        ],
        format!("selinux_boolean:{}", name),
        name,
    ));
}

/// The detail of `package_trust_allowance_required` for a `yum_repository`
/// trust key set to false: what Sinter's own rule (`pkgtrust`) says the
/// same key does in a `.repo` section, then the allowance it needs.
fn repo_trust_detail(key: &str) -> String {
    let text = format!("[repo]\n{}=0\n", key);
    let what =
        crate::pkgtrust::new_findings(crate::pkgtrust::Format::DnfIni, None, text.as_bytes())
            .into_iter()
            .map(|f| f.what)
            .next()
            .unwrap_or_else(|| "would switch signature checking off".to_string());
    format!("{} set to false {}. {}", key, what, files::TRUST_DETAIL)
}
