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
