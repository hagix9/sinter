//! `ansible.posix.firewalld` → the resources of the first-party plugin
//! firewalld 0.3.0 (v1.25.0, design §5.23). Only with `--firewalld-plugin`:
//! the recipe then loads only where that plugin is installed and trusted.
//!
//! A plugin resource always declares the running and the permanent
//! configuration together, and always names its zone.

use super::*;

/// The plugin the recipes enable.
pub(super) const PLUGIN: (&str, &str) = ("firewalld", "0.3.0");

/// The `plugins:` entry of a recipe that uses it.
pub(super) fn plugins_block() -> String {
    format!(
        "plugins:\n  - {{ id: {}, version: {} }}\n",
        PLUGIN.0, PLUGIN.1
    )
}

/// Whether a resource type is one of the plugin's.
pub(super) fn is_plugin_type(ty: &str) -> bool {
    ty.starts_with("firewalld.")
}

/// What the module can declare and the plugin has no type for.
const WITHOUT_TYPE: &[&str] = &[
    "rich_rule",
    "masquerade",
    "forward",
    "port_forward",
    "icmp_block",
    "icmp_block_inversion",
    "target",
];

pub(super) fn m_firewalld(a: &Args, out: &mut Out) {
    a.only(
        &[
            "service",
            "port",
            "protocol",
            "source",
            "interface",
            "zone",
            "permanent",
            "immediate",
            "state",
            "timeout",
            "offline",
            "rich_rule",
            "masquerade",
            "forward",
            "port_forward",
            "icmp_block",
            "icmp_block_inversion",
            "target",
        ],
        out,
    );
    for k in WITHOUT_TYPE {
        if a.get(k).is_some() {
            out.reasons
                .push(uncv("firewalld_no_resource_type", Some(k)));
        }
    }
    if WITHOUT_TYPE.iter().any(|k| a.get(k).is_some()) {
        return;
    }
    let objects: Vec<&str> = ["service", "port", "protocol", "source", "interface"]
        .into_iter()
        .filter(|k| a.get(k).is_some())
        .collect();
    let object = match objects[..] {
        [] => None,
        [k] => match a.get(k).and_then(as_str) {
            Some(v) if !v.is_empty() => Some((k, v)),
            _ => return out.bad_value(k),
        },
        _ => {
            return out.reasons.push(uncv(
                "unsupported_argument",
                Some("more than one of service, port, protocol, source and interface (Ansible refuses them together)"),
            ))
        }
    };
    let state = match a.get("state") {
        None => return out.missing("state"),
        // `present` and `absent` are for a zone only, the others for the rest.
        Some(n) => match (as_str(n).as_deref(), object.is_some()) {
            (Some("enabled"), true) | (Some("present"), false) => "present",
            (Some("disabled"), true) | (Some("absent"), false) => "absent",
            _ => return out.bad_value("state"),
        },
    };
    if a.get("timeout").is_some_and(|n| as_int(n) != Some(0)) {
        out.reasons.push(uncv(
            "unsupported_value",
            Some("timeout: a rule that ends by itself is no state the plugin declares"),
        ));
    }
    let permanent = opt_bool(a, "permanent", out).unwrap_or(false);
    let immediate = opt_bool(a, "immediate", out).unwrap_or(false);
    let _ = opt_bool(a, "offline", out);
    if !permanent {
        out.reasons.push(uncv(
            "firewalld_runtime_only",
            Some("without permanent: true the task changes the running firewall only; the plugin would also write the permanent configuration, which outlives a restart"),
        ));
    }
    let zone = match a.get("zone") {
        Some(n) => match as_str(n) {
            Some(z) if !z.is_empty() => Some(z),
            _ => return out.bad_value("zone"),
        },
        None => None,
    };
    let mut with: Vec<(&'static str, V)> = Vec::new();
    let (ty, claim) = match (object, zone) {
        (None | Some(("interface", _)), None) => return out.missing("zone"),
        (None, Some(z)) => {
            if immediate {
                out.reasons.push(uncv(
                    "unsupported_argument",
                    Some("immediate for a zone (Ansible refuses it)"),
                ));
            }
            with.push(("zone", V::S(z.clone())));
            ("firewalld.zone", format!("firewalld:zone {}", z))
        }
        (Some((k, v)), z) => {
            let zone = z.unwrap_or_else(|| {
                out.reasons.push(part(
                    "firewalld_zone_assumed",
                    Some("Ansible asks the host for its default zone; the recipe names public, the usual one. Check it with firewall-cmd --get-default-zone"),
                ));
                "public".to_string()
            });
            if permanent && !immediate {
                out.reasons.push(part(
                    "firewalld_running_changed_too",
                    Some("without immediate: true the task changes the permanent configuration only, which counts from the next reload; Sinter changes the running firewall at once as well"),
                ));
            }
            let range = k == "port" && v.contains('-');
            if range && state == "absent" {
                out.reasons.push(uncv(
                    "unsupported_value",
                    Some("port: a range with state: disabled; the plugin closes single ports only"),
                ));
            }
            let (ty, field) = match k {
                "service" => ("firewalld.service", "service"),
                "port" if range => ("firewalld.port_range", "port"),
                "port" => ("firewalld.port", "port"),
                "protocol" => ("firewalld.protocol", "protocol"),
                "source" => ("firewalld.source", "source"),
                _ => ("firewalld.interface", "interface"),
            };
            let claim = format!("firewalld:{} {} {}", zone, k, v);
            with.push(("zone", V::S(zone)));
            with.push((field, V::S(v)));
            (ty, claim)
        }
    };
    if out.failed() {
        return;
    }
    with.push(("state", V::S(state.into())));
    out.note("firewalld_must_run");
    if state == "absent" || matches!(ty, "firewalld.source" | "firewalld.interface") {
        out.note("firewalld_connection_risk");
    }
    out.res.push(Res {
        id: String::new(),
        ty,
        with,
        notify: Vec::new(),
        depends_on: Vec::new(),
        sensitive: false,
        slug: claim["firewalld:".len()..].to_string(),
        claim,
        implied: false,
        when: None,
    });
}
