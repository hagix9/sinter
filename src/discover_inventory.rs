//! v1.19.0 MIG-18: an inventory candidate for the discovered host
//! (`sinter discover --inventory-candidate FILE`).
//!
//! The file is a new inventory YAML with exactly one host, marked as a
//! candidate for review. No command reads it automatically: it is used only
//! when an operator names it with `--inventory` after review. It holds the
//! connection values the operator gave (address, port, user) and comments
//! with the OS facts; no secret, no identity file, no known_hosts path, no
//! value read from the operator's SSH client configuration.

use crate::error::{Result, SinterError};

use super::{quote, DiscoverConfig};

/// The connection values the operator stated for the discovered host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRequest {
    pub address: String,
    pub port: Option<u16>,
    pub user: Option<String>,
}

/// Name used when neither the label nor the reported host name is a valid
/// inventory name.
pub const FALLBACK_NAME: &str = "discovered-host";

/// The inventory name of the candidate: the host label, unless it is one of
/// the generic labels (`cli-host`, `inventory-host`); then the first label of
/// the host name the target reported, if it is a valid inventory name.
pub fn candidate_name(label: &str, reported_hostname: &str) -> String {
    let generic = label == "cli-host" || label == "inventory-host";
    if !generic && crate::document::valid_name(label) {
        return label.to_string();
    }
    // A reported name that is an address is never used (a name is not an
    // address, DESIGN §46.4).
    let short = reported_hostname.split('.').next().unwrap_or("");
    if crate::document::valid_name(short)
        && reported_hostname.parse::<std::net::IpAddr>().is_err()
        && short.parse::<u64>().is_err()
    {
        short.to_string()
    } else {
        FALLBACK_NAME.to_string()
    }
}

/// Render the candidate and check that it loads back as an inventory with
/// exactly this one host and these values. Exit 4 otherwise (nothing is
/// written).
pub fn render(
    cfg: &DiscoverConfig,
    facts: &crate::facts::Facts,
    req: &HostRequest,
) -> Result<String> {
    let name = candidate_name(&cfg.host_label, &facts.hostname);
    let mut y = String::new();
    y.push_str("# Sinter discover inventory candidate: NOT USED by any command automatically.\n");
    y.push_str("# Review it before naming it with --inventory. It holds no secret.\n");
    y.push_str(&format!("# host label: {}\n", cfg.host_label));
    y.push_str(&format!("# collected: {}\n", cfg.collected_at));
    y.push_str(&format!(
        "# os: {} {} {} ({} family)\n",
        comment_safe(&facts.os_id),
        comment_safe(&facts.os_version),
        comment_safe(&facts.arch),
        comment_safe(&facts.os_family)
    ));
    if name != cfg.host_label {
        y.push_str("# The host name below was taken from the name the host reported: check it.\n");
    }
    y.push_str("# Add known_hosts and identity_files yourself if this host needs them.\n");
    y.push_str("hosts:\n");
    y.push_str(&format!("  {}:\n", quote(&name)));
    y.push_str(&format!("    address: {}\n", quote(&req.address)));
    if let Some(p) = req.port {
        y.push_str(&format!("    port: {}\n", p));
    }
    if let Some(u) = &req.user {
        y.push_str(&format!("    user: {}\n", quote(u)));
    }
    let inv = crate::inventory::parse_inventory(&y, std::path::Path::new("candidate.yaml"))
        .map_err(|e| {
            SinterError::plan(format!(
                "discover: the inventory candidate does not load ({}); nothing was written",
                e.message
            ))
        })?;
    let ok = inv.hosts.len() == 1
        && inv.groups.is_empty()
        && inv.hosts.get(&name).is_some_and(|h| {
            h.address == req.address
                && h.port == req.port
                && h.user == req.user
                && h.known_hosts.is_none()
                && h.identity_files.is_empty()
                && !h.management_loopback
        });
    if !ok {
        return Err(SinterError::plan(
            "discover: the inventory candidate does not load back to the discovered host; nothing was written",
        ));
    }
    Ok(y)
}

/// A fact in a comment: printable ASCII only, at most 64 bytes.
fn comment_safe(v: &str) -> String {
    let t: String = v
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(64)
        .collect();
    if t.is_empty() {
        "unknown".into()
    } else {
        t
    }
}
