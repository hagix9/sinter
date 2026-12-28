//! Files from the network and archives (v1.25.0, design §5.25): `get_url` →
//! `file` with `url` and `sha256`; `unarchive` is never converted, its report
//! says what to write.

use super::*;

/// Arguments that change the request in a way Sinter's download never does.
const REQUEST: &[&str] = &[
    "headers",
    "url_username",
    "username",
    "url_password",
    "password",
    "force_basic_auth",
    "use_gssapi",
    "client_cert",
    "client_key",
    "ca_path",
    "ciphers",
    "http_agent",
    "unredirected_headers",
];

pub(super) fn m_get_url(a: &Args, out: &mut Out, ctx: &Ctx) {
    let mut allowed = vec![
        "url",
        "dest",
        "checksum",
        "owner",
        "group",
        "mode",
        "force",
        "backup",
        "timeout",
        "validate_certs",
        "use_proxy",
    ];
    allowed.extend(REQUEST);
    a.only(&allowed, out);
    for k in REQUEST {
        if a.get(k).is_some() {
            // The name only: the value can be a secret.
            out.reasons.push(uncv(
                "download_request_option",
                Some(&format!(
                    "{}: Sinter downloads without credentials, headers or TLS settings of its own; download the file on the controller and use a file resource with source",
                    k
                )),
            ));
        }
    }
    if opt_bool(a, "validate_certs", out) == Some(false) {
        out.reasons.push(uncv(
            "download_certificate_unchecked",
            Some("Sinter always checks the certificate; add a private CA to the trust store of the host"),
        ));
    }
    // With the digest fixed, downloading again gives the same file.
    opt_bool(a, "force", out);
    opt_bool(a, "use_proxy", out);
    if a.get("timeout").is_some_and(|n| as_int(n).is_none()) {
        out.bad_value("timeout");
    }
    if opt_bool(a, "backup", out) == Some(true) {
        out.reasons
            .push(part("backup_not_converted", Some(BACKUP_DETAIL)));
    }
    let sha256 = checksum(a, out);
    let url = match a.get("url").map(as_str) {
        None => {
            out.missing("url");
            None
        }
        Some(None) => {
            out.bad_value("url");
            None
        }
        Some(Some(u)) => match crate::fetch::check_url(&u) {
            Ok(()) => Some(u),
            // The reason holds no part of the URL.
            Err(why) => {
                out.reasons.push(uncv("download_url_refused", Some(&why)));
                None
            }
        },
    };
    let dest = abs_path(a.get("dest"), "dest", out);
    if let Some(d) = &dest {
        if d.ends_with('/') || ctx.scope.names_below(d) {
            out.reasons.push(uncv(
                "dest_is_directory",
                Some("Ansible then takes the file name from the server or the URL; write the full path of the file as dest"),
            ));
        }
        if crate::fetch::check_path("", d).is_err() {
            out.reasons.push(uncv(
                "download_package_trust",
                Some("the file decides which packages are trusted, so its content must be known before the change; write it with content or source"),
            ));
        }
    }
    let mut meta = Vec::new();
    metadata(a, &mut meta, out);
    let (Some(url), Some(sha256), Some(dest), false) = (url, sha256, dest, out.failed()) else {
        return;
    };
    if a.get("mode").is_none() {
        out.note("new_file_mode_default");
    }
    out.note("download_limits");
    let mut with = vec![
        ("path", V::S(dest.clone())),
        ("url", V::S(url)),
        ("sha256", V::S(sha256)),
    ];
    with.extend(meta);
    out.res.push(Res {
        id: String::new(),
        ty: "file",
        with,
        notify: Vec::new(),
        depends_on: Vec::new(),
        sensitive: false,
        claim: format!("path:{}", dest),
        slug: dest,
        implied: false,
        when: None,
    });
}

/// `checksum: sha256:<64 hexadecimal digits>`, or a reason that says what to
/// write instead.
fn checksum(a: &Args, out: &mut Out) -> Option<String> {
    let text = match a.get("checksum") {
        None => String::new(),
        Some(n) => match as_str(n) {
            Some(s) => s,
            None => {
                out.bad_value("checksum");
                return None;
            }
        },
    };
    if text.is_empty() {
        out.reasons.push(uncv(
            "download_checksum_missing",
            Some("Sinter accepts a download only with its digest; add checksum: sha256:<64 hexadecimal digits> to the task and convert again"),
        ));
        return None;
    }
    let digest = text
        .strip_prefix("sha256:")
        .and_then(|d| crate::fetch::digest(d).ok());
    if digest.is_none() {
        out.reasons.push(uncv(
            "download_checksum_unsupported",
            Some("only sha256: followed by the 64 hexadecimal digits is converted, no other algorithm and no address of a checksum file; look the SHA-256 up once and write it into the task"),
        ));
    }
    digest
}

/// Why `unarchive` is not converted. Ansible unpacks into a directory that
/// must exist and leaves what is in it; Sinter makes a directory that must not
/// exist. Neither the digest nor the name of the archive's top directory is in
/// the task.
pub(super) fn m_unarchive(a: &Args, out: &mut Out) {
    let src = a.get("src").and_then(as_str).unwrap_or_default();
    let remote = a.get("remote_src").and_then(as_bool) == Some(true)
        || a.get("copy").and_then(as_bool) == Some(false);
    let mut text = String::from("Ansible unpacks over an existing directory, keeps what is in it and checks no digest; Sinter makes a new directory from an archive whose SHA-256 the recipe names. Write a directory resource with path (the new directory), archive, sha256 and, if the archive has one top directory, strip_top: true");
    if src.contains("://") {
        text.push_str(
            "; before it a file resource with url and sha256 that downloads the archive (https only)",
        );
    } else if !remote {
        text.push_str(
            "; before it a file resource with source that copies the archive to the host",
        );
    }
    let tar = [".tar", ".tar.gz", ".tgz", ".tar.xz", ".txz"];
    if !src.is_empty() && !tar.iter().any(|e| src.ends_with(e)) {
        text.push_str(". The archive must be a .tar, .tar.gz, .tgz, .tar.xz or .txz file; this name is none of them");
    }
    out.reasons.push(uncv("unarchive_not_equal", Some(&text)));
}
