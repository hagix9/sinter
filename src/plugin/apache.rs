//! Core renderer `render.apache@1` (v1.18.0 P4; plugin-platform §3.2, §7.3).
//!
//! The Apache plugin is data: it names this renderer (`render =
//! "apache.vhost"`) and declares the renderer's fields with documentation;
//! this module is the only code that writes Apache syntax. It renders one
//! `<VirtualHost>` block from typed, already checked values and writes only
//! the directives listed here (`ServerName`, `ServerAlias`, `DocumentRoot`
//! and one `<Directory>` for the document root with `Options`,
//! `AllowOverride None` and `Require all granted`). It never writes
//! `Listen`, `Include`, `LoadModule`, `ServerRoot` or `PidFile`: the
//! ports a virtual host names must already be listened on by the product's
//! own configuration, and modules stay the package's. `Redirect` and
//! `ProxyPass` (design §7.3) are not in 0.1.0. Every value is written as one
//! unquoted token whose characters cannot end a directive, open or close a
//! section, start a comment, quote, escape, continue a line or expand a
//! variable (checked again here, independent of the field kinds). Nothing
//! here reads a file or contacts a target.
//!
//! The include dialect of the Apache family (`include.rs`): `Include` and
//! `IncludeOptional` at the server config level, relative arguments resolved
//! against `ServerRoot` (not the directory of the main file; measured on
//! Rocky Linux 10 with httpd 2.4.63), a literal argument may be a directory
//! (read recursively), and relative includes are read in place by the
//! staged-tree validation (they are not mirrored into the tree).

use super::include::{check_server_root, line_values, DialectSpec, Family};
use super::nginx::{flag, server_name_ok, strs, RenderField, Shape};
use super::reason::ReasonCode;
use crate::value::Value;
use std::collections::BTreeMap;

/// The renderer name a plugin's `[type.config]` uses.
pub const RENDER_VHOST: &str = "apache.vhost";

/// The fields of `apache.vhost`. A type that uses the renderer declares
/// exactly these names (each with its documentation); the required ones
/// without `optional`.
pub const VHOST_FIELDS: &[RenderField] = &[
    RenderField {
        name: "name",
        shape: Shape::Name,
        required: true,
    },
    RenderField {
        name: "port",
        shape: Shape::PortList,
        required: true,
    },
    RenderField {
        name: "server_name",
        shape: Shape::IdentList,
        required: true,
    },
    RenderField {
        name: "document_root",
        shape: Shape::PathUnder,
        required: true,
    },
    RenderField {
        name: "indexes",
        shape: Shape::Bool,
        required: false,
    },
];

/// The first line of every rendered file.
pub const HEADER: &str =
    "# Managed by Sinter (Apache plugin). Changes made here are replaced on the next apply.\n";

/// One token Apache reads as a plain word: printable ASCII without `"`,
/// `'`, `<`, `>`, `#`, `\`, `$`, `%`, not empty.
fn plain_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 1024
        && s.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(b, b'"' | b'\'' | b'<' | b'>' | b'#' | b'\\' | b'$' | b'%')
        })
}

/// Render the virtual-host file from checked values (defaults applied). The
/// error names the field, never the value.
pub fn render_vhost(values: &BTreeMap<String, Value>) -> Result<Vec<u8>, String> {
    let ports: Vec<i64> = match values.get("port") {
        Some(Value::List(items)) if !items.is_empty() => items
            .iter()
            .map(|i| match i {
                Value::Int(p) if (1..=65535).contains(p) => Ok(*p),
                _ => Err("field port needs ports 1..65535".to_string()),
            })
            .collect::<Result<_, _>>()?,
        _ => return Err("field port needs at least one port".to_string()),
    };
    let mut seen = ports.clone();
    seen.sort_unstable();
    seen.dedup();
    if seen.len() != ports.len() {
        return Err("field port names a port twice".to_string());
    }
    let root = match values.get("document_root") {
        Some(Value::Str(s)) if plain_token(s) && super::fields::path_syntax_ok(s) => s.as_str(),
        _ => {
            return Err(
                "field document_root is required and must be a normal absolute path".to_string(),
            )
        }
    };
    let names = strs(values.get("server_name"), "server_name")?;
    if names.is_empty() {
        return Err("field server_name needs at least one host name".to_string());
    }
    if let Some(bad) = names.iter().position(|n| !server_name_ok(n)) {
        return Err(format!(
            "field server_name item {} is not a host name (letters, digits, - and _ in dot-separated labels)",
            bad + 1
        ));
    }
    let mut uniq = names.clone();
    uniq.sort_unstable();
    uniq.dedup();
    if uniq.len() != names.len() {
        return Err("field server_name names a host twice".to_string());
    }
    let indexes = flag(values.get("indexes"), "indexes")?;
    let mut out = String::from(HEADER);
    let addrs: Vec<String> = ports.iter().map(|p| format!("*:{}", p)).collect();
    out.push_str(&format!("<VirtualHost {}>\n", addrs.join(" ")));
    out.push_str(&format!("    ServerName {}\n", names[0]));
    if names.len() > 1 {
        out.push_str(&format!("    ServerAlias {}\n", names[1..].join(" ")));
    }
    out.push_str(&format!("    DocumentRoot {}\n", root));
    out.push_str(&format!("    <Directory {}>\n", root));
    out.push_str(if indexes {
        "        Options Indexes\n"
    } else {
        "        Options None\n"
    });
    out.push_str("        AllowOverride None\n");
    out.push_str("        Require all granted\n");
    out.push_str("    </Directory>\n");
    out.push_str("</VirtualHost>\n");
    Ok(out.into_bytes())
}

/// The Apache include dialect with relative includes resolved against
/// `server_root` (the OS profile's `server_root`, the compiled-in default
/// measured with `httpd -V`).
pub fn dialect(server_root: &str) -> DialectSpec {
    DialectSpec {
        family: Family::Line,
        directives: vec!["Include".to_string(), "IncludeOptional".to_string()],
        // The managed `IncludeOptional conf.d/*.conf` of the EL package is
        // at the server config level.
        contexts: vec![vec![]],
        relative_base: server_root.to_string(),
        literal_may_be_directory: true,
        relative_in_tree: false,
    }
}

/// The facts of the main file the probe and the include checks rely on
/// (RECHECK-P2 R-L1): every `ServerRoot` is the profile's (see
/// [`check_server_root`]), and every `PidFile` directive, if any, is at the
/// server config level and names exactly the profile's pidfile (an absolute
/// path; a relative one would resolve against `ServerRoot` through symbolic
/// links Sinter does not follow, so it is refused even when equivalent).
/// Anything else refuses (`path_refused`).
pub fn check_main(
    d: &DialectSpec,
    src: &str,
    server_root: &str,
    pidfile: &str,
) -> Result<(), String> {
    check_server_root(d, src, server_root)?;
    for v in line_values(src, "PidFile")? {
        if !v.context.is_empty() || v.value != pidfile {
            return Err(ReasonCode::PathRefused.msg(format!(
                "the PidFile directive (line {}) is not {} at the server config level; the effect probe reads that pidfile",
                v.line,
                crate::diff::sanitize_line(pidfile)
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vals(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }
    fn s(v: &str) -> Value {
        Value::Str(v.into())
    }
    fn l(v: &[&str]) -> Value {
        Value::List(v.iter().map(|x| s(x)).collect())
    }

    #[test]
    fn renders_a_fixed_virtual_host_deterministically() {
        let v = vals(&[
            ("name", s("docs")),
            ("port", Value::List(vec![Value::Int(80), Value::Int(8080)])),
            ("server_name", l(&["docs.example.org", "www_1.example.org"])),
            ("document_root", s("/var/www/docs")),
            ("indexes", Value::Bool(true)),
        ]);
        let a = render_vhost(&v).unwrap();
        assert_eq!(a, render_vhost(&v).unwrap());
        assert_eq!(
            String::from_utf8(a).unwrap(),
            format!(
                "{}<VirtualHost *:80 *:8080>\n    ServerName docs.example.org\n    ServerAlias www_1.example.org\n    DocumentRoot /var/www/docs\n    <Directory /var/www/docs>\n        Options Indexes\n        AllowOverride None\n        Require all granted\n    </Directory>\n</VirtualHost>\n",
                HEADER
            )
        );
        let min = render_vhost(&vals(&[
            ("port", Value::List(vec![Value::Int(80)])),
            ("server_name", l(&["a.example.org"])),
            ("document_root", s("/var/www/a")),
        ]))
        .unwrap();
        let min = String::from_utf8(min).unwrap();
        assert!(min.contains(
            "<VirtualHost *:80>\n    ServerName a.example.org\n    DocumentRoot /var/www/a\n"
        ));
        assert!(min.contains("        Options None\n"));
        assert!(!min.contains("ServerAlias"));
        for never in ["Listen", "Include", "LoadModule", "ServerRoot", "PidFile"] {
            assert!(!min.contains(never), "{never}");
        }
    }

    #[test]
    fn refuses_values_that_could_change_the_syntax() {
        let base = || {
            vals(&[
                ("port", Value::List(vec![Value::Int(80)])),
                ("server_name", l(&["a.example.org"])),
                ("document_root", s("/var/www/a")),
            ])
        };
        let cases: Vec<(&str, Value)> = vec![
            ("port", Value::List(vec![])),
            ("port", Value::List(vec![Value::Int(0)])),
            ("port", Value::List(vec![Value::Int(65536)])),
            ("port", Value::List(vec![Value::Int(80), Value::Int(80)])),
            ("port", s("80")),
            ("document_root", s("/var/www/a>b")),
            ("document_root", s("/var/www/<a")),
            ("document_root", s("var/www")),
            ("document_root", s("/var/www/a b")),
            ("document_root", s("/var/www/a\"b")),
            ("document_root", s("/var/www/${X}")),
            ("document_root", s("/var/www/%{X}")),
            ("document_root", s("/var/www/a\\")),
            ("document_root", s("/var/www/a#b")),
            ("server_name", l(&[])),
            ("server_name", l(&["a b"])),
            ("server_name", l(&["*.example.org"])),
            ("server_name", l(&["a>b"])),
            ("server_name", l(&["a.example.org", "a.example.org"])),
            ("indexes", s("yes")),
        ];
        for (k, v) in cases {
            let mut m = base();
            m.insert(k.to_string(), v.clone());
            let e = render_vhost(&m).expect_err(&format!("{} {:?}", k, v));
            assert!(e.contains(k), "{}: {}", k, e);
        }
        for k in ["document_root", "server_name", "port"] {
            let mut m = base();
            m.remove(k);
            assert!(render_vhost(&m).is_err(), "{k}");
        }
    }

    #[test]
    fn the_dialect_resolves_relative_includes_against_server_root() {
        let d = dialect("/etc/httpd");
        assert_eq!(d.family, Family::Line);
        assert_eq!(d.relative_base, "/etc/httpd");
        assert_eq!(d.contexts, vec![Vec::<String>::new()]);
        assert!(d.literal_may_be_directory);
        assert!(!d.relative_in_tree);
    }

    #[test]
    fn the_main_file_must_keep_server_root_and_pidfile() {
        let d = dialect("/etc/httpd");
        let ok = "ServerRoot \"/etc/httpd\"\nListen 80\nInclude conf.modules.d/*.conf\nIncludeOptional conf.d/*.conf\n";
        check_main(&d, ok, "/etc/httpd", "/run/httpd/httpd.pid").unwrap();
        check_main(
            &d,
            &format!("{}PidFile /run/httpd/httpd.pid\n", ok),
            "/etc/httpd",
            "/run/httpd/httpd.pid",
        )
        .unwrap();
        for bad in [
            "ServerRoot \"/srv\"\n",
            "PidFile run/httpd.pid\n",
            "PidFile /run/other.pid\n",
            "<IfModule x>\nPidFile /run/httpd/httpd.pid\n</IfModule>\n",
        ] {
            let e = check_main(&d, bad, "/etc/httpd", "/run/httpd/httpd.pid").unwrap_err();
            assert!(e.starts_with("path_refused"), "{bad:?}: {e}");
        }
    }
}
