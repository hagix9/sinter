//! Core renderer `render.apache@1` (v1.18.0 P4, P4-R1; plugin-platform
//! §3.2, §7.3; `apache-p4r1.md`).
//!
//! The Apache plugin is data: it names this renderer (`render =
//! "apache.vhost"`) and declares the renderer's fields with documentation;
//! this module is the only code that writes Apache syntax. It renders one
//! `<VirtualHost>` block from typed, already checked values and writes only
//! the directives listed here: `ServerName`, `ServerAlias`, `DocumentRoot`,
//! one `<Directory>` for the document root with `Options`, `AllowOverride
//! None` and `Require all granted`; since P4-R1 also `Redirect`,
//! `ProxyPass`, `ProxyPassReverse` (typed records) and, when `listen` is
//! true, one `Listen` per port of the virtual host. With `enabled = false`
//! the file holds only the header and a note (the site is disabled; the
//! same pipeline validates, publishes, reloads and restores it). It never
//! writes `Include`, `LoadModule`, `ServerRoot` or `PidFile`. Every value is
//! written as one unquoted token whose characters cannot end a directive,
//! open or close a section, start a comment, quote, escape, continue a line
//! or expand a variable (checked again here, independent of the field
//! kinds). Nothing here reads a file or contacts a target.
//!
//! The include dialect of the Apache family (`include.rs`): `Include` and
//! `IncludeOptional` at the server config level, relative arguments resolved
//! against `ServerRoot` (not the directory of the main file; measured on
//! Rocky Linux 10 with httpd 2.4.63), a literal argument may be a directory
//! (read recursively), and relative includes are read in place by the
//! staged-tree validation (they are not mirrored into the tree).

use super::include::{check_server_root, line_values_with, DialectSpec, Family};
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
    // v1.18.0 P4-R1 (OD-A3).
    RenderField {
        name: "redirect",
        shape: Shape::RedirectList,
        required: false,
    },
    RenderField {
        name: "proxy",
        shape: Shape::ProxyList,
        required: false,
    },
    RenderField {
        name: "listen",
        shape: Shape::Bool,
        required: false,
    },
    RenderField {
        name: "enabled",
        shape: Shape::Bool,
        required: false,
    },
];

/// The note of a disabled virtual host (`enabled = false`).
pub const DISABLED_NOTE: &str =
    "# This virtual host is disabled (enabled = false): it defines nothing.\n";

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
    let listen = flag(values.get("listen"), "listen")?;
    let enabled = match values.get("enabled") {
        None => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("field enabled has a value of the wrong type".to_string()),
    };
    let redirects = redirects_of(values.get("redirect"))?;
    let proxies = proxies_of(values.get("proxy"))?;
    for r in &redirects {
        if proxies
            .iter()
            .any(|p| p.path.starts_with(r.path.as_str()) || r.path.starts_with(p.path.as_str()))
        {
            return Err(
                "field redirect and field proxy name overlapping paths (one is a prefix of the other); the order Apache applies them in is not fixed by the file"
                    .to_string(),
            );
        }
    }
    let mut out = String::from(HEADER);
    if !enabled {
        out.push_str(DISABLED_NOTE);
        return Ok(out.into_bytes());
    }
    if listen {
        for p in &ports {
            out.push_str(&format!("Listen {}\n", p));
        }
    }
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
    for r in &redirects {
        out.push_str(&format!("    Redirect {} {} {}\n", r.status, r.path, r.to));
    }
    for p in &proxies {
        out.push_str(&format!("    ProxyPass {} {}\n", p.path, p.backend));
        if p.reverse {
            out.push_str(&format!("    ProxyPassReverse {} {}\n", p.path, p.backend));
        }
    }
    out.push_str("</VirtualHost>\n");
    Ok(out.into_bytes())
}

/// One checked redirect record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectRule {
    pub path: String,
    pub to: String,
    pub status: i64,
}

/// One checked proxy record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyRule {
    pub path: String,
    pub backend: String,
    pub reverse: bool,
}

fn record_str<'a>(m: &'a BTreeMap<String, Value>, k: &str, field: &str) -> Result<&'a str, String> {
    match m.get(k) {
        Some(Value::Str(s)) if plain_token(s) => Ok(s.as_str()),
        _ => Err(format!("field {} needs {} in every item", field, k)),
    }
}

fn records(v: Option<&Value>, field: &str) -> Result<Vec<BTreeMap<String, Value>>, String> {
    match v {
        None => Ok(Vec::new()),
        Some(Value::List(items)) if items.len() <= 16 => items
            .iter()
            .map(|i| match i {
                Value::Map(m) => Ok(m.clone()),
                _ => Err(format!("field {} has an item of the wrong type", field)),
            })
            .collect(),
        Some(_) => Err(format!("field {} is a list of at most 16 tables", field)),
    }
}

/// The redirects, checked again (independent of the field kind), in order.
pub fn redirects_of(v: Option<&Value>) -> Result<Vec<RedirectRule>, String> {
    let mut out: Vec<RedirectRule> = Vec::new();
    for (i, m) in records(v, "redirect")?.iter().enumerate() {
        if m.keys()
            .any(|k| !matches!(k.as_str(), "path" | "to" | "status"))
        {
            return Err(format!("field redirect item {} has an unknown key", i + 1));
        }
        let path = record_str(m, "path", "redirect")?;
        let to = record_str(m, "to", "redirect")?;
        let status = match m.get("status") {
            None => 301,
            Some(Value::Int(c)) if super::fields::REDIRECT_STATUSES.contains(c) => *c,
            _ => {
                return Err(format!(
                    "field redirect item {} needs status 301, 302, 303, 307 or 308",
                    i + 1
                ))
            }
        };
        if !super::fields::url_path_ok(path)
            || !super::fields::url_ok(to, &["http", "https"], false)
        {
            return Err(format!(
                "field redirect item {} needs path (/...) and to (http(s)://host[:port][/path])",
                i + 1
            ));
        }
        if out.iter().any(|r| r.path == path) {
            return Err("field redirect names a path twice".to_string());
        }
        out.push(RedirectRule {
            path: path.to_string(),
            to: to.to_string(),
            status,
        });
    }
    Ok(out)
}

/// The proxy mappings, checked again, longest path first (Apache uses the
/// first `ProxyPass` that matches).
pub fn proxies_of(v: Option<&Value>) -> Result<Vec<ProxyRule>, String> {
    let mut out: Vec<ProxyRule> = Vec::new();
    for (i, m) in records(v, "proxy")?.iter().enumerate() {
        if m.keys()
            .any(|k| !matches!(k.as_str(), "path" | "backend" | "reverse"))
        {
            return Err(format!("field proxy item {} has an unknown key", i + 1));
        }
        let path = record_str(m, "path", "proxy")?;
        let backend = record_str(m, "backend", "proxy")?;
        let reverse = match m.get("reverse") {
            None => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(format!("field proxy item {} has a non-bool reverse", i + 1)),
        };
        if !super::fields::url_path_ok(path)
            || !path.ends_with('/')
            || !super::fields::url_ok(backend, &["http"], true)
        {
            return Err(format!(
                "field proxy item {} needs path (/.../) and backend (http://host[:port]/.../)",
                i + 1
            ));
        }
        if out.iter().any(|r| r.path == path) {
            return Err("field proxy names a path twice".to_string());
        }
        out.push(ProxyRule {
            path: path.to_string(),
            backend: backend.to_string(),
            reverse,
        });
    }
    out.sort_by(|a, b| b.path.len().cmp(&a.path.len()).then(a.path.cmp(&b.path)));
    Ok(out)
}

/// Whether the rendered values use `ProxyPass` (the module prerequisite).
pub fn uses_proxy(values: &BTreeMap<String, Value>) -> bool {
    matches!(values.get("proxy"), Some(Value::List(l)) if !l.is_empty())
        && !matches!(values.get("enabled"), Some(Value::Bool(false)))
}

/// The ports a rendered file listens on (`Listen` lines of the header part).
pub fn listen_ports(file: &[u8]) -> Vec<u32> {
    let Ok(text) = std::str::from_utf8(file) else {
        return Vec::new();
    };
    text.lines()
        .take_while(|l| !l.starts_with("<VirtualHost"))
        .filter_map(|l| l.strip_prefix("Listen "))
        .filter_map(|p| p.parse::<u32>().ok())
        .collect()
}

/// The `Define` lines put at the top of the staged main file (v1.18.0
/// P4-R1, Ubuntu): the variables `apache2ctl` would export from envvars, as
/// OS-profile data (values checked by the profile: no quote, space, `$`).
pub fn define_lines(defines: &BTreeMap<String, String>) -> String {
    defines
        .iter()
        .map(|(k, v)| format!("Define {} {}\n", k, v))
        .collect()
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
    defines: &BTreeMap<String, String>,
    aliases: &[(String, String)],
) -> Result<(), String> {
    check_server_root(d, src, server_root)?;
    for v in line_values_with(src, "PidFile", !defines.is_empty())? {
        // v1.18.0 P4-R1: `${NAME}` resolves through the profile's defines
        // (the values the envvars check proves the service gets), and a
        // value below a declared alias (`/var/run` → `/run`, checked with
        // readlink by the runtime check) names the alias target.
        let value = match v.value.strip_prefix("${").and_then(|r| r.strip_suffix('}')) {
            Some(name) => match defines.get(name) {
                Some(val) => val.clone(),
                None => {
                    return Err(ReasonCode::PathRefused.msg(format!(
                        "the PidFile directive (line {}) uses a variable the OS profile does not define",
                        v.line
                    )))
                }
            },
            None => v.value.clone(),
        };
        let resolved = aliases
            .iter()
            .find_map(|(from, to)| {
                value
                    .strip_prefix(&format!("{}/", from))
                    .map(|rest| format!("{}/{}", to, rest))
            })
            .unwrap_or(value);
        if !v.context.is_empty() || resolved != pidfile {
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
        check_main(
            &d,
            ok,
            "/etc/httpd",
            "/run/httpd/httpd.pid",
            &BTreeMap::new(),
            &[],
        )
        .unwrap();
        check_main(
            &d,
            &format!("{}PidFile /run/httpd/httpd.pid\n", ok),
            "/etc/httpd",
            "/run/httpd/httpd.pid",
            &BTreeMap::new(),
            &[],
        )
        .unwrap();
        for bad in [
            "ServerRoot \"/srv\"\n",
            "PidFile run/httpd.pid\n",
            "PidFile /run/other.pid\n",
            "<IfModule x>\nPidFile /run/httpd/httpd.pid\n</IfModule>\n",
        ] {
            let e = check_main(
                &d,
                bad,
                "/etc/httpd",
                "/run/httpd/httpd.pid",
                &BTreeMap::new(),
                &[],
            )
            .unwrap_err();
            assert!(e.starts_with("path_refused"), "{bad:?}: {e}");
        }
    }

    fn m(pairs: &[(&str, Value)]) -> Value {
        Value::Map(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
        )
    }
    fn base() -> BTreeMap<String, Value> {
        vals(&[
            ("port", Value::List(vec![Value::Int(80)])),
            ("server_name", l(&["a.example.org"])),
            ("document_root", s("/var/www/a")),
        ])
    }

    #[test]
    fn r1_redirect_proxy_listen_and_enabled_render_fixed_lines() {
        let mut v = base();
        v.insert(
            "redirect".into(),
            Value::List(vec![
                m(&[("path", s("/old")), ("to", s("https://a.example.org/new"))]),
                m(&[
                    ("path", s("/tmp")),
                    ("to", s("http://b.example.org:8080/x/")),
                    ("status", Value::Int(302)),
                ]),
            ]),
        );
        v.insert(
            "proxy".into(),
            Value::List(vec![
                m(&[
                    ("path", s("/api/")),
                    ("backend", s("http://127.0.0.1:8008/")),
                ]),
                m(&[
                    ("path", s("/api/v2/")),
                    ("backend", s("http://127.0.0.1:8009/v2/")),
                    ("reverse", Value::Bool(false)),
                ]),
            ]),
        );
        v.insert("listen".into(), Value::Bool(true));
        let out = String::from_utf8(render_vhost(&v).unwrap()).unwrap();
        assert_eq!(
            out,
            format!(
                "{}Listen 80\n<VirtualHost *:80>\n    ServerName a.example.org\n    DocumentRoot /var/www/a\n    <Directory /var/www/a>\n        Options None\n        AllowOverride None\n        Require all granted\n    </Directory>\n    Redirect 301 /old https://a.example.org/new\n    Redirect 302 /tmp http://b.example.org:8080/x/\n    ProxyPass /api/v2/ http://127.0.0.1:8009/v2/\n    ProxyPass /api/ http://127.0.0.1:8008/\n    ProxyPassReverse /api/ http://127.0.0.1:8008/\n</VirtualHost>\n",
                HEADER
            )
        );
        assert_eq!(listen_ports(out.as_bytes()), vec![80]);
        assert!(uses_proxy(&v));
        // enabled = false: the header and the note only (no Listen, no
        // proxy prerequisite).
        v.insert("enabled".into(), Value::Bool(false));
        let off = String::from_utf8(render_vhost(&v).unwrap()).unwrap();
        assert_eq!(off, format!("{}{}", HEADER, DISABLED_NOTE));
        assert!(listen_ports(off.as_bytes()).is_empty());
        assert!(!uses_proxy(&v));
    }

    #[test]
    fn r1_redirect_and_proxy_refuse_injection_and_ambiguity() {
        let red = |pairs: &[(&str, Value)]| Value::List(vec![m(pairs)]);
        let cases: Vec<(&str, Value)> = vec![
            (
                "redirect",
                red(&[
                    ("path", s("/old")),
                    (
                        "to",
                        s("https://a.example.org/new\nProxyPass / http://evil/"),
                    ),
                ]),
            ),
            (
                "redirect",
                red(&[("path", s("/old")), ("to", s("https://a.example.org/n w"))]),
            ),
            (
                "redirect",
                red(&[("path", s("/old")), ("to", s("javascript:alert(1)"))]),
            ),
            (
                "redirect",
                red(&[("path", s("/old")), ("to", s("ftp://a.example.org/"))]),
            ),
            (
                "redirect",
                red(&[("path", s("old")), ("to", s("https://a.example.org/"))]),
            ),
            (
                "redirect",
                red(&[("path", s("/o\"ld")), ("to", s("https://a.example.org/"))]),
            ),
            (
                "redirect",
                red(&[("path", s("/${X}")), ("to", s("https://a.example.org/"))]),
            ),
            (
                "redirect",
                red(&[
                    ("path", s("/old")),
                    ("to", s("https://a.example.org/%{HTTP_HOST}")),
                ]),
            ),
            (
                "redirect",
                red(&[
                    ("path", s("/old")),
                    ("to", s("https://a.example.org/")),
                    ("status", Value::Int(200)),
                ]),
            ),
            (
                "redirect",
                red(&[
                    ("path", s("/old")),
                    ("to", s("https://a.example.org/")),
                    ("code", Value::Int(301)),
                ]),
            ),
            (
                "redirect",
                red(&[("path", s("/old")), ("to", s("https://a.example.org/#x"))]),
            ),
            (
                "redirect",
                red(&[("path", s("/old")), ("to", s("https://a.example.org/<x>"))]),
            ),
            (
                "proxy",
                red(&[
                    ("path", s("/api")),
                    ("backend", s("http://127.0.0.1:8008/")),
                ]),
            ),
            (
                "proxy",
                red(&[
                    ("path", s("/api/")),
                    ("backend", s("https://127.0.0.1:8008/")),
                ]),
            ),
            (
                "proxy",
                red(&[
                    ("path", s("/api/")),
                    ("backend", s("unix:/run/x.sock|http://x/")),
                ]),
            ),
            (
                "proxy",
                red(&[
                    ("path", s("/api/")),
                    ("backend", s("http://127.0.0.1:8008/x")),
                ]),
            ),
            (
                "proxy",
                red(&[
                    ("path", s("/api/")),
                    ("backend", s("http://127.0.0.1:8008/ retry=0")),
                ]),
            ),
            (
                "proxy",
                red(&[("path", s("/api/")), ("backend", s("balancer://x/"))]),
            ),
            (
                "proxy",
                red(&[
                    ("path", s("/api/")),
                    ("backend", s("http://127.0.0.1:8008/")),
                    ("reverse", s("yes")),
                ]),
            ),
            (
                "proxy",
                red(&[
                    ("path", s("/api/")),
                    ("backend", s("http://127.0.0.1:8008/")),
                    ("opts", s("x")),
                ]),
            ),
            (
                "proxy",
                Value::List(vec![
                    m(&[("path", s("/a/")), ("backend", s("http://h/"))]),
                    m(&[("path", s("/a/")), ("backend", s("http://g/"))]),
                ]),
            ),
            ("listen", s("yes")),
            ("enabled", s("no")),
        ];
        for (k, v) in cases {
            let mut x = base();
            x.insert(k.to_string(), v.clone());
            let e = render_vhost(&x).expect_err(&format!("{} {:?}", k, v));
            assert!(e.contains(k), "{}: {}", k, e);
        }
        // A redirect inside a proxied path (or the reverse): refused.
        let mut x = base();
        x.insert(
            "redirect".into(),
            red(&[("path", s("/api/old")), ("to", s("https://a.example.org/"))]),
        );
        x.insert(
            "proxy".into(),
            red(&[
                ("path", s("/api/")),
                ("backend", s("http://127.0.0.1:8008/")),
            ]),
        );
        assert!(render_vhost(&x).unwrap_err().contains("overlapping"));
        // At most 16 items.
        let many = Value::List(
            (0..17)
                .map(|i| {
                    m(&[
                        ("path", s(&format!("/p{}", i))),
                        ("to", s("https://a.example.org/")),
                    ])
                })
                .collect(),
        );
        let mut x = base();
        x.insert("redirect".into(), many);
        assert!(render_vhost(&x).is_err());
    }

    #[test]
    fn r1_the_main_file_pidfile_resolves_through_defines_and_checked_aliases() {
        let d = dialect("/etc/apache2");
        let main = "DefaultRuntimeDir ${APACHE_RUN_DIR}\nPidFile ${APACHE_PID_FILE}\nIncludeOptional sites-enabled/*.conf\n";
        let defs = |pid: &str| -> BTreeMap<String, String> {
            [
                ("APACHE_PID_FILE".to_string(), pid.to_string()),
                ("APACHE_RUN_DIR".to_string(), "/run/apache2".to_string()),
            ]
            .into_iter()
            .collect()
        };
        let alias = vec![("/var/run".to_string(), "/run".to_string())];
        check_main(
            &d,
            main,
            "/etc/apache2",
            "/run/apache2/apache2.pid",
            &defs("/run/apache2/apache2.pid"),
            &[],
        )
        .unwrap();
        check_main(
            &d,
            main,
            "/etc/apache2",
            "/run/apache2/apache2.pid",
            &defs("/var/run/apache2/apache2.pid"),
            &alias,
        )
        .unwrap();
        // Without the alias the 24.04 value is another path.
        assert!(check_main(
            &d,
            main,
            "/etc/apache2",
            "/run/apache2/apache2.pid",
            &defs("/var/run/apache2/apache2.pid"),
            &[]
        )
        .is_err());
        // A variable the profile does not define, or no defines at all.
        let other = main.replace("${APACHE_PID_FILE}", "${OTHER_PID}");
        assert!(check_main(
            &d,
            &other,
            "/etc/apache2",
            "/run/apache2/apache2.pid",
            &defs("/run/apache2/apache2.pid"),
            &[]
        )
        .unwrap_err()
        .contains("does not define"));
        assert!(check_main(
            &d,
            main,
            "/etc/apache2",
            "/run/apache2/apache2.pid",
            &BTreeMap::new(),
            &[]
        )
        .is_err());
        // A partial variable is never resolved.
        let part = main.replace("${APACHE_PID_FILE}", "${APACHE_RUN_DIR}/apache2.pid");
        assert!(check_main(
            &d,
            &part,
            "/etc/apache2",
            "/run/apache2/apache2.pid",
            &defs("/run/apache2/apache2.pid"),
            &[]
        )
        .is_err());
        assert_eq!(
            define_lines(&defs("/run/apache2/apache2.pid")),
            "Define APACHE_PID_FILE /run/apache2/apache2.pid\nDefine APACHE_RUN_DIR /run/apache2\n"
        );
    }
}
