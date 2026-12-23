//! v1.18.0 P1 tests: plugin file format 2, field kinds, `requires_core`, OS
//! profiles, expansion with origin records, the boundaries that decide on
//! the origin (operate policy, `class_of`, approval digest, MCP), reason
//! codes, `describe`, and compatibility with format 1.
//!
//! The format-2 plugins here are test data registered in a test format-2
//! registry (`PluginContext::TestV2`); the release registry lists none.

use super::fields::{check, FieldError, Kind, NoRoots, Scalar};
use super::protect::sha256_hex;
use super::reason::ReasonCode;
use super::v2::V2Registry;
use super::*;
use crate::audit::{run_audit, AuditResourceStatus};
use crate::engine::{Engine, Mode, RunOptions, TargetSpec};
use crate::executor::FakeTarget;
use crate::model::{load_model, load_model_with_plugins, Model};
use crate::result::{Change, Execution};
use crate::value::Value;
use std::os::unix::fs::PermissionsExt;

const PROFILES: &str = r#"format = 2
kind = "os_profiles"
id = "demo"

[profile.el9]
family = "redhat"
os_id = ["rocky", "almalinux", "rhel"]
version_major = [9, 9]
arch = ["x86_64", "aarch64"]
paths = { web_root = "/srv/www" }
units = { main = "nginx.service" }
packages = { main = "nginx" }

[profile.el10]
family = "redhat"
os_id = ["rocky", "almalinux", "rhel"]
version_major = [10, 10]
arch = ["x86_64", "aarch64"]
paths = { web_root = "/srv/www" }

[profile.deb]
family = "debian"
os_id = ["debian"]
version_major = [12, 13]
arch = ["x86_64"]
paths = { web_root = "/var/www" }
"#;
const PROFILES_FILE: &str = "profiles/demo-0.1.0.profile.toml";

fn demo_plugin(profiles_sha: &str) -> String {
    format!(
        r#"format = 2
id = "demo"
version = "0.1.0"
requires_core = ["expand@1", "fields@1", "os_profile@1", "describe@1"]
registry = [{{ file = "{PROFILES_FILE}", sha256 = "{profiles_sha}" }}]
doc = {{ en = "Demo web server plugin.", ja = "デモ用の Web サーバー プラグイン。" }}

[[type]]
name = "demo.server"
doc = {{ en = "A web server package and its unit.", ja = "Web サーバーのパッケージとユニット。" }}
os = ["el9", "el10"]
fields.package = {{ kind = "enum", values = ["nginx", "httpd"], doc = {{ en = "Package.", ja = "パッケージ。" }} }}
fields.unit = {{ kind = "ident", optional = true, default = "nginx.service", doc = {{ en = "Unit.", ja = "ユニット。" }} }}
fields.enabled = {{ kind = "bool", optional = true, default = true, doc = {{ en = "Start at boot.", ja = "起動時に開始する。" }} }}
fields.docroot = {{ kind = "path_under", root = "web_root", optional = true, doc = {{ en = "Document root.", ja = "ドキュメント ルート。" }} }}
fields.workers = {{ kind = "int", min = 1, max = 64, optional = true, doc = {{ en = "Workers.", ja = "ワーカー数。" }} }}
fields.aliases = {{ kind = "list", of = "name", max_items = 4, optional = true, doc = {{ en = "Aliases.", ja = "別名。" }} }}

[[type.expand]]
part = "package"
type = "package"
with = {{ name = "{{package}}", state = "present" }}

[[type.expand]]
part = "service"
type = "service"
with = {{ name = "{{unit}}", state = "running", enabled = "{{enabled}}" }}

[[type.example]]
title = "nginx"
with = {{ package = "nginx" }}
"#
    )
}

/// A plugin root with optional format-1 firewalld files and the test v2
/// registry.
struct Setup {
    _tmp: tempfile::TempDir,
    boundary: PathBuf,
    root: PathBuf,
    plugins: Vec<(String, String, String)>, // id, version, body
    v2: V2Registry,
}

fn write_mode(p: &Path, body: &str, mode: u32) {
    std::fs::write(p, body).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

const FW_CATALOG: &str =
    include_str!("../../plugins/first-party/catalogs/firewalld-0.1.0.catalog.toml");
const FW_PLUGIN: &str =
    include_str!("../../plugins/first-party/plugins/firewalld-0.1.0.plugin.toml");

impl Setup {
    fn new() -> Setup {
        let tmp = tempfile::tempdir().unwrap();
        let boundary = tmp.path().to_path_buf();
        let root = boundary.join("plugins-root");
        for d in [&root, &root.join("catalogs"), &root.join("plugins")] {
            std::fs::create_dir(d).unwrap();
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_mode(
            &root.join("catalogs/firewalld-0.1.0.catalog.toml"),
            FW_CATALOG,
            0o644,
        );
        let mut v2 = V2Registry::default();
        v2.data.push((
            PROFILES_FILE.to_string(),
            sha256_hex(PROFILES.as_bytes()),
            PROFILES.as_bytes().to_vec(),
        ));
        Setup {
            _tmp: tmp,
            boundary,
            root,
            plugins: Vec::new(),
            v2,
        }
    }

    fn with_demo() -> Setup {
        let mut s = Setup::new();
        let body = demo_plugin(&sha256_hex(PROFILES.as_bytes()));
        s.add("demo", "0.1.0", &body, true);
        s
    }

    /// Install and pin a plugin; `first_party` also lists it in the test
    /// format-2 registry.
    fn add(&mut self, id: &str, version: &str, body: &str, first_party: bool) {
        write_mode(
            &self
                .root
                .join(format!("plugins/{}-{}.plugin.toml", id, version)),
            body,
            0o644,
        );
        self.plugins
            .push((id.to_string(), version.to_string(), body.to_string()));
        if first_party {
            self.v2.plugins.push((
                id.to_string(),
                version.to_string(),
                sha256_hex(body.as_bytes()),
            ));
        }
        self.write_trust();
    }

    fn write_trust(&self) {
        let mut t = format!(
            "format = 1\n\n[[catalog]]\nid = \"firewalld\"\nversion = \"0.1.0\"\nsha256 = \"{}\"\nattested_observe = [\"state\", \"zone_defined\", \"service_defined\", \"query_service_runtime\", \"query_service_permanent\"]\nallowed_mutate = []\n",
            sha256_hex(FW_CATALOG.as_bytes()),
        );
        for (id, v, body) in &self.plugins {
            t.push_str(&format!(
                "\n[[plugin]]\nid = \"{}\"\nversion = \"{}\"\nsha256 = \"{}\"\n",
                id,
                v,
                sha256_hex(body.as_bytes())
            ));
        }
        write_mode(&self.root.join("trust.toml"), &t, 0o600);
    }

    fn ctx(&self) -> PluginContext {
        PluginContext::TestV2 {
            root: self.root.clone(),
            boundary: self.boundary.clone(),
            registry: FIRST_PARTY_CATALOGS.to_vec(),
            v2: self.v2.clone(),
        }
    }

    fn recipe(&self, name: &str, body: &str) -> PathBuf {
        let p = self.boundary.join(name);
        std::fs::write(&p, body).unwrap();
        p
    }

    fn model(&self, body: &str) -> crate::error::Result<Model> {
        load_model_with_plugins(&self.recipe("r.yml", body), &self.ctx())
    }

    fn load(&self, enabled: &[(&str, &str)]) -> crate::error::Result<PluginSet> {
        let refs: Vec<PluginRef> = enabled
            .iter()
            .map(|(i, v)| PluginRef {
                id: i.to_string(),
                version: v.to_string(),
            })
            .collect();
        self.ctx().load(&refs)
    }
}

const DEMO_HEAD: &str = "version: 1\nplugins:\n  - { id: demo, version: 0.1.0 }\nresources:\n";

fn demo_recipe(resources: &str) -> String {
    format!("{}{}", DEMO_HEAD, resources)
}

const WEB: &str = "  - id: web\n    type: demo.server\n    with: { package: nginx }\n";

fn msg(r: crate::error::Result<impl std::fmt::Debug>) -> String {
    r.expect_err("must be refused").message
}

/// An edit of a plugin file's text.
type Edit = Box<dyn Fn(String) -> String>;

/// A variant of the demo plugin, re-registered as first-party.
fn variant(edit: impl Fn(String) -> String) -> Setup {
    let mut s = Setup::new();
    let body = edit(demo_plugin(&sha256_hex(PROFILES.as_bytes())));
    s.add("demo", "0.1.0", &body, true);
    s
}

// ---------------------------------------------------------------------------
// Field kinds (pure, closed errors: E-3, E-4)
// ---------------------------------------------------------------------------

#[test]
fn field_kinds_accept_and_refuse_with_closed_errors() {
    let s = |v: &str| Value::Str(v.to_string());
    let sc = |k: Scalar| Kind::Scalar(k);
    let cases: Vec<(Kind, Value, std::result::Result<(), FieldError>)> = vec![
        (sc(Scalar::Name { max_len: 8 }), s("docs-1"), Ok(())),
        (
            sc(Scalar::Name { max_len: 8 }),
            s("Docs"),
            Err(FieldError::OutOfDomain),
        ),
        (
            sc(Scalar::Name { max_len: 8 }),
            s("-x"),
            Err(FieldError::OutOfDomain),
        ),
        (
            sc(Scalar::Name { max_len: 8 }),
            s("a/b"),
            Err(FieldError::OutOfDomain),
        ),
        (
            sc(Scalar::Name { max_len: 4 }),
            s("abcde"),
            Err(FieldError::Length),
        ),
        (
            sc(Scalar::Name { max_len: 8 }),
            s(""),
            Err(FieldError::Length),
        ),
        (sc(Scalar::Int { min: 1, max: 9 }), Value::Int(9), Ok(())),
        (
            sc(Scalar::Int { min: 1, max: 9 }),
            Value::Int(10),
            Err(FieldError::OutOfDomain),
        ),
        (
            sc(Scalar::Int { min: 1, max: 9 }),
            s("5"),
            Err(FieldError::WrongType),
        ),
        (sc(Scalar::Bool), Value::Bool(false), Ok(())),
        (sc(Scalar::Bool), s("true"), Err(FieldError::WrongType)),
        (sc(Scalar::Size), s("64k"), Ok(())),
        (sc(Scalar::Size), s("10M"), Ok(())),
        (sc(Scalar::Size), s("0"), Ok(())),
        (sc(Scalar::Size), s("010k"), Err(FieldError::OutOfDomain)),
        (sc(Scalar::Size), s("1kb"), Err(FieldError::OutOfDomain)),
        (sc(Scalar::Size), s("-1"), Err(FieldError::OutOfDomain)),
        (
            sc(Scalar::Ident { max_len: 64 }),
            s("--opt"),
            Err(FieldError::OutOfDomain),
        ),
        (
            sc(Scalar::Ident { max_len: 64 }),
            s("a;b"),
            Err(FieldError::OutOfDomain),
        ),
        (sc(Scalar::PortSingle), s("80/tcp"), Ok(())),
        (
            sc(Scalar::PortSingle),
            s("80-90/tcp"),
            Err(FieldError::OutOfDomain),
        ),
        (
            sc(Scalar::Enum(vec!["a".into()])),
            s("b"),
            Err(FieldError::OutOfDomain),
        ),
        (
            Kind::List {
                of: Scalar::Name { max_len: 8 },
                max_items: 2,
            },
            Value::List(vec![s("a"), s("b")]),
            Ok(()),
        ),
        (
            Kind::List {
                of: Scalar::Name { max_len: 8 },
                max_items: 2,
            },
            Value::List(vec![s("a"), s("b"), s("c")]),
            Err(FieldError::Items),
        ),
        (
            Kind::List {
                of: Scalar::Name { max_len: 8 },
                max_items: 2,
            },
            Value::List(vec![]),
            Err(FieldError::Items),
        ),
        (
            Kind::List {
                of: Scalar::Name { max_len: 8 },
                max_items: 2,
            },
            Value::List(vec![s("a"), s("B")]),
            Err(FieldError::OutOfDomain),
        ),
        // path_under without any root is never valid.
        (
            sc(Scalar::PathUnder {
                root: "web_root".into(),
            }),
            s("/srv/www/x"),
            Err(FieldError::NotUnderRoot),
        ),
    ];
    for (k, v, want) in cases {
        assert_eq!(check(&k, &v, &NoRoots), want, "{:?} {:?}", k, v);
    }
    // No error text carries a value.
    for e in [
        FieldError::WrongType,
        FieldError::OutOfDomain,
        FieldError::Length,
        FieldError::Items,
        FieldError::NotUnderRoot,
        FieldError::SecretReference,
    ] {
        assert!(!e.as_str().contains("docs"), "{}", e.as_str());
    }
}

#[test]
fn the_secret_kind_accepts_exactly_the_secret_reference_form() {
    let m = |pairs: &[(&str, Value)]| {
        Value::Map(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
        )
    };
    let s = |v: &str| Value::Str(v.to_string());
    assert_eq!(
        check(
            &Kind::Secret,
            &m(&[("secret", s("secrets/k.age"))]),
            &NoRoots
        ),
        Ok(())
    );
    for bad in [
        s("secrets/k.age"),
        m(&[("secret", s("/etc/k.age"))]),
        m(&[("secret", s("../k.age"))]),
        m(&[("secret", s("a/{{ v }}"))]),
        m(&[("secret", s("k.age")), ("extra", s("x"))]),
        m(&[("secret", Value::Int(1))]),
        m(&[("path", s("k.age"))]),
    ] {
        assert_eq!(
            check(&Kind::Secret, &bad, &NoRoots),
            Err(FieldError::SecretReference),
            "{:?}",
            bad
        );
    }
}

#[test]
fn path_under_is_checked_against_every_supported_profile_root() {
    let s = Setup::with_demo();
    let set = s.load(&[("demo", "0.1.0")]).unwrap();
    let (_, t) = set.expansion_type("demo.server").unwrap();
    let ok = |v: &str| {
        t.check_values(
            &BTreeMap::from([
                ("package".to_string(), Value::Str("nginx".into())),
                ("docroot".to_string(), Value::Str(v.into())),
            ]),
            "t",
        )
    };
    assert!(ok("/srv/www/docs").is_ok());
    for bad in [
        "/srv/www",
        "/srv/wwwx/a",
        "/srv/www/../etc",
        "/srv/www//a",
        "/var/www/a",
        "srv/www/a",
        "/srv/www/a/",
    ] {
        let e = ok(bad).expect_err(bad).message;
        assert!(e.starts_with("schema_refused: "), "{}", e);
        assert!(!e.contains(bad), "value leaked: {}", e);
    }
}

// ---------------------------------------------------------------------------
// requires_core (E-1), registry (E-5), first-party only (OD-P1, OD-P3)
// ---------------------------------------------------------------------------

#[test]
fn capability_names_parse_and_unknown_or_newer_ones_are_refused() {
    use super::v2::{core_provides, parse_capability};
    assert_eq!(parse_capability("expand@1"), Some(("expand", 1)));
    assert_eq!(
        parse_capability("discover.collect@1"),
        Some(("discover.collect", 1))
    );
    for bad in [
        "expand",
        "expand@",
        "expand@0",
        "expand@01",
        "Expand@1",
        "expand@1@2",
        "a..b@1",
        "@1",
        "expand@99999",
    ] {
        assert!(parse_capability(bad).is_none(), "{}", bad);
    }
    assert!(core_provides("expand", 1));
    // v1.18.0 P3: expand@2 (OS-profile references); expand@3 does not exist.
    assert!(core_provides("expand", 2));
    assert!(!core_provides("expand", 3));
    assert!(!core_provides("discover.collect", 1));

    for (from, to, needle) in [
        (
            "\"describe@1\"]",
            "\"describe@1\", \"discover.collect@1\"]",
            "requires Core capability discover.collect@1",
        ),
        (
            "\"expand@1\"",
            "\"expand@3\"",
            "requires Core capability expand@3",
        ),
        (
            "\"describe@1\"]",
            "\"describe@1\", \"probe\"]",
            "is not name@N",
        ),
        (
            "\"describe@1\"]",
            "\"describe@1\", \"expand@1\"]",
            "lists expand twice",
        ),
    ] {
        let s = variant(|b| b.replacen(from, to, 1));
        let e = msg(s.load(&[("demo", "0.1.0")]));
        assert!(e.starts_with("plugin_refused: "), "{}", e);
        assert!(e.contains(needle), "{}", e);
    }
    // A feature used without its capability declared.
    let s = variant(|b| b.replace("\"expand@1\", ", ""));
    let e = msg(s.load(&[("demo", "0.1.0")]));
    assert!(e.contains("needs requires_core to list expand@1"), "{}", e);
}

#[test]
fn unknown_keys_and_tables_are_refused_everywhere() {
    // Explicit cases (each must be refused by deny_unknown_fields).
    let cases: Vec<(&str, Edit)> = vec![
        (
            "top-level key",
            Box::new(|b: String| b.replacen("doc = {", "unknown_key = 1\ndoc = {", 1)),
        ),
        (
            "type key",
            Box::new(|b: String| {
                b.replacen(
                    "os = [\"el9\", \"el10\"]",
                    "os = [\"el9\", \"el10\"]\ndiscover = []",
                    1,
                )
            }),
        ),
        (
            "field key",
            Box::new(|b: String| {
                b.replacen(
                    "kind = \"bool\", optional",
                    "kind = \"bool\", secret = true, optional",
                    1,
                )
            }),
        ),
        (
            "part key",
            Box::new(|b: String| {
                b.replacen(
                    "type = \"package\"\n",
                    "type = \"package\"\nwhen = \"x\"\n",
                    1,
                )
            }),
        ),
        (
            "future table",
            Box::new(|b: String| format!("{}\n[[type.discover]]\nfrom = \"x\"\n", b)),
        ),
    ];
    for (what, edit) in cases {
        let s = variant(edit);
        let e = msg(s.load(&[("demo", "0.1.0")]));
        assert!(
            e.starts_with("plugin_refused: ") && e.contains("invalid format"),
            "{}: {}",
            what,
            e
        );
    }
}

#[test]
fn registry_data_must_be_this_sinters_first_party_data() {
    // A digest the data registry does not list.
    let mut s = Setup::new();
    let body = demo_plugin(&"a".repeat(64));
    s.add("demo", "0.1.0", &body, true);
    let e = msg(s.load(&[("demo", "0.1.0")]));
    assert!(
        e.contains("is not first-party registry data of this Sinter"),
        "{}",
        e
    );

    // A data file of an unknown kind.
    let mut s = Setup::new();
    let other = PROFILES.replace("kind = \"os_profiles\"", "kind = \"directive_schema\"");
    s.v2.data.push((
        "schemas/x.toml".into(),
        sha256_hex(other.as_bytes()),
        other.as_bytes().to_vec(),
    ));
    let body = demo_plugin(&sha256_hex(PROFILES.as_bytes())).replace(
        "registry = [",
        &format!(
            "registry = [{{ file = \"schemas/x.toml\", sha256 = \"{}\" }}, ",
            sha256_hex(other.as_bytes())
        ),
    );
    s.add("demo", "0.1.0", &body, true);
    let e = msg(s.load(&[("demo", "0.1.0")]));
    assert!(e.contains("has a kind this Sinter does not know"), "{}", e);

    // A traversal-shaped file name.
    let s = variant(|b| b.replace(PROFILES_FILE, "../profiles/x.toml"));
    let e = msg(s.load(&[("demo", "0.1.0")]));
    assert!(e.contains("relative file name"), "{}", e);
}

#[test]
fn a_trusted_format2_plugin_that_is_not_first_party_is_refused() {
    let mut s = Setup::new();
    let body = demo_plugin(&sha256_hex(PROFILES.as_bytes()));
    s.add("demo", "0.1.0", &body, false);
    let e = msg(s.load(&[("demo", "0.1.0")]));
    assert!(e.starts_with("plugin_refused: "), "{}", e);
    assert!(e.contains("not a first-party format-2 plugin"), "{}", e);
    // The release registry lists exactly the measured format-2 plugins
    // (apache 0.2.0, v1.18.0 P4-R1; nginx 0.1.0, v1.18.0 P3, and 0.1.1, v1.20.0) and their profile
    // data.
    assert_eq!(
        super::v2::FIRST_PARTY_PLUGINS_V2
            .iter()
            .map(|(i, v, _)| format!("{}@{}", i, v))
            .collect::<Vec<_>>(),
        ["apache@0.2.0", "nginx@0.1.0", "nginx@0.1.1"]
    );
    assert_eq!(super::v2::FIRST_PARTY_DATA.len(), 3);
    for (f, sha, bytes) in super::v2::FIRST_PARTY_DATA {
        assert_eq!(sha256_hex(bytes), *sha, "{}", f);
    }
    for (i, v, sha) in super::v2::FIRST_PARTY_PLUGINS_V2 {
        let e = super::bundle::embedded(super::bundle::FIRST_PARTY_BUNDLE, i, v).unwrap();
        assert_eq!(e.plugin_sha256, *sha);
    }
}

#[test]
fn a_changed_byte_after_pinning_is_refused_before_parsing() {
    let mut s = Setup::with_demo();
    // Change the file on disk without updating the trust pin.
    let p = s.root.join("plugins/demo-0.1.0.plugin.toml");
    let mut b = std::fs::read_to_string(&p).unwrap();
    b.push('\n');
    write_mode(&p, &b, 0o644);
    let e = msg(s.load(&[("demo", "0.1.0")]));
    assert!(e.contains("does not match the sha256 pinned"), "{}", e);
    s.plugins.clear();
}

#[test]
fn unsupported_plugin_formats_are_refused() {
    let mut s = Setup::new();
    let body =
        demo_plugin(&sha256_hex(PROFILES.as_bytes())).replacen("format = 2", "format = 3", 1);
    s.add("demo", "0.1.0", &body, true);
    let e = msg(s.load(&[("demo", "0.1.0")]));
    // L-4: a file that is not format 2 takes the format-1 path, so the
    // refusal is the format-1 message of v1.17 (here: no catalog).
    assert!(
        e.ends_with("invalid format: missing or invalid catalog reference"),
        "{}",
        e
    );
    // A format-1 file with an unsupported format keeps the format-1 text,
    // `plugin: ` prefix included.
    let mut s = Setup::new();
    let fw3 = FW_PLUGIN.replacen("format = 1", "format = 3", 1);
    assert_ne!(fw3, FW_PLUGIN);
    s.add("firewalld", "0.1.0", &fw3, false);
    let e = msg(s.load(&[("firewalld", "0.1.0")]));
    assert!(e.starts_with("plugin: "), "{}", e);
    assert!(
        e.ends_with("unsupported format 3 (this Sinter reads format 1)"),
        "{}",
        e
    );
    // Invalid TOML: the format-1 catalog-reference message.
    let mut s = Setup::new();
    s.add("firewalld", "0.1.0", "format = 1\n[[[\n", false);
    let e = msg(s.load(&[("firewalld", "0.1.0")]));
    assert!(
        e.ends_with("invalid format: missing or invalid catalog reference"),
        "{}",
        e
    );
}

// ---------------------------------------------------------------------------
// Type, field and expansion verification (privilege-widening attempts)
// ---------------------------------------------------------------------------

#[test]
fn expansion_parts_cannot_widen_what_a_plugin_can_do() {
    let cases: Vec<(&str, Edit, &str)> = vec![
        (
            "command part",
            Box::new(|b: String| {
                b.replacen(
                    "part = \"package\"\ntype = \"package\"",
                    "part = \"package\"\ntype = \"command\"",
                    1,
                )
            }),
            "package or service resource only",
        ),
        (
            "file part",
            Box::new(|b: String| {
                b.replacen(
                    "part = \"package\"\ntype = \"package\"",
                    "part = \"package\"\ntype = \"file\"",
                    1,
                )
            }),
            "package or service resource only",
        ),
        (
            "plugin part",
            Box::new(|b: String| {
                b.replacen(
                    "part = \"package\"\ntype = \"package\"",
                    "part = \"package\"\ntype = \"firewalld.service\"",
                    1,
                )
            }),
            "package or service resource only",
        ),
        (
            "env key",
            Box::new(|b: String| {
                b.replacen(
                    "state = \"present\" }",
                    "state = \"present\", env = \"X\" }",
                    1,
                )
            }),
            "key env is not allowed",
        ),
        (
            "validate key",
            Box::new(|b: String| {
                b.replacen(
                    "state = \"present\" }",
                    "state = \"present\", validate = \"x\" }",
                    1,
                )
            }),
            "key validate is not allowed",
        ),
        (
            "os reference",
            Box::new(|b: String| {
                b.replacen("name = \"{package}\"", "name = \"{os.packages.main}\"", 1)
            }),
            // The demo plugin declares expand@1 only (v1.18.0 P3).
            "needs requires_core to list expand@2",
        ),
        (
            "unknown field reference",
            Box::new(|b: String| b.replacen("name = \"{package}\"", "name = \"{nope}\"", 1)),
            "not a field of the type",
        ),
        (
            "embedded brace",
            Box::new(|b: String| b.replacen("name = \"{package}\"", "name = \"x-{package}\"", 1)),
            "literal without braces",
        ),
        (
            "interpolation literal",
            Box::new(|b: String| b.replacen("state = \"present\"", "state = \"{{ vars.s }}\"", 1)),
            "",
        ),
        (
            "bool into name",
            Box::new(|b: String| b.replacen("name = \"{unit}\"", "name = \"{enabled}\"", 1)),
            "cannot fill name",
        ),
        (
            "list into name",
            Box::new(|b: String| b.replacen("name = \"{unit}\"", "name = \"{aliases}\"", 1)),
            "cannot fill name",
        ),
        (
            "missing name",
            Box::new(|b: String| {
                b.replacen(
                    "with = { name = \"{package}\", state = \"present\" }",
                    "with = { state = \"present\" }",
                    1,
                )
            }),
            "a part needs with.name",
        ),
        (
            "duplicate part",
            Box::new(|b: String| b.replacen("part = \"service\"", "part = \"package\"", 1)),
            "distinct names",
        ),
        (
            "facets and parts",
            Box::new(|b: String| {
                b.replacen("[[type.expand]]\npart = \"package\"", "[[type.facet]]\nname = \"f\"\nobserve = \"state\"\nwant = \"running\"\nensure = {}\n\n[[type.expand]]\npart = \"package\"", 1)
            }),
            "either facets or expansion parts",
        ),
        (
            "type not prefixed",
            Box::new(|b: String| {
                b.replacen("name = \"demo.server\"", "name = \"other.server\"", 1)
            }),
            "a type name must be `demo.<name>`",
        ),
        (
            "builtin name",
            Box::new(|b: String| b.replacen("name = \"demo.server\"", "name = \"package\"", 1)),
            "a type name must be `demo.<name>`",
        ),
        (
            "origin field",
            Box::new(|b: String| b.replacen("fields.workers", "fields.plugin_origin", 1)),
            "invalid field name",
        ),
        (
            "missing doc ja",
            Box::new(|b: String| b.replacen("ja = \"ワーカー数。\"", "ja = \"\"", 1)),
            "doc needs en and ja",
        ),
        (
            "default without optional",
            Box::new(|b: String| {
                b.replacen(
                    "kind = \"bool\", optional = true, default = true",
                    "kind = \"bool\", default = true",
                    1,
                )
            }),
            "a default needs optional = true",
        ),
        (
            "default out of domain",
            Box::new(|b: String| b.replacen("default = \"nginx.service\"", "default = \"--x\"", 1)),
            "default:",
        ),
        (
            "bad example",
            Box::new(|b: String| {
                b.replacen(
                    "with = { package = \"nginx\" }",
                    "with = { package = \"apache\" }",
                    1,
                )
            }),
            "example does not validate",
        ),
        (
            "unknown os profile",
            Box::new(|b: String| {
                b.replacen("os = [\"el9\", \"el10\"]", "os = [\"el9\", \"sles\"]", 1)
            }),
            "which the profiles file does not define",
        ),
        (
            "unknown kind",
            Box::new(|b: String| b.replacen("kind = \"int\"", "kind = \"float\"", 1)),
            "unknown field kind",
        ),
        (
            "secret into part",
            Box::new(|b: String| {
                b.replacen(
                    "fields.workers = { kind = \"int\", min = 1, max = 64,",
                    "fields.workers = { kind = \"secret\",",
                    1,
                )
                .replacen("name = \"{unit}\"", "name = \"{workers}\"", 1)
            }),
            "cannot fill name",
        ),
    ];
    for (what, edit, needle) in cases {
        let s = variant(edit);
        let e = msg(s.load(&[("demo", "0.1.0")]));
        assert!(e.starts_with("plugin_refused: "), "{}: {}", what, e);
        assert!(e.contains(needle), "{}: {}", what, e);
    }
}

#[test]
fn os_profiles_are_verified_and_must_not_overlap() {
    use super::osprofile::verify;
    let ok = verify(PROFILES.as_bytes(), "f", "s", "t").unwrap();
    assert_eq!(ok.profiles.len(), 3);
    for (what, text, needle) in [
        (
            "overlap",
            PROFILES.replace("version_major = [10, 10]", "version_major = [9, 10]"),
            "overlap",
        ),
        (
            "arch",
            PROFILES.replace("arch = [\"x86_64\"]", "arch = [\"sparc\"]"),
            "arch is a list",
        ),
        (
            "path",
            PROFILES.replace("\"/var/www\"", "\"var/www\""),
            "invalid paths entry",
        ),
        (
            "path dots",
            PROFILES.replace("\"/var/www\"", "\"/var/../www\""),
            "invalid paths entry",
        ),
        (
            "unit",
            PROFILES.replace("\"nginx.service\"", "\"nginx; rm\""),
            "invalid units entry",
        ),
        (
            "package",
            PROFILES.replace("main = \"nginx\"", "main = \"-nginx\""),
            "invalid packages entry",
        ),
        (
            "range",
            PROFILES.replace("version_major = [12, 13]", "version_major = [13, 12]"),
            "version_major",
        ),
        (
            "unknown key",
            PROFILES.replace("family = \"debian\"", "family = \"debian\"\nshell = \"x\""),
            "invalid format",
        ),
        (
            "kind",
            PROFILES.replace("kind = \"os_profiles\"", "kind = \"x\""),
            "not a format-2 os_profiles file",
        ),
        // M-2: the distribution allow list is required, non-empty, distinct
        // and in the os-release ID alphabet.
        (
            "os_id missing",
            PROFILES.replace("os_id = [\"debian\"]\n", ""),
            "invalid format",
        ),
        (
            "os_id empty",
            PROFILES.replace("os_id = [\"debian\"]", "os_id = []"),
            "os_id is a non-empty list",
        ),
        (
            "os_id twice",
            PROFILES.replace("os_id = [\"debian\"]", "os_id = [\"debian\", \"debian\"]"),
            "os_id is a non-empty list",
        ),
        (
            "os_id upper case",
            PROFILES.replace("os_id = [\"debian\"]", "os_id = [\"Debian\"]"),
            "os_id is a non-empty list",
        ),
        (
            "os_id space",
            PROFILES.replace("os_id = [\"debian\"]", "os_id = [\"deb ian\"]"),
            "os_id is a non-empty list",
        ),
        // AUDIT-P4R1 L-4: exact VERSION_ID values are distinct versions
        // inside the major range.
        (
            "version_id outside the range",
            PROFILES.replace(
                "version_major = [12, 13]",
                "version_major = [12, 13]\nversion_id = [\"14\"]",
            ),
            "version_id is a list",
        ),
        (
            "version_id twice",
            PROFILES.replace(
                "version_major = [12, 13]",
                "version_major = [12, 13]\nversion_id = [\"12\", \"12\"]",
            ),
            "version_id is a list",
        ),
        (
            "version_id not a version",
            PROFILES.replace(
                "version_major = [12, 13]",
                "version_major = [12, 13]\nversion_id = [\"12 \"]",
            ),
            "version_id is a list",
        ),
    ] {
        let e = verify(text.as_bytes(), "f", "s", "t")
            .expect_err(what)
            .message;
        assert!(e.starts_with("plugin_refused: "), "{}: {}", what, e);
        assert!(e.contains(needle), "{}: {}", what, e);
    }
}

#[test]
fn os_profile_selection_is_a_pure_lookup_by_facts() {
    let s = Setup::with_demo();
    let set = s.load(&[("demo", "0.1.0")]).unwrap();
    let os = set.os_support("demo.server", None).expect("os support");
    let f = |os_id, family, version, arch| super::osprofile::HostFacts {
        os_id,
        family,
        version,
        arch,
    };
    assert_eq!(
        os.select(f("rocky", "redhat", "9.4", "x86_64"))
            .unwrap()
            .name,
        "el9"
    );
    assert_eq!(
        os.select(f("rhel", "redhat", "10.0", "aarch64"))
            .unwrap()
            .name,
        "el10"
    );
    assert_eq!(
        os.select(f("almalinux", "redhat", "9.6", "aarch64"))
            .unwrap()
            .name,
        "el9"
    );
    // Not among the type's profiles (deb exists in the file but the type
    // names el9 and el10 only), wrong arch, unparseable version, and (M-2)
    // a distribution the family alone would admit: no ID, Fedora, Amazon
    // Linux, CentOS Stream, an ID in another case.
    for (id, fam, ver, arch) in [
        ("debian", "debian", "12", "x86_64"),
        ("rocky", "redhat", "8.10", "x86_64"),
        ("rocky", "redhat", "9.4", "s390x"),
        ("rocky", "redhat", "9-stream", "x86_64"),
        ("", "redhat", "9.4", "x86_64"),
        ("fedora", "redhat", "9", "x86_64"),
        ("fedora", "redhat", "10", "x86_64"),
        ("amzn", "redhat", "9", "x86_64"),
        ("centos", "redhat", "9", "x86_64"),
        ("Rocky", "redhat", "9.4", "x86_64"),
    ] {
        let e = os.select(f(id, fam, ver, arch)).expect_err("unsupported");
        assert!(e.starts_with("os_unsupported: "), "{}", e);
        assert!(e.contains("supported: el9"), "{}", e);
    }
}

#[test]
fn an_os_profile_matches_only_the_distributions_it_lists() {
    // M-2: the family `debian` covers Debian and Ubuntu; a profile for
    // Debian does not select Ubuntu (and the other way round).
    use super::osprofile::{verify, HostFacts};
    let pf = verify(PROFILES.as_bytes(), "f", "s", "t").unwrap();
    let deb = &pf.profiles["deb"];
    let f = |os_id, version| HostFacts {
        os_id,
        family: "debian",
        version,
        arch: "x86_64",
    };
    assert!(deb.matches(f("debian", "12")));
    assert!(deb.matches(f("debian", "13")));
    for (id, ver) in [
        ("ubuntu", "12"),
        ("ubuntu", "13"),
        ("", "12"),
        ("linuxmint", "12"),
    ] {
        assert!(!deb.matches(f(id, ver)), "{} {}", id, ver);
    }
    // Two profiles of one family, overlapping versions and arch, but
    // different distributions do not overlap.
    let two = PROFILES.replace(
        "[profile.deb]",
        "[profile.ubu]\nfamily = \"debian\"\nos_id = [\"ubuntu\"]\nversion_major = [12, 30]\narch = [\"x86_64\"]\n\n[profile.deb]",
    );
    let pf2 = verify(two.as_bytes(), "f", "s", "t").unwrap();
    assert!(pf2.profiles["ubu"].matches(f("ubuntu", "24.04")));
    assert!(!pf2.profiles["ubu"].matches(f("debian", "13")));
    // ... and sharing one ID they do.
    let clash = two.replace("os_id = [\"ubuntu\"]", "os_id = [\"ubuntu\", \"debian\"]");
    let e = verify(clash.as_bytes(), "f", "s", "t")
        .expect_err("overlap")
        .message;
    assert!(e.contains("overlap"), "{}", e);
}

// ---------------------------------------------------------------------------
// Expansion and origin (C-3), collisions, compatibility
// ---------------------------------------------------------------------------

#[test]
fn a_plugin_resource_expands_into_builtins_with_an_origin_record() {
    let s = Setup::with_demo();
    let m = s
        .model(&demo_recipe(&format!(
            "{}  - id: after\n    type: service\n    depends_on: [web]\n    with: {{ name: cron.service, state: running }}\nhandlers:\n  - id: h\n    service: nginx.service\n    action: reload\n",
            WEB.replace("    with: { package: nginx }\n", "    with: { package: nginx }\n    notify: [h]\n    when: \"facts.os.family == 'redhat'\"\n")
        )))
        .expect("loads");
    let ids: Vec<&str> = m.resources.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, ["web/package", "web/service", "after"]);
    assert!(!m.resources.iter().any(|r| r.type_ == "demo.server"));
    let pkg = &m.resources[0];
    let svc = &m.resources[1];
    assert_eq!(pkg.type_, "package");
    assert_eq!(pkg.with.get("name"), Some(&Value::Str("nginx".into())));
    assert_eq!(
        svc.with.get("name"),
        Some(&Value::Str("nginx.service".into()))
    );
    assert_eq!(svc.with.get("enabled"), Some(&Value::Bool(true)));
    // Ordering, inheritance.
    assert_eq!(svc.depends_on, ["web/package"]);
    assert_eq!(pkg.notify, ["h"]);
    assert_eq!(svc.notify, ["h"]);
    assert!(pkg.when.is_some() && svc.when.is_some());
    // A dependency on the plugin resource is a dependency on every part.
    assert_eq!(m.resources[2].depends_on, ["web/package", "web/service"]);
    // The origin record, set by Core.
    let o = pkg.plugin_origin.as_ref().expect("origin");
    assert_eq!(o.plugin_resource_id, "web");
    assert_eq!(o.plugin_id, "demo");
    assert_eq!(o.plugin_version, "0.1.0");
    assert_eq!(o.plugin_type, "demo.server");
    assert_eq!(o.plugin_sha256.len(), 64);
    assert_eq!(svc.plugin_origin.as_ref(), Some(o));
    assert!(m.resources[2].plugin_origin.is_none());
}

#[test]
fn a_recipe_cannot_write_the_origin_record() {
    let s = Setup::with_demo();
    for (what, body) in [
        (
            "with key on a built-in",
            "version: 1\nresources:\n  - id: p\n    type: package\n    with: { name: nginx, plugin_origin: { plugin_id: demo } }\n".to_string(),
        ),
        (
            "resource-level key",
            "version: 1\nresources:\n  - id: p\n    type: package\n    plugin_origin: web\n    with: { name: nginx }\n".to_string(),
        ),
        (
            "with key on a plugin type",
            demo_recipe("  - id: web\n    type: demo.server\n    with: { package: nginx, plugin_origin: x }\n"),
        ),
    ] {
        let e = msg(s.model(&body));
        assert!(e.starts_with("schema_refused: ") && e.contains("plugin_origin is set by Sinter"), "{}: {}", what, e);
        // MCP's parser refuses it too (same document parser).
        let p = s.recipe("m.yml", &body);
        assert!(crate::document::parse_document(&p).is_err(), "{}", what);
    }
}

#[test]
fn plugin_resource_values_are_checked_and_never_shown() {
    let s = Setup::with_demo();
    for (what, with, needle) in [
        (
            "unknown field",
            "{ package: nginx, shell: /bin/sh }",
            "unknown field shell",
        ),
        (
            "missing field",
            "{ unit: x.service }",
            "missing field package",
        ),
        (
            "enum",
            "{ package: apache }",
            "field package: not a valid value",
        ),
        (
            "wrong type",
            "{ package: nginx, enabled: \"yes\" }",
            "field enabled: wrong value type",
        ),
        (
            "int range",
            "{ package: nginx, workers: 65 }",
            "field workers: not a valid value",
        ),
        (
            "interpolated",
            "{ package: \"{{ vars.p }}\" }",
            "must be a literal value",
        ),
        (
            "ident injection",
            "{ package: nginx, unit: \"x;reboot\" }",
            "field unit: not a valid value",
        ),
    ] {
        let body = format!(
            "version: 1\nvars:\n  p: {{ value: nginx }}\nplugins:\n  - {{ id: demo, version: 0.1.0 }}\nresources:\n  - id: web\n    type: demo.server\n    with: {}\n",
            with
        );
        let e = msg(s.model(&body));
        assert!(e.contains("schema_refused: "), "{}: {}", what, e);
        assert!(e.contains(needle), "{}: {}", what, e);
        assert!(
            !e.contains("reboot") && !e.contains("apache"),
            "{}: value leaked: {}",
            what,
            e
        );
    }
}

#[test]
fn expanded_resources_may_not_collide_with_other_resources() {
    let s = Setup::with_demo();
    // Same package as a recipe resource.
    let e = msg(s.model(&demo_recipe(&format!(
        "{}  - id: pkg\n    type: package\n    with: {{ name: nginx, state: present }}\n",
        WEB
    ))));
    assert!(
        e.starts_with("schema_refused: ") && e.contains("package nginx is also managed by pkg"),
        "{}",
        e
    );
    // Two plugin resources managing the same unit.
    let e = msg(s.model(&demo_recipe(&format!(
        "{}  - id: web2\n    type: demo.server\n    with: {{ package: httpd }}\n",
        WEB
    ))));
    assert!(
        e.contains("service nginx.service is also managed by"),
        "{}",
        e
    );
    // A recipe id equal to an expanded id.
    let e = msg(s.model(&demo_recipe(&format!(
        "{}  - id: web/package\n    type: service\n    with: {{ name: cron.service, state: running }}\n",
        WEB
    ))));
    assert!(e.contains("duplicate resource id: web/package"), "{}", e);
    // Two plugin resources with distinct objects are fine.
    s.model(&demo_recipe(&format!(
        "{}  - id: web2\n    type: demo.server\n    with: {{ package: httpd, unit: httpd.service }}\n",
        WEB
    )))
    .expect("distinct objects");
}

#[test]
fn a_plugin_resource_id_is_in_one_namespace_with_every_other_id() {
    // M-1 (audit PROBE05 "same id"): a recipe resource with the id of a
    // plugin resource was accepted and `depends_on: [web]` silently became
    // a dependency on the plugin's parts only.
    let s = Setup::with_demo();
    let same_after = format!(
        "{}  - id: web\n    type: service\n    with: {{ name: cron.service, state: running }}\n  - id: after\n    type: service\n    depends_on: [web]\n    with: {{ name: crond.service, state: running }}\n",
        WEB
    );
    let same_before = format!(
        "  - id: web\n    type: service\n    with: {{ name: cron.service, state: running }}\n{}  - id: after\n    type: service\n    depends_on: [web]\n    with: {{ name: crond.service, state: running }}\n",
        WEB
    );
    // A loop of recipe resources with the plugin resource's id.
    let loop_same = format!(
        "{}  - id: web\n    type: service\n    loop: [a.service, b.service]\n    with: {{ name: \"{{{{ item }}}}\", state: running }}\n",
        WEB
    );
    // A plugin loop instance id, and a handler with the plugin id.
    let instance = "  - id: web\n    type: demo.server\n    loop: [a]\n    with: { package: nginx }\n  - id: \"web[0]\"\n    type: service\n    with: { name: cron.service, state: running }\n".to_string();
    let handler = format!(
        "{}handlers:\n  - id: web\n    service: cron.service\n    action: restart\n",
        WEB
    );
    // A loop that expands to nothing still declares its id.
    let empty_loop = format!(
        "{}  - id: web\n    type: service\n    loop: []\n    with: {{ name: \"{{{{ item }}}}\", state: running }}\n",
        WEB
    );
    for (what, resources) in [
        ("recipe resource after", same_after),
        ("recipe resource before", same_before),
        ("loop", loop_same),
        ("instance id", instance),
        ("handler", handler),
        ("empty loop", empty_loop),
    ] {
        let r = s.model(&demo_recipe(&resources));
        let e = match r {
            Ok(m) => panic!(
                "{}: accepted: {:?}",
                what,
                m.resources
                    .iter()
                    .map(|r| format!("{} deps={:?}", r.id, r.depends_on))
                    .collect::<Vec<_>>()
            ),
            Err(e) => e.message,
        };
        assert!(
            e.starts_with("schema_refused: duplicate resource id: web")
                || e.contains("duplicate resource id: web")
                || e.contains("collides with a resource id"),
            "{}: {}",
            what,
            e
        );
    }
    // The same id in an included file, on either side.
    s.recipe(
        "inc-user.yml",
        "version: 1\nresources:\n  - id: web\n    type: service\n    with: { name: cron.service, state: running }\n",
    );
    let e = msg(s.model(&format!(
        "version: 1\nplugins:\n  - {{ id: demo, version: 0.1.0 }}\ninclude:\n  - inc-user.yml\nresources:\n{}  - id: after\n    type: service\n    depends_on: [web]\n    with: {{ name: crond.service, state: running }}\n",
        WEB
    )));
    assert!(e.contains("duplicate resource id: web"), "{}", e);
    // Distinct ids still load, and `depends_on: [web]` names the parts.
    let m = s
        .model(&demo_recipe(&format!(
            "{}  - id: cron\n    type: service\n    with: {{ name: cron.service, state: running }}\n  - id: after\n    type: service\n    depends_on: [web, cron]\n    with: {{ name: crond.service, state: running }}\n",
            WEB
        )))
        .expect("distinct ids");
    let after = m.resources.iter().find(|r| r.id == "after").unwrap();
    assert_eq!(after.depends_on, vec!["web/package", "web/service", "cron"]);
}

/// v1.20.0 S3: the id of a looped plugin resource names the parts of every
/// instance, with `allow_skipped` as written; without items it is satisfied
/// and noted; on itself it is refused.
#[test]
fn a_dependency_on_a_looped_plugin_resource_names_every_part() {
    let s = Setup::with_demo();
    let recipe = |loop_: &str, own: &str, dep: &str| {
        demo_recipe(&format!(
            "  - id: web\n    type: demo.server\n{own}    loop: [{loop_}]\n    with: {{ package: nginx }}\n  - id: after\n    type: service\n    depends_on: [{dep}]\n    with: {{ name: crond.service, state: running }}\n"
        ))
    };
    let parts = ["web[0]/package", "web[0]/service"];
    for (dep, allowed) in [("web", 0), ("{ id: web, allow_skipped: true }", 2)] {
        let m = s.model(&recipe("a", "", dep)).expect("one instance");
        let after = m.resources.iter().find(|r| r.id == "after").unwrap();
        assert_eq!(after.depends_on, parts);
        assert_eq!(after.allow_skipped.len(), allowed);
        assert!(m.warnings.iter().all(|w| !w.contains("no items")));
    }
    let m = s.model(&recipe("", "", "web")).expect("no items");
    let after = m.resources.iter().find(|r| r.id == "after").unwrap();
    assert!(after.depends_on.is_empty());
    assert!(
        m.warnings.iter().any(|w| w.contains("names the loop web")),
        "{:?}",
        m.warnings
    );
    for items in ["", "a"] {
        let e = msg(s.model(&recipe(items, "    depends_on: [web]\n", "web")));
        assert!(
            e.contains("web: depends_on names the resource itself"),
            "{e}"
        );
    }
}

#[test]
fn a_unit_name_without_suffix_collides_with_the_same_unit() {
    // L-1: `nginx` and `nginx.service` are one unit for systemctl.
    let s = Setup::with_demo();
    for name in ["nginx", "nginx.service"] {
        let e = msg(s.model(&demo_recipe(&format!(
            "{}  - id: svc\n    type: service\n    with: {{ name: {}, state: stopped }}\n",
            WEB, name
        ))));
        assert!(
            e.starts_with("schema_refused: ")
                && e.contains("service nginx.service is also managed by svc"),
            "{}: {}",
            name,
            e
        );
    }
    // Other unit types and other names are distinct units.
    for name in ["nginx.socket", "nginx.timer", "nginx-extra"] {
        s.model(&demo_recipe(&format!(
            "{}  - id: svc\n    type: service\n    with: {{ name: {}, state: stopped }}\n",
            WEB, name
        )))
        .unwrap_or_else(|e| panic!("{}: {}", name, e.message));
    }
}

#[test]
fn format2_plugins_declare_fields_and_describe() {
    // L-2: every format-2 plugin carries doc text and fields, so both
    // capabilities are always declared.
    for (cap, edit) in [
        (
            "describe",
            Box::new(|b: String| b.replacen(", \"describe@1\"", "", 1)) as Edit,
        ),
        (
            "fields",
            Box::new(|b: String| b.replacen("\"fields@1\", ", "", 1)) as Edit,
        ),
    ] {
        let s = variant(&*edit);
        let e = msg(s.load(&[("demo", "0.1.0")]));
        assert!(e.starts_with("plugin_refused: "), "{}: {}", cap, e);
        assert!(
            e.contains(&format!("needs requires_core to list {}@1", cap)),
            "{}: {}",
            cap,
            e
        );
    }
}

#[test]
fn an_expansion_type_without_os_profiles_is_refused() {
    // L-3: "no profiles" must not mean "every OS".
    let s = variant(|b| {
        b.replacen(
            &format!(
                "registry = [{{ file = \"{}\", sha256 = \"{}\" }}]\n",
                PROFILES_FILE,
                sha256_hex(PROFILES.as_bytes())
            ),
            "",
            1,
        )
        .replacen("os = [\"el9\", \"el10\"]\n", "", 1)
        .replacen(", \"os_profile@1\"", "", 1)
        .replace(
            "fields.docroot = { kind = \"path_under\", root = \"web_root\", optional = true, doc = { en = \"Document root.\", ja = \"ドキュメント ルート。\" } }\n",
            "",
        )
    });
    let e = msg(s.load(&[("demo", "0.1.0")]));
    assert!(e.starts_with("plugin_refused: "), "{}", e);
    assert!(
        e.contains("an expansion type needs an os_profiles registry file"),
        "{}",
        e
    );
}

#[test]
fn an_origin_whose_os_support_cannot_be_resolved_is_refused() {
    // L-3 (audit PROBE08 last line): an origin naming a plugin version
    // that is not loaded, or a model whose plugins were dropped, is
    // os_unsupported, not "no OS restriction".
    let s = Setup::with_demo();
    let base = s.model(&demo_recipe(WEB)).unwrap();
    let mut unknown_version = base.clone();
    for r in unknown_version.resources.iter_mut() {
        if let Some(o) = r.plugin_origin.as_mut() {
            o.plugin_version = "9.9.9".into();
        }
    }
    let mut no_plugins = base.clone();
    no_plugins.plugins = None;
    let mut unknown_type = base;
    for r in unknown_type.resources.iter_mut() {
        if let Some(o) = r.plugin_origin.as_mut() {
            o.plugin_type = "demo.other".into();
        }
    }
    for (what, m) in [
        ("unknown version", unknown_version),
        ("no plugins", no_plugins),
        ("unknown type", unknown_type),
    ] {
        let report = Engine::new(m, run_opts(Mode::Plan, FakeTarget::rocky9().as_root()))
            .unwrap()
            .run()
            .unwrap();
        let r = report
            .resources
            .iter()
            .find(|r| r.id == "web/package")
            .unwrap();
        assert_eq!(r.execution, Execution::Failed, "{}", what);
        assert_eq!(r.change, Change::None, "{}", what);
        let reason = r.reason.as_deref().unwrap();
        assert!(
            reason.starts_with("os_unsupported: ") && reason.contains("cannot be resolved"),
            "{}: {}",
            what,
            reason
        );
        // The second part depends on the first and is not run either.
        let r = report
            .resources
            .iter()
            .find(|r| r.id == "web/service")
            .unwrap();
        assert_ne!(r.execution, Execution::Succeeded, "{}", what);
        assert_eq!(r.change, Change::None, "{}", what);
        // Nothing was asked of the target about the package or the unit.
        assert!(
            !report
                .commands
                .iter()
                .any(|c| c.args.iter().any(|a| a.contains("nginx"))),
            "{}",
            what
        );
    }
}

#[test]
fn unknown_plugins_and_types_fail_closed() {
    let s = Setup::with_demo();
    // A type no enabled plugin provides.
    let e = msg(s.model(&demo_recipe(
        "  - id: x\n    type: demo.nothing\n    with: { package: nginx }\n",
    )));
    assert!(e.contains("unknown resource type demo.nothing"), "{}", e);
    // A plugin not pinned.
    let e =
        msg(s.model("version: 1\nplugins:\n  - { id: other, version: 0.1.0 }\nresources: []\n"));
    assert!(e.contains("is not trusted"), "{}", e);
    // The default (non-CLI) loader refuses plugins at all.
    let e = msg(load_model(&s.recipe("d.yml", &demo_recipe(WEB))));
    assert!(e.contains("not available"), "{}", e);
}

#[test]
fn format1_and_format2_plugins_load_together_and_format1_is_unchanged() {
    let mut s = Setup::with_demo();
    s.add("firewalld", "0.1.0", FW_PLUGIN, false);
    let set = s
        .load(&[("demo", "0.1.0"), ("firewalld", "0.1.0")])
        .unwrap();
    let fw = set.plugin("firewalld", "0.1.0").unwrap();
    assert_eq!(fw.format(), 1);
    assert!(fw.v2().is_none());
    assert!(fw.catalog().is_some());
    assert!(set.resource_type("firewalld.service").is_some());
    assert!(set.os_support("firewalld.service", None).is_none());
    let demo = set.plugin("demo", "0.1.0").unwrap();
    assert_eq!(demo.format(), 2);
    assert!(demo.catalog().is_none());
    // Provenance lists both, the format-2 one without a catalog.
    let prov = set.provenance();
    assert_eq!(prov.len(), 2);
    assert!(prov
        .iter()
        .any(|p| p.plugin_id == "demo" && p.catalog_id.is_empty() && p.types == ["demo.server"]));
}

#[test]
fn a_format2_facet_type_reuses_the_format1_rules() {
    let mut s = Setup::new();
    let body = r#"format = 2
id = "fwdoc"
version = "0.1.0"
requires_core = ["facet@1", "fields@1", "describe@1"]
catalog = { id = "firewalld", version = "0.1.0" }
doc = { en = "Documented firewalld service.", ja = "説明付きの firewalld サービス。" }

[[type]]
name = "fwdoc.service"
doc = { en = "A firewalld service in a zone.", ja = "ゾーン内の firewalld サービス。" }
fields.zone = { kind = "ident", doc = { en = "Zone.", ja = "ゾーン。" } }
fields.service = { kind = "ident", doc = { en = "Service.", ja = "サービス。" } }
precheck = [{ op = "state", expect = "running" }]

[[type.facet]]
name = "runtime"
observe = "query_service_runtime"
want = "present"
ensure = { present = "add_service_runtime" }

[[type.example]]
title = "http"
with = { zone = "public", service = "http" }
"#;
    s.add("fwdoc", "0.1.0", body, true);
    let set = s.load(&[("fwdoc", "0.1.0")]).unwrap();
    assert!(set.resource_type("fwdoc.service").is_some());
    // The mutate operation is not allowed by the trust file: C1 applies
    // unchanged (plan and apply refuse before contact).
    let m = s
        .model("version: 1\nplugins:\n  - { id: fwdoc, version: 0.1.0 }\nresources:\n  - id: a\n    type: fwdoc.service\n    with: { zone: public, service: http }\n")
        .expect("loads for audit");
    let e = super::run::require_allowed_mutations(&m).expect_err("C1");
    assert!(e.message.contains("add_service_runtime"), "{}", e.message);
    // A format-2 field kind on a facet type is refused.
    let mut s2 = Setup::new();
    s2.add(
        "fwdoc",
        "0.1.0",
        &body.replace(
            "fields.zone = { kind = \"ident\",",
            "fields.zone = { kind = \"ident\", max_len = 8,",
        ),
        true,
    );
    let e = msg(s2.load(&[("fwdoc", "0.1.0")]));
    assert!(e.contains("format-1 field kinds only"), "{}", e);
    // facets without facet@1.
    let mut s3 = Setup::new();
    s3.add("fwdoc", "0.1.0", &body.replace("[\"facet@1\", ", "["), true);
    let e = msg(s3.load(&[("fwdoc", "0.1.0")]));
    assert!(e.contains("needs requires_core to list facet@1"), "{}", e);
}

// ---------------------------------------------------------------------------
// Boundaries that decide on the origin (C-3 rows a, b, d) and on plugins
// ---------------------------------------------------------------------------

fn permissive_policy() -> crate::operate::policy::TargetPolicy {
    toml::from_str(
        r#"read_ssh_user = "sinter-read"
write_ssh_user = "sinter-write"
resource_types = ["package", "service", "file"]
paths = ["/srv/**"]
packages = ["nginx", "httpd"]
services = ["nginx.service", "cron.service"]
"#,
    )
    .expect("target policy")
}

#[test]
fn the_operate_policy_refuses_and_classes_high_whatever_model_plugins_says() {
    let s = Setup::with_demo();
    let mut m = s.model(&demo_recipe(WEB)).unwrap();
    let tp = permissive_policy();
    // (a) the model's `plugins` is cleared, as a future path might do.
    m.plugins = None;
    let refusals = crate::operate::policy::refusals(&m, "t", &tp);
    for id in ["web/package", "web/service"] {
        assert!(
            refusals.iter().any(|r| r.starts_with(&format!(
                "{}: expanded from Resource Plugin resource web (demo@0.1.0, type demo.server)",
                id
            ))),
            "{:?}",
            refusals
        );
    }
    // (b) class high.
    for r in &m.resources {
        assert_eq!(crate::operate::policy::class_of(r), "high");
    }
    // Control: the same built-ins written by hand are allowed and low.
    let plain = load_model(&s.recipe(
        "plain.yml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    with: { name: nginx, state: present }\n",
    ))
    .unwrap();
    assert!(
        crate::operate::policy::refusals(&plain, "t", &tp).is_empty(),
        "{:?}",
        crate::operate::policy::refusals(&plain, "t", &tp)
    );
    assert_eq!(crate::operate::policy::class_of(&plain.resources[0]), "low");
    // With `plugins` present the model-level refusal is also reported.
    let m2 = s.model(&demo_recipe(WEB)).unwrap();
    assert!(crate::operate::policy::refusals(&m2, "t", &tp)
        .iter()
        .any(|r| r.contains("Resource Plugins are refused")));
}

#[test]
fn the_origin_record_is_part_of_the_approval_digest() {
    use crate::operate::plan::{desired, model_digest};
    let s = Setup::with_demo();
    let m = s.model(&demo_recipe(WEB)).unwrap();
    let d = desired(&m.resources[0]);
    assert_eq!(d["plugin_origin"]["plugin_resource_id"], "web");
    assert_eq!(d["plugin_origin"]["plugin_type"], "demo.server");
    // (d) changing the origin changes the digests.
    let before = model_digest(&m);
    let mut m2 = m.clone();
    m2.resources[0]
        .plugin_origin
        .as_mut()
        .unwrap()
        .plugin_sha256 = "0".repeat(64);
    assert_ne!(model_digest(&m2), before);
    assert_ne!(desired(&m2.resources[0]), d);
    // A resource without origin keeps exactly the pre-P1 entry.
    let plain = load_model(&s.recipe(
        "plain.yml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    with: { name: nginx, state: present }\n",
    ))
    .unwrap();
    let pd = desired(&plain.resources[0]);
    assert!(pd.get("plugin_origin").is_none());
    assert_eq!(
        pd.as_object().unwrap().keys().cloned().collect::<Vec<_>>(),
        ["depends_on", "loop_index", "notify", "when", "with"]
    );
}

// ---------------------------------------------------------------------------
// Engine: plan, apply, audit, OS gate (E-6), provenance
// ---------------------------------------------------------------------------

fn run_opts(mode: Mode, fake: FakeTarget) -> RunOptions {
    RunOptions {
        mode,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(fake),
    }
}

#[test]
fn plan_and_apply_run_the_parts_as_builtins_with_provenance() {
    let s = Setup::with_demo();
    let m = s.model(&demo_recipe(WEB)).unwrap();
    let plan = Engine::new(
        m.clone(),
        run_opts(Mode::Plan, FakeTarget::rocky9().as_root()),
    )
    .unwrap()
    .run()
    .unwrap();
    for id in ["web/package", "web/service"] {
        let r = plan.resources.iter().find(|r| r.id == id).unwrap();
        assert!(
            r.notes.iter().any(|n| n
                .starts_with("provenance: expanded_from=web plugin=demo@0.1.0 plugin_sha256=")
                && n.ends_with("plugin_type=demo.server registry=first-party")),
            "{}: {:?}",
            id,
            r.notes
        );
        assert_ne!(r.execution, Execution::Failed, "{}: {:?}", id, r.reason);
    }
    let fake = FakeTarget::rocky9()
        .as_root()
        .with_service("nginx.service", ("loaded", "inactive", "disabled"));
    let apply = Engine::new(m, run_opts(Mode::Apply, fake))
        .unwrap()
        .run()
        .unwrap();
    let pkg = apply
        .resources
        .iter()
        .find(|r| r.id == "web/package")
        .unwrap();
    assert_eq!(pkg.execution, Execution::Succeeded, "{:?}", pkg.reason);
    assert_eq!(pkg.change, Change::Changed);
}

/// v1.22.0 P2A-01 design §11 test 8: `--install-weak-deps` is not applied
/// to the package a plugin type expands (its argv is unchanged) and plan says
/// so; the hand-written package of the same run takes it.
#[test]
fn install_weak_deps_does_not_reach_a_plugin_types_package() {
    let s = Setup::with_demo();
    let body = demo_recipe(&format!(
        "{WEB}  - id: own\n    type: package\n    with: {{ name: tree, state: present }}\n"
    ));
    let m = s.model(&body).unwrap();
    let fake = || {
        FakeTarget::rocky9()
            .as_root()
            .with_service("nginx.service", ("loaded", "inactive", "disabled"))
    };
    let base = Engine::new(m.clone(), run_opts(Mode::Apply, fake()))
        .unwrap()
        .run()
        .unwrap();
    let r = Engine::new(m.clone(), run_opts(Mode::Apply, fake()))
        .unwrap()
        .with_install_weak_deps(Some(false))
        .run()
        .unwrap();
    let pkg = |r: &crate::engine::RunReport, name: &str| -> Vec<Vec<String>> {
        r.commands
            .iter()
            .filter(|c| {
                c.program == "/usr/bin/dnf"
                    && c.args
                        .iter()
                        .any(|a| a == name || a.starts_with(&format!("{name}-")))
            })
            .map(|c| c.args.clone())
            .collect()
    };
    let nginx = pkg(&r, "nginx");
    assert!(!nginx.is_empty());
    assert_eq!(
        nginx,
        pkg(&base, "nginx"),
        "the plugin's package argv is unchanged"
    );
    assert!(nginx
        .iter()
        .flatten()
        .all(|a| !a.contains("install_weak_deps")));
    // The hand-written package's install chain (dry run, download,
    // install) takes it; its snapshot check (`repoquery`) never does.
    let tree: Vec<Vec<String>> = pkg(&r, "tree")
        .into_iter()
        .filter(|a| a.iter().any(|x| x == "install"))
        .collect();
    assert_eq!(tree.len(), 3, "{tree:?}");
    assert!(tree
        .iter()
        .all(|a| a.iter().any(|x| x == "--setopt=install_weak_deps=False")));
    assert_eq!(
        r.install_options["web/package"]
            .install_weak_deps
            .unwrap()
            .status,
        crate::result::InstallOptionStatus::NotAppliedPluginType
    );
    assert_eq!(
        r.install_options["own"].install_weak_deps.unwrap().status,
        crate::result::InstallOptionStatus::Applies
    );
    let j = crate::output::run_report_json(&r, "apply");
    assert_eq!(
        j["install_weak_deps"]["not_applied"],
        serde_json::json!([{"id": "web/package", "reason": "plugin_type"}])
    );
    assert_eq!(
        j["install_weak_deps"]["applied_to"],
        serde_json::json!(["own"])
    );
}

#[test]
fn a_distribution_the_family_admits_but_the_profile_does_not_list_is_unsupported() {
    // M-2 end to end: the facts come from the target's /etc/os-release.
    // Each target here is `redhat` with major version 9 or 10 by family and
    // VERSION_ID, which the el9/el10 profiles accepted before the os_id
    // allow list; none of them is listed.
    let s = Setup::with_demo();
    let m = s.model(&demo_recipe(WEB)).unwrap();
    for (what, os_release) in [
        ("no ID", "NAME=\"Rocky Linux\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\n"),
        ("Fedora", "NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=10\n"),
        ("Amazon", "NAME=\"Amazon Linux\"\nID=\"amzn\"\nID_LIKE=\"centos rhel fedora\"\nVERSION_ID=\"9\"\n"),
        ("CentOS Stream", "NAME=\"CentOS Stream\"\nID=\"centos\"\nID_LIKE=\"rhel fedora\"\nVERSION_ID=\"9\"\n"),
    ] {
        let mut fake = FakeTarget::rocky9().as_root();
        fake.os_release = os_release.to_string();
        let report = Engine::new(m.clone(), run_opts(Mode::Plan, fake))
            .unwrap()
            .run()
            .unwrap();
        let r = report
            .resources
            .iter()
            .find(|r| r.id == "web/package")
            .unwrap();
        assert_eq!(r.execution, Execution::Failed, "{}", what);
        assert_eq!(r.change, Change::None, "{}", what);
        let reason = r.reason.as_deref().unwrap();
        assert!(reason.starts_with("os_unsupported: "), "{}: {}", what, reason);
    }
    // Debian is not Ubuntu: a Debian 12 target is `debian` by family, and
    // the type supports no Debian profile.
    let mut fake = FakeTarget::ubuntu2404().as_root();
    fake.os_release = "NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"12\"\n".to_string();
    let report = Engine::new(m.clone(), run_opts(Mode::Plan, fake))
        .unwrap()
        .run()
        .unwrap();
    let r = report
        .resources
        .iter()
        .find(|r| r.id == "web/package")
        .unwrap();
    assert!(r.reason.as_deref().unwrap().starts_with("os_unsupported: "));
    // A listed distribution still runs.
    let mut fake = FakeTarget::rocky9().as_root();
    fake.os_release = "NAME=\"AlmaLinux\"\nID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.6\"\n".to_string();
    let report = Engine::new(m, run_opts(Mode::Plan, fake))
        .unwrap()
        .run()
        .unwrap();
    let r = report
        .resources
        .iter()
        .find(|r| r.id == "web/package")
        .unwrap();
    assert_ne!(r.execution, Execution::Failed, "{:?}", r.reason);
}

#[test]
fn an_unsupported_os_fails_the_resource_with_no_change_and_nothing_run() {
    let s = Setup::with_demo();
    let m = s.model(&demo_recipe(WEB)).unwrap();
    for mode in [Mode::Plan, Mode::Apply] {
        let fake = FakeTarget::ubuntu2404().as_root();
        let engine = Engine::new(m.clone(), run_opts(mode, fake)).unwrap();
        let report = engine.run().unwrap();
        let r = report
            .resources
            .iter()
            .find(|r| r.id == "web/package")
            .unwrap();
        assert_eq!(r.execution, Execution::Failed);
        assert_eq!(r.change, Change::None);
        let reason = r.reason.as_deref().unwrap();
        assert!(reason.starts_with("os_unsupported: no OS profile of this type matches the target (id ubuntu, family debian, version 24.04, arch x86_64)"), "{}", reason);
        // Provenance still names the plugin resource.
        assert!(
            r.notes.iter().any(|n| n.contains("expanded_from=web")),
            "{:?}",
            r.notes
        );
    }
    // Nothing about the package or the unit was asked of the target, also
    // with observation batching (prefetch) on.
    let fake = FakeTarget::ubuntu2404().as_root();
    let report = Engine::new(m.clone(), run_opts(Mode::Apply, fake))
        .unwrap()
        .with_observation_batching(true)
        .run()
        .unwrap();
    let programs: Vec<String> = report
        .commands
        .iter()
        .map(|c| format!("{} {}", c.program, c.args.join(" ")))
        .collect();
    assert!(
        !programs.iter().any(|c| c.contains("nginx")
            || c.contains("systemctl")
            || c.contains("dpkg-query -W")
            || c.contains("apt-get install")),
        "{:?}",
        programs
    );
    // Audit: an error of the resource, with the same reason.
    let a = run_audit(
        Engine::new(m, run_opts(Mode::Plan, FakeTarget::ubuntu2404().as_root())).unwrap(),
    )
    .unwrap();
    let r = a.resources.iter().find(|r| r.id == "web/package").unwrap();
    assert_eq!(r.status, AuditResourceStatus::Error);
    let reason = r.reason.as_deref().unwrap();
    assert!(reason.starts_with("os_unsupported: "), "{}", reason);
    assert!(
        reason.contains("provenance: expanded_from=web"),
        "{}",
        reason
    );
}

#[test]
fn audit_observes_the_parts_and_names_the_plugin_resource() {
    let s = Setup::with_demo();
    let m = s.model(&demo_recipe(WEB)).unwrap();
    let fake = FakeTarget::rocky9()
        .as_root()
        .with_package("nginx")
        .with_service("nginx.service", ("loaded", "active", "enabled"));
    let a = run_audit(Engine::new(m, run_opts(Mode::Plan, fake)).unwrap()).unwrap();
    for id in ["web/package", "web/service"] {
        let r = a.resources.iter().find(|r| r.id == id).unwrap();
        assert_ne!(
            r.status,
            AuditResourceStatus::Error,
            "{}: {:?}",
            id,
            r.reason
        );
        assert!(
            r.reason
                .as_deref()
                .unwrap_or("")
                .contains("provenance: expanded_from=web"),
            "{}: {:?}",
            id,
            r.reason
        );
    }
}

// ---------------------------------------------------------------------------
// Reason codes and describe
// ---------------------------------------------------------------------------

#[test]
fn reason_codes_are_a_closed_distinct_set() {
    let names: std::collections::BTreeSet<&str> =
        ReasonCode::ALL.iter().map(|c| c.as_str()).collect();
    assert_eq!(names.len(), ReasonCode::ALL.len());
    assert_eq!(ReasonCode::ALL.len(), 18);
    let emitted: Vec<&str> = ReasonCode::ALL
        .iter()
        .filter(|c| c.emitted())
        .map(|c| c.as_str())
        .collect();
    // P3: everything but the P6 SQL codes (the restore codes since OD-P4).
    assert_eq!(
        emitted,
        [
            "plugin_refused",
            "os_unsupported",
            "schema_refused",
            "path_refused",
            "observe_failed",
            "validation_failed",
            "validation_unknown",
            "publish_failed",
            "publish_unknown",
            "reload_failed",
            "reload_not_effective",
            "reload_unknown",
            "restored",
            "restore_impossible",
            "restore_failed",
            "restore_unknown"
        ]
    );
    assert_eq!(ReasonCode::OsUnsupported.msg("x"), "os_unsupported: x");
}

fn describe_sources(s: &Setup) -> super::describe::Sources<'static> {
    let mut src = super::describe::Sources::release();
    src.v2 = s.v2.clone();
    let (_, _, body) = s.plugins.iter().find(|(i, _, _)| i == "demo").unwrap();
    src.v2_files
        .push(("demo".into(), "0.1.0".into(), body.as_bytes().to_vec()));
    src
}

#[test]
fn describe_shows_a_format2_plugin_in_english_and_japanese() {
    use super::describe::{describe, render_text};
    use super::v2::Lang;
    let s = Setup::with_demo();
    let src = describe_sources(&s);
    let r = describe(&src, "demo", "0.1.0", None).unwrap();
    assert_eq!(r.plugin.format, 2);
    assert!(r.plugin.requires_core_satisfied);
    assert_eq!(r.plugin.mcp, "refused");
    assert_eq!(r.plugin.tunnel, "refused");
    assert_eq!(r.plugin.os_profiles.len(), 3);
    let el9 = r
        .plugin
        .os_profiles
        .iter()
        .find(|o| o.name == "el9")
        .unwrap();
    assert_eq!(el9.os_id, ["almalinux", "rhel", "rocky"]);
    let t = &r.plugin.types[0];
    assert_eq!(t.kind, "expansion");
    assert_eq!(t.os, ["el9", "el10"]);
    assert_eq!(t.expands_to.len(), 2);
    assert_eq!(t.expands_to[0].with.get("name").unwrap(), "{package}");
    assert_eq!(t.examples[0].title, "nginx");
    let en = render_text(&r, Lang::En);
    let ja = render_text(&r, Lang::Ja);
    assert!(
        en.contains("os profile el9: redhat almalinux/rhel/rocky 9..9"),
        "{}",
        en
    );
    assert!(
        en.contains("A web server package and its unit.")
            && !en.contains("Web サーバーのパッケージ"),
        "{}",
        en
    );
    assert!(
        ja.contains("Web サーバーのパッケージとユニット。"),
        "{}",
        ja
    );
    assert!(
        en.contains("expands to <id>/package [package] name={package} state=present"),
        "{}",
        en
    );
    assert!(
        en.contains("MCP and tunnel: plugin types are refused"),
        "{}",
        en
    );
    let j = serde_json::to_value(&r).unwrap();
    assert_eq!(
        j["plugin"]["types"][0]["doc"]["ja"],
        "Web サーバーのパッケージとユニット。"
    );
    // One type; an unknown type; an unknown plugin.
    assert_eq!(
        describe(&src, "demo", "0.1.0", Some("demo.server"))
            .unwrap()
            .plugin
            .types
            .len(),
        1
    );
    let e = describe(&src, "demo", "0.1.0", Some("demo.nope"))
        .unwrap_err()
        .message;
    assert!(e.starts_with("schema_refused: "), "{}", e);
    let e = describe(&src, "nope", "1.0.0", None).unwrap_err().message;
    assert!(e.starts_with("plugin_refused: "), "{}", e);
}

#[test]
fn describe_shows_every_embedded_format1_plugin() {
    let src = super::describe::Sources::release();
    for e in super::bundle::FIRST_PARTY_BUNDLE {
        let r = super::describe::describe(&src, e.id, e.version, None).unwrap();
        let want = if e.id == "nginx" || e.id == "apache" {
            2
        } else {
            1
        };
        assert_eq!(r.plugin.format, want, "{}@{}", e.id, e.version);
        assert!(!r.plugin.types.is_empty());
        assert!(r
            .plugin
            .catalog
            .as_ref()
            .is_some_and(|c| !c.operations.is_empty()));
    }
}

#[test]
fn every_example_of_a_registered_plugin_validates() {
    // The release registers no format-2 plugin; the test plugin's example
    // validates (verification refuses one that does not, see
    // expansion_parts_cannot_widen_what_a_plugin_can_do "bad example").
    let s = Setup::with_demo();
    let set = s.load(&[("demo", "0.1.0")]).unwrap();
    let (_, t) = set.expansion_type("demo.server").unwrap();
    assert_eq!(t.examples.len(), 1);
    t.check_values(&t.examples[0].with, "example").unwrap();
}

// ---------------------------------------------------------------------------
// v1.18.0 P3: expand@2 (OS-profile references) and per-host path_under
// ---------------------------------------------------------------------------

const PROFILES_P3: &str = r#"format = 2
kind = "os_profiles"
id = "demo2"

[profile.el9]
family = "redhat"
os_id = ["rocky"]
version_major = [9, 9]
arch = ["x86_64", "aarch64"]
paths = { web_root = "/srv/www" }
units = { main = "web9.service" }
packages = { main = "web9" }

[profile.el10]
family = "redhat"
os_id = ["rocky"]
version_major = [10, 10]
arch = ["x86_64", "aarch64"]
paths = { web_root = "/var/www" }
units = { main = "web10.service" }
packages = { main = "web10-core" }
"#;
const PROFILES_P3_FILE: &str = "profiles/demo2-0.1.0.profile.toml";

fn demo2_plugin(edit: impl Fn(String) -> String) -> String {
    edit(format!(
        r#"format = 2
id = "demo2"
version = "0.1.0"
requires_core = ["expand@2", "fields@1", "os_profile@1", "describe@1"]
registry = [{{ file = "{PROFILES_P3_FILE}", sha256 = "{}" }}]
doc = {{ en = "Demo plugin with OS-profile references.", ja = "OS プロファイル参照のデモ。" }}

[[type]]
name = "demo2.server"
doc = {{ en = "The web server of the target's OS.", ja = "対象 OS の Web サーバー。" }}
fields.enabled = {{ kind = "bool", optional = true, default = true, doc = {{ en = "Start at boot.", ja = "起動時に開始する。" }} }}
fields.docroot = {{ kind = "path_under", root = "web_root", optional = true, doc = {{ en = "Document root.", ja = "ドキュメント ルート。" }} }}

[[type.expand]]
part = "package"
type = "package"
with = {{ name = "{{os.packages.main}}", state = "present" }}

[[type.expand]]
part = "service"
type = "service"
with = {{ name = "{{os.units.main}}", state = "running", enabled = "{{enabled}}" }}
"#,
        sha256_hex(PROFILES_P3.as_bytes())
    ))
}

fn setup_demo2(edit: impl Fn(String) -> String) -> Setup {
    let mut s = Setup::new();
    s.v2.data.push((
        PROFILES_P3_FILE.to_string(),
        sha256_hex(PROFILES_P3.as_bytes()),
        PROFILES_P3.as_bytes().to_vec(),
    ));
    s.add("demo2", "0.1.0", &demo2_plugin(edit), true);
    s
}

const DEMO2: &str =
    "version: 1\nplugins:\n  - { id: demo2, version: 0.1.0 }\nresources:\n  - id: web\n    type: demo2.server\n    with: {}\n";

#[test]
fn p3_expand2_parts_carry_every_profile_entry_and_a_deterministic_placeholder() {
    let s = setup_demo2(|b| b);
    let m = s.model(DEMO2).unwrap();
    let pkg = m.resources.iter().find(|r| r.id == "web/package").unwrap();
    let svc = m.resources.iter().find(|r| r.id == "web/service").unwrap();
    // Until the target is known: the first supported profile's entry (the
    // type names no `os`, so every profile in name order: el10, el9).
    assert_eq!(pkg.with.get("name"), Some(&Value::Str("web10-core".into())));
    assert_eq!(
        svc.with.get("name"),
        Some(&Value::Str("web10.service".into()))
    );
    let o = pkg.plugin_origin.as_ref().unwrap();
    assert_eq!(o.alternatives("name").unwrap(), ["web10-core", "web9"]);
    let j = o.to_json();
    assert_eq!(j["os_refs"][0]["table"], "packages");
    assert_eq!(j["os_refs"][0]["entry"], "main");
    // A part without OS references keeps the P1 record (digest unchanged).
    let plain = setup_demo2(|b| {
        b.replace(
            "requires_core = [\"expand@2\"",
            "requires_core = [\"expand@1\"",
        )
        .replace("{os.packages.main}", "web9")
        .replace("{os.units.main}", "web9.service")
    });
    let pm = plain.model(DEMO2).unwrap();
    let po = pm.resources[0].plugin_origin.as_ref().unwrap();
    assert!(po.os_refs.is_empty());
    assert!(po.to_json().get("os_refs").is_none());
}

#[test]
fn p3_expand2_resolves_the_selected_profile_entry_per_target() {
    use super::osprofile::HostFacts;
    let s = setup_demo2(|b| b);
    let m = s.model(DEMO2).unwrap();
    let facts = |id: &'static str, v: &'static str| HostFacts {
        os_id: id,
        family: "redhat",
        version: v,
        arch: "aarch64",
    };
    let mut el10 = m.resources.clone();
    super::expand::resolve_host(m.plugins.as_deref(), &mut el10, facts("rocky", "10.1")).unwrap();
    let pkg = el10.iter().find(|r| r.id == "web/package").unwrap();
    let svc = el10.iter().find(|r| r.id == "web/service").unwrap();
    assert_eq!(pkg.with.get("name"), Some(&Value::Str("web10-core".into())));
    assert_eq!(pkg.package_name.as_deref(), Some("web10-core"));
    assert_eq!(svc.service_name.as_deref(), Some("web10.service"));
    // No matching profile: unchanged (refused later with os_unsupported).
    let mut other = m.resources.clone();
    super::expand::resolve_host(m.plugins.as_deref(), &mut other, facts("fedora", "41")).unwrap();
    for (a, b) in other.iter().zip(&m.resources) {
        assert_eq!(a.with, b.with);
        assert_eq!(a.package_name, b.package_name);
        assert_eq!(a.service_name, b.service_name);
    }

    // End to end: the engine queries the selected profile's package.
    let plan = |fake: FakeTarget| {
        Engine::new(m.clone(), run_opts(Mode::Plan, fake))
            .unwrap()
            .run()
            .unwrap()
    };
    let r10 = plan(FakeTarget::rocky10().as_root().with_package("web10-core"));
    let p10 = r10
        .resources
        .iter()
        .find(|r| r.id == "web/package")
        .unwrap();
    assert_eq!(p10.execution, Execution::Succeeded, "{:?}", p10.reason);
    assert_eq!(p10.change, Change::None, "{:?}", p10.reason);
    let r9 = plan(FakeTarget::rocky9().as_root().with_package("web10-core"));
    let p9 = r9.resources.iter().find(|r| r.id == "web/package").unwrap();
    assert_eq!(p9.change, Change::Changed, "{:?}", p9.reason);
    // An unsupported target still fails closed before anything runs.
    let ru = plan(FakeTarget::ubuntu2404().as_root());
    let pu = ru.resources.iter().find(|r| r.id == "web/package").unwrap();
    assert_eq!(pu.execution, Execution::Failed);
    assert!(pu
        .reason
        .as_deref()
        .unwrap()
        .starts_with("os_unsupported: "));
}

#[test]
fn p3_expand2_collisions_consider_every_profile_entry() {
    let s = setup_demo2(|b| b);
    // The placeholder is web10-core, but the part manages web9 on EL9: a
    // second resource managing web9 is a collision on every target.
    let e = msg(s.model(&format!(
        "{}  - id: other\n    type: package\n    with: {{ name: web9, state: present }}\n",
        DEMO2
    )));
    assert!(e.starts_with("schema_refused: "), "{}", e);
    assert!(e.contains("package web9 is also managed by other"), "{}", e);
    let e = msg(s.model(&format!(
        "{}  - id: other\n    type: service\n    with: {{ name: web9, state: running }}\n",
        DEMO2
    )));
    assert!(
        e.contains("service web9.service is also managed by other"),
        "{}",
        e
    );
    assert!(s
        .model(&format!(
            "{}  - id: other\n    type: package\n    with: {{ name: unrelated, state: present }}\n",
            DEMO2
        ))
        .is_ok());
}

#[test]
fn p3_expand2_references_are_checked_when_the_plugin_is_verified() {
    for (what, edit, needle) in [
        (
            "needs expand@2",
            Box::new(|b: String| b.replace("\"expand@2\"", "\"expand@1\"")) as Edit,
            "needs requires_core to list expand@2",
        ),
        (
            "unit into package",
            Box::new(|b: String| b.replace("{os.packages.main}", "{os.units.main}")),
            "cannot fill name of a package part",
        ),
        (
            "package into service",
            Box::new(|b: String| b.replace("{os.units.main}", "{os.packages.main}")),
            "cannot fill name of a service part",
        ),
        (
            "paths table",
            Box::new(|b: String| b.replace("{os.packages.main}", "{os.paths.web_root}")),
            "must be {os.packages.<key>} or {os.units.<key>}",
        ),
        (
            "bad key",
            Box::new(|b: String| b.replace("{os.packages.main}", "{os.packages.Main}")),
            "must be {os.packages.<key>} or {os.units.<key>}",
        ),
        (
            "missing in a profile",
            Box::new(|b: String| b.replace("{os.packages.main}", "{os.packages.extra}")),
            "which OS profile(s) el10, el9 of the type do not define",
        ),
        (
            "into state",
            Box::new(|b: String| {
                b.replace("state = \"present\" }", "state = \"{os.packages.main}\" }")
            }),
            "cannot fill state of a package part",
        ),
        (
            "embedded",
            Box::new(|b: String| b.replace("{os.packages.main}", "x{os.packages.main}")),
            "literal without braces",
        ),
    ] {
        let s = setup_demo2(edit);
        let e = msg(s.load(&[("demo2", "0.1.0")]));
        assert!(e.starts_with("plugin_refused: "), "{}: {}", what, e);
        assert!(e.contains(needle), "{}: {}", what, e);
    }
}

#[test]
fn p3_path_under_is_any_root_at_load_and_the_selected_root_per_target() {
    use super::osprofile::HostFacts;
    let s = setup_demo2(|b| b);
    let set = s.load(&[("demo2", "0.1.0")]).unwrap();
    let (_, t) = set.expansion_type("demo2.server").unwrap();
    let vals = |p: &str| BTreeMap::from([("docroot".to_string(), Value::Str(p.into()))]);
    // At load: below the root of at least one supported profile.
    for ok in ["/srv/www/a", "/var/www/a"] {
        assert!(t.check_values(&vals(ok), "t").is_ok(), "{}", ok);
    }
    for bad in [
        "/srv/www",
        "/var/www",
        "/opt/www/a",
        "/var/wwwx/a",
        "/var/www/../a",
    ] {
        let e = msg(t.check_values(&vals(bad), "t"));
        assert!(e.starts_with("schema_refused: "), "{}", e);
        assert!(!e.contains(bad), "{}", e);
    }
    // Per target: below the selected profile's root only.
    let os = t.os.as_ref().unwrap();
    let el9 = os
        .select(HostFacts {
            os_id: "rocky",
            family: "redhat",
            version: "9.6",
            arch: "x86_64",
        })
        .unwrap();
    let el10 = os
        .select(HostFacts {
            os_id: "rocky",
            family: "redhat",
            version: "10.1",
            arch: "x86_64",
        })
        .unwrap();
    assert!(t.check_host_paths(&vals("/srv/www/a"), el9).is_ok());
    assert!(t.check_host_paths(&vals("/var/www/a"), el10).is_ok());
    let e = t.check_host_paths(&vals("/var/www/a"), el9).unwrap_err();
    assert!(
        e.starts_with(
            "path_refused: field docroot is not below web_root (/srv/www) of OS profile el9"
        ),
        "{}",
        e
    );
    assert!(!e.contains("/var/www/a"), "{}", e);
    assert!(t.check_host_paths(&vals("/srv/www/a"), el10).is_err());
    // A list of paths and a profile without the root.
    use super::fields::{check_host_path, Kind, Scalar};
    let list = Kind::List {
        of: Scalar::PathUnder {
            root: "web_root".into(),
        },
        max_items: 4,
    };
    let lv = |a: &[&str]| Value::List(a.iter().map(|x| Value::Str(x.to_string())).collect());
    assert!(check_host_path(&list, &lv(&["/srv/www/a", "/srv/www/b"]), Some("/srv/www")).is_ok());
    assert_eq!(
        check_host_path(&list, &lv(&["/srv/www/a", "/var/www/b"]), Some("/srv/www")),
        Err(FieldError::NotUnderRoot)
    );
    assert_eq!(
        check_host_path(&list, &lv(&["/srv/www/a"]), None),
        Err(FieldError::NotUnderRoot)
    );
}
