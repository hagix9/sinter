//! v1.19.0 Phase G (ADR 0011, proposed): tests that pin how this Sinter
//! treats a plugin that is NOT one of its first-party plugins. They change
//! nothing in the product; they record the current trust boundary so that a
//! later, approved change to it is a visible, deliberate test change.
//!
//! Pinned today:
//!
//! - a third-party catalog is refused by the release registry even when the
//!   Owner pins its exact bytes in `trust.toml` (DESIGN §38.4);
//! - the design sample under `docs/design/v1.19.0/third-party-plugin-sample/`
//!   passes every Core verification rule when a test registry admits it, so
//!   the registry is the only thing that refuses it;
//! - a hand-written format-1 plugin of another author over a first-party
//!   catalog loads with the production registry (the existing narrow path);
//! - `sinter plugin verify` reports such a plugin as
//!   `unsupported-by-this-sinter`, although the loader accepts it;
//! - `sinter plugin install` names only `ID@VERSION` of an embedded
//!   first-party plugin: a path, an archive name or a `github:` / URL source
//!   is not a target, and an unknown id is refused before the root is read.

use super::bundle::{self, FIRST_PARTY_BUNDLE};
use super::install::{self, InstallRequest, RootSpec};
use super::manage::{self, Source};
use super::protect::sha256_hex;
use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

const SAMPLE_CATALOG: &str = include_str!(
    "../../docs/design/v1.19.0/third-party-plugin-sample/catalogs/example_sebool-0.1.0.catalog.toml"
);
const SAMPLE_PLUGIN: &str = include_str!(
    "../../docs/design/v1.19.0/third-party-plugin-sample/plugins/example_sebool-0.1.0.plugin.toml"
);
const SAMPLE_OBSERVE: &str = r#"["selinux_enabled", "boolean_value"]"#;
const SAMPLE_MUTATE: &str = r#"["set_on_persistent", "set_off_persistent"]"#;

/// A format-1 plugin of another author over the first-party firewalld 0.2.0
/// catalog (observe and two mutate operations of that catalog).
const OTHER_AUTHOR_PLUGIN: &str = "format = 1\nid = \"acme_fw\"\nversion = \"1.0.0\"\ncatalog = { id = \"firewalld\", version = \"0.2.0\" }\n\n[[type]]\nname = \"acme_fw.port\"\nfields = { zone = { kind = \"ident\" }, port = { kind = \"port_single\" } }\nprecheck = [{ op = \"state\", expect = \"running\" }, { op = \"zone_defined\", expect = \"defined\" }]\n\n[[type.facet]]\nname = \"runtime\"\nobserve = \"query_port_runtime\"\nwant = \"present\"\nensure = { present = \"add_port_runtime\" }\n";

struct Fx {
    _tmp: tempfile::TempDir,
    boundary: PathBuf,
    root: PathBuf,
}

fn mode(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

fn fx() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let boundary = tmp.path().to_path_buf();
    let root = boundary.join("root");
    for sub in ["", "catalogs", "plugins"] {
        std::fs::create_dir_all(root.join(sub)).unwrap();
        mode(&root.join(sub), 0o700);
    }
    Fx {
        _tmp: tmp,
        boundary,
        root,
    }
}

impl Fx {
    fn put(&self, rel: &str, body: &[u8]) {
        let p = self.root.join(rel);
        std::fs::write(&p, body).unwrap();
        mode(&p, 0o644);
    }
    fn trust(&self, body: &str) {
        let p = self.root.join("trust.toml");
        std::fs::write(&p, body).unwrap();
        mode(&p, 0o600);
    }
    fn open(&self) -> Result<PluginRoot> {
        PluginRoot::open_below(&self.root, &self.boundary)
    }
}

fn r(id: &str, version: &str) -> PluginRef {
    PluginRef {
        id: id.into(),
        version: version.into(),
    }
}

#[allow(clippy::too_many_arguments)]
fn trust_entry(
    cid: &str,
    cver: &str,
    csha: &str,
    observe: &str,
    mutate: &str,
    pid: &str,
    pver: &str,
    psha: &str,
) -> String {
    format!(
        "format = 1\n\n[[catalog]]\nid = \"{cid}\"\nversion = \"{cver}\"\nsha256 = \"{csha}\"\nattested_observe = {observe}\nallowed_mutate = {mutate}\n\n[[plugin]]\nid = \"{pid}\"\nversion = \"{pver}\"\nsha256 = \"{psha}\"\n"
    )
}

/// A root holding the design sample, pinned and fully attested by the Owner.
fn sample_root() -> Fx {
    let f = fx();
    f.put(
        "catalogs/example_sebool-0.1.0.catalog.toml",
        SAMPLE_CATALOG.as_bytes(),
    );
    f.put(
        "plugins/example_sebool-0.1.0.plugin.toml",
        SAMPLE_PLUGIN.as_bytes(),
    );
    f.trust(&trust_entry(
        "example_sebool",
        "0.1.0",
        &sha256_hex(SAMPLE_CATALOG.as_bytes()),
        SAMPLE_OBSERVE,
        SAMPLE_MUTATE,
        "example_sebool",
        "0.1.0",
        &sha256_hex(SAMPLE_PLUGIN.as_bytes()),
    ));
    f
}

#[test]
fn g_a_third_party_catalog_pinned_by_the_owner_is_refused_by_the_release_registry() {
    let f = sample_root();
    let Err(e) = load(&f.open().unwrap(), &[r("example_sebool", "0.1.0")]) else {
        panic!("a third-party catalog must be refused today");
    };
    assert_eq!(e.kind, crate::error::ErrorKind::Schema, "{}", e.message);
    assert!(
        e.message
            .contains("not a reviewed first-party catalog of this Sinter"),
        "{}",
        e.message
    );
    // The release registry does not list the sample (by id or by digest).
    assert!(FIRST_PARTY_CATALOGS
        .iter()
        .all(|c| c.id != "example_sebool" && c.sha256 != sha256_hex(SAMPLE_CATALOG.as_bytes())));
    // Nor does the embedded bundle: install cannot write it.
    assert!(bundle::embedded(FIRST_PARTY_BUNDLE, "example_sebool", "0.1.0").is_none());
}

#[test]
fn g_the_design_sample_passes_every_core_rule_so_only_the_registry_refuses_it() {
    // With a test registry that admits the sample's exact bytes, the same
    // loader accepts it: program directory, forbidden programs, argv slots,
    // closed exit maps, stdout templates, the observe lint, field kinds,
    // prechecks and facets are all Core rules the sample already meets.
    let f = sample_root();
    let sha: &'static str = Box::leak(sha256_hex(SAMPLE_CATALOG.as_bytes()).into_boxed_str());
    let registry = [FirstPartyCatalog {
        id: "example_sebool",
        version: "0.1.0",
        sha256: sha,
    }];
    let set = load_with(
        &f.open().unwrap(),
        &[r("example_sebool", "0.1.0")],
        &registry,
        &mut |_| {},
    )
    .expect("the sample meets the Core rules");
    let (_, t) = set
        .resource_type("example_sebool.boolean")
        .expect("sample type");
    assert_eq!(t.facets().len(), 1);
    let c = set
        .catalog(set.plugins()[0].catalog().expect("format 1"))
        .unwrap();
    assert_eq!(c.op("boolean_value").unwrap().class(), OpClass::Observe);
    assert_eq!(c.op("set_on_persistent").unwrap().class(), OpClass::Mutate);
    // Provenance says "first-party" for whatever the registry admitted: a
    // third-party tier would need its own value (ADR 0011 §5).
    assert_eq!(set.provenance()[0].catalog_registry, "first-party");
}

#[test]
fn g_a_hand_pinned_plugin_of_another_author_over_a_first_party_catalog_loads_today() {
    let e = bundle::embedded(FIRST_PARTY_BUNDLE, "firewalld", "0.2.0").expect("embedded");
    let f = fx();
    f.put("catalogs/firewalld-0.2.0.catalog.toml", e.catalog);
    f.put(
        "plugins/acme_fw-1.0.0.plugin.toml",
        OTHER_AUTHOR_PLUGIN.as_bytes(),
    );
    f.trust(&trust_entry(
        "firewalld",
        "0.2.0",
        e.catalog_sha256,
        r#"["state", "zone_defined", "query_port_runtime"]"#,
        r#"["add_port_runtime"]"#,
        "acme_fw",
        "1.0.0",
        &sha256_hex(OTHER_AUTHOR_PLUGIN.as_bytes()),
    ));
    // The production registry and the production loader.
    let set = load(&f.open().unwrap(), &[r("acme_fw", "1.0.0")])
        .expect("a plugin file is not registry-checked, only its catalog is");
    assert!(set.resource_type("acme_fw.port").is_some());
    let p = &set.provenance()[0];
    assert_eq!(
        (p.plugin_id.as_str(), p.catalog_id.as_str()),
        ("acme_fw", "firewalld")
    );
    assert_eq!(p.catalog_registry, "first-party");

    // `sinter plugin verify` does not verify it: only embedded plugins are
    // checked, so the loader-accepted plugin is reported as unsupported.
    let b = f.boundary.clone();
    let open = move |p: &Path| PluginRoot::open_below(p, &b);
    let rep = manage::verify_with(
        &Source::Root {
            path: f.root.clone(),
            open: &open,
        },
        &[r("acme_fw", "1.0.0")],
        FIRST_PARTY_BUNDLE,
        FIRST_PARTY_CATALOGS,
    );
    assert!(!rep.ok);
    assert_eq!(rep.plugins[0].status, "unsupported-by-this-sinter");
}

#[test]
fn g_install_takes_only_an_embedded_first_party_id_at_version() {
    // Not targets at all: a path, an archive, a github: source, a URL.
    for s in [
        "./samba-1.0.0.tar.gz",
        "samba-1.0.0.tar.gz",
        "/abs/samba",
        "github:author/sinter-samba@1.0.0",
        "https://example.invalid/samba@1.0.0",
        "author/samba@1.0.0",
    ] {
        assert!(manage::parse_target(s).is_err(), "{}", s);
    }
    // A well-formed id that this Sinter does not embed is refused at plan,
    // before anything is created.
    let tmp = tempfile::tempdir().unwrap();
    let spec = RootSpec {
        path: tmp.path().join("root"),
        boundary: Some(tmp.path().to_path_buf()),
    };
    let req = InstallRequest {
        target: Some(manage::parse_target("samba@1.0.0").expect("well formed")),
        allow_mutate: Vec::new(),
        allow_mutate_for: Vec::new(),
    };
    let Err(err) =
        install::plan_install_with(&spec, &req, FIRST_PARTY_BUNDLE, FIRST_PARTY_CATALOGS)
    else {
        panic!("not embedded");
    };
    assert!(
        err.message
            .contains("not a first-party plugin of this Sinter"),
        "{}",
        err.message
    );
    assert!(!tmp.path().join("root").exists());
}

#[test]
fn g_the_design_sample_manifest_matches_its_files() {
    // The proposed manifest is not read by Sinter; this keeps the design
    // sample self-consistent (digests and declared permissions).
    const MANIFEST: &str =
        include_str!("../../docs/design/v1.19.0/third-party-plugin-sample/sinter-plugin.toml");
    let m: toml::Value = toml::from_str(MANIFEST).expect("manifest parses");
    let files = m["file"].as_array().expect("[[file]]");
    let want = [
        (
            "catalogs/example_sebool-0.1.0.catalog.toml",
            sha256_hex(SAMPLE_CATALOG.as_bytes()),
        ),
        (
            "plugins/example_sebool-0.1.0.plugin.toml",
            sha256_hex(SAMPLE_PLUGIN.as_bytes()),
        ),
    ];
    assert_eq!(files.len(), want.len());
    for (path, sha) in &want {
        assert!(
            files
                .iter()
                .any(|f| f["path"].as_str() == Some(path) && f["sha256"].as_str() == Some(sha)),
            "{} {}",
            path,
            sha
        );
    }
    let c: super::format::CatalogFile = verify::parse(SAMPLE_CATALOG.as_bytes(), "sample").unwrap();
    let by_class = |class: &str| -> Vec<String> {
        c.op.iter()
            .filter(|o| o.class == class)
            .map(|o| o.id.clone())
            .collect()
    };
    let declared = |k: &str| -> Vec<String> {
        m["permissions"][k]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(declared("observe"), by_class("observe"));
    assert_eq!(declared("mutate"), by_class("mutate"));
    assert_eq!(m["package"]["id"].as_str(), Some("example_sebool"));
    assert!(bundle::embedded(FIRST_PARTY_BUNDLE, "example_sebool", "0.1.0").is_none());
}
