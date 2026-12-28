//! API packages through the reader, the store commands and the loader, in a
//! protected root below a temporary boundary, with real `ssh-keygen`
//! signatures (keys made for the test and removed with it).

use crate::plugin::install::RootSpec;
use crate::plugin::protect::sha256_hex;
use crate::plugin::tp_testkit::*;
use crate::plugin::tpcmd::*;
use crate::plugin::tpstore::*;
use crate::plugin::{load_tiers, v2, PluginRef, PluginRoot, FIRST_PARTY_CATALOGS};
use std::path::{Path, PathBuf};

macro_rules! starter {
    ($f:literal) => {
        include_str!(concat!(
            "../../../examples/plugin-starter-api/example_api/",
            $f
        ))
    };
}
const A_MANIFEST: &str = starter!("sinter-plugin.toml");
const A_CAT: &str = starter!("catalogs/example_api-0.1.0.catalog.toml");
const A_PLG: &str = starter!("plugins/example_api-0.1.0.plugin.toml");
const A: &str = "example_api";
const PUBLISHER: &str = "example-publisher";
const VERSION: &str = "1.22.0";
/// The starter needs only what a Sinter with the feature `api` can read with.
const EXECUTION: &str = if super::READS {
    "read only"
} else {
    "not available"
};
const NOTE: &str = if super::READS {
    super::describe::READABLE
} else {
    super::NOT_EXECUTABLE
};

pub(super) struct Env {
    pub r: Root,
    pub work: tempfile::TempDir,
    pub n: std::cell::Cell<u32>,
}

/// A root whose store has only the publisher key `k`.
fn env(k: &Key) -> Env {
    let r = root();
    write_store(
        &r,
        &Store {
            generation: 1,
            publisher_key: vec![pk(PUBLISHER, k, KeyState::Active)],
            ..Store::default()
        },
    );
    Env {
        r,
        work: tempfile::tempdir().unwrap(),
        n: std::cell::Cell::new(0),
    }
}

/// The three files with other ids, versions or contents; the digests of the
/// manifest are computed.
pub(super) struct Files {
    pub id: String,
    pub version: String,
    pub manifest: String,
    pub cat: String,
    pub plg: String,
}

fn files(id: &str, version: &str) -> Files {
    let f = |s: &str| s.replace(A, id).replace("0.1.0", version);
    Files {
        id: id.into(),
        version: version.into(),
        manifest: f(A_MANIFEST),
        cat: f(A_CAT),
        plg: f(A_PLG),
    }
}

impl Files {
    fn sealed(&self) -> String {
        self.manifest
            .replacen(
                "sha256 = \"\"",
                &format!("sha256 = \"{}\"", sha256_hex(self.cat.as_bytes())),
                1,
            )
            .replacen(
                "sha256 = \"\"",
                &format!("sha256 = \"{}\"", sha256_hex(self.plg.as_bytes())),
                1,
            )
    }
}

impl Env {
    fn spec(&self) -> RootSpec {
        RootSpec {
            path: self.r.root.clone(),
            boundary: Some(self.r.boundary.clone()),
        }
    }
    fn dir(&self) -> PathBuf {
        self.n.set(self.n.get() + 1);
        let d = self.work.path().join(self.n.get().to_string());
        std::fs::create_dir(&d).unwrap();
        d
    }
    pub fn pkg(&self, f: &Files, k: Option<&Key>) -> PathBuf {
        write_package(
            &self.dir(),
            &f.sealed(),
            &f.cat,
            &f.plg,
            &f.id,
            &f.version,
            k,
        )
    }
    /// The format-1 sample, signed for this publisher.
    fn sebool(&self, k: &Key) -> PathBuf {
        let m = manifest_for("example_sebool", "0.1.0", PUBLISHER, CAT, PLG, "");
        write_package(
            &self.dir(),
            &m,
            CAT,
            PLG,
            "example_sebool",
            "0.1.0",
            Some(k),
        )
    }
    fn load(&self, list: &[(&str, &str)], dev: bool) -> Result<usize, String> {
        let root = PluginRoot::open_below(&self.r.root, &self.r.boundary).unwrap();
        let refs: Vec<PluginRef> = list
            .iter()
            .map(|(i, v)| PluginRef {
                id: i.to_string(),
                version: v.to_string(),
            })
            .collect();
        load_tiers(
            &root,
            &refs,
            FIRST_PARTY_CATALOGS,
            &v2::V2Registry::release(),
            dev,
            &mut |_| {},
        )
        .map(|s| s.plugins.len())
        .map_err(|e| e.message)
    }
    fn rows(&self) -> StoresReport {
        stores_report(&self.spec(), true, true, Path::new(KEYGEN)).unwrap()
    }
    fn tree(&self) -> Vec<(PathBuf, Vec<u8>)> {
        fn walk(d: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
            for e in std::fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else {
                    out.push((p.clone(), std::fs::read(&p).unwrap()));
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.r.root, &mut out);
        out.sort();
        out
    }
}

pub(super) fn req(p: &Path, update: bool) -> InstallRequest {
    let mut r = InstallRequest::new(p.to_path_buf(), update);
    r.this_version = VERSION.into();
    r
}

pub(super) fn run(e: &Env, r: &InstallRequest) -> TpReport {
    let plan = plan_install(&e.spec(), r).unwrap_or_else(|x| panic!("{}", x.message));
    let out = execute_install(&e.spec(), r, &plan);
    assert_ne!(
        out.result,
        "refused",
        "{:?}",
        out.messages.iter().map(|m| &m.0).collect::<Vec<_>>()
    );
    out
}

/// The plan is refused with this text, and nothing in the root changes.
fn refused(e: &Env, r: &InstallRequest, want: &str) {
    let before = e.tree();
    match plan_install(&e.spec(), r) {
        Ok(_) => panic!("accepted; wanted: {}", want),
        Err(x) => assert!(x.message.contains(want), "{}\n  want {}", x.message, want),
    }
    assert_eq!(e.tree(), before);
}

fn at(id: &str, v: &str) -> PluginRef {
    PluginRef {
        id: id.into(),
        version: v.into(),
    }
}

fn row<'a>(r: &'a StoresReport, id: &str) -> &'a StoreRow {
    r.plugins.iter().find(|p| p.id == id).unwrap()
}

#[test]
fn the_starter_is_described_and_differs_from_a_format_1_document() {
    let k = key("p");
    let e = env(&k);
    let p = e.pkg(&files(A, "0.1.0"), Some(&k));
    let d = describe_package(&p, VERSION).unwrap_or_else(|x| panic!("{}", x.message));
    assert_eq!((d.core_rules.as_str(), d.exit_code()), ("ok", 0));
    assert!(d.api.is_some() && d.operations.is_empty() && d.types.is_empty());
    let t = describe_text(&d);
    assert!(t.contains(NOTE), "{}", t);
    assert!(t.contains("os none (no target host)"), "{}", t);
    // A format-1 document has none of the new keys.
    let one = describe_package(&e.sebool(&k), VERSION).unwrap();
    let j = serde_json::to_value(&one).unwrap();
    for key in ["api", "problems", "install_refused"] {
        assert!(j.get(key).is_none(), "{}", key);
    }
}

#[test]
fn describe_lists_every_problem_and_exits_2() {
    let k = key("p");
    let e = env(&k);
    let mut f = files(A, "0.1.0");
    f.cat = f.cat.replacen("timeout_secs = 10", "timeout_secs = 0", 1);
    f.cat = f.cat.replacen("\"404\"]", "\"503\"]", 1);
    let p = e.pkg(&f, Some(&k));
    let d = describe_package(&p, VERSION).unwrap();
    assert_eq!((d.problems.len(), d.exit_code()), (2, 2));
    assert!(d.api.is_none() && d.core_rules != "ok");
    let t = describe_text(&d);
    assert!(
        t.contains("  - catalogs/example_api-0.1.0.catalog.toml: operation"),
        "{}",
        t
    );
    refused(&e, &req(&p, false), "2 problems: (1) ");
}

#[test]
fn the_manifest_must_agree_with_the_files() {
    let k = key("p");
    let e = env(&k);
    let bad = |from: &str, to: &str, want: &str| {
        let mut f = files(A, "0.1.0");
        assert!(f.manifest.contains(from));
        f.manifest = f.manifest.replacen(from, to, 1);
        let m = describe_package(&e.pkg(&f, None), VERSION)
            .unwrap_err()
            .message;
        assert!(m.contains(want), "{}\n  want {}", m, want);
    };
    bad(
        "plugin_format = 2",
        "plugin_format = 1",
        "compat.plugin_format must then be 2",
    );
    bad(
        "plugin_format = 2",
        "plugin_format = 3",
        "plugin_format 3 is not supported",
    );
    bad("os = []", "os = [\"rocky\"]", "compat.os must be []");
    bad(
        "\"account_get\", ",
        "",
        "observe does not match the catalog (missing: account_get",
    );
    bad(
        "mutate = [\"mode_set\"]",
        "mutate = []",
        "mutate does not match the catalog (missing: mode_set",
    );
    bad(
        "mutate = [\"mode_set\"]",
        "mutate = [\"mode_set\", \"x\"]",
        "not an operation of this class: x",
    );
}

#[test]
fn install_list_verify_update_remove() {
    let k = key("p");
    let e = env(&k);
    let p1 = e.pkg(&files(A, "0.1.0"), Some(&k));
    // Requests to allow something are refused.
    let mut r = req(&p1, false);
    r.allow_mutate = vec!["mode_set".into()];
    refused(&e, &r, "no mutate operation to allow");
    let mut r = req(&p1, false);
    r.allow_mutate_for = vec!["example_api.project_mode".into()];
    refused(&e, &r, "no mutate operation to allow");
    let mut r = req(&p1, false);
    r.yes = true;
    refused(&e, &r, "only together with --catalog-sha256");
    r.catalog_sha256 = Some("0".repeat(64));
    refused(&e, &r, "does not match the package's catalog");

    let plan = plan_install(&e.spec(), &req(&p1, false)).unwrap();
    assert!(plan.confirm_what().contains("nothing is attested"));
    assert!(plan.text().contains("plugin format 2"), "{}", plan.text());
    assert!(!plan.text().contains("you attest"), "{}", plan.text());
    let out = run(&e, &req(&p1, false));
    assert_eq!((out.result, out.verify), ("installed", Some("ok")));
    assert!(out.attested_observe.is_empty() && out.allowed_mutate.is_empty());
    assert!(out.programs.is_empty() && out.api.is_some());

    let s = e.r.store();
    assert_eq!(s.package[0].plugin_format, 1, "the layout of the record");
    assert!(s.catalog_approval[0].programs.is_empty());
    assert!(s.catalog_approval[0].attested_observe.is_empty());
    assert!(s.mutate_grant.is_empty());

    let rows = e.rows();
    let r = row(&rows, A);
    assert_eq!(
        (r.status, r.kind, r.execution, rows.problems),
        ("installed", Some("api"), Some(EXECUTION), 0)
    );
    assert!(stores_text(&rows).contains(&format!("execution {}", EXECUTION)));

    // Installed again: nothing to do.
    assert!(plan_install(&e.spec(), &req(&p1, false))
        .unwrap()
        .nothing_to_do());

    // permit and unpermit.
    for add in [true, false] {
        let m = plan_permit(
            &e.spec(),
            &at(A, "0.1.0"),
            false,
            add,
            &["mode_set".into()],
            &[],
            false,
        )
        .err()
        .unwrap()
        .message;
        assert!(m.contains("external API plugin"), "{}", m);
    }

    // Update.
    let mut f = files(A, "0.2.0");
    f.cat = f.cat.replacen("\"404\"]", "\"409\"]", 1);
    let p2 = e.pkg(&f, Some(&k));
    let mut r = req(&p2, true);
    r.keep_mutate = true;
    refused(&e, &r, "no mutate operation to allow");
    let out = run(&e, &req(&p2, true));
    assert_eq!(out.result, "updated");
    assert_eq!(
        out.changes,
        [
            "upgrade from 0.1.0 to 0.2.0",
            "~ op mode_set (definition changed)"
        ]
    );
    refused(&e, &req(&p1, true), "is already installed with these bytes");
    assert_eq!(e.rows().problems, 0);

    // Remove both versions.
    for v in ["0.1.0", "0.2.0"] {
        let plan = || plan_remove(&e.spec(), &at(A, v), Kind::ThirdParty, false);
        let out = execute_store(&e.spec(), &plan().unwrap(), &plan, "removed");
        assert_eq!(out.result, "removed");
        assert_eq!(out.files_removed.len(), 4);
    }
    assert!(e.rows().plugins.is_empty() && e.rows().findings.is_empty());
}

#[test]
fn a_recipe_is_refused_and_format_1_plugins_beside_it_keep_working() {
    let k = key("p");
    let e = env(&k);
    let mut r = req(&e.sebool(&k), false);
    r.allow_mutate = vec!["set_on_persistent".into()];
    run(&e, &r);
    run(&e, &req(&e.pkg(&files(A, "0.1.0"), Some(&k)), false));
    assert_eq!(e.load(&[("example_sebool", "0.1.0")], false), Ok(1));
    for list in [
        &[(A, "0.1.0")][..],
        &[("example_sebool", "0.1.0"), (A, "0.1.0")],
        &[(A, "0.1.0"), ("example_sebool", "0.1.0")],
    ] {
        let m = e.load(list, false).unwrap_err();
        for w in [
            "example_api@0.1.0 is an external API plugin",
            "installed and its files are valid",
            "no HTTPS operations",
            "nothing was sent",
        ] {
            assert!(m.contains(w), "{}", m);
        }
    }
    let rows = e.rows();
    assert_eq!(rows.problems, 0);
    let one = row(&rows, "example_sebool");
    assert_eq!((one.kind, one.allowed_mutate.len()), (None, 1));
    // Removing the API plugin leaves the other one as it was.
    let plan = || plan_remove(&e.spec(), &at(A, "0.1.0"), Kind::ThirdParty, false);
    execute_store(&e.spec(), &plan().unwrap(), &plan, "removed");
    assert_eq!(e.load(&[("example_sebool", "0.1.0")], false), Ok(1));
}

#[test]
fn an_id_can_change_between_the_kinds_without_carrying_a_permission() {
    let k = key("p");
    let e = env(&k);
    let mut r = req(&e.sebool(&k), false);
    r.allow_mutate = vec!["set_on_persistent".into()];
    run(&e, &r);
    let p = e.pkg(&files("example_sebool", "0.2.0"), Some(&k));
    let out = run(&e, &req(&p, true));
    assert!(
        out.changes
            .iter()
            .any(|c| c.starts_with("~ kind: programs on targets")),
        "{:?}",
        out.changes
    );
    assert!(!e
        .r
        .store()
        .mutate_grant
        .iter()
        .any(|g| g.version == "0.2.0"));
    assert_eq!(e.rows().problems, 0);
    // And back: --keep-mutate finds nothing to carry from an API plugin.
    let (cat, plg) = sample_at("0.3.0");
    let m = manifest_for("example_sebool", "0.3.0", PUBLISHER, &cat, &plg, "");
    let p = write_package(
        &e.dir(),
        &m,
        &cat,
        &plg,
        "example_sebool",
        "0.3.0",
        Some(&k),
    );
    let mut r = req(&p, true);
    r.keep_mutate = true;
    let out = run(&e, &r);
    assert!(out.carried_mutate.is_empty() && out.allowed_mutate.is_empty());
}

#[test]
fn changed_packages_and_wrong_keys_are_refused() {
    let (k, other) = (key("p"), key("q"));
    let e = env(&k);
    let ok = e.pkg(&files(A, "0.1.0"), Some(&k));
    assert!(plan_install(&e.spec(), &req(&ok, false)).is_ok(), "control");
    for (rel, want) in [
        (
            "catalogs/example_api-0.1.0.catalog.toml",
            "SHA-256 does not match",
        ),
        (
            "plugins/example_api-0.1.0.plugin.toml",
            "SHA-256 does not match",
        ),
        ("sinter-plugin.toml", "signature"),
    ] {
        let p = e.pkg(&files(A, "0.1.0"), Some(&k));
        let f = p.join(rel);
        let mut b = std::fs::read(&f).unwrap();
        b.extend_from_slice(b"\n# changed\n");
        std::fs::write(&f, b).unwrap();
        refused(&e, &req(&p, false), want);
    }
    let p = e.pkg(&files(A, "0.1.0"), Some(&other));
    refused(&e, &req(&p, false), "key");
    let p = e.pkg(&files(A, "0.1.0"), None);
    refused(&e, &req(&p, false), "is not signed");
}

#[test]
fn changed_installed_files_and_records_are_refused() {
    let k = key("p");
    let e = env(&k);
    run(&e, &req(&e.pkg(&files(A, "0.1.0"), Some(&k)), false));
    let good = e.r.store();
    for rel in [
        "third-party/catalogs/example_api-0.1.0.catalog.toml",
        "third-party/plugins/example_api-0.1.0.plugin.toml",
    ] {
        let b = std::fs::read(e.r.root.join(rel)).unwrap();
        e.r.put(rel, &[&b[..], b"\n"].concat());
        let rows = e.rows();
        assert_eq!(
            (rows.plugins[0].status, rows.problems),
            ("refused", 1),
            "{}",
            rel
        );
        let m = e.load(&[(A, "0.1.0")], false).unwrap_err();
        assert!(m.contains("does not match the sha256 pinned"), "{}", m);
        e.r.put(rel, &b);
    }
    assert_eq!(e.rows().problems, 0, "control");
    // Records that approve something of an API plugin were not written by
    // this Sinter.
    type Change = fn(&mut Store);
    let changes: [Change; 3] = [
        |s| s.catalog_approval[0].programs = vec!["/usr/bin/true".into()],
        |s| s.catalog_approval[0].attested_observe = vec!["mode_get".into()],
        |s| {
            let a = s.catalog_approval[0].clone();
            s.mutate_grant.push(MutateGrant {
                id: a.id,
                version: a.version,
                catalog_sha256: a.catalog_sha256,
                key: a.key,
                ops: vec![GrantedOp {
                    op: "mode_set".into(),
                    def_sha256: "0".repeat(64),
                }],
                granted_at: T.into(),
                granted_by: GrantedBy::Install,
            })
        },
    ];
    for c in changes {
        let mut s = good.clone();
        c(&mut s);
        write_store(&e.r, &s);
        let rows = e.rows();
        assert_eq!(rows.plugins[0].status, "inconsistent-grant");
        assert!(e
            .load(&[(A, "0.1.0")], false)
            .unwrap_err()
            .contains("inconsistent records"));
    }
}

#[test]
fn a_revoked_key_refuses_the_plugin() {
    let k = key("p");
    let e = env(&k);
    run(&e, &req(&e.pkg(&files(A, "0.1.0"), Some(&k)), false));
    let mut s = e.r.store();
    s.publisher_key[0].state = KeyState::Revoked;
    write_store(&e.r, &s);
    let rows = e.rows();
    assert_eq!(rows.plugins[0].status, "revoked-key");
    // The text does not say "checked" for a row that has a reason.
    let t = stores_text(&rows);
    assert!(
        t.contains("external API plugin: refused, execution") && !t.contains("checked"),
        "{}",
        t
    );
    s.publisher_key[0].state = KeyState::Active;
    write_store(&e.r, &s);
    let t = stores_text(&e.rows());
    assert!(
        t.contains(&format!(
            "external API plugin: checked, execution {}",
            EXECUTION
        )),
        "{}",
        t
    );
}

#[test]
fn describe_says_how_many_problems_it_leaves_out() {
    let k = key("p");
    let e = env(&k);
    let with = |n: usize| {
        let mut f = files(A, "0.1.0");
        let bad: Vec<String> = (20..20 + n).map(|i| format!("\"{}\"", i)).collect();
        f.cat = f
            .cat
            .replacen("\"400:invalid_mode\", \"404\"", &bad.join(", "), 1);
        let d = describe_package(&e.pkg(&f, None), VERSION).unwrap();
        (describe_text(&d), serde_json::to_value(&d).unwrap())
    };
    let (t, j) = with(30);
    assert!(t.contains("  and 5 more, not listed"), "{}", t);
    assert_eq!(
        (
            j["problems"].as_array().unwrap().len(),
            &j["problems_not_listed"]
        ),
        (25, &5.into())
    );
    let (t, j) = with(25);
    assert!(
        !t.contains("not listed") && j.get("problems_not_listed").is_none(),
        "{}",
        t
    );
}

#[test]
fn the_development_store_takes_unsigned_api_packages() {
    let r = root();
    let e = Env {
        r,
        work: tempfile::tempdir().unwrap(),
        n: std::cell::Cell::new(0),
    };
    let mut q = req(&e.pkg(&files(A, "0.1.0"), None), false);
    q.unsigned = true;
    let out = run(&e, &q);
    assert_eq!((out.tier, out.verify), (Some("unsigned-dev"), Some("ok")));
    assert_eq!(e.rows().plugins[0].kind, Some("api"));
    let m = e.load(&[(A, "0.1.0")], true).unwrap_err();
    assert!(m.contains("no HTTPS operations"), "{}", m);
    let m = e.load(&[(A, "0.1.0")], false).unwrap_err();
    // Without --dev-plugins the development store is not read at all.
    assert!(m.contains("trust.toml: not installed"), "{}", m);
}

#[test]
fn reserved_ids_are_refused_when_new_and_kept_when_installed() {
    let k = key("p");
    let e = env(&k);
    for id in ["aws", "cloudflare"] {
        let p = e.pkg(&files(id, "0.1.0"), Some(&k));
        refused(&e, &req(&p, false), &format!("for example {}_api", id));
        let d = describe_package(&p, VERSION).unwrap();
        assert_eq!((d.core_rules.as_str(), d.exit_code()), ("ok", 2));
        assert!(describe_text(&d).contains("Install refuses this package"));
        let mut u = req(&e.pkg(&files(id, "0.1.0"), None), false);
        u.unsigned = true;
        let dev = Env {
            r: root(),
            work: tempfile::tempdir().unwrap(),
            n: std::cell::Cell::new(0),
        };
        refused(&dev, &u, "reserved");
        // Control: the advised id.
        let p = e.pkg(&files(&format!("{}_api", id), "0.1.0"), Some(&k));
        assert_eq!(run(&e, &req(&p, false)).result, "installed");
    }
    // A format-1 plugin `aws` installed by an earlier Sinter: it keeps
    // loading, is listed with a notice, cannot be updated, can be removed.
    let of = |v: &str| {
        let (c, p) = sample_at(v);
        (
            c.replace("example_sebool", "aws"),
            p.replace("example_sebool", "aws"),
        )
    };
    let (c, p) = of("0.1.0");
    let r = signed_root_id(&k, "aws", &c, &p);
    let e = Env {
        r,
        work: tempfile::tempdir().unwrap(),
        n: std::cell::Cell::new(0),
    };
    assert_eq!(e.load(&[("aws", "0.1.0")], false), Ok(1));
    let rows = stores_report(&e.spec(), false, false, Path::new(KEYGEN)).unwrap();
    assert_eq!((rows.plugins[0].status, rows.problems), ("installed", 0));
    assert!(rows.plugins[0]
        .notice
        .as_ref()
        .unwrap()
        .contains("keeps working"));
    assert!(stores_text(&rows).contains("notice: the id aws"));
    let (c, p) = of("0.2.0");
    let m = manifest_for("aws", "0.2.0", PUBLISHER, &c, &p, "");
    let p = write_package(&e.dir(), &m, &c, &p, "aws", "0.2.0", Some(&k));
    refused(&e, &req(&p, true), "reserved");
    let plan = || plan_remove(&e.spec(), &at("aws", "0.1.0"), Kind::ThirdParty, false);
    let out = execute_store(&e.spec(), &plan().unwrap(), &plan, "removed");
    assert_eq!(out.result, "removed");
}

/// A root with one installed format-1 plugin, as an earlier Sinter wrote it.
fn signed_root_id(k: &Key, id: &str, cat: &str, plg: &str) -> Root {
    let r = root();
    let (pin, l2, _) = records(cat, plg, PUBLISHER, &k.fp, &[]);
    let base = format!("third-party/{{}}/{}-0.1.0.{{}}.toml", id);
    let name = |d: &str, x: &str| base.replacen("{}", d, 1).replacen("{}", x, 1);
    r.put(&name("catalogs", "catalog"), cat.as_bytes());
    r.put(&name("plugins", "plugin"), plg.as_bytes());
    write_store(
        &r,
        &Store {
            generation: 1,
            publisher_key: vec![pk(PUBLISHER, k, KeyState::Active)],
            package: vec![pin],
            catalog_approval: vec![l2],
            ..Store::default()
        },
    );
    r
}

/// `trust.toml` is for first-party files: an API plugin pinned there by hand
/// is refused by name, not as a broken first-party file.
#[test]
fn an_api_plugin_in_trust_toml_is_refused_clearly() {
    let r = root();
    r.put("catalogs/example_api-0.1.0.catalog.toml", A_CAT.as_bytes());
    r.put("plugins/example_api-0.1.0.plugin.toml", A_PLG.as_bytes());
    r.put(
        "trust.toml",
        format!(
            "format = 1\n\n[[plugin]]\nid = \"{A}\"\nversion = \"0.1.0\"\nsha256 = \"{}\"\n",
            sha256_hex(A_PLG.as_bytes())
        )
        .as_bytes(),
    );
    let e = Env {
        r,
        work: tempfile::tempdir().unwrap(),
        n: std::cell::Cell::new(0),
    };
    let m = e.load(&[(A, "0.1.0")], false).unwrap_err();
    assert!(m.contains("never used through trust.toml"), "{}", m);
}
