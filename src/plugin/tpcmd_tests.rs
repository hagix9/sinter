//! v1.19.0 G-1 S5-S6: the store commands (install, update, remove, permit,
//! unpermit, publisher, list/verify) against a protected root below a
//! temporary boundary, with real `ssh-keygen` signatures (keys made in a
//! private 0700 directory and removed with the test: KEY-1).

use super::install::RootSpec;
use super::tp_testkit::*;
use super::tpcmd::*;
use super::tpstore::*;
use super::{PluginRef, PluginRoot, FIRST_PARTY_CATALOGS};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const PUBLISHER: &str = "example-dev";
const ID: &str = "example_sebool";

struct Env {
    r: Root,
    work: tempfile::TempDir,
}

impl Env {
    fn spec(&self) -> RootSpec {
        RootSpec {
            path: self.r.root.clone(),
            boundary: Some(self.r.boundary.clone()),
        }
    }
    /// A signed package of the sample at `version` (signed by `k`; unsigned
    /// when `None`), with `edit` applied to the catalog text.
    fn pkg(&self, version: &str, k: Option<&Key>, edit: &dyn Fn(String) -> String) -> PathBuf {
        let (cat, plg) = sample_at(version);
        let cat = edit(cat);
        let m = manifest_for(ID, version, PUBLISHER, &cat, &plg, "");
        let dir = self.work.path().join(format!(
            "{}-{}-{}",
            version,
            k.map(|k| &k.fp[..8]).unwrap_or("unsigned"),
            &super::protect::sha256_hex(cat.as_bytes())[..8]
        ));
        std::fs::create_dir_all(&dir).unwrap();
        write_package(&dir, &m, &cat, &plg, ID, version, k)
    }
    fn pkg_manifest(&self, name: &str, manifest: &str, k: Option<&Key>) -> PathBuf {
        let dir = self.work.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        write_package(&dir, manifest, CAT, PLG, ID, "0.1.0", k)
    }
    fn loads(&self, version: &str, dev: bool) -> Result<super::PluginSet, String> {
        let root = PluginRoot::open_below(&self.r.root, &self.r.boundary).unwrap();
        super::load_tiers(
            &root,
            &[PluginRef {
                id: ID.into(),
                version: version.into(),
            }],
            FIRST_PARTY_CATALOGS,
            &super::v2::V2Registry::release(),
            dev,
            &mut |_| {},
        )
        .map_err(|e| e.message)
    }
    fn exists(&self, rel: &str) -> bool {
        self.r.root.join(rel).exists()
    }
    fn mode(&self, rel: &str) -> u32 {
        std::fs::symlink_metadata(self.r.root.join(rel))
            .unwrap()
            .mode()
            & 0o7777
    }
}

fn env() -> Env {
    Env {
        r: root(),
        work: tempfile::tempdir().unwrap(),
    }
}

/// A root whose store has only the publisher key `k` (generation 1).
fn env_with(k: &Key) -> Env {
    let e = env();
    let s = Store {
        generation: 1,
        publisher_key: vec![pk(PUBLISHER, k, KeyState::Active)],
        ..Store::default()
    };
    write_store(&e.r, &s);
    e
}

fn req(p: &Path) -> InstallRequest {
    InstallRequest::new(p.to_path_buf(), false)
}

fn install(e: &Env, r: &InstallRequest) -> TpReport {
    let plan = plan_install(&e.spec(), r).unwrap_or_else(|x| panic!("{}", x.message));
    execute_install(&e.spec(), r, &plan)
}

fn msg<T>(r: crate::error::Result<T>) -> String {
    match r {
        Ok(_) => panic!("expected a refusal"),
        Err(e) => e.message,
    }
}

fn store_cmd(
    e: &Env,
    plan: &dyn Fn() -> crate::error::Result<StorePlan>,
    done: &'static str,
) -> TpReport {
    let p = plan().unwrap_or_else(|x| panic!("{}", x.message));
    execute_store(&e.spec(), &p, plan, done)
}

// ---------------------------------------------------------------------------
// S5: arguments
// ---------------------------------------------------------------------------

#[test]
fn install_arguments_are_classified_and_downloads_refused() {
    assert_eq!(classify("firewalld@0.2.0"), Ok(Source::FirstParty));
    assert_eq!(classify("./x"), Ok(Source::Package(PathBuf::from("./x"))));
    assert_eq!(
        classify("x.tar.gz"),
        Ok(Source::Package(PathBuf::from("x.tar.gz")))
    );
    assert_eq!(
        classify("x.tgz"),
        Ok(Source::Package(PathBuf::from("x.tgz")))
    );
    assert_eq!(
        classify("x.tar"),
        Ok(Source::Package(PathBuf::from("x.tar")))
    );
    for s in [
        "github:o/r@1.0.0",
        "https://example.invalid/p.tar.gz",
        "file:///x",
    ] {
        let m = classify(s).unwrap_err();
        assert!(m.contains("offline install"), "{}", m);
    }
}

// ---------------------------------------------------------------------------
// S5: signed install
// ---------------------------------------------------------------------------

#[test]
fn a_signed_install_places_data_then_commits_the_store_and_loads() {
    let k = key("p");
    let e = env_with(&k);
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    let plan = plan_install(&e.spec(), &req(&p)).unwrap();
    let t = plan.text();
    for want in [
        "THIRD-PARTY",
        &k.openssh(),
        "Mutate operations allowed: none",
        SIGNATURE_IS_NOT_SAFETY,
        "/usr/sbin/setsebool   NEW",
        "add [[package]], [[catalog_approval]]",
        // TG-15-b: every operation with its program and arguments
        "observe  boolean_value  /usr/sbin/getsebool -- {boolean}",
        "mutate   set_on_persistent  /usr/sbin/setsebool -P -- {boolean} on",
    ] {
        assert!(t.contains(want), "{}\n---\n{}", want, t);
    }
    assert!(!t.contains("not an OS sandbox"), "{}", t);
    // nothing was written by the plan
    assert!(!e.exists("third-party"));
    assert!(e.loads("0.1.0", false).is_err());

    let r = execute_install(&e.spec(), &req(&p), &plan);
    assert_eq!(
        (r.result, r.verify),
        ("installed", Some("ok")),
        "{:?}",
        r.messages
    );
    assert_eq!(r.generation, Some(2));
    assert_eq!(r.exit_code(), 0);
    for d in [
        "third-party",
        "third-party/catalogs",
        "third-party/plugins",
        "third-party/packages/example_sebool-0.1.0",
    ] {
        assert_eq!(e.mode(d), 0o700, "{}", d);
    }
    let sig = format!(
        "third-party/packages/example_sebool-0.1.0/{}",
        signature_name(&k.fp)
    );
    for f in [
        "third-party/catalogs/example_sebool-0.1.0.catalog.toml",
        "third-party/plugins/example_sebool-0.1.0.plugin.toml",
        "third-party/packages/example_sebool-0.1.0/sinter-plugin.toml",
        sig.as_str(),
        STORE,
        STORE_PREV,
    ] {
        assert_eq!(e.mode(f), 0o600, "{}", f);
    }
    let s = e.r.store();
    assert_eq!(
        (
            s.package.len(),
            s.catalog_approval.len(),
            s.mutate_grant.len()
        ),
        (1, 1, 0)
    );
    assert_eq!(s.package[0].key, k.fp);
    assert_eq!(s.high_water[0].version, "0.1.0");
    let set = e.loads("0.1.0", false).unwrap();
    let c = set.catalogs.values().next().unwrap();
    assert_eq!(c.registry(), "third-party");
    // A second install is nothing to do and changes nothing.
    let again = plan_install(&e.spec(), &req(&p)).unwrap();
    assert!(again.nothing_to_do());
    assert_eq!(again.report_planned(false, None).result, "nothing-to-do");
    // The JSON contract (format 1).
    let j = serde_json::to_value(&r).unwrap();
    for f in [
        "format",
        "command",
        "result",
        "tier",
        "publisher",
        "key",
        "digests",
        "compat",
        "programs",
        "allowed_mutate",
        "files_written",
        "store",
        "generation",
        "verify",
    ] {
        assert!(j.get(f).is_some(), "{}", f);
    }
    assert_eq!(j["tier"], "third-party");
    assert_eq!(j["key"]["fingerprint"], k.openssh());
}

#[test]
fn yes_needs_the_catalog_digest_shown_in_the_plan() {
    let k = key("p");
    let e = env_with(&k);
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    let mut r = req(&p);
    r.yes = true;
    assert!(msg(plan_install(&e.spec(), &r)).contains("--catalog-sha256"));
    r.catalog_sha256 = Some("0".repeat(64));
    assert!(msg(plan_install(&e.spec(), &r)).contains("does not match"));
    let (cat, _) = sample_at("0.1.0");
    r.catalog_sha256 = Some(super::protect::sha256_hex(cat.as_bytes()));
    assert_eq!(install(&e, &r).result, "installed");
}

#[test]
fn mutate_permissions_are_only_the_ones_named_and_bound_to_their_definition() {
    let k = key("p");
    let e = env_with(&k);
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    let mut r = req(&p);
    r.allow_mutate = vec!["boolean_value".into()];
    assert!(msg(plan_install(&e.spec(), &r)).contains("observe operation"));
    r.allow_mutate = vec!["ghost".into()];
    assert!(msg(plan_install(&e.spec(), &r)).contains("not an operation"));
    r.allow_mutate = vec![];
    r.allow_mutate_for = vec!["other.type".into()];
    assert!(msg(plan_install(&e.spec(), &r)).contains("not a type"));
    r.allow_mutate_for = vec![];
    r.allow_mutate = vec!["set_on_persistent".into()];
    let plan = plan_install(&e.spec(), &r).unwrap();
    assert!(plan
        .text()
        .contains("Mutate operations allowed: set_on_persistent"));
    assert!(plan
        .text()
        .contains("Mutate operations not allowed: set_off_persistent"));
    let rep = execute_install(&e.spec(), &r, &plan);
    assert_eq!(rep.allowed_mutate, ["set_on_persistent"]);
    let s = e.r.store();
    let g = &s.mutate_grant[0];
    let c: super::format::CatalogFile =
        super::verify::parse(sample_at("0.1.0").0.as_bytes(), "c").unwrap();
    assert_eq!(
        g.ops[0].def_sha256,
        def_sha256(c.op.iter().find(|o| o.id == "set_on_persistent").unwrap())
    );
    assert_eq!(g.granted_by, GrantedBy::Install);
    // The same package with other permissions is not "nothing to do":
    // permissions change with permit / unpermit.
    let mut r2 = req(&p);
    r2.allow_mutate_for = vec!["example_sebool.boolean".into()];
    assert!(msg(plan_install(&e.spec(), &r2)).contains("permit"));
}

#[test]
fn signed_store_refusals_unsigned_unknown_key_and_no_key() {
    let k = key("p");
    let other = key("o");
    // no key registered at all
    let e = env();
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    assert!(msg(plan_install(&e.spec(), &req(&p))).contains("publisher add"));
    // unsigned into the signed store
    let e = env_with(&k);
    let p = e.pkg("0.1.0", None, &|c| c);
    assert!(msg(plan_install(&e.spec(), &req(&p))).contains("not signed"));
    // no ssh-keygen on this controller
    let ps = e.pkg("0.1.0", Some(&k), &|c| c);
    let mut nk = req(&ps);
    nk.keygen = PathBuf::from("/nonexistent/ssh-keygen");
    assert!(msg(plan_install(&e.spec(), &nk)).contains("OpenSSH 8.1"));
    // signed by a key that is not registered
    let p = e.pkg("0.1.0", Some(&other), &|c| c);
    assert!(msg(plan_install(&e.spec(), &req(&p))).contains("not a registered publisher key"));
    // a manifest naming another publisher than the key's
    let m = manifest_for(ID, "0.1.0", "someone-else", CAT, PLG, "");
    let p = e.pkg_manifest("other-pub", &m, Some(&k));
    assert!(msg(plan_install(&e.spec(), &req(&p))).contains("belongs to publisher"));
    assert!(!e.exists("third-party"));
}

#[test]
fn compat_is_checked_against_this_sinter_unless_ignored() {
    let k = key("p");
    let e = env_with(&k);
    let m =
        manifest_for(ID, "0.1.0", PUBLISHER, CAT, PLG, "").replace(">=1.18.0, <2.0.0", ">=1.19.0");
    let p = e.pkg_manifest("compat", &m, Some(&k));
    let mut r = req(&p);
    r.this_version = "1.18.1".into();
    let m = msg(plan_install(&e.spec(), &r));
    assert!(
        m.contains("--ignore-compat") && m.contains("1.18.1"),
        "{}",
        m
    );
    r.ignore_compat = true;
    let plan = plan_install(&e.spec(), &r).unwrap();
    let c = plan.report().compat.clone().unwrap();
    assert!(!c.ok && c.ignored);
    assert!(plan.text().contains("OUT OF RANGE"));
    r.ignore_compat = false;
    r.this_version = "1.19.0".into();
    assert!(
        plan_install(&e.spec(), &r)
            .unwrap()
            .report()
            .compat
            .as_ref()
            .unwrap()
            .ok
    );
}

#[test]
fn a_first_party_id_is_refused_tg06() {
    let k = key("p");
    let e = env_with(&k);
    let cat = CAT.replace("example_sebool", "firewalld");
    let plg = PLG.replace("example_sebool", "firewalld");
    let m = manifest_for("firewalld", "0.1.0", PUBLISHER, &cat, &plg, "");
    let dir = e.work.path().join("fw");
    std::fs::create_dir_all(&dir).unwrap();
    let p = write_package(&dir, &m, &cat, &plg, "firewalld", "0.1.0", Some(&k));
    assert!(msg(plan_install(&e.spec(), &req(&p))).contains("id-collision"));
}

// ---------------------------------------------------------------------------
// S5: R4-D4 (b), both directions
// ---------------------------------------------------------------------------

#[test]
fn the_development_store_never_shares_a_root_r4_d4() {
    let k = key("p");
    // --unsigned into a root with trust.toml, and with third-party.toml
    let e = env();
    e.r.put("trust.toml", b"format = 1\n");
    let p = e.pkg("0.1.0", None, &|c| c);
    let mut r = req(&p);
    r.unsigned = true;
    assert!(msg(plan_install(&e.spec(), &r)).contains("root of its own"));
    let e = env_with(&k);
    let p = e.pkg("0.1.0", None, &|c| c);
    let mut r = req(&p);
    r.unsigned = true;
    assert!(msg(plan_install(&e.spec(), &r)).contains("root of its own"));
    assert!(!e.exists("dev"));

    // a development root takes nothing else
    let e = env();
    let p = e.pkg("0.1.0", None, &|c| c);
    let mut r = req(&p);
    r.unsigned = true;
    assert_eq!(install(&e, &r).result, "installed");
    let ps = e.pkg("0.1.0", Some(&k), &|c| c);
    assert!(msg(plan_install(&e.spec(), &req(&ps))).contains("development store"));
    let first = super::install::InstallRequest {
        target: Some(PluginRef {
            id: "firewalld".into(),
            version: "0.2.0".into(),
        }),
        allow_mutate: vec![],
        allow_mutate_for: vec![],
    };
    assert!(msg(super::install::plan_install(&e.spec(), &first)).contains("development store"));
}

#[test]
fn a_development_install_is_loaded_only_with_dev_plugins() {
    let e = env();
    let p = e.pkg("0.1.0", None, &|c| c);
    let mut r = req(&p);
    r.unsigned = true;
    let plan = plan_install(&e.spec(), &r).unwrap();
    assert!(
        plan.text().contains(super::tier::DEV_NOT_A_SANDBOX),
        "{}",
        plan.text()
    );
    assert!(plan.text().contains("UNSIGNED-DEV"));
    let rep = execute_install(&e.spec(), &r, &plan);
    assert_eq!(
        (rep.result, rep.verify, rep.tier),
        ("installed", Some("ok"), Some("unsigned-dev"))
    );
    let s = e.r.dev_store();
    assert_eq!(s.package[0].key, UNSIGNED);
    let (c, pl) = data_file_names(Kind::Dev, &s.package[0]);
    assert!(e.exists(&format!("dev/catalogs/{}", c)) && e.exists(&format!("dev/plugins/{}", pl)));
    assert!(!e.exists(STORE) && !e.exists("third-party"));
    assert!(e.loads("0.1.0", false).is_err());
    let set = e.loads("0.1.0", true).unwrap();
    assert_eq!(
        set.catalogs.values().next().unwrap().registry(),
        "unsigned-dev"
    );
    // list hides development plugins without --dev-plugins
    let keygen = Path::new(KEYGEN);
    let l = stores_report(&e.spec(), false, false, keygen).unwrap();
    assert_eq!((l.plugins.len(), l.development_hidden), (0, 1));
    let l = stores_report(&e.spec(), true, true, keygen).unwrap();
    assert_eq!(
        (l.plugins[0].tier, l.plugins[0].status),
        ("unsigned-dev", "installed")
    );
    assert_eq!(l.problems, 0, "{:?}", l);
    // remove --dev
    let t = PluginRef {
        id: ID.into(),
        version: "0.1.0".into(),
    };
    let rep = store_cmd(
        &e,
        &|| plan_remove(&e.spec(), &t, Kind::Dev, false),
        "removed",
    );
    assert_eq!(rep.result, "removed");
    assert!(!e.exists(&format!("dev/catalogs/{}", c)));
}

// ---------------------------------------------------------------------------
// S5: remove, tombstone, --forget
// ---------------------------------------------------------------------------

#[test]
fn remove_leaves_a_tombstone_and_forget_ends_it() {
    let k = key("p");
    let e = env_with(&k);
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    install(&e, &req(&p));
    let t = PluginRef {
        id: ID.into(),
        version: "0.1.0".into(),
    };
    assert_eq!(
        store_of(&e.spec(), &t, false).unwrap(),
        Some(Kind::ThirdParty)
    );
    let plan = plan_remove(&e.spec(), &t, Kind::ThirdParty, false).unwrap();
    assert!(plan.text().contains("add [[tombstone]]"), "{}", plan.text());
    let rep = execute_store(
        &e.spec(),
        &plan,
        &|| plan_remove(&e.spec(), &t, Kind::ThirdParty, false),
        "removed",
    );
    assert_eq!(rep.result, "removed", "{:?}", rep.messages);
    assert_eq!(rep.files_removed.len(), 4, "{:?}", rep.files_removed);
    assert!(!e.exists("third-party/packages/example_sebool-0.1.0"));
    let s = e.r.store();
    assert!(s.package.is_empty() && s.catalog_approval.is_empty());
    assert_eq!(s.tombstone.len(), 1);
    assert!(e.loads("0.1.0", false).is_err());
    // the same version with other bytes is refused while the tombstone lasts
    let other = e.pkg("0.1.0", Some(&k), &|c| {
        c.replace("timeout_secs = 10", "timeout_secs = 11")
    });
    assert!(msg(plan_install(&e.spec(), &req(&other))).contains("never reused"));
    // the same bytes again are fine and end the tombstone
    assert_eq!(install(&e, &req(&p)).result, "installed");
    assert!(e.r.store().tombstone.is_empty());
    store_cmd(
        &e,
        &|| plan_remove(&e.spec(), &t, Kind::ThirdParty, false),
        "removed",
    );
    // --forget on the tombstone alone
    let rep = store_cmd(
        &e,
        &|| plan_remove(&e.spec(), &t, Kind::ThirdParty, true),
        "removed",
    );
    assert_eq!(rep.result, "removed");
    let s = e.r.store();
    assert!(s.tombstone.is_empty() && s.high_water.is_empty());
    assert_eq!(install(&e, &req(&other)).result, "installed");
    // not installed: nothing to do
    let t2 = PluginRef {
        id: ID.into(),
        version: "9.9.9".into(),
    };
    assert!(plan_remove(&e.spec(), &t2, Kind::ThirdParty, false)
        .unwrap()
        .nothing_to_do());
}

// ---------------------------------------------------------------------------
// S5: the write protocol
// ---------------------------------------------------------------------------

#[test]
fn a_held_lock_refuses_and_nothing_is_written() {
    let k = key("p");
    let e = env_with(&k);
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    let plan = plan_install(&e.spec(), &req(&p)).unwrap();
    let before = e.r.bytes(STORE);
    let dir = e.spec().open().unwrap();
    let held = dir.lock(".lock").unwrap();
    let rep = execute_install(&e.spec(), &req(&p), &plan);
    assert_eq!(rep.result, "refused", "{:?}", rep.messages);
    assert_eq!(e.r.bytes(STORE), before);
    assert!(!e.exists("third-party/catalogs/example_sebool-0.1.0.catalog.toml"));
    drop(held);
    assert_eq!(
        execute_install(&e.spec(), &req(&p), &plan).result,
        "installed"
    );
}

#[test]
fn a_root_changed_after_the_plan_is_refused() {
    let k = key("p");
    let e = env_with(&k);
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    let plan = plan_install(&e.spec(), &req(&p)).unwrap();
    let mut s = e.r.store();
    s.generation = 7;
    write_store(&e.r, &s);
    let rep = execute_install(&e.spec(), &req(&p), &plan);
    assert_eq!(rep.result, "refused");
    assert!(
        rep.messages
            .iter()
            .any(|m| m.0.contains("changed after the plan")),
        "{:?}",
        rep.messages
    );
    assert!(!e.exists("third-party"));
}

#[test]
fn a_crash_before_the_commit_leaves_the_old_store() {
    // A crash is a stop without undo (S7: the data files placed so far stay,
    // as orphans that the store does not name; see tpcmd_crash_tests).
    let k = key("p");
    for point in ["before-prev", "after-prev"] {
        let e = env_with(&k);
        let p = e.pkg("0.1.0", Some(&k), &|c| c);
        let before = e.r.bytes(STORE);
        let plan = plan_install(&e.spec(), &req(&p)).unwrap();
        fault::crash_at(point);
        let rep = execute_install(&e.spec(), &req(&p), &plan);
        fault::clear();
        assert_eq!(rep.result, "crashed", "{}: {:?}", point, rep.messages);
        assert_eq!(e.r.bytes(STORE), before, "{}", point);
        assert!(e.loads("0.1.0", false).is_err());
    }
    // after the rename the store is the new one: the command is partial
    let e = env_with(&k);
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    let plan = plan_install(&e.spec(), &req(&p)).unwrap();
    fault::crash_at("after-rename");
    let rep = execute_install(&e.spec(), &req(&p), &plan);
    fault::clear();
    assert_eq!((rep.result, rep.exit_code()), ("partial", 5));
    assert!(e.loads("0.1.0", false).is_ok());
}

#[test]
fn a_failure_while_placing_data_removes_what_was_placed() {
    let k = key("p");
    let e = env_with(&k);
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    // the directories exist; plugins/ cannot take a new file
    e.r.put("third-party/plugins/.keep", b"");
    std::fs::remove_file(e.r.root.join("third-party/plugins/.keep")).unwrap();
    let plan = plan_install(&e.spec(), &req(&p)).unwrap();
    mode(&e.r.root.join("third-party/plugins"), 0o500);
    let rep = execute_install(&e.spec(), &req(&p), &plan);
    mode(&e.r.root.join("third-party/plugins"), 0o700);
    assert_eq!(rep.result, "refused", "{:?}", rep.messages);
    assert!(rep.files_written.is_empty());
    assert!(!e.exists("third-party/catalogs/example_sebool-0.1.0.catalog.toml"));
    assert_eq!(e.r.store().generation, 1);
}

#[test]
fn an_existing_data_file_with_other_bytes_is_never_replaced() {
    let k = key("p");
    let e = env_with(&k);
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    e.r.put(
        "third-party/catalogs/example_sebool-0.1.0.catalog.toml",
        b"other",
    );
    assert!(msg(plan_install(&e.spec(), &req(&p))).contains("never replaced"));
    assert_eq!(
        e.r.bytes("third-party/catalogs/example_sebool-0.1.0.catalog.toml")
            .unwrap(),
        b"other"
    );
    // the same bytes are kept (a leftover of an interrupted install)
    let e = env_with(&k);
    e.r.put(
        "third-party/catalogs/example_sebool-0.1.0.catalog.toml",
        CAT.as_bytes(),
    );
    let plan = plan_install(&e.spec(), &req(&p)).unwrap();
    assert!(plan.text().contains("keep file (same bytes)"));
    let rep = execute_install(&e.spec(), &req(&p), &plan);
    assert_eq!(rep.result, "installed");
    assert!(!rep.files_written.iter().any(|f| f.contains("catalogs/")));
}

#[test]
fn verify_finds_orphans_and_a_bad_stored_signature() {
    let k = key("p");
    let e = env_with(&k);
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    install(&e, &req(&p));
    let keygen = Path::new(KEYGEN);
    let v = stores_report(&e.spec(), false, true, keygen).unwrap();
    assert_eq!(
        (v.problems, v.plugins[0].status),
        (0, "installed"),
        "{:?}",
        v
    );
    e.r.put("third-party/catalogs/stray.catalog.toml", b"x");
    e.r.put("third-party/plugins/.example.tmp-1", b"x");
    let v = stores_report(&e.spec(), false, true, keygen).unwrap();
    assert!(
        v.findings
            .contains(&"orphan-file third-party/catalogs/stray.catalog.toml".to_string()),
        "{:?}",
        v.findings
    );
    assert!(
        v.findings.iter().any(|f| f.starts_with("orphan-temp")),
        "{:?}",
        v.findings
    );
    assert_eq!(v.problems, 2);
    // a stored signature that is not the pinned one
    let sig = format!(
        "third-party/packages/example_sebool-0.1.0/{}",
        signature_name(&k.fp)
    );
    e.r.put(&sig, &k.sign(b"something else"));
    let v = stores_report(&e.spec(), false, true, keygen).unwrap();
    assert_eq!(v.plugins[0].status, "signature-invalid");
    // list does not re-verify signatures
    let l = stores_report(&e.spec(), false, false, keygen).unwrap();
    assert_eq!(l.plugins[0].status, "installed");
    let text = stores_text(&v);
    assert!(
        text.contains("signature-invalid") && text.contains("orphan-file"),
        "{}",
        text
    );
}

// The S6 tests (update, permit / unpermit, publisher) share these helpers.
#[path = "tpcmd_crash_tests.rs"]
mod crash_tests;
#[path = "tpcmd_grants_tests.rs"]
mod grants_tests;

// ---------------------------------------------------------------------------
// S7: the Core rules before writing; describe PACKAGE
// ---------------------------------------------------------------------------

/// TG-10-b, TG-16-b: a catalog the loader would refuse (a forbidden program)
/// is refused by install before anything is written (it used to be caught
/// only by the check after the commit).
#[test]
fn install_applies_the_core_rules_before_writing() {
    let k = key("p");
    let e = env_with(&k);
    for (bad, why) in [
        ("/usr/bin/env", "permitted program"),
        ("/usr/local/bin/getsebool", "permitted program"),
        ("/usr/bin/../sbin/getsebool", "permitted program"),
    ] {
        let p = e.pkg("0.1.0", Some(&k), &|c| {
            c.replace(
                "program = \"/usr/sbin/getsebool\"",
                &format!("program = \"{}\"", bad),
            )
        });
        let before = e.r.bytes(STORE);
        let m = msg(plan_install(&e.spec(), &req(&p)));
        assert!(m.contains(why), "{}: {}", bad, m);
        assert_eq!(e.r.bytes(STORE), before);
        assert!(!e.exists("third-party"));
        // describe shows the same refusal, and exits 2
        let d = describe_package(&p, "1.19.0").unwrap();
        assert!(d.core_rules.contains(why), "{}", d.core_rules);
        assert_eq!(d.exit_code(), 2);
    }
}

#[test]
fn describe_shows_a_package_without_a_root_or_a_process() {
    let k = key("p");
    let e = env();
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    let d = describe_package(&p, "1.18.1").unwrap();
    assert_eq!(d.plugin, "example_sebool@0.1.0");
    assert_eq!(d.container, "directory");
    assert_eq!(d.core_rules, "ok");
    assert!(d.signed && !d.signature_checked);
    assert_eq!(d.operations.len(), 4);
    assert_eq!(
        d.types[0].mutate,
        ["set_off_persistent", "set_on_persistent"]
    );
    let t = describe_text(&d);
    for want in [
        "Package example_sebool@0.1.0 (directory), publisher example-dev",
        "mutate   set_on_persistent  /usr/sbin/setsebool -P -- {boolean} on",
        "not checked here",
        &d.digests.catalog,
        SIGNATURE_IS_NOT_SAFETY,
    ] {
        assert!(t.contains(want), "{}\n{}", want, t);
    }
    // out of the compat range: shown, exit 2
    let d = describe_package(&p, "0.9.0").unwrap();
    assert!(!d.compat.ok);
    assert_eq!(d.exit_code(), 2);
    // a broken package is an error, as for install
    std::fs::write(p.join("sinter-plugin.toml"), "format = 1\n").unwrap();
    assert!(describe_package(&p, "1.18.1").is_err());
    // nothing was created in the root
    assert!(!e.exists("third-party.toml"));
}
