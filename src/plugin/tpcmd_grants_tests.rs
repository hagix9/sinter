//! v1.19.0 G-1 S6: update, re-pin and --keep-mutate (R4-D2), permit /
//! unpermit, publisher add / list / revoke / rotate (R4-D1 (a), R4-OQ-A),
//! and a third-party plugin's mutate operations only with a grant. A child
//! of the S5 tests, whose helpers it uses.

use super::*;

fn grant_ops(s: &Store, version: &str) -> Vec<String> {
    s.mutate_grant
        .iter()
        .filter(|g| g.version == version)
        .flat_map(|g| g.ops.iter().map(|o| o.op.clone()))
        .collect()
}

fn pubkey_file(e: &Env, name: &str, text: &str) -> PathBuf {
    let p = e.work.path().join(name);
    std::fs::write(&p, text).unwrap();
    p
}

#[test]
fn publisher_add_is_refused_in_a_development_root_r4_d4() {
    let k = key("p");
    let e = env();
    let p = e.pkg("0.1.0", None, &|c| c);
    let mut r = req(&p);
    r.unsigned = true;
    assert_eq!(install(&e, &r).result, "installed");
    let f = pubkey_file(&e, "k.pub", &format!("{}\n", k.pubkey));
    assert!(msg(plan_publisher_key(
        &e.spec(),
        PUBLISHER,
        &f,
        None,
        false,
        false,
        false,
        None
    ))
    .contains("development store"));
}

// ---------------------------------------------------------------------------
// S6: update, re-pin, --keep-mutate (R4-D2)
// ---------------------------------------------------------------------------

fn changed_off(c: String) -> String {
    c.replace(
        "\"{boolean}\", \"off\"]\ntimeout_secs = 120",
        "\"{boolean}\", \"off\"]\ntimeout_secs = 90",
    )
}

#[test]
fn update_installs_beside_and_keeps_only_unchanged_definitions() {
    let k = key("p");
    let e = env_with(&k);
    let p1 = e.pkg("0.1.0", Some(&k), &|c| c);
    let mut r = req(&p1);
    r.allow_mutate_for = vec!["example_sebool.boolean".into()];
    install(&e, &r);
    let p2 = e.pkg("0.2.0", Some(&k), &changed_off);
    // install of another version is refused: update it
    assert!(msg(plan_install(&e.spec(), &req(&p2))).contains("plugin update"));
    let mut u = InstallRequest::new(p2.clone(), true);
    // without --keep-mutate nothing is carried
    let plan = plan_install(&e.spec(), &u).unwrap();
    assert!(plan.report().allowed_mutate.is_empty());
    u.keep_mutate = true;
    let plan = plan_install(&e.spec(), &u).unwrap();
    assert_eq!(plan.report().carried_mutate, ["set_on_persistent"]);
    // TG-08-b: the changed definition is shown and not carried
    assert_eq!(
        plan.report().changes,
        [
            "upgrade from 0.1.0 to 0.2.0",
            "~ op set_off_persistent (definition changed)"
        ]
    );
    assert!(
        plan.text().contains("~ op set_off_persistent"),
        "{}",
        plan.text()
    );
    assert!(plan.text().contains("--keep-mutate"));
    let rep = execute_install(&e.spec(), &u, &plan);
    assert_eq!(
        (rep.result, rep.verify),
        ("updated", Some("ok")),
        "{:?}",
        rep.messages
    );
    let s = e.r.store();
    assert_eq!(s.package.len(), 2, "the old version stays installed");
    assert_eq!(grant_ops(&s, "0.2.0"), ["set_on_persistent"]);
    let mut old = grant_ops(&s, "0.1.0");
    old.sort();
    assert_eq!(old, ["set_off_persistent", "set_on_persistent"]);
    assert_eq!(
        s.mutate_grant
            .iter()
            .find(|g| g.version == "0.2.0")
            .unwrap()
            .granted_by,
        GrantedBy::UpdateKeep
    );
    assert_eq!(s.high_water[0].version, "0.2.0");
    assert!(e.loads("0.1.0", false).is_ok() && e.loads("0.2.0", false).is_ok());
    // a lower version needs --allow-downgrade; update of the same bytes and key is refused
    let p0 = e.pkg("0.0.9", Some(&k), &|c| c);
    let mut d = InstallRequest::new(p0, true);
    assert!(msg(plan_install(&e.spec(), &d)).contains("--allow-downgrade"));
    d.allow_downgrade = true;
    let plan = plan_install(&e.spec(), &d).unwrap();
    // TG-12-c: the plan says DOWNGRADE
    assert_eq!(plan.report().changes[0], "DOWNGRADE from 0.2.0 to 0.0.9");
    assert!(
        msg(plan_install(&e.spec(), &InstallRequest::new(p2, true))).contains("already installed")
    );
    // --keep-mutate on install is refused; update of an unknown id is refused
    let mut x = req(&p1);
    x.keep_mutate = true;
    x.update = false;
    let e2 = env_with(&k);
    assert!(msg(plan_install(&e2.spec(), &x)).contains("option of update"));
    assert!(
        msg(plan_install(&e2.spec(), &InstallRequest::new(p1, true))).contains("not installed")
    );
}

#[test]
fn a_key_change_never_carries_permissions_and_re_pins_the_same_version() {
    let k1 = key("a");
    let k2 = key("b");
    let e = env_with(&k1);
    let p1 = e.pkg("0.1.0", Some(&k1), &|c| c);
    let mut r = req(&p1);
    r.allow_mutate = vec!["set_on_persistent".into()];
    install(&e, &r);
    let f2 = pubkey_file(&e, "k2.pub", &format!("{} new\n", k2.pubkey));
    let rep = store_cmd(
        &e,
        &|| {
            plan_publisher_key(
                &e.spec(),
                PUBLISHER,
                &f2,
                Some(&k2.openssh()),
                true,
                true,
                false,
                None,
            )
        },
        "rotated",
    );
    assert_eq!(rep.result, "rotated", "{:?}", rep.messages);
    // a new version signed by the new key: --keep-mutate refused (R4-D2)
    let p2 = e.pkg("0.2.0", Some(&k2), &|c| c);
    let mut u = InstallRequest::new(p2.clone(), true);
    u.keep_mutate = true;
    assert!(msg(plan_install(&e.spec(), &u)).contains("R4-D2"));
    u.keep_mutate = false;
    let rep = install(&e, &u);
    assert_eq!(rep.result, "updated");
    assert!(grant_ops(&e.r.store(), "0.2.0").is_empty());
    // the same 0.1.0 bytes signed by the new key: install refuses, update re-pins
    let (cat, plg) = sample_at("0.1.0");
    let m = manifest_for(ID, "0.1.0", PUBLISHER, &cat, &plg, "");
    let p1b = e.pkg_manifest("repin", &m, Some(&k2));
    assert!(msg(plan_install(&e.spec(), &req(&p1b))).contains("re-pin"));
    let u = InstallRequest::new(p1b, true);
    let plan = plan_install(&e.spec(), &u).unwrap();
    assert!(
        plan.text()
            .contains("replace the [[package]] of example_sebool@0.1.0"),
        "{}",
        plan.text()
    );
    let rep = execute_install(&e.spec(), &u, &plan);
    assert_eq!(rep.result, "updated", "{:?}", rep.messages);
    let s = e.r.store();
    let pin = s.package.iter().find(|p| p.version == "0.1.0").unwrap();
    assert_eq!(pin.key, k2.fp);
    assert!(grant_ops(&s, "0.1.0").is_empty(), "the old grant is gone");
    assert_eq!(
        s.catalog_approval
            .iter()
            .filter(|a| a.version == "0.1.0")
            .count(),
        1
    );
    assert!(!e.exists(&format!(
        "third-party/packages/example_sebool-0.1.0/{}",
        signature_name(&k1.fp)
    )));
    assert!(e.exists(&format!(
        "third-party/packages/example_sebool-0.1.0/{}",
        signature_name(&k2.fp)
    )));
    assert!(e.loads("0.1.0", false).is_ok());
}

// ---------------------------------------------------------------------------
// S6: permit / unpermit
// ---------------------------------------------------------------------------

#[test]
fn permit_and_unpermit_change_only_the_mutate_grant() {
    let k = key("p");
    let e = env_with(&k);
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    install(&e, &req(&p));
    let t = PluginRef {
        id: ID.into(),
        version: "0.1.0".into(),
    };
    let none: [String; 0] = [];
    assert!(
        msg(plan_permit(&e.spec(), &t, false, true, &none, &none, false))
            .contains("needs --allow-mutate")
    );
    assert!(msg(plan_permit(
        &e.spec(),
        &t,
        false,
        true,
        &["boolean_value".into()],
        &none,
        false
    ))
    .contains("observe"));
    let before = e.r.store();
    let rep = store_cmd(
        &e,
        &|| {
            plan_permit(
                &e.spec(),
                &t,
                false,
                true,
                &["set_on_persistent".into()],
                &none,
                false,
            )
        },
        "permitted",
    );
    assert_eq!(rep.result, "permitted", "{:?}", rep.messages);
    let s = e.r.store();
    assert_eq!(grant_ops(&s, "0.1.0"), ["set_on_persistent"]);
    assert_eq!(s.mutate_grant[0].granted_by, GrantedBy::Permit);
    assert_eq!(
        (s.package.clone(), s.catalog_approval.clone()),
        (before.package, before.catalog_approval)
    );
    let set = e.loads("0.1.0", false).unwrap();
    let c = set.catalogs.values().next().unwrap();
    assert!(c.op("set_on_persistent").unwrap().is_enabled());
    assert!(!c.op("set_off_persistent").unwrap().is_enabled());
    // unpermit an op that is not allowed; then --all
    assert!(msg(plan_permit(
        &e.spec(),
        &t,
        false,
        false,
        &["set_off_persistent".into()],
        &none,
        false
    ))
    .contains("not allowed now"));
    store_cmd(
        &e,
        &|| plan_permit(&e.spec(), &t, false, false, &none, &none, true),
        "unpermitted",
    );
    assert!(e.r.store().mutate_grant.is_empty());
    assert!(plan_permit(&e.spec(), &t, false, false, &none, &none, true)
        .unwrap()
        .nothing_to_do());
    // not installed
    let t2 = PluginRef {
        id: ID.into(),
        version: "9.9.9".into(),
    };
    assert!(msg(plan_permit(
        &e.spec(),
        &t2,
        false,
        true,
        &["set_on_persistent".into()],
        &none,
        false
    ))
    .contains("not installed"));
    // a revoked key refuses permit
    store_cmd(&e, &|| plan_revoke(&e.spec(), PUBLISHER, None), "revoked");
    assert!(msg(plan_permit(
        &e.spec(),
        &t,
        false,
        true,
        &["set_on_persistent".into()],
        &none,
        false
    ))
    .contains("revoked"));
}

// ---------------------------------------------------------------------------
// S6: publisher add / list / revoke / rotate
// ---------------------------------------------------------------------------

#[test]
fn publisher_add_checks_the_key_file_and_the_fingerprint() {
    let k = key("p");
    let e = env();
    let f = pubkey_file(&e, "k.pub", &format!("{} comment\n", k.pubkey));
    let add = |fp: Option<&str>, yes: bool| {
        plan_publisher_key(&e.spec(), PUBLISHER, &f, fp, yes, false, false, None)
    };
    assert!(msg(add(None, true)).contains("--fingerprint"));
    assert!(msg(add(Some("SHA256:AAAA"), false)).contains("does not match"));
    let plan = add(None, false).unwrap();
    assert!(plan.text().contains(&k.openssh()) && plan.text().contains("approves no catalog"));
    let rep = store_cmd(&e, &|| add(Some(&k.openssh()), true), "added");
    assert_eq!(
        (rep.result, rep.generation),
        ("added", Some(1)),
        "{:?}",
        rep.messages
    );
    assert_eq!(e.r.store().publisher_key[0].pubkey, k.pubkey);
    assert!(msg(add(None, false)).contains("already registered"));
    let l = publisher_list(&e.spec()).unwrap();
    assert_eq!(
        (l.keys.len(), l.keys[0].key.fingerprint.clone()),
        (1, k.openssh())
    );
    // bad files
    let two = pubkey_file(&e, "two.pub", &format!("{}\n{}\n", k.pubkey, k.pubkey));
    assert!(msg(plan_publisher_key(
        &e.spec(),
        PUBLISHER,
        &two,
        None,
        false,
        false,
        false,
        None
    ))
    .contains("one OpenSSH"));
    let big = pubkey_file(&e, "big.pub", &"A".repeat(17 * 1024));
    assert!(msg(plan_publisher_key(
        &e.spec(),
        PUBLISHER,
        &big,
        None,
        false,
        false,
        false,
        None
    ))
    .contains("16 KiB"));
    assert!(msg(plan_publisher_key(
        &e.spec(),
        "bad id!",
        &f,
        None,
        false,
        false,
        false,
        None
    ))
    .contains("publisher id"));
    let rsa_dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let rsa = rsa_dir.path().join("r");
    let ok = std::process::Command::new(KEYGEN)
        .args(["-q", "-t", "rsa", "-b", "2048", "-N", "", "-f"])
        .arg(&rsa)
        .status()
        .unwrap();
    assert!(ok.success());
    assert!(!plan_publisher_key(
        &e.spec(),
        "other",
        &rsa.with_extension("pub"),
        None,
        false,
        false,
        false,
        None
    )
    .is_ok());
    // a revoked key is never added again
    store_cmd(&e, &|| plan_revoke(&e.spec(), PUBLISHER, None), "revoked");
    assert!(msg(add(None, false)).contains("revoked"));
}

use std::os::unix::fs::PermissionsExt;

#[test]
fn revoke_is_one_commit_and_takes_effect_from_the_next_load() {
    let k = key("p");
    let e = env_with(&k);
    let p = e.pkg("0.1.0", Some(&k), &|c| c);
    let mut r = req(&p);
    r.allow_mutate = vec!["set_on_persistent".into()];
    install(&e, &r);
    // a run that already loaded the plugin keeps its set (R4-OQ-A)
    let loaded = e.loads("0.1.0", false).unwrap();
    let before = e.r.bytes(STORE).unwrap();
    let plan = plan_revoke(&e.spec(), PUBLISHER, None).unwrap();
    assert!(
        plan.text().contains("example_sebool@0.1.0") && plan.text().contains("next run"),
        "{}",
        plan.text()
    );
    let rep = execute_store(
        &e.spec(),
        &plan,
        &|| plan_revoke(&e.spec(), PUBLISHER, None),
        "revoked",
    );
    assert_eq!(rep.result, "revoked");
    assert_eq!(
        e.r.bytes(STORE_PREV).unwrap(),
        before,
        "one commit: .prev is the store before"
    );
    let s = e.r.store();
    assert_eq!(s.publisher_key[0].state, KeyState::Revoked);
    assert_eq!(s.package.len(), 1, "records are kept");
    let m = e.loads("0.1.0", false).unwrap_err();
    assert!(m.contains("revoked"), "{}", m);
    assert!(loaded
        .catalogs
        .values()
        .next()
        .unwrap()
        .op("set_on_persistent")
        .unwrap()
        .is_enabled());
    let v = stores_report(&e.spec(), false, true, Path::new(KEYGEN)).unwrap();
    assert_eq!(v.plugins[0].status, "revoked-key");
    assert!(v.problems > 0);
    // nothing left to revoke
    assert!(msg(plan_revoke(&e.spec(), PUBLISHER, None)).contains("no such unrevoked key"));
    // a new install signed by it is refused
    let e2 = env_with(&k);
    store_cmd(&e2, &|| plan_revoke(&e2.spec(), PUBLISHER, None), "revoked");
    assert!(msg(plan_install(&e2.spec(), &req(&p))).contains("revoked"));
}

#[test]
fn rotate_with_retire_old_keeps_installed_packages_loading() {
    let k1 = key("a");
    let k2 = key("b");
    let e = env_with(&k1);
    let p = e.pkg("0.1.0", Some(&k1), &|c| c);
    install(&e, &req(&p));
    let f2 = pubkey_file(&e, "k2.pub", &format!("{}\n", k2.pubkey));
    // rotate for a publisher without a key is refused
    assert!(msg(plan_publisher_key(
        &e.spec(),
        "nobody",
        &f2,
        None,
        false,
        true,
        false,
        None
    ))
    .contains("no active key"));
    let rep = store_cmd(
        &e,
        &|| plan_publisher_key(&e.spec(), PUBLISHER, &f2, None, false, true, true, None),
        "rotated",
    );
    assert_eq!(rep.result, "rotated", "{:?}", rep.messages);
    let s = e.r.store();
    assert_eq!(s.key_rotation.len(), 1);
    assert_eq!(
        s.publisher_key
            .iter()
            .find(|k| k.key == k1.fp)
            .unwrap()
            .state,
        KeyState::Retired
    );
    assert!(e.loads("0.1.0", false).is_ok());
    let l = stores_report(&e.spec(), false, false, Path::new(KEYGEN)).unwrap();
    assert_eq!(l.plugins[0].status, "retired-key");
    // the retired key signs no new install, the new key does
    let p2 = e.pkg("0.2.0", Some(&k1), &|c| c);
    assert!(msg(plan_install(&e.spec(), &InstallRequest::new(p2, true))).contains("retired"));
    let p2 = e.pkg("0.2.0", Some(&k2), &|c| c);
    assert_eq!(
        install(&e, &InstallRequest::new(p2, true)).result,
        "updated"
    );
}

// ---------------------------------------------------------------------------
// S6: a third-party handler runs a mutate operation only with a grant
// ---------------------------------------------------------------------------

mod run_with_grant {
    use super::*;
    use crate::model::load_model_with_plugins;

    fn model(r: &Root) -> crate::error::Result<crate::model::Model> {
        let ctx = crate::plugin::PluginContext::Test {
            root: r.root.clone(),
            boundary: r.boundary.clone(),
            registry: FIRST_PARTY_CATALOGS.to_vec(),
        };
        let recipe = r.boundary.join("r.yml");
        std::fs::write(
            &recipe,
            "version: 1\nplugins:\n  - id: example_sebool\n    version: 0.1.0\nresources:\n  - id: b\n    type: example_sebool.boolean\n    with:\n      boolean: httpd_can_network_connect\n      value: \"on\"\n",
        )
        .unwrap();
        load_model_with_plugins(&recipe, &ctx)
    }

    /// The C1 gate (plan and apply, before any target is contacted) and the
    /// dispatcher's per-operation check read the store's grant exactly as
    /// they read trust.toml's `allowed_mutate`.
    #[test]
    fn mutate_runs_only_with_an_explicit_grant() {
        let k = key("p");
        // no grant: the plugin loads for audit; plan and apply are refused
        let r = signed_root(&k, &[]);
        let m = model(&r).unwrap_or_else(|e| panic!("{}", e.message));
        let e = crate::plugin::run::require_allowed_mutations(&m).unwrap_err();
        assert!(e.message.contains("set_on_persistent"), "{}", e.message);
        assert!(
            e.message.contains("before contacting any target"),
            "{}",
            e.message
        );
        let set = m.plugins.as_deref().unwrap();
        let c = set.catalogs.values().next().unwrap();
        assert!(!c.op("set_on_persistent").unwrap().is_enabled());
        // a grant for the other operation only: still refused
        let r = signed_root(&k, &["set_off_persistent"]);
        let m = model(&r).unwrap();
        assert!(crate::plugin::run::require_allowed_mutations(&m)
            .unwrap_err()
            .message
            .contains("set_on_persistent"));
        // both granted: the gate passes, and the operations are enabled
        let r = signed_root(&k, &["set_on_persistent", "set_off_persistent"]);
        let m = model(&r).unwrap();
        crate::plugin::run::require_allowed_mutations(&m).unwrap();
        let c = m
            .plugins
            .as_deref()
            .unwrap()
            .catalogs
            .values()
            .next()
            .unwrap();
        assert!(c.op("set_on_persistent").unwrap().is_enabled());
        assert_eq!(c.registry(), "third-party");
    }
}

/// TG-08-a/d, TG-06-b: added and removed operations and types, and a class
/// change, are shown; nothing new is allowed by them.
#[test]
fn update_shows_added_removed_and_reclassified_operations() {
    let k = key("p");
    let e = env_with(&k);
    let p1 = e.pkg("0.1.0", Some(&k), &|c| c);
    install(&e, &req(&p1));
    let edit = |c: String| c.replace("id = \"selinux_enabled\"", "id = \"selinux_on\"");
    let (cat, plg) = sample_at("0.2.0");
    let cat = edit(cat);
    let plg = plg.replace("op = \"selinux_enabled\"", "op = \"selinux_on\"");
    let m = manifest_for(ID, "0.2.0", PUBLISHER, &cat, &plg, "");
    let dir = e.work.path().join("v2");
    std::fs::create_dir_all(&dir).unwrap();
    let p2 = write_package(&dir, &m, &cat, &plg, ID, "0.2.0", Some(&k));
    let plan = plan_install(&e.spec(), &InstallRequest::new(p2, true)).unwrap();
    let ch = &plan.report().changes;
    assert!(
        ch.contains(&"+ op selinux_on (observe, /usr/sbin/selinuxenabled)".to_string()),
        "{:?}",
        ch
    );
    assert!(ch.contains(&"- op selinux_enabled".to_string()), "{:?}", ch);
    assert!(plan.report().allowed_mutate.is_empty());
}

// ---------------------------------------------------------------------------
// v1.19.0 R6 G1-N01 / G1-M04 / G1-M08: no command turns an inconsistent or
// unpinned approval record into a valid grant.
// ---------------------------------------------------------------------------

fn changed_on(c: String) -> String {
    c.replace(
        "\"{boolean}\", \"on\"]\ntimeout_secs = 120",
        "\"{boolean}\", \"on\"]\ntimeout_secs = 90",
    )
}

/// The definition digest of `op` in catalog text `cat`.
fn op_digest(cat: &str, op: &str) -> String {
    let c: super::super::format::CatalogFile =
        super::super::verify::parse(cat.as_bytes(), "catalog").unwrap();
    def_sha256(c.op.iter().find(|o| o.id == op).unwrap())
}

/// 0.1.0 installed with `set_on_persistent` allowed, then `edit` applied to
/// the store.
fn installed_then(k: &Key, edit: &dyn Fn(&mut Store)) -> Env {
    let e = env_with(k);
    let mut r = req(&e.pkg("0.1.0", Some(k), &|c| c));
    r.allow_mutate = vec!["set_on_persistent".into()];
    assert_eq!(install(&e, &r).result, "installed");
    let mut s = e.r.store();
    edit(&mut s);
    write_store(&e.r, &s);
    e
}

/// G1-M04: `update --keep-mutate` carries an operation only from an
/// installed grant the loader admits and that agrees with the installed
/// catalog, from the same publisher and key, with the same definition in
/// the new catalog. Every inconsistency refuses the plan; nothing is
/// carried silently and nothing inconsistent becomes a new grant.
#[test]
fn keep_mutate_never_carries_an_inconsistent_grant() {
    let k = key("p");
    let k2 = key("q");
    let (new_cat, _) = sample_at("0.2.0");
    let new_on = op_digest(&changed_on(new_cat), "set_on_persistent");
    type Edit = Box<dyn Fn(&mut Store)>;
    let cases: Vec<(&str, Edit, &str)> = vec![
        (
            "duplicate grant",
            Box::new(|s: &mut Store| {
                let g = s.mutate_grant[0].clone();
                s.mutate_grant.push(g);
            }),
            "more than one mutate grant",
        ),
        (
            "duplicate approval",
            Box::new(|s: &mut Store| {
                let a = s.catalog_approval[0].clone();
                s.catalog_approval.push(a);
            }),
            "more than one catalog approval",
        ),
        (
            // the recorded digest is not the installed definition's, but it is
            // the new catalog's: before R6 it was carried as a valid grant
            "digest of another definition",
            Box::new(move |s: &mut Store| s.mutate_grant[0].ops[0].def_sha256 = new_on.clone()),
            "definition of granted operation set_on_persistent changed",
        ),
        (
            "grant of another catalog digest",
            Box::new(|s: &mut Store| s.mutate_grant[0].catalog_sha256 = "a".repeat(64)),
            "mutate grant does not match",
        ),
        (
            "grant of an observe operation",
            Box::new(|s: &mut Store| s.mutate_grant[0].ops[0].op = "boolean_value".into()),
            "not a mutate operation",
        ),
        (
            "approved programs differ",
            Box::new(|s: &mut Store| s.catalog_approval[0].programs.pop().map(|_| ()).unwrap()),
            "approved programs differ",
        ),
        (
            "pin's publisher does not own the key",
            Box::new(|s: &mut Store| s.package[0].publisher = "other-dev".into()),
            "publisher",
        ),
    ];
    for (what, edit, why) in cases {
        let e = installed_then(&k, &*edit);
        let before = e.r.bytes(STORE);
        let mut u = InstallRequest::new(e.pkg("0.2.0", Some(&k), &changed_on), true);
        u.keep_mutate = true;
        let m = msg(plan_install(&e.spec(), &u));
        assert!(m.contains(why), "{}: {}", what, m);
        assert!(
            m.contains("--keep-mutate") || what.starts_with("pin's publisher"),
            "{}: {}",
            what,
            m
        );
        assert_eq!(e.r.bytes(STORE), before, "{}", what);
    }
    // a revoked key: refused (the new package's signature already is)
    let e = installed_then(&k, &|s| s.publisher_key[0].state = KeyState::Revoked);
    let mut u = InstallRequest::new(e.pkg("0.2.0", Some(&k), &|c| c), true);
    u.keep_mutate = true;
    assert!(msg(plan_install(&e.spec(), &u)).contains("revoked"));
    // another key (even of the same publisher): refused (R4-D2)
    let e = installed_then(&k, &|s| {
        s.publisher_key.push(pk(PUBLISHER, &k2, KeyState::Active))
    });
    let mut u = InstallRequest::new(e.pkg("0.2.0", Some(&k2), &|c| c), true);
    u.keep_mutate = true;
    assert!(msg(plan_install(&e.spec(), &u)).contains("R4-D2"));
    // consistent: carried only with the same definition; an explicit
    // --allow-mutate is an approval, not an inheritance
    let e = installed_then(&k, &|_| {});
    let mut u = InstallRequest::new(e.pkg("0.2.0", Some(&k), &changed_on), true);
    u.keep_mutate = true;
    let plan = plan_install(&e.spec(), &u).unwrap();
    assert!(
        plan.report().carried_mutate.is_empty(),
        "the definition changed"
    );
    let e = installed_then(&k, &|_| {});
    let mut u = InstallRequest::new(e.pkg("0.2.0", Some(&k), &|c| c), true);
    u.keep_mutate = true;
    assert_eq!(
        plan_install(&e.spec(), &u).unwrap().report().carried_mutate,
        ["set_on_persistent"]
    );
    u.allow_mutate = vec!["set_on_persistent".into()];
    let plan = plan_install(&e.spec(), &u).unwrap();
    assert!(plan.report().carried_mutate.is_empty());
    assert_eq!(plan.report().allowed_mutate, ["set_on_persistent"]);
    let rep = execute_install(&e.spec(), &u, &plan);
    assert_eq!(rep.result, "updated", "{:?}", rep.messages);
    let s = e.r.store();
    let g = s
        .mutate_grant
        .iter()
        .find(|g| g.version == "0.2.0")
        .unwrap();
    assert_eq!(g.granted_by, GrantedBy::Update);
}

/// G1-M08: permit adds to a grant only when the grant agrees with the
/// installed catalog; it never rewrites recorded digests. unpermit keeps the
/// operations it keeps exactly as recorded, so an inconsistent grant stays
/// refused until `unpermit --all` removes it.
#[test]
fn permit_and_unpermit_never_rewrite_an_inconsistent_grant() {
    let k = key("p");
    let t = PluginRef {
        id: ID.into(),
        version: "0.1.0".into(),
    };
    let none: [String; 0] = [];
    let off = ["set_off_persistent".to_string()];
    let bad = |s: &mut Store| s.mutate_grant[0].ops[0].def_sha256 = "b".repeat(64);
    // permit: refused, the store unchanged, the loader still refuses
    let e = installed_then(&k, &bad);
    assert!(e.loads("0.1.0", false).is_err());
    let before = e.r.bytes(STORE);
    let m = msg(plan_permit(&e.spec(), &t, false, true, &off, &none, false));
    assert!(
        m.contains("definition of granted operation set_on_persistent changed")
            && m.contains("--all"),
        "{}",
        m
    );
    assert_eq!(e.r.bytes(STORE), before);
    // other inconsistencies: refused too
    for (what, edit) in [
        (
            "duplicate grant",
            Box::new(|s: &mut Store| {
                let g = s.mutate_grant[0].clone();
                s.mutate_grant.push(g);
            }) as Box<dyn Fn(&mut Store)>,
        ),
        (
            "revoked key",
            Box::new(|s: &mut Store| s.publisher_key[0].state = KeyState::Revoked),
        ),
        (
            "another publisher",
            Box::new(|s: &mut Store| s.package[0].publisher = "other-dev".into()),
        ),
        (
            "approved programs differ",
            Box::new(|s: &mut Store| {
                s.catalog_approval[0].programs.pop();
            }),
        ),
    ] {
        let e = installed_then(&k, &*edit);
        let before = e.r.bytes(STORE);
        assert!(
            plan_permit(&e.spec(), &t, false, true, &off, &none, false).is_err(),
            "{}",
            what
        );
        assert_eq!(e.r.bytes(STORE), before, "{}", what);
    }
    // unpermit of another operation keeps the bad record as it is
    let e = installed_then(&k, &|s| {
        s.mutate_grant[0].ops[0].def_sha256 = "b".repeat(64);
        let (cat, _) = sample_at("0.1.0");
        s.mutate_grant[0].ops.push(GrantedOp {
            op: "set_off_persistent".into(),
            def_sha256: op_digest(&cat, "set_off_persistent"),
        });
    });
    let rep = store_cmd(
        &e,
        &|| plan_permit(&e.spec(), &t, false, false, &off, &none, false),
        "unpermitted",
    );
    assert_eq!(rep.result, "unpermitted", "{:?}", rep.messages);
    let s = e.r.store();
    assert_eq!(s.mutate_grant[0].ops.len(), 1);
    assert_eq!(s.mutate_grant[0].ops[0].def_sha256, "b".repeat(64));
    assert!(e.loads("0.1.0", false).is_err(), "still inconsistent");
    // unpermit --all removes it: the plugin loads again, audit only
    let rep = store_cmd(
        &e,
        &|| plan_permit(&e.spec(), &t, false, false, &none, &none, true),
        "unpermitted",
    );
    assert_eq!(rep.result, "unpermitted", "{:?}", rep.messages);
    assert!(e.r.store().mutate_grant.is_empty());
    assert!(e.loads("0.1.0", false).is_ok());
    // a consistent grant: permit keeps the recorded digest and adds the new one
    let e = installed_then(&k, &|_| {});
    let rec = e.r.store().mutate_grant[0].ops[0].clone();
    let rep = store_cmd(
        &e,
        &|| plan_permit(&e.spec(), &t, false, true, &off, &none, false),
        "permitted",
    );
    assert_eq!(rep.result, "permitted", "{:?}", rep.messages);
    let s = e.r.store();
    assert!(s.mutate_grant[0].ops.contains(&rec));
    let mut ops = grant_ops(&s, "0.1.0");
    ops.sort();
    assert_eq!(ops, ["set_off_persistent", "set_on_persistent"]);
    assert!(e.loads("0.1.0", false).is_ok());
}

/// G1-N01: approval records of an id@version that no pin names (a store
/// edited by hand) are never adopted by a new install of that version: the
/// plan drops them and says so, and only this plan's approvals are
/// recorded.
#[test]
fn install_never_adopts_records_that_no_pin_names() {
    let k = key("p");
    // (1) an unpinned grant alone: before R6 the new pin adopted it, and the
    //     loader allowed set_on_persistent without any approval in the plan;
    // (2) an unpinned grant and approval: before R6 the install ended with
    //     two approvals, which the loader refuses.
    for with_approval in [false, true] {
        let e = env_with(&k);
        let p = e.pkg("0.1.0", Some(&k), &|c| c);
        let (cat, _) = sample_at("0.1.0");
        let mut s = e.r.store();
        let csha = super::super::protect::sha256_hex(cat.as_bytes());
        s.mutate_grant.push(MutateGrant {
            id: ID.into(),
            version: "0.1.0".into(),
            catalog_sha256: csha.clone(),
            key: k.fp.clone(),
            ops: vec![GrantedOp {
                op: "set_on_persistent".into(),
                def_sha256: op_digest(&cat, "set_on_persistent"),
            }],
            granted_at: T.into(),
            granted_by: GrantedBy::Permit,
        });
        if with_approval {
            s.catalog_approval.push(CatalogApproval {
                id: ID.into(),
                version: "0.1.0".into(),
                catalog_sha256: csha,
                key: k.fp.clone(),
                attested_observe: vec!["selinux_enabled".into()],
                programs: vec!["/usr/sbin/selinuxenabled".into()],
                approved_at: T.into(),
            });
        }
        write_store(&e.r, &s);
        let plan = plan_install(&e.spec(), &req(&p)).unwrap();
        assert!(plan.report().allowed_mutate.is_empty());
        let rep = execute_install(&e.spec(), &req(&p), &plan);
        assert_eq!(
            (rep.result, rep.verify),
            ("installed", Some("ok")),
            "{}: {:?}",
            with_approval,
            rep.messages
        );
        let s = e.r.store();
        assert!(
            s.mutate_grant.is_empty(),
            "{}: an unpinned grant was adopted: {:?}",
            with_approval,
            s.mutate_grant
        );
        assert_eq!(s.catalog_approval.len(), 1);
        assert_eq!(s.catalog_approval[0].attested_observe.len(), 2);
        let adm = admit(&s, Kind::ThirdParty, ID, "0.1.0").unwrap().unwrap();
        assert!(adm.grant.is_none());
        assert!(
            plan.text().contains(&format!(
                "drop {} approval record(s) of example_sebool@0.1.0 that no pin names",
                if with_approval { 2 } else { 1 }
            )),
            "{}",
            plan.text()
        );
    }
}

// ---------------------------------------------------------------------------
// v1.19.0 R6 G1-N09: the public key file argument.
// ---------------------------------------------------------------------------

/// G1-N09: `publisher add` with a FIFO (no writer), a directory or a device
/// as the key file is refused at once, never blocked waiting for a writer;
/// a regular file larger than 16 KiB is refused before it is read.
#[test]
fn publisher_add_never_blocks_on_a_fifo_or_reads_a_non_regular_file() {
    use std::sync::mpsc;
    use std::time::Duration;
    let e = env();
    let fifo = e.work.path().join("key.pub");
    let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let (tx, rx) = mpsc::channel();
    let (root, boundary, f2) = (e.r.root.clone(), e.r.boundary.clone(), fifo.clone());
    std::thread::spawn(move || {
        let spec = RootSpec {
            path: root,
            boundary: Some(boundary),
        };
        let r = plan_publisher_key(&spec, PUBLISHER, &f2, None, false, false, false, None)
            .map(|_| ())
            .map_err(|x| x.message);
        let _ = tx.send(r);
    });
    let got = rx.recv_timeout(Duration::from_secs(10));
    if got.is_err() {
        // release the blocked open (a writer appears), then fail
        let _ = std::fs::OpenOptions::new().write(true).open(&fifo);
        panic!("publisher add blocked on a FIFO");
    }
    let m = got.unwrap().unwrap_err();
    assert!(m.contains("not a regular file"), "{}", m);
    // a directory and a device: refused as well
    for p in [e.work.path().to_path_buf(), PathBuf::from("/dev/null")] {
        let m = msg(plan_publisher_key(
            &e.spec(),
            PUBLISHER,
            &p,
            None,
            false,
            false,
            false,
            None,
        ));
        assert!(
            m.contains("not a regular file") || m.contains("Directory") || m.contains("directory"),
            "{}: {}",
            p.display(),
            m
        );
    }
    // a regular file over 16 KiB
    let big = e.work.path().join("big.pub");
    std::fs::write(&big, vec![b'a'; 16 * 1024 + 1]).unwrap();
    let m = msg(plan_publisher_key(
        &e.spec(),
        PUBLISHER,
        &big,
        None,
        false,
        false,
        false,
        None,
    ));
    assert!(m.contains("larger than 16 KiB"), "{}", m);
}
