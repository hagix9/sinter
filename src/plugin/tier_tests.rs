//! v1.19.0 G-1 S4: the loader's third-party and development tiers
//! (G-DESIGN-R4-DELTA §2.3, §3.6, §4.2; ADR 0011 §9). TG numbers: TG-01-e
//! (tuple match), TG-05-d (revoked key), TG-06 (id collision), TG-07
//! (dev store isolation), TG-08-e (changed definition), TG-09-a (no
//! validator), TG-10 (format 2), TG-16 (provenance), TG-18/19 (inconsistent
//! or missing approvals), TG-21 (own catalog only).

use super::protect::sha256_hex;
use super::tp_testkit::*;
use super::tpstore::*;
use super::*;

fn r(id: &str, v: &str) -> PluginRef {
    PluginRef {
        id: id.into(),
        version: v.into(),
    }
}

fn load_in(rt: &Root, enabled: &[PluginRef], dev: bool) -> (Result<PluginSet>, Vec<String>) {
    let mut opened = Vec::new();
    let res = load_tiers(
        &PluginRoot::open_below(&rt.root, &rt.boundary).unwrap(),
        enabled,
        FIRST_PARTY_CATALOGS,
        &v2::V2Registry::release(),
        dev,
        &mut |n| opened.push(n.to_string()),
    );
    (res, opened)
}

fn refused(res: Result<PluginSet>, want: &str) {
    let e = res.expect_err(want);
    assert!(e.message.contains(want), "{:?} lacks {:?}", e.message, want);
}

#[test]
fn a_signed_plugin_with_a_full_tuple_loads_with_its_grant_and_provenance() {
    let k = key("a");
    let rt = signed_root(&k, &["set_on_persistent"]);
    // No trust.toml at all: a root with only a store is a valid root.
    let (set, opened) = load_in(&rt, &[r("example_sebool", "0.1.0")], false);
    let set = set.unwrap();
    assert_eq!(
        opened,
        [
            "third-party.toml",
            "example_sebool-0.1.0.plugin.toml",
            "example_sebool-0.1.0.catalog.toml"
        ]
    );
    let c = set
        .catalog(&CatalogRef {
            id: "example_sebool".into(),
            version: "0.1.0".into(),
        })
        .unwrap();
    assert!(c.op("set_on_persistent").unwrap().is_enabled());
    assert!(
        !c.op("set_off_persistent").unwrap().is_enabled(),
        "not granted"
    );
    assert!(
        c.op("boolean_value").unwrap().is_enabled(),
        "attested in L2"
    );
    let p = &set.provenance()[0];
    assert_eq!(p.catalog_registry, "third-party");
    assert_eq!(p.publisher.as_deref(), Some("example-dev"));
    assert_eq!(p.key.as_deref(), Some(k.fp.as_str()));
    assert_eq!(p.key_fingerprint.as_deref(), Some(k.openssh().as_str()));
    assert_eq!(p.store_generation, Some(1));
    let j = serde_json::to_value(p).unwrap();
    assert_eq!(j["catalog_registry"], "third-party");
    assert!(c
        .registry_note()
        .starts_with("registry=third-party publisher=example-dev key=SHA256:"));
}

#[test]
fn tg18_tg19_missing_or_inconsistent_approvals_refuse_the_plugin() {
    let k = key("a");
    let rt = signed_root(&k, &["set_on_persistent"]);
    let mut s = rt.store();
    s.catalog_approval.clear();
    s.mutate_grant.clear();
    write_store(&rt, &s);
    refused(
        load_in(&rt, &[r("example_sebool", "0.1.0")], false).0,
        "not trusted (no catalog approval)",
    );
    let mut s = rt.store();
    let (_, l2, l3) = records(CAT, PLG, "example-dev", &k.fp, &["set_on_persistent"]);
    s.catalog_approval.push(l2);
    let mut l3 = l3.unwrap();
    l3.catalog_sha256 = sha256_hex(b"other");
    s.mutate_grant.push(l3);
    write_store(&rt, &s);
    refused(
        load_in(&rt, &[r("example_sebool", "0.1.0")], false).0,
        "the mutate grant does not match",
    );
    // TG-08-e at load: the grant names a definition digest the catalog's
    // operation no longer has.
    let mut s = rt.store();
    s.mutate_grant[0].catalog_sha256 = s.package[0].catalog_sha256.clone();
    s.mutate_grant[0].ops[0].def_sha256 = sha256_hex(b"old definition");
    write_store(&rt, &s);
    refused(
        load_in(&rt, &[r("example_sebool", "0.1.0")], false).0,
        "the definition of granted operation set_on_persistent changed",
    );
    // TG-05-d: a revoked key.
    let rt = signed_root(&k, &[]);
    let mut s = rt.store();
    s.publisher_key[0].state = KeyState::Revoked;
    write_store(&rt, &s);
    refused(
        load_in(&rt, &[r("example_sebool", "0.1.0")], false).0,
        "publisher key revoked or unknown",
    );
}

#[test]
fn files_must_match_the_pins_and_a_broken_store_refuses_only_its_plugins() {
    let k = key("a");
    let rt = signed_root(&k, &[]);
    rt.put(
        "third-party/plugins/example_sebool-0.1.0.plugin.toml",
        format!("{}\n", PLG).as_bytes(),
    );
    refused(
        load_in(&rt, &[r("example_sebool", "0.1.0")], false).0,
        "does not match the sha256 pinned in third-party.toml",
    );
    // I-4: a store that does not parse refuses the plugins it would pin,
    // and a trust.toml plugin of the same root still loads.
    let rt = signed_root(&k, &[]);
    let e = bundle::embedded(bundle::FIRST_PARTY_BUNDLE, "firewalld", "0.2.0").unwrap();
    rt.put("catalogs/firewalld-0.2.0.catalog.toml", e.catalog);
    rt.put("plugins/firewalld-0.2.0.plugin.toml", e.plugin);
    rt.put(
        "trust.toml",
        format!(
            "format = 1\n[[catalog]]\nid = \"firewalld\"\nversion = \"0.2.0\"\nsha256 = \"{}\"\nattested_observe = [\"state\", \"zone_defined\", \"service_defined\", \"query_service_runtime\", \"query_service_permanent\", \"query_port_runtime\", \"query_port_permanent\", \"query_protocol_runtime\", \"query_protocol_permanent\"]\n[[plugin]]\nid = \"firewalld\"\nversion = \"0.2.0\"\nsha256 = \"{}\"\n",
            e.catalog_sha256, e.plugin_sha256
        )
        .as_bytes(),
    );
    let mut text = String::from_utf8(rt.bytes(STORE).unwrap()).unwrap();
    text.push_str("\nunknown = 1\n");
    rt.put(STORE, text.as_bytes());
    let (ok, _) = load_in(&rt, &[r("firewalld", "0.2.0")], false);
    let ok = ok.unwrap();
    assert_eq!(ok.provenance()[0].catalog_registry, "first-party");
    let j = serde_json::to_value(&ok.provenance()[0]).unwrap();
    assert!(
        j.get("publisher").is_none() && j.get("key").is_none(),
        "{}",
        j
    );
    refused(
        load_in(&rt, &[r("example_sebool", "0.1.0")], false).0,
        "plugin trust store: third-party.toml: invalid format",
    );
}

#[test]
fn tg06_ids_never_collide_across_tiers() {
    let k = key("a");
    // A store pin with a first-party id of this Sinter.
    let rt = signed_root(&k, &[]);
    let mut s = rt.store();
    s.package[0].id = "firewalld".into();
    s.catalog_approval[0].id = "firewalld".into();
    write_store(&rt, &s);
    refused(
        load_in(&rt, &[r("firewalld", "0.1.0")], false).0,
        "first-party id of this Sinter or of trust.toml (id-collision)",
    );
    // trust.toml pins the id too (another version): both are refused.
    let rt = signed_root(&k, &[]);
    rt.put(
        "trust.toml",
        format!(
            "format = 1\n[[plugin]]\nid = \"example_sebool\"\nversion = \"0.0.9\"\nsha256 = \"{}\"\n",
            "ab".repeat(32)
        )
        .as_bytes(),
    );
    refused(
        load_in(&rt, &[r("example_sebool", "0.1.0")], false).0,
        "id-collision",
    );
    refused(
        load_in(&rt, &[r("example_sebool", "0.0.9")], false).0,
        "pinned both in trust.toml and in a third-party or development store (id-collision)",
    );
}

fn dev_root(k: &Key) -> Root {
    let rt = signed_root(k, &[]);
    // The development copy has its own id (the same id in both stores
    // would collide, see below).
    let (cat, plg) = (
        CAT.replace("example_sebool", "devsample"),
        PLG.replace("example_sebool", "devsample"),
    );
    let (pin, l2, _) = records(&cat, &plg, UNSIGNED, UNSIGNED, &[]);
    let (cn, pn) = data_file_names(Kind::Dev, &pin);
    let s = Store {
        generation: 4,
        package: vec![pin],
        catalog_approval: vec![l2],
        ..Store::default()
    };
    rt.put("dev/dev.toml", &to_bytes(&s, Kind::Dev).unwrap());
    rt.put(&format!("dev/catalogs/{}", cn), cat.as_bytes());
    rt.put(&format!("dev/plugins/{}", pn), plg.as_bytes());
    rt
}

#[test]
fn tg07_the_development_store_is_read_only_with_dev_plugins() {
    let k = key("a");
    let rt = dev_root(&k);
    // PIN-2 (unchanged): without --dev-plugins nothing under dev/ is opened.
    let (res, opened) = load_in(&rt, &[r("devsample", "0.1.0")], false);
    refused(
        res,
        "devsample@0.1.0 is not trusted (no entry in the trust file)",
    );
    assert!(opened.iter().all(|n| !n.contains("dev")), "{:?}", opened);
    // With it, the plugin loads and every result says unsigned-dev.
    let (res, opened) = load_in(&rt, &[r("devsample", "0.1.0")], true);
    let set = res.unwrap();
    assert!(opened.contains(&"dev.toml".to_string()), "{:?}", opened);
    let p = &set.provenance()[0];
    assert_eq!(p.catalog_registry, "unsigned-dev");
    assert_eq!(p.publisher, None);
    assert_eq!(p.store_generation, Some(4));
    // Signed and development plugins load side by side.
    let (res, _) = load_in(
        &rt,
        &[r("devsample", "0.1.0"), r("example_sebool", "0.1.0")],
        true,
    );
    assert_eq!(res.unwrap().plugins().len(), 2);
    // A plugin pinned in both stores is refused.
    let mut d = rt.dev_store();
    let (pin, l2, _) = records(CAT, PLG, UNSIGNED, UNSIGNED, &[]);
    d.package.push(pin);
    d.catalog_approval.push(l2);
    rt.put("dev/dev.toml", &to_bytes(&d, Kind::Dev).unwrap());
    refused(
        load_in(&rt, &[r("example_sebool", "0.1.0")], true).0,
        "id-collision",
    );
    // Only the CLI's RootDev context reaches the development store.
    let ctx = PluginContext::controller(Some(&rt.root));
    assert!(matches!(ctx, PluginContext::Root(_)));
}

#[test]
fn tg09_tg10_tg21_validators_format_2_and_foreign_catalogs_are_refused_at_load() {
    let k = key("a");
    // A plugin that names a first-party catalog (OD-G7).
    let foreign = PLG.replace(
        "catalog = { id = \"example_sebool\", version = \"0.1.0\" }",
        "catalog = { id = \"firewalld\", version = \"0.2.0\" }",
    );
    assert_ne!(foreign, PLG);
    let rt = signed_root(&k, &[]);
    rt.put(
        "third-party/plugins/example_sebool-0.1.0.plugin.toml",
        foreign.as_bytes(),
    );
    let mut s = rt.store();
    s.package[0].plugin_sha256 = sha256_hex(foreign.as_bytes());
    write_store(&rt, &s);
    refused(
        load_in(&rt, &[r("example_sebool", "0.1.0")], false).0,
        "uses only its own catalog example_sebool@0.1.0 (OD-G7)",
    );
    // Format 2.
    let v2 = PLG.replacen("format = 1", "format = 2", 1);
    rt.put(
        "third-party/plugins/example_sebool-0.1.0.plugin.toml",
        v2.as_bytes(),
    );
    let mut s = rt.store();
    s.package[0].plugin_sha256 = sha256_hex(v2.as_bytes());
    write_store(&rt, &s);
    refused(
        load_in(&rt, &[r("example_sebool", "0.1.0")], false).0,
        "format 1 only",
    );
    // A validator in the catalog (OD-G6), even unattested.
    let cat = format!(
        "{}\n[[op]]\nid = \"check_conf\"\nclass = \"validator\"\nprogram = \"/usr/bin/true\"\nargv = [\"{{staged_root_conf}}\"]\ntimeout_secs = 5\nexit = {{ \"0\" = \"ok\" }}\n",
        CAT
    );
    let rt = signed_root(&k, &[]);
    rt.put(
        "third-party/catalogs/example_sebool-0.1.0.catalog.toml",
        cat.as_bytes(),
    );
    let mut s = rt.store();
    let csha = sha256_hex(cat.as_bytes());
    s.package[0].catalog_sha256 = csha.clone();
    s.catalog_approval[0].catalog_sha256 = csha;
    write_store(&rt, &s);
    refused(
        load_in(&rt, &[r("example_sebool", "0.1.0")], false).0,
        "is a validator; third-party and development catalogs have none (OD-G6)",
    );
}

#[test]
fn a_trust_toml_plugin_never_uses_a_store_catalog() {
    let k = key("a");
    let rt = signed_root(&k, &[]);
    // Another author's plugin pinned in trust.toml over the sample catalog.
    let other = PLG
        .replacen("id = \"example_sebool\"", "id = \"acme_sb\"", 1)
        .replace("example_sebool.boolean", "acme_sb.boolean");
    rt.put(
        "plugins/acme_sb-1.0.0.plugin.toml",
        other
            .replace(
                "version = \"0.1.0\"\ncatalog",
                "version = \"1.0.0\"\ncatalog",
            )
            .as_bytes(),
    );
    let body = std::fs::read(rt.root.join("plugins/acme_sb-1.0.0.plugin.toml")).unwrap();
    rt.put(
        "trust.toml",
        format!(
            "format = 1\n[[plugin]]\nid = \"acme_sb\"\nversion = \"1.0.0\"\nsha256 = \"{}\"\n",
            sha256_hex(&body)
        )
        .as_bytes(),
    );
    refused(
        load_in(
            &rt,
            &[r("example_sebool", "0.1.0"), r("acme_sb", "1.0.0")],
            false,
        )
        .0,
        "is a third-party catalog; a trust.toml plugin uses only first-party catalogs",
    );
}
