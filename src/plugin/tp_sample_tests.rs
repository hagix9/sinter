//! v1.19.0 G-1 S7: the sample third-party plugin `example_marker`
//! (`examples/third-party-plugin/`) through the real model, engine and audit
//! paths, from the signed store, against a FakeTarget that models the marker
//! file. This is where a third-party mutate operation actually runs (on the
//! fake target; the local acceptance script runs it on a real Linux host).

use super::tp_testkit::*;
use super::FIRST_PARTY_CATALOGS;
use crate::audit::{run_audit, AuditResourceStatus};
use crate::engine::{AggregateStatus, Engine, Mode, RunOptions, RunReport, TargetSpec};
use crate::executor::FakeTarget;
use crate::model::{load_model_with_plugins, Model};
use crate::result::{Change, Verification};

const MARKER: &str = "/var/tmp/sinter-example-marker/ready";
const RECIPE: &str = "version: 1\nplugins:\n  - id: example_marker\n    version: 0.1.0\nresources:\n  - id: marker\n    type: example_marker.marker\n    with: { state: present }\n";

fn model(r: &Root) -> crate::error::Result<Model> {
    model_of(r, RECIPE)
}

fn model_of(r: &Root, text: &str) -> crate::error::Result<Model> {
    let ctx = super::PluginContext::Test {
        root: r.root.clone(),
        boundary: r.boundary.clone(),
        registry: FIRST_PARTY_CATALOGS.to_vec(),
    };
    let recipe = r.boundary.join("r.yml");
    std::fs::write(&recipe, text).unwrap();
    load_model_with_plugins(&recipe, &ctx)
}

fn opts(mode: Mode, present: &[&str]) -> RunOptions {
    RunOptions {
        mode,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(
            FakeTarget::ubuntu2404()
                .as_root()
                .with_marker_files(present),
        ),
    }
}

fn run(m: Model, mode: Mode, present: &[&str]) -> crate::error::Result<RunReport> {
    Engine::new(m, opts(mode, present))?.run()
}

fn touches(r: &RunReport) -> Vec<String> {
    r.commands
        .iter()
        .filter(|c| c.program == "/usr/bin/touch")
        .map(|c| c.args.join(" "))
        .collect()
}

#[test]
fn the_sample_meets_the_core_rules_and_is_not_a_connection_risk() {
    let k = key("p");
    let r = signed_root_with(&k, MARKER_CAT, MARKER_PLG, &["create_marker"]);
    let m = model(&r).unwrap_or_else(|e| panic!("{}", e.message));
    let set = m.plugins.as_deref().unwrap();
    let c = set.catalogs.values().next().unwrap();
    assert_eq!(c.registry(), "third-party");
    assert!(!crate::risk::catalog_can_change_connection(c));
    for res in &m.resources {
        assert!(matches!(
            crate::risk::classify(Some(set), res),
            crate::risk::Classification::NotRisk
        ));
    }
}

#[test]
fn a_third_party_mutate_runs_only_with_its_grant_and_converges() {
    let k = key("p");
    // no grant: the C1 gate refuses before any target is contacted
    let r = signed_root_with(&k, MARKER_CAT, MARKER_PLG, &[]);
    let m = model(&r).unwrap();
    let e = super::run::require_allowed_mutations(&m).unwrap_err();
    assert!(e.message.contains("create_marker"), "{}", e.message);
    // The advice is the store's command, not the trust.toml key; the check
    // inside a run (without the gate) gives the same.
    let inner = run(model(&r).unwrap(), Mode::Plan, &[]);
    let inner = match inner {
        Err(e) => e.message,
        Ok(p) => format!("{:?}", p.resources[0]),
    };
    for m in [&e.message, &inner] {
        assert!(
            m.contains("`sinter plugin permit example_marker@0.1.0 --allow-mutate create_marker`"),
            "{}",
            m
        );
        assert!(
            !m.contains("allowed_mutate") && !m.contains("trust file"),
            "{}",
            m
        );
    }
    // audit runs observe operations only, and reports drift
    let a = run_audit(Engine::new(model(&r).unwrap(), opts(Mode::Plan, &[])).unwrap()).unwrap();
    assert_eq!(a.resources[0].status, AuditResourceStatus::Drift);

    // with the grant: plan would change and runs no mutate operation
    let r = signed_root_with(&k, MARKER_CAT, MARKER_PLG, &["create_marker"]);
    super::run::require_allowed_mutations(&model(&r).unwrap()).unwrap();
    let p = run(model(&r).unwrap(), Mode::Plan, &[]).unwrap();
    assert_eq!(p.status, AggregateStatus::Success);
    assert_eq!(p.resources[0].change, Change::Changed);
    assert!(touches(&p).is_empty());
    let note = p.resources[0].notes.join("\n");
    assert!(note.contains("registry=third-party"), "{}", note);
    assert!(note.contains("publisher=example-dev"), "{}", note);

    // apply runs the mutate operation once and observes again
    let x = run(model(&r).unwrap(), Mode::Apply, &[]).unwrap();
    assert_eq!(x.status, AggregateStatus::Success, "{:?}", x.resources);
    assert_eq!(x.resources[0].change, Change::Changed);
    assert_eq!(x.resources[0].verification, Verification::Verified);
    assert_eq!(touches(&x), [format!("-- {}", MARKER)]);

    // once the marker exists: no change, and audit is compliant
    let y = run(model(&r).unwrap(), Mode::Apply, &[MARKER]).unwrap();
    assert_eq!(y.resources[0].change, Change::None);
    assert!(touches(&y).is_empty());
    let a =
        run_audit(Engine::new(model(&r).unwrap(), opts(Mode::Plan, &[MARKER])).unwrap()).unwrap();
    assert_eq!(a.resources[0].status, AuditResourceStatus::Compliant);
}

#[test]
fn a_grant_for_another_definition_does_not_run() {
    // L3 bound to the definition of another marker path (R3-G01): refused at
    // load, the operation never runs.
    let k = key("p");
    let other = MARKER_CAT.replace("/ready", "/other");
    let r = signed_root_with(&k, MARKER_CAT, MARKER_PLG, &["create_marker"]);
    let mut s = r.store();
    s.mutate_grant[0].ops[0].def_sha256 = super::tpstore::def_sha256(
        super::verify::parse::<super::format::CatalogFile>(other.as_bytes(), "c")
            .unwrap()
            .op
            .iter()
            .find(|o| o.id == "create_marker")
            .unwrap(),
    );
    write_store(&r, &s);
    let e = model(&r).unwrap_err();
    assert!(e.message.contains("example_marker"), "{}", e.message);
}

/// The manifest template of the sample matches what install requires.
#[test]
fn the_sample_package_template_builds_a_valid_package() {
    let k = key("p");
    let m = MARKER_MANIFEST_IN
        .replace("@VERSION@", "0.1.0")
        .replace("@PUBLISHER@", "example-dev")
        .replace(
            "@CATALOG_SHA256@",
            &super::protect::sha256_hex(MARKER_CAT.as_bytes()),
        )
        .replace(
            "@PLUGIN_SHA256@",
            &super::protect::sha256_hex(MARKER_PLG.as_bytes()),
        );
    let work = tempfile::tempdir().unwrap();
    let p = write_package(
        work.path(),
        &m,
        MARKER_CAT,
        MARKER_PLG,
        "example_marker",
        "0.1.0",
        Some(&k),
    );
    let d = super::tpcmd::describe_package(&p, "1.19.0").unwrap();
    assert_eq!(d.core_rules, "ok");
    assert_eq!(d.exit_code(), 0);
    assert_eq!(d.permissions_mutate, ["create_marker"]);
    assert!(d.signed && !d.signature_checked);
}

// The starter plugin of `examples/plugin-starter/` (the author quick start):
// its files as committed, not a template.
macro_rules! starter {
    ($f:literal) => {
        include_str!(concat!("../../examples/plugin-starter/", $f))
    };
}
const STARTER_CAT: &str = starter!("hello_marker/catalogs/hello_marker-0.1.0.catalog.toml");
const STARTER_PLG: &str = starter!("hello_marker/plugins/hello_marker-0.1.0.plugin.toml");
const STARTER_MANIFEST: &str = starter!("hello_marker/sinter-plugin.toml");
const STARTER_RECIPE: &str = starter!("recipe.yml");

/// The committed digests, ids and permissions are the ones Core computes.
#[test]
fn the_starter_plugin_is_a_valid_package_as_committed() {
    let work = tempfile::tempdir().unwrap();
    let p = write_package(
        work.path(),
        STARTER_MANIFEST,
        STARTER_CAT,
        STARTER_PLG,
        "hello_marker",
        "0.1.0",
        None,
    );
    let d = super::tpcmd::describe_package(&p, env!("CARGO_PKG_VERSION"))
        .unwrap_or_else(|e| panic!("{}", e.message));
    assert_eq!(d.core_rules, "ok");
    assert_eq!(d.exit_code(), 0);
    assert_eq!(d.permissions_observe, ["marker_present"]);
    assert_eq!(d.permissions_mutate, ["create_marker"]);
}

#[test]
fn the_starter_plugin_plans_applies_and_converges() {
    const PATH: &str = "/var/tmp/sinter-hello-marker";
    let k = key("p");
    let r = signed_root_with(&k, STARTER_CAT, STARTER_PLG, &["create_marker"]);
    let m = || model_of(&r, STARTER_RECIPE).unwrap_or_else(|e| panic!("{}", e.message));

    let p = run(m(), Mode::Plan, &[]).unwrap();
    assert_eq!(p.resources[0].change, Change::Changed);
    assert!(touches(&p).is_empty());
    let x = run(m(), Mode::Apply, &[]).unwrap();
    assert_eq!(x.status, AggregateStatus::Success, "{:?}", x.resources);
    assert_eq!(x.resources[0].verification, Verification::Verified);
    assert_eq!(touches(&x), [format!("-- {}", PATH)]);
    let y = run(m(), Mode::Apply, &[PATH]).unwrap();
    assert_eq!(y.resources[0].change, Change::None);
    assert!(touches(&y).is_empty());
    for (present, want) in [
        (&[][..], AuditResourceStatus::Drift),
        (&[PATH][..], AuditResourceStatus::Compliant),
    ] {
        let a = run_audit(Engine::new(m(), opts(Mode::Plan, present)).unwrap()).unwrap();
        assert_eq!(a.resources[0].status, want);
    }
}
