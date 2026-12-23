//! `nm_connection` and the NetworkManager checkpoint (DESIGN §43, §45),
//! through the engine with a scripted NetworkManager (`FakeNm`) and the
//! P2 approval primitive.

use super::approval::Store;
use super::engine::{RiskContext, RiskLog};
use crate::engine::{Engine, Mode, RunOptions, RunReport, TargetSpec};
use crate::executor::FakeTarget;
use crate::fakesys::{FakeNet, FakeNm, FakeRollback};
use crate::model::{load_model, Model};
use crate::result::{Change, Execution};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

/// mgmt (eth0, active, 192.0.2.10/24 via 192.0.2.1) and lan (eth1,
/// inactive, 198.51.100.10/24, no gateway).
fn nm() -> Arc<Mutex<FakeNm>> {
    let mut n = FakeNm::default();
    let mut m = FakeNm::profile("mgmt", "eth0");
    m.insert("ipv4.method".into(), "manual".into());
    m.insert("ipv4.addresses".into(), "192.0.2.10/24".into());
    m.insert("ipv4.gateway".into(), "192.0.2.1".into());
    m.insert("ipv6.method".into(), "ignore".into());
    let mu = n.add(m);
    n.activate(&mu, "eth0");
    let mut l = FakeNm::profile("lan", "eth1");
    l.insert("ipv4.method".into(), "manual".into());
    l.insert("ipv4.addresses".into(), "198.51.100.10/24".into());
    l.insert("ipv4.dns-search".into(), "keep.example".into());
    l.insert("ipv6.method".into(), "ignore".into());
    l.insert("connection.autoconnect".into(), "no".into());
    n.add(l);
    Arc::new(Mutex::new(n))
}

fn net() -> FakeNet {
    FakeNet {
        ssh_connection: Some("203.0.113.9 50000 192.0.2.10 22".into()),
        host_key_sha256: Some("bb".repeat(32)),
        ssh_user: Some("admin".into()),
        ss: Some("0 0 192.0.2.10:22 203.0.113.9:50000\n".into()),
        ip_addr: Some("2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\n".into()),
        default_route: Some("203.0.113.9 from 192.0.2.10 via 192.0.2.1 dev eth0\n".into()),
        reconnect: Some(true),
        ..Default::default()
    }
}

fn target(n: &Arc<Mutex<FakeNm>>, net: FakeNet) -> FakeTarget {
    let mut t = FakeTarget::ubuntu2404().as_root().with_nm(n.clone());
    t.manager.net = net;
    t
}

struct Recipe {
    dir: tempfile::TempDir,
}

impl Recipe {
    fn new() -> Recipe {
        Recipe {
            dir: tempfile::tempdir().unwrap(),
        }
    }
    fn model(&self, body: &str) -> crate::error::Result<Model> {
        let p = self.dir.path().join("r.yml");
        std::fs::write(&p, format!("version: 1\nresources:\n{}", body)).unwrap();
        load_model(&p)
    }
}

fn nmres(id: &str, with: &str) -> String {
    format!("  - id: {id}\n    type: nm_connection\n    with: {{ {with} }}\n")
}

fn ctx() -> RiskContext {
    RiskContext {
        host: "web01".into(),
        ..Default::default()
    }
}

fn run(
    model: Model,
    mode: Mode,
    t: FakeTarget,
    c: RiskContext,
) -> (crate::error::Result<RunReport>, RiskLog) {
    let opts = RunOptions {
        mode,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t),
    };
    let e = Engine::for_tests_with_risk(model, opts, c).unwrap();
    let log = e.risk_log();
    let r = e.run();
    let l = log.lock().unwrap().clone();
    (r, l)
}

/// The plan of an approval request (`plan --approval-request`): bound with
/// the controller key, as the CLI makes it (v1.18.0 AB1: each resource the
/// plan runs carries its applied digest).
fn run_request_plan(
    model: Model,
    t: FakeTarget,
    c: RiskContext,
    key: &[u8],
) -> (crate::error::Result<RunReport>, RiskLog) {
    let opts = RunOptions {
        mode: Mode::Plan,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t),
    };
    let e = Engine::new(model, opts)
        .unwrap()
        .with_approval_binding(crate::approved_plan::Binding::Keyed(
            zeroize::Zeroizing::new(key.to_vec()),
        ))
        .with_risk(c);
    let log = e.risk_log();
    let r = e.run();
    let l = log.lock().unwrap().clone();
    (r, l)
}

fn audit(model: Model, t: FakeTarget) -> crate::audit::AuditReport {
    let opts = RunOptions {
        mode: Mode::Plan,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t),
    };
    crate::audit::run_audit(Engine::new(model, opts).unwrap()).unwrap()
}

/// (execution, change, reason) of one resource, from a report or an error.
fn outcome(r: &crate::error::Result<RunReport>, id: &str) -> (Execution, Change, String) {
    match r {
        Ok(rep) => {
            let x = rep
                .resources
                .iter()
                .find(|x| x.id == id)
                .unwrap_or_else(|| panic!("no {id}"));
            (
                x.execution,
                x.change,
                format!(
                    "{} {}",
                    x.reason.clone().unwrap_or_default(),
                    x.notes.join(" | ")
                ),
            )
        }
        Err(e) => (
            if e.kind == crate::error::ErrorKind::Indeterminate {
                Execution::Indeterminate
            } else {
                Execution::Failed
            },
            Change::None,
            e.message.clone(),
        ),
    }
}

fn muts(n: &Arc<Mutex<FakeNm>>) -> usize {
    n.lock().unwrap().mutations.len()
}

fn cps(n: &Arc<Mutex<FakeNm>>) -> Vec<String> {
    n.lock().unwrap().checkpoint_calls.clone()
}

fn refused(r: &crate::error::Result<RunReport>, n: &Arc<Mutex<FakeNm>>, id: &str, want: &str) {
    let (ex, ch, why) = outcome(r, id);
    assert_ne!(ex, Execution::Succeeded, "{why}");
    assert_eq!(ch, Change::None, "{why}");
    assert!(why.contains(want), "{want}: {why}");
    assert_eq!(muts(n), 0, "{:?}", n.lock().unwrap().mutations);
}

/// An approval for exactly what plan saw.
fn approval_for(
    rc: &Recipe,
    body: &str,
    t: impl Fn() -> FakeTarget,
) -> (tempfile::TempDir, RiskContext, Store) {
    let d = tempfile::tempdir().unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let st = Store::at(&d.path().join("state"));
    let mut c = ctx();
    c.store = Some(st.clone());
    let key = st.key().unwrap();
    let (r, l) = run_request_plan(rc.model(body).unwrap(), t(), c.clone(), &key);
    let rep = r.unwrap();
    let content =
        super::engine::content_object(&st, &key, "web01", &rc.model(body).unwrap(), &rep, &l);
    let mut content = content;
    let m = rc.model(body).unwrap();
    content["vars"] = crate::varsresolve::approval_binding(
        &key,
        None,
        "web01",
        &m.vars,
        &m.var_schemas,
        &m.absent_vars,
        &m.var_files,
    )
    .unwrap();
    let p = st
        .write_request(&d.path().join("req"), "web01", content, json!({}))
        .unwrap();
    let rec = st.approve(&p, 600, "tester", |_| Ok(true)).unwrap();
    c.approval = Some(rec);
    (d, c, st)
}

fn ledger_events(st: &Store) -> Vec<String> {
    st.ledger_lines()
        .unwrap()
        .iter()
        .map(|l| l["event"].as_str().unwrap_or("").to_string())
        .collect()
}

fn lan_dns() -> String {
    nmres(
        "lan",
        "name: lan, ipv4: { dns: [192.0.2.53, 198.51.100.53] }",
    )
}

// ---------------------------------------------------------------------------
// plan, apply, audit
// ---------------------------------------------------------------------------

#[test]
fn plan_apply_audit_agree_and_second_apply_is_unchanged() {
    let rc = Recipe::new();
    let n = nm();
    let body = lan_dns();
    let a = audit(rc.model(&body).unwrap(), target(&n, net()));
    assert_eq!(
        a.resources[0].status,
        crate::audit::AuditResourceStatus::Drift
    );
    assert_eq!(a.resources[0].details[0].dimension, "ipv4.dns");
    assert!(a
        .commands
        .iter()
        .all(|c| !c.args.iter().any(|x| x == "modify")));
    let (r, l) = run(
        rc.model(&body).unwrap(),
        Mode::Plan,
        target(&n, net()),
        ctx(),
    );
    let (ex, ch, why) = outcome(&r, "lan");
    assert_eq!((ex, ch), (Execution::Succeeded, Change::Changed), "{why}");
    assert!(
        why.contains("would_run=modify;set ipv4.dns=192.0.2.53,198.51.100.53"),
        "{why}"
    );
    assert_eq!(l.records[0].dynamic, "clear");
    assert_eq!(muts(&n), 0, "plan changes nothing");
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert_eq!(
        outcome(&r, "lan").1,
        Change::Changed,
        "{:?}",
        outcome(&r, "lan")
    );
    let m = n.lock().unwrap().mutations.clone();
    assert_eq!(m.len(), 1);
    assert_eq!(m[0][..3], ["connection", "modify", "uuid"]);
    // Undeclared fields are kept.
    let p = n.lock().unwrap().find("lan").unwrap().clone();
    assert_eq!(p["ipv4.dns-search"], "keep.example");
    assert_eq!(p["connection.autoconnect"], "no");
    assert_eq!(p["ipv4.dns"], "192.0.2.53,198.51.100.53");
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert_eq!(outcome(&r, "lan").1, Change::None, "idempotent");
    assert_eq!(muts(&n), 1);
    let a = audit(rc.model(&body).unwrap(), target(&n, net()));
    assert_eq!(
        a.resources[0].status,
        crate::audit::AuditResourceStatus::Compliant
    );
}

#[test]
fn active_true_false_and_absent() {
    let rc = Recipe::new();
    let n = nm();
    let body = nmres("lan", "name: lan, active: true");
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert_eq!(
        outcome(&r, "lan").1,
        Change::Changed,
        "{:?}",
        outcome(&r, "lan")
    );
    assert!(n.lock().unwrap().active.iter().any(|(_, d, _)| d == "eth1"));
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert_eq!(outcome(&r, "lan").1, Change::None);
    let body = nmres("lan", "name: lan, active: false");
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert_eq!(
        outcome(&r, "lan").1,
        Change::Changed,
        "{:?}",
        outcome(&r, "lan")
    );
    assert!(!n.lock().unwrap().active.iter().any(|(_, d, _)| d == "eth1"));
    let body = nmres("lan", "name: lan, state: absent");
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert_eq!(
        outcome(&r, "lan").1,
        Change::Changed,
        "{:?}",
        outcome(&r, "lan")
    );
    assert!(n.lock().unwrap().find("lan").is_none());
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert_eq!(outcome(&r, "lan").1, Change::None);
}

#[test]
fn changing_an_active_profile_without_active_says_it_is_not_reactivated() {
    let rc = Recipe::new();
    let n = nm();
    let u = n.lock().unwrap().find("lan").unwrap()["connection.uuid"].clone();
    n.lock().unwrap().activate(&u, "eth1");
    let (r, _) = run(
        rc.model(&lan_dns()).unwrap(),
        Mode::Plan,
        target(&n, net()),
        ctx(),
    );
    assert!(
        outcome(&r, "lan")
            .2
            .contains("not applied to the running device"),
        "{:?}",
        outcome(&r, "lan")
    );
}

#[test]
fn create_with_settings_then_verify() {
    let rc = Recipe::new();
    let n = nm();
    let body = nmres(
        "new",
        "name: \"db:net\", ifname: eth1, autoconnect: false, ipv4: { method: manual, addresses: [198.51.100.20/24] }, ipv6: { method: ignore }",
    );
    let (r, l) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert_eq!(
        outcome(&r, "new").1,
        Change::Changed,
        "{:?} {l:?}",
        outcome(&r, "new")
    );
    let p = n.lock().unwrap().find("db:net").unwrap().clone();
    assert_eq!(p["ipv4.addresses"], "198.51.100.20/24");
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert_eq!(
        outcome(&r, "new").1,
        Change::None,
        "escaped name observed again"
    );
}

// ---------------------------------------------------------------------------
// prechecks and observation
// ---------------------------------------------------------------------------

#[test]
fn prechecks_and_strict_observation() {
    let rc = Recipe::new();
    let body = lan_dns();
    // NetworkManager not running.
    let n = nm();
    let mut t = target(&n, net());
    t.services.insert(
        crate::nm::NM_SERVICE.into(),
        ("loaded".into(), "inactive".into(), "disabled".into()),
    );
    let (r, _) = run(rc.model(&body).unwrap(), Mode::Plan, t, ctx());
    assert!(
        outcome(&r, "lan")
            .2
            .contains("NetworkManager is not running"),
        "{:?}",
        outcome(&r, "lan")
    );
    // nmcli missing.
    let mut t = target(&n, net());
    t.executables.remove(crate::nm::NMCLI);
    let (r, _) = run(rc.model(&body).unwrap(), Mode::Plan, t, ctx());
    assert!(
        outcome(&r, "lan").2.contains("/usr/bin/nmcli is missing"),
        "{:?}",
        outcome(&r, "lan")
    );
    // Two profiles with the name.
    let n = nm();
    n.lock().unwrap().add(FakeNm::profile("lan", "eth1"));
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Plan,
        target(&n, net()),
        ctx(),
    );
    assert!(
        outcome(&r, "lan")
            .2
            .contains("2 NetworkManager profiles have the name"),
        "{:?}",
        outcome(&r, "lan")
    );
    // An unknown field in the profile output.
    let n = nm();
    let u = n.lock().unwrap().find("lan").unwrap()["connection.uuid"].clone();
    let text = crate::nm::PROFILE_FIELDS
        .iter()
        .map(|f| {
            let v = n.lock().unwrap().find("lan").unwrap()[*f].clone();
            format!("{}:{}\n", f, v)
        })
        .collect::<String>()
        + "802-1x.identity:x\n";
    assert!(text.contains(&u));
    n.lock().unwrap().raw.insert("profile".into(), text);
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    refused(&r, &n, "lan", "unexpected field \"802-1x.identity\"");
    // A bad escape in the list.
    let n = nm();
    n.lock()
        .unwrap()
        .raw
        .insert("list".into(), "la\\n:x:y\n".into());
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    refused(&r, &n, "lan", "could not be read");
    // An unknown active state.
    let n = nm();
    let u = n.lock().unwrap().find("lan").unwrap()["connection.uuid"].clone();
    n.lock()
        .unwrap()
        .raw
        .insert("active".into(), format!("lan:{u}:eth1:weird\n"));
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    refused(&r, &n, "lan", "unknown active-profile state");
    // A profile in transition.
    let n = nm();
    let u = n.lock().unwrap().find("lan").unwrap()["connection.uuid"].clone();
    n.lock()
        .unwrap()
        .active
        .push((u, "eth1".into(), "activating".into()));
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    refused(&r, &n, "lan", "in transition");
}

#[test]
fn the_scripted_networkmanager_never_succeeds_implicitly() {
    let mut n = FakeNm::default();
    for args in [
        vec!["connection", "reload"],
        vec!["general", "reload"],
        vec!["-t", "connection", "show"],
        vec!["connection", "modify", "id", "lan", "ipv4.dns", "x"],
    ] {
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let o = n.run(crate::nm::NMCLI, &a);
        assert_ne!(
            o.completion,
            crate::executor::Completion::Exited(0),
            "{args:?}"
        );
    }
    let o = n.run(crate::nm::BUSCTL, &["--system".into(), "tree".into()]);
    assert_ne!(o.completion, crate::executor::Completion::Exited(0));
}

#[test]
fn model_rules() {
    let rc = Recipe::new();
    let e = rc
        .model(&(nmres("a", "name: lan") + &nmres("b", "name: lan")))
        .unwrap_err();
    assert!(
        e.message
            .contains("conflicting ownership of NetworkManager profile"),
        "{}",
        e.message
    );
    // `mtu` and `zone` are fields since v1.22.0; other settings are not.
    let e = rc
        .model(&nmres("a", "name: lan, mac_address: 02:00:00:00:00:01"))
        .unwrap_err();
    assert!(
        e.message.contains("unknown field") && e.message.contains("mac_address"),
        "{}",
        e.message
    );
    let e = rc
        .model(&nmres("a", "name: lan, ipv4: { method: manual }"))
        .unwrap_err();
    assert!(
        e.message.contains("needs at least one address"),
        "{}",
        e.message
    );
    assert!(crate::plugin::verify::BUILTIN_RESOURCE_TYPES.contains(&"nm_connection"));
}

// ---------------------------------------------------------------------------
// management-path rules (§45.6)
// ---------------------------------------------------------------------------

fn dynamic_of(body: &str, n: &Arc<Mutex<FakeNm>>, netf: FakeNet) -> (String, Option<String>) {
    let rc = Recipe::new();
    let (r, l) = run(rc.model(body).unwrap(), Mode::Plan, target(n, netf), ctx());
    r.unwrap();
    let rec = l.records.last().unwrap();
    (rec.dynamic.clone(), rec.reason.clone())
}

#[test]
fn management_path_rules() {
    let n = nm();
    let d = |body: &str| dynamic_of(body, &n, net());
    assert_eq!(d(&lan_dns()).0, "clear", "DNS on a non-management profile");
    let (dy, why) = d(&nmres("m", "name: mgmt, ipv4: { dns: [192.0.2.53] }"));
    assert_eq!(dy, "affects");
    assert!(why.unwrap().contains("management interface eth0"));
    // Moving a profile onto the management interface.
    assert_eq!(d(&nmres("lan", "name: lan, ifname: eth0")).0, "affects");
    // Moving a management profile away.
    assert_eq!(d(&nmres("m", "name: mgmt, ifname: eth1")).0, "affects");
    // Autoconnect without an interface (created: autoconnect is assumed on).
    let (dy, why) = d(&nmres(
        "x",
        "name: x, ipv4: { method: disabled }, ipv6: { method: ignore }",
    ));
    assert_eq!(dy, "affects");
    assert!(why.unwrap().contains("autoconnect"));
    // DHCP / router advertisements.
    let (dy, why) = d(&nmres("lan", "name: lan, ipv4: { method: auto }"));
    assert_eq!(dy, "affects");
    assert!(why.unwrap().contains("automatic addressing"));
    let (dy, _) = d(&nmres("lan", "name: lan, ipv6: { method: auto }"));
    assert_eq!(dy, "affects", "IPv6 RA");
    // A gateway.
    let (dy, why) = d(&nmres(
        "lan",
        "name: lan, ipv4: { method: manual, addresses: [198.51.100.10/24], gateway: 198.51.100.1 }",
    ));
    assert_eq!(dy, "affects");
    assert!(why.unwrap().contains("gateway"));
    // A connected route containing the client address.
    let (dy, why) = d(&nmres(
        "lan",
        "name: lan, ipv4: { method: manual, addresses: [203.0.113.5/24] }",
    ));
    assert_eq!(dy, "affects");
    assert!(why.unwrap().contains("client address"));
    // Turning autoconnect on for an inactive profile with automatic
    // addressing: NetworkManager may activate it by itself.
    {
        let n2 = nm();
        let mut g = n2.lock().unwrap();
        let i = g
            .profiles
            .iter()
            .position(|p| p["connection.id"] == "lan")
            .unwrap();
        g.profiles[i].insert("ipv4.method".into(), "auto".into());
        g.profiles[i].insert("ipv4.addresses".into(), String::new());
        drop(g);
        let (dy, why) = dynamic_of(&nmres("lan", "name: lan, autoconnect: true"), &n2, net());
        assert_eq!(dy, "affects", "{why:?}");
        // The same profile with autoconnect left off: a DNS change is clear.
        assert_eq!(dynamic_of(&lan_dns(), &n2, net()).0, "clear");
    }
    // A manual address elsewhere, no gateway: clear.
    assert_eq!(
        d(&nmres(
            "lan",
            "name: lan, ipv4: { method: manual, addresses: [198.51.100.11/24] }"
        ))
        .0,
        "clear"
    );
    // Deactivating or deleting the active management profile.
    assert_eq!(d(&nmres("m", "name: mgmt, active: false")).0, "affects");
    assert_eq!(d(&nmres("m", "name: mgmt, state: absent")).0, "affects");
    // Unreadable path (no SSH_CONNECTION, as for a local target): unknown.
    let mut local = net();
    local.ssh_connection = None;
    assert_eq!(dynamic_of(&lan_dns(), &n, local).0, "unknown");
}

#[test]
fn local_target_refuses_every_change() {
    let rc = Recipe::new();
    let n = nm();
    let mut local = net();
    local.ssh_connection = None;
    let (r, _) = run(
        rc.model(&lan_dns()).unwrap(),
        Mode::Apply,
        target(&n, local),
        ctx(),
    );
    refused(&r, &n, "lan", "unknown");
}

#[test]
fn affects_without_approval_is_refused() {
    let rc = Recipe::new();
    let n = nm();
    let body = nmres("m", "name: mgmt, active: true, ipv4: { dns: [192.0.2.53] }");
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    refused(&r, &n, "m", "has no approval");
    assert!(cps(&n).is_empty());
}

#[test]
fn facts_and_registers_in_nm_connection() {
    let rc = Recipe::new();
    let n = nm();
    // A fact makes it R: apply without approval stops before contact.
    let body = nmres("m", "name: lan, ipv4: { dns: [\"{{ facts.os.id }}\"] }");
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert!(r.err().unwrap().message.contains("need an approval"));
    assert_eq!(muts(&n), 0);
    let body = "  - id: c\n    type: command\n    with: { argv: [/bin/true] }\n    register: out\n"
        .to_string()
        + &nmres(
            "m",
            "name: lan, ipv4: { dns: [\"{{ registers.out.stdout }}\"] }",
        );
    let e = rc
        .model(&body)
        .and_then(|m| run(m, Mode::Plan, target(&n, net()), ctx()).0);
    assert!(e.is_err(), "register dependent value refused");
}

// ---------------------------------------------------------------------------
// checkpoint (§45.7)
// ---------------------------------------------------------------------------

/// A management change that takes effect now: the gateway of the active
/// management profile, activated again.
fn mgmt_change(extra: &str) -> String {
    nmres(
        "m",
        &format!(
            "name: mgmt, active: true, ipv4: {{ method: manual, addresses: [192.0.2.10/24], gateway: 192.0.2.254 }}{}",
            extra
        ),
    )
}

#[test]
fn checkpoint_success_keeps_the_change() {
    let rc = Recipe::new();
    let n = nm();
    let body = mgmt_change("");
    let (_d, c, st) = approval_for(&rc, &body, || target(&n, net()));
    let (r, l) = run(rc.model(&body).unwrap(), Mode::Apply, target(&n, net()), c);
    let (ex, ch, why) = outcome(&r, "m");
    assert_eq!(
        (ex, ch),
        (Execution::Succeeded, Change::Changed),
        "{why} {l:?}"
    );
    assert!(why.contains("procedure=checkpoint"), "{why}");
    assert!(why.contains("recovery is not guaranteed"), "{why}");
    assert_eq!(cps(&n), ["create", "destroy"]);
    assert_eq!(
        n.lock().unwrap().find("mgmt").unwrap()["ipv4.gateway"],
        "192.0.2.254"
    );
    // The checkpoint covered the management device.
    let rec = n.lock().unwrap().received.clone();
    let create = rec
        .iter()
        .find(|(_, a)| a.iter().any(|x| x == "CheckpointCreate"))
        .unwrap();
    assert!(
        create
            .1
            .iter()
            .any(|x| x == "/org/freedesktop/NetworkManager/Devices/1"),
        "{create:?}"
    );
    assert!(create.1.iter().any(|x| x == "90"));
    let ev = ledger_events(&st);
    for e in [
        "checkpoint-intent",
        "checkpoint-created",
        "checkpoint-destroyed",
    ] {
        assert!(ev.contains(&e.to_string()), "{e}: {ev:?}");
    }
}

#[test]
fn checkpoint_device_set_includes_the_profile_device() {
    let rc = Recipe::new();
    let n = nm();
    // lan moves onto eth0? no: lan gets a gateway on eth1 (affects) and is
    // activated; the checkpoint covers eth0 (management) and eth1.
    let body = nmres(
        "lan",
        "name: lan, active: true, ipv4: { method: manual, addresses: [198.51.100.10/24], gateway: 198.51.100.1 }",
    );
    let (_d, c, _st) = approval_for(&rc, &body, || target(&n, net()));
    let (r, _) = run(rc.model(&body).unwrap(), Mode::Apply, target(&n, net()), c);
    assert_eq!(
        outcome(&r, "lan").1,
        Change::Changed,
        "{:?}",
        outcome(&r, "lan")
    );
    let rec = n.lock().unwrap().received.clone();
    let create = rec
        .iter()
        .find(|(_, a)| a.iter().any(|x| x == "CheckpointCreate"))
        .unwrap()
        .1
        .clone();
    assert_eq!(create[7], "2", "{create:?}");
    assert!(create.contains(&"/org/freedesktop/NetworkManager/Devices/1".to_string()));
    assert!(create.contains(&"/org/freedesktop/NetworkManager/Devices/2".to_string()));
}

#[test]
fn approved_change_that_takes_effect_later_is_refused() {
    let rc = Recipe::new();
    let n = nm();
    // No `active`: the active management profile would change only at its
    // next activation; a checkpoint cannot test that.
    let body = nmres("m", "name: mgmt, ipv4: { dns: [192.0.2.53] }");
    let (_d, c, _st) = approval_for(&rc, &body, || target(&n, net()));
    let (r, _) = run(rc.model(&body).unwrap(), Mode::Apply, target(&n, net()), c);
    refused(&r, &n, "m", "takes effect only at a later activation");
    assert!(cps(&n).is_empty());
}

#[test]
fn approved_autoconnect_without_interface_is_refused() {
    let rc = Recipe::new();
    let n = nm();
    let body = nmres(
        "x",
        "name: x, active: true, ipv4: { method: disabled }, ipv6: { method: ignore }",
    );
    let (_d, c, _st) = approval_for(&rc, &body, || target(&n, net()));
    let (r, _) = run(rc.model(&body).unwrap(), Mode::Apply, target(&n, net()), c);
    refused(&r, &n, "x", "may take another device");
    assert!(cps(&n).is_empty());
}

#[test]
fn checkpoint_unavailable_refuses_before_any_change() {
    for (what, set) in [
        ("does not offer the checkpoint methods", 0),
        ("checkpoint permission is auth", 1),
        ("creating the checkpoint was refused", 2),
    ] {
        let rc = Recipe::new();
        let n = nm();
        let body = mgmt_change("");
        let (_d, c, st) = approval_for(&rc, &body, || target(&n, net()));
        {
            let mut g = n.lock().unwrap();
            match set {
                0 => g.checkpoint_api = false,
                1 => g.permission = "auth".into(),
                _ => {
                    g.create_fails = Some((
                        1,
                        "Call failed: Not authorized to perform this operation".into(),
                    ))
                }
            }
        }
        let (r, l) = run(rc.model(&body).unwrap(), Mode::Apply, target(&n, net()), c);
        refused(&r, &n, "m", what);
        assert!(
            l.records.last().unwrap().dynamic.contains("refused"),
            "{l:?}"
        );
        let calls = cps(&n);
        assert_eq!(calls.len(), usize::from(set == 2), "{what}: {calls:?}");
        if set == 2 {
            assert!(ledger_events(&st).contains(&"checkpoint-refused".to_string()));
        }
    }
}

#[test]
fn checkpoint_without_busctl_is_refused() {
    let rc = Recipe::new();
    let n = nm();
    let body = mgmt_change("");
    let (_d, c, _st) = approval_for(&rc, &body, || target(&n, net()));
    let mut t = target(&n, net());
    t.executables.remove(crate::nm::BUSCTL);
    let (r, _) = run(rc.model(&body).unwrap(), Mode::Apply, t, c);
    refused(&r, &n, "m", "/usr/bin/busctl is missing");
}

fn failing_probe(n: &Arc<Mutex<FakeNm>>) -> FakeNet {
    let _ = n;
    let mut f = net();
    f.reconnect = Some(false);
    f
}

#[test]
fn probe_failure_rolls_back_and_verifies() {
    let rc = Recipe::new();
    let n = nm();
    let before = n.lock().unwrap().profiles.clone();
    let body = mgmt_change("");
    let (_d, c, st) = approval_for(&rc, &body, || target(&n, net()));
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, failing_probe(&n)),
        c,
    );
    let (ex, _, why) = outcome(&r, "m");
    assert_eq!(ex, Execution::Failed, "{why}");
    assert!(
        why.contains("rolled back and the previous profile and active state were verified"),
        "{why}"
    );
    assert_eq!(cps(&n), ["create", "rollback"]);
    assert_eq!(n.lock().unwrap().profiles, before, "restored");
    let ev = ledger_events(&st);
    assert!(ev.contains(&"checkpoint-rolled-back".to_string()), "{ev:?}");
    assert!(ev.contains(&"rollback-verified".to_string()), "{ev:?}");
    assert!(!ev.contains(&"checkpoint-destroyed".to_string()));
}

#[test]
fn explicit_rollback_failure_waits_for_the_timeout() {
    let rc = Recipe::new();
    let n = nm();
    let before = n.lock().unwrap().profiles.clone();
    let body = mgmt_change(", checkpoint_timeout: 30");
    let (_d, c, _st) = approval_for(&rc, &body, || target(&n, net()));
    n.lock().unwrap().rollback = FakeRollback::Fails;
    let t = target(&n, failing_probe(&n));
    let opts = RunOptions {
        mode: Mode::Apply,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t),
    };
    let e = Engine::for_tests_with_risk(rc.model(&body).unwrap(), opts, c).unwrap();
    let r = e.run();
    let (ex, _, why) = outcome(&r, "m");
    assert_eq!(ex, Execution::Failed, "{why}");
    assert!(why.contains("explicit rollback failed"), "{why}");
    assert!(
        why.contains("after the timeout the previous profile"),
        "{why}"
    );
    assert_eq!(cps(&n), ["create", "rollback", "expired"]);
    assert_eq!(n.lock().unwrap().profiles, before);
}

#[test]
fn rollback_that_restores_nothing_is_indeterminate() {
    let rc = Recipe::new();
    let n = nm();
    let body = mgmt_change("");
    let (_d, c, st) = approval_for(&rc, &body, || target(&n, net()));
    n.lock().unwrap().rollback = FakeRollback::Noop;
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, failing_probe(&n)),
        c,
    );
    let (ex, _, why) = outcome(&r, "m");
    assert_eq!(ex, Execution::Indeterminate, "{why}");
    assert!(why.contains("could not be verified"), "{why}");
    assert!(ledger_events(&st).contains(&"rollback-unverified".to_string()));
}

#[test]
fn dead_original_connection_waits_timeout_plus_15_and_verifies() {
    for (timeout, reconnect, want) in [
        (90u64, Some(true), Execution::Failed),
        (30, Some(true), Execution::Failed),
        (90, Some(false), Execution::Indeterminate),
        (90, None, Execution::Indeterminate),
    ] {
        let rc = Recipe::new();
        let n = nm();
        let before = n.lock().unwrap().profiles.clone();
        let body = mgmt_change(&format!(", checkpoint_timeout: {}", timeout));
        let (_d, c, _st) = approval_for(&rc, &body, || target(&n, net()));
        let mut f = failing_probe(&n);
        f.original_alive = Some(false);
        f.reconnect_after_wait = reconnect;
        let t = target(&n, f);
        let opts = RunOptions {
            mode: Mode::Apply,
            sudo: false,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(t),
        };
        let e = Engine::for_tests_with_risk(rc.model(&body).unwrap(), opts, c).unwrap();
        let r = e.run();
        let (ex, _, why) = outcome(&r, "m");
        assert_eq!(ex, want, "{timeout} {reconnect:?}: {why}");
        assert!(why.contains("original connection does not answer"), "{why}");
        // NetworkManager rolled back by itself at the timeout, which the
        // checkpoint was created with.
        assert_eq!(cps(&n), ["create", "expired"]);
        let rec = n.lock().unwrap().received.clone();
        let create = &rec
            .iter()
            .find(|(_, a)| a.iter().any(|x| x == "CheckpointCreate"))
            .unwrap()
            .1;
        assert_eq!(create[create.len() - 2], timeout.to_string());
        assert_eq!(n.lock().unwrap().profiles, before);
    }
}

#[test]
fn checkpoint_destroy_failure_is_rolled_back_by_the_timeout() {
    let rc = Recipe::new();
    let n = nm();
    let body = mgmt_change("");
    let (_d, c, st) = approval_for(&rc, &body, || target(&n, net()));
    n.lock().unwrap().destroy_fails = true;
    let (r, _) = run(rc.model(&body).unwrap(), Mode::Apply, target(&n, net()), c);
    let (ex, _, why) = outcome(&r, "m");
    assert_eq!(ex, Execution::Failed, "{why}");
    assert!(why.contains("could not be destroyed"), "{why}");
    assert_eq!(cps(&n), ["create", "destroy", "expired"]);
    assert!(ledger_events(&st).contains(&"checkpoint-destroy-failed".to_string()));
}

#[test]
fn failed_change_inside_the_checkpoint_is_rolled_back() {
    let rc = Recipe::new();
    let n = nm();
    let before = n.lock().unwrap().profiles.clone();
    let body = mgmt_change("");
    let (_d, c, _st) = approval_for(&rc, &body, || target(&n, net()));
    n.lock().unwrap().fail_verb.insert(
        "up".into(),
        (4, "Error: Connection activation failed.".into()),
    );
    let (r, _) = run(rc.model(&body).unwrap(), Mode::Apply, target(&n, net()), c);
    let (ex, _, why) = outcome(&r, "m");
    assert_eq!(ex, Execution::Failed, "{why}");
    assert!(why.contains("the change failed"), "{why}");
    assert_eq!(cps(&n), ["create", "rollback"]);
    assert_eq!(n.lock().unwrap().profiles, before);
}

// ---------------------------------------------------------------------------
// approvals
// ---------------------------------------------------------------------------

#[test]
fn approval_bound_to_the_observed_state() {
    let rc = Recipe::new();
    let n = nm();
    let body = mgmt_change("");
    let (_d, c, _st) = approval_for(&rc, &body, || target(&n, net()));
    // The profile changes after the approval: the change digest differs.
    {
        let mut g = n.lock().unwrap();
        let i = g
            .profiles
            .iter()
            .position(|p| p["connection.id"] == "mgmt")
            .unwrap();
        g.profiles[i].insert("ipv4.dns".into(), "192.0.2.99".into());
    }
    let (r, _) = run(rc.model(&body).unwrap(), Mode::Apply, target(&n, net()), c);
    refused(&r, &n, "m", "differs from the approved change");
    assert!(cps(&n).is_empty());
}

#[test]
fn an_approval_is_used_once() {
    let rc = Recipe::new();
    let n = nm();
    let body = mgmt_change("");
    let (_d, c, st) = approval_for(&rc, &body, || target(&n, net()));
    let id = c.approval.as_ref().unwrap()["approval_id"]
        .as_str()
        .unwrap()
        .to_string();
    let hosts: std::collections::BTreeSet<String> = ["web01".to_string()].into_iter().collect();
    st.use_for_run(std::slice::from_ref(&id), &hosts).unwrap();
    let again = st.use_for_run(&[id], &hosts);
    assert!(again.is_err(), "a second use is refused");
}

#[test]
fn a_second_connection_risk_change_in_the_same_run_is_refused() {
    let rc = Recipe::new();
    let n = nm();
    let body = lan_dns() + &nmres("lan2", "name: other, ifname: eth1, autoconnect: false, ipv4: { method: disabled }, ipv6: { method: ignore }");
    let (r, l) = run(
        rc.model(&body).unwrap(),
        Mode::Plan,
        target(&n, net()),
        ctx(),
    );
    r.unwrap();
    assert_eq!(l.records[1].dynamic, "deferred");
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    let (ex, _, why) = outcome(&r, "lan2");
    assert_ne!(ex, Execution::Succeeded, "{why}");
    assert!(why.contains("earlier connection-risk change"), "{why}");
    assert_eq!(muts(&n), 1, "only the first resource changed");
}

// ---------------------------------------------------------------------------
// independent audit 1 (B-1, B-2, B-3, N-1)
// ---------------------------------------------------------------------------

#[test]
fn activation_without_an_interface_affects_and_is_refused_even_with_an_approval() {
    // B-1: `up` of a profile without an interface lets NetworkManager pick a
    // device itself (the management NIC on a one-NIC host).
    let rc = Recipe::new();
    let n = nm();
    let body = nmres(
        "x",
        "name: x, autoconnect: false, active: true, ipv4: { method: manual, addresses: [198.51.100.20/24] }, ipv6: { method: ignore }",
    );
    let (dy, why) = dynamic_of(&body, &n, net());
    assert_eq!(dy, "affects", "{why:?}");
    assert!(why.unwrap().contains("without an interface"));
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    refused(&r, &n, "x", "has no approval");
    let (_d, c, _st) = approval_for(&rc, &body, || target(&n, net()));
    let (r, _) = run(rc.model(&body).unwrap(), Mode::Apply, target(&n, net()), c);
    refused(&r, &n, "x", "may take another device");
    assert!(cps(&n).is_empty());
}

#[test]
fn ports_and_non_ethernet_management_interfaces_are_unknown() {
    // B-2 (a): a port profile (connection.master) is not judged.
    let n = nm();
    {
        let mut g = n.lock().unwrap();
        let mut p = FakeNm::profile("br-port", "eth1");
        p.insert("connection.master".into(), "br0".into());
        p.insert("ipv4.method".into(), "disabled".into());
        p.insert("ipv6.method".into(), "ignore".into());
        let u = g.add(p);
        g.activate(&u, "eth1");
    }
    for body in [
        nmres("p", "name: br-port, active: false"),
        nmres("p", "name: br-port, state: absent"),
        nmres("p", "name: br-port, ipv4: { dns: [192.0.2.53] }"),
    ] {
        let (dy, why) = dynamic_of(&body, &n, net());
        assert_eq!(dy, "unknown", "{body}: {why:?}");
        assert!(why.unwrap().contains("port of a bridge"));
        let rc = Recipe::new();
        let (r, _) = run(
            rc.model(&body).unwrap(),
            Mode::Apply,
            target(&n, net()),
            ctx(),
        );
        refused(&r, &n, "p", "unknown");
    }
    // B-2 (b): the management address on a bridge: every change unknown,
    // also of a profile that looks unrelated.
    let n = nm();
    {
        let mut g = n.lock().unwrap();
        g.devices.push("br0".into());
        g.device_types.insert("br0".into(), "bridge".into());
    }
    let mut f = net();
    f.ip_addr = Some("5: br0    inet 192.0.2.10/24 brd 192.0.2.255 scope global br0\n".into());
    f.default_route = Some("203.0.113.9 from 192.0.2.10 via 192.0.2.1 dev br0\n".into());
    let (dy, why) = dynamic_of(&lan_dns(), &n, f.clone());
    assert_eq!(dy, "unknown", "{why:?}");
    assert!(why.unwrap().contains("br0 is a bridge device"));
    let rc = Recipe::new();
    let (r, _) = run(
        rc.model(&lan_dns()).unwrap(),
        Mode::Apply,
        target(&n, f),
        ctx(),
    );
    refused(&r, &n, "lan", "unknown");
    // Device types that cannot be read: unknown.
    let n = nm();
    n.lock().unwrap().devices.retain(|d| d != "eth0");
    let (dy, why) = dynamic_of(&lan_dns(), &n, net());
    assert_eq!(dy, "unknown");
    assert!(why.unwrap().contains("not known to NetworkManager"));
}

#[test]
fn a_profile_of_another_type_is_never_removed() {
    // B-3.
    let rc = Recipe::new();
    let n = nm();
    {
        let mut g = n.lock().unwrap();
        let mut p = FakeNm::profile("bond0", "bond0");
        p.insert("connection.type".into(), "bond".into());
        g.add(p);
    }
    let body = nmres("b", "name: bond0, state: absent");
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    refused(&r, &n, "b", "not ethernet");
    let a = audit(rc.model(&body).unwrap(), target(&n, net()));
    assert_eq!(
        a.resources[0].status,
        crate::audit::AuditResourceStatus::Error
    );
}

#[test]
fn plan_says_when_apply_would_refuse_an_approved_change() {
    // N-1: no checkpoint can test a change that takes effect later.
    let rc = Recipe::new();
    let n = nm();
    let (r, _) = run(
        rc.model(&nmres("m", "name: mgmt, ipv4: { dns: [192.0.2.53] }"))
            .unwrap(),
        Mode::Plan,
        target(&n, net()),
        ctx(),
    );
    let why = outcome(&r, "m").2;
    assert!(why.contains("checkpoint=unavailable"), "{why}");
    // A change a checkpoint can test says nothing of the kind.
    let (r, _) = run(
        rc.model(&mgmt_change("")).unwrap(),
        Mode::Plan,
        target(&n, net()),
        ctx(),
    );
    assert!(!outcome(&r, "m").2.contains("checkpoint=unavailable"));
}

#[test]
fn unreadable_device_types_are_unknown() {
    // R-1 (re-audit): the device type list cannot be read.
    let n = nm();
    n.lock()
        .unwrap()
        .raw
        .insert("devices".into(), "eth0\n".into());
    let (dy, why) = dynamic_of(&lan_dns(), &n, net());
    assert_eq!(dy, "unknown");
    assert!(why.unwrap().contains("device types could not be read"));
}

#[test]
fn a_rollback_after_a_first_command_that_failed_is_not_reported_as_changed() {
    // N-6: the first command failed, so nothing changed for certain.
    let rc = Recipe::new();
    let n = nm();
    let body = mgmt_change("");
    let (_d, c, _st) = approval_for(&rc, &body, || target(&n, net()));
    n.lock()
        .unwrap()
        .fail_verb
        .insert("modify".into(), (2, "Error: invalid property".into()));
    let (r, _) = run(rc.model(&body).unwrap(), Mode::Apply, target(&n, net()), c);
    let (ex, ch, why) = outcome(&r, "m");
    assert_eq!(ex, Execution::Failed, "{why}");
    assert_ne!(ch, Change::Changed, "{why}");
    assert!(why.contains("rolled back"), "{why}");
    assert_eq!(cps(&n), ["create", "rollback"]);
}

// ---------------------------------------------------------------------------
// P8-R2 real-host regressions (F-1 checkpoint flags, F-2 IPv6 profile form)
// ---------------------------------------------------------------------------

/// `nm()` with IPv6 settings on the management profile, so that every read
/// of it (observation, verification, the read after a rollback) contains
/// values with colons, as NetworkManager prints them unescaped.
fn nm_v6() -> Arc<Mutex<FakeNm>> {
    let n = nm();
    {
        let mut g = n.lock().unwrap();
        let p = g
            .profiles
            .iter_mut()
            .find(|p| p["connection.id"] == "mgmt")
            .unwrap();
        p.insert("ipv6.method".into(), "manual".into());
        p.insert("ipv6.addresses".into(), "2001:db8:1::10/64".into());
        p.insert("ipv6.gateway".into(), "2001:db8:1::1".into());
        p.insert("ipv6.dns".into(), "2001:db8:1::53".into());
    }
    n
}

/// The approved management change of these tests: a new IPv6 gateway on the
/// active management profile (it affects the management path).
fn mgmt_v6_change(extra: &str) -> String {
    nmres(
        "m",
        &format!(
            "name: mgmt, active: true, ipv6: {{ method: manual, addresses: [\"2001:db8:1::10/64\"], gateway: \"2001:db8:1::fe\" }}{}",
            extra
        ),
    )
}

fn create_args(n: &Arc<Mutex<FakeNm>>) -> Vec<String> {
    n.lock()
        .unwrap()
        .received
        .iter()
        .find(|(_, a)| a.iter().any(|x| x == "CheckpointCreate"))
        .map(|(_, a)| a.clone())
        .unwrap_or_default()
}

#[test]
fn f2_ipv6_profile_is_created_activated_verified_and_then_unchanged() {
    // P8-R2 B1: the profile was created and activated, but its IPv6 value
    // could not be read back (exit 6).
    let rc = Recipe::new();
    let n = nm();
    let body = nmres(
        "b1",
        "name: sinter-nm-test, ifname: eth1, autoconnect: false, active: true, ipv4: { method: manual, addresses: [198.51.100.30/24] }, ipv6: { method: manual, addresses: [\"2001:db8::30/64\"] }",
    );
    let (r, l) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    let (ex, ch, why) = outcome(&r, "b1");
    assert_eq!(
        (ex, ch),
        (Execution::Succeeded, Change::Changed),
        "{why} {l:?}"
    );
    {
        let g = n.lock().unwrap();
        let p = g.find("sinter-nm-test").unwrap();
        assert_eq!(p["ipv6.addresses"], "2001:db8::30/64");
        assert!(g
            .active
            .iter()
            .any(|(u, d, _)| *u == p["connection.uuid"] && d == "eth1"));
    }
    assert!(cps(&n).is_empty(), "the test interface needs no checkpoint");
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert_eq!(outcome(&r, "b1").1, Change::None, "{:?}", outcome(&r, "b1"));
    // Deactivate, then delete: both verified, nothing left.
    let down = nmres(
        "b1",
        "name: sinter-nm-test, ifname: eth1, autoconnect: false, active: false, ipv4: { method: manual, addresses: [198.51.100.30/24] }, ipv6: { method: manual, addresses: [\"2001:db8::30/64\"] }",
    );
    let (r, _) = run(
        rc.model(&down).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert_eq!(
        outcome(&r, "b1").1,
        Change::Changed,
        "{:?}",
        outcome(&r, "b1")
    );
    let gone = nmres("b1", "name: sinter-nm-test, state: absent");
    let (r, _) = run(
        rc.model(&gone).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert_eq!(
        outcome(&r, "b1").1,
        Change::Changed,
        "{:?}",
        outcome(&r, "b1")
    );
    assert!(n.lock().unwrap().find("sinter-nm-test").is_none());
}

#[test]
fn f2_ipv6_addresses_and_dns_are_changed_and_read_back() {
    let rc = Recipe::new();
    let n = nm();
    let body = nmres(
        "lan",
        "name: lan, ipv6: { method: manual, addresses: [\"2001:db8::10/64\"], dns: [\"2001:db8::53\", \"2001:db8::54\"] }",
    );
    let (r, l) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    let (ex, ch, why) = outcome(&r, "lan");
    assert_eq!(
        (ex, ch),
        (Execution::Succeeded, Change::Changed),
        "{why} {l:?}"
    );
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert_eq!(
        outcome(&r, "lan").1,
        Change::None,
        "{:?}",
        outcome(&r, "lan")
    );
}

#[test]
fn f2_a_profile_value_with_a_backslash_is_refused_before_any_change() {
    let rc = Recipe::new();
    let n = nm();
    let p = n.lock().unwrap().find("lan").unwrap().clone();
    let text: String = crate::nm::PROFILE_FIELDS
        .iter()
        .map(|f| {
            let v = if *f == "connection.id" {
                "l\\:an".to_string()
            } else {
                p[*f].clone()
            };
            format!("{}:{}\n", f, v)
        })
        .collect();
    n.lock().unwrap().raw.insert("profile".into(), text);
    let (r, _) = run(
        rc.model(&lan_dns()).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    let (ex, ch, why) = outcome(&r, "lan");
    assert_ne!(ex, Execution::Succeeded, "{why}");
    assert_eq!(ch, Change::None);
    assert!(why.contains("backslash"), "{why}");
    assert_eq!(muts(&n), 0);
}

#[test]
fn f1_approved_change_runs_in_a_checkpoint_with_flags_2_on_the_named_device_only() {
    // P8-R2 M-CP/B5: flags 6 with a device list was refused by
    // NetworkManager, so every checkpointed change was refused.
    let rc = Recipe::new();
    let n = nm_v6();
    let body = mgmt_v6_change("");
    let (_d, c, st) = approval_for(&rc, &body, || target(&n, net()));
    let (r, l) = run(rc.model(&body).unwrap(), Mode::Apply, target(&n, net()), c);
    let (ex, ch, why) = outcome(&r, "m");
    assert_eq!(
        (ex, ch),
        (Execution::Succeeded, Change::Changed),
        "{why} {l:?}"
    );
    assert_eq!(cps(&n), ["create", "destroy"]);
    let a = create_args(&n);
    assert_eq!(
        a[6..],
        [
            "aouu",
            "1",
            "/org/freedesktop/NetworkManager/Devices/1",
            "90",
            "2"
        ],
        "exactly the management device, never an empty (all-device) list"
    );
    assert_eq!(n.lock().unwrap().checkpoint_flags, 2);
    assert_eq!(
        n.lock().unwrap().find("mgmt").unwrap()["ipv6.gateway"],
        "2001:db8:1::fe"
    );
    let ev = ledger_events(&st);
    assert!(ev.contains(&"checkpoint-destroyed".to_string()), "{ev:?}");
    // Observed again: unchanged, no checkpoint and no approval needed.
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert_eq!(outcome(&r, "m").1, Change::None, "{:?}", outcome(&r, "m"));
    assert_eq!(cps(&n), ["create", "destroy"]);
}

#[test]
fn f1_f2_checkpointed_ipv6_change_rollbacks_are_verified_and_classified() {
    // (rollback mode, NetworkManager timeout reached, expected execution,
    // expected checkpoint calls, profiles restored).
    for (mode, want, calls, restored) in [
        (
            FakeRollback::Works,
            Execution::Failed,
            vec!["create", "rollback"],
            true,
        ),
        (
            FakeRollback::Fails,
            Execution::Failed,
            vec!["create", "rollback", "expired"],
            true,
        ),
        (
            FakeRollback::Noop,
            Execution::Indeterminate,
            vec!["create", "rollback"],
            false,
        ),
    ] {
        let rc = Recipe::new();
        let n = nm_v6();
        let before = n.lock().unwrap().profiles.clone();
        let body = mgmt_v6_change(", checkpoint_timeout: 30");
        let (_d, c, st) = approval_for(&rc, &body, || target(&n, net()));
        n.lock().unwrap().rollback = mode;
        let (r, _) = run(
            rc.model(&body).unwrap(),
            Mode::Apply,
            target(&n, failing_probe(&n)),
            c,
        );
        let (ex, _, why) = outcome(&r, "m");
        // Never Succeeded: exit 5 (Failed) after a verified rollback, exit 6
        // (Indeterminate) when the previous state could not be verified.
        assert_eq!(ex, want, "{mode:?}: {why}");
        assert_eq!(cps(&n), calls, "{mode:?}");
        assert_eq!(n.lock().unwrap().profiles == before, restored, "{mode:?}");
        assert_eq!(create_args(&n).last().map(|s| s.as_str()), Some("2"));
        let ev = ledger_events(&st);
        if restored {
            assert!(
                ev.contains(&"rollback-verified".to_string()),
                "{mode:?}: {ev:?}"
            );
            assert!(why.contains("previous profile"), "{mode:?}: {why}");
        } else {
            assert!(
                ev.contains(&"rollback-unverified".to_string()),
                "{mode:?}: {ev:?}"
            );
        }
        assert!(
            n.lock().unwrap().checkpoint.is_none(),
            "{mode:?}: no checkpoint left"
        );
    }
}

#[test]
fn f1_a_profile_created_inside_the_checkpoint_is_removed_by_the_rollback() {
    // A new profile on the management device, activated (affects): the
    // rollback removes it only because of DELETE_NEW_CONNECTIONS (0x2).
    let rc = Recipe::new();
    let n = nm_v6();
    let before = n.lock().unwrap().profiles.clone();
    let body = nmres(
        "c1",
        "name: sinter-nm-c1, ifname: eth0, autoconnect: false, active: true, ipv4: { method: auto }, ipv6: { method: manual, addresses: [\"2001:db8:1::20/64\"] }",
    );
    let (_d, c, st) = approval_for(&rc, &body, || target(&n, net()));
    let (r, l) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, failing_probe(&n)),
        c,
    );
    let (ex, _, why) = outcome(&r, "c1");
    assert_eq!(ex, Execution::Failed, "{why} {l:?}");
    assert_eq!(cps(&n), ["create", "rollback"]);
    assert!(
        n.lock().unwrap().find("sinter-nm-c1").is_none(),
        "removed by the rollback"
    );
    assert_eq!(n.lock().unwrap().profiles, before);
    assert!(ledger_events(&st).contains(&"rollback-verified".to_string()));
}

#[test]
fn f1_networkmanager_refusing_the_checkpoint_changes_nothing() {
    let rc = Recipe::new();
    let n = nm_v6();
    let before = n.lock().unwrap().profiles.clone();
    let body = mgmt_v6_change("");
    let (_d, c, st) = approval_for(&rc, &body, || target(&n, net()));
    n.lock().unwrap().create_fails = Some((
        1,
        "Call failed: the DISCONNECT_NEW_DEVICES flag can only be used with an empty device list"
            .into(),
    ));
    let (r, _) = run(rc.model(&body).unwrap(), Mode::Apply, target(&n, net()), c);
    refused(&r, &n, "m", "creating the checkpoint was refused");
    assert_eq!(n.lock().unwrap().profiles, before);
    assert!(ledger_events(&st).contains(&"checkpoint-refused".to_string()));
}

// ---------------------------------------------------------------------------
// v1.22.0: mtu and zone
// ---------------------------------------------------------------------------

/// The `-f` field list of every profile read in an audit.
fn profile_field_lists(a: &crate::audit::AuditReport) -> Vec<String> {
    a.commands
        .iter()
        .filter(|c| c.args.iter().any(|x| x == "show") && c.args.iter().any(|x| x == "uuid"))
        .filter_map(|c| {
            let i = c.args.iter().position(|x| x == "-f")?;
            c.args.get(i + 1).cloned()
        })
        .collect()
}

#[test]
fn mtu_and_zone_plan_apply_audit_agree() {
    let rc = Recipe::new();
    let n = nm();
    let body = nmres("lan", "name: lan, mtu: 9000, zone: internal");
    let a = audit(rc.model(&body).unwrap(), target(&n, net()));
    assert_eq!(
        a.resources[0].status,
        crate::audit::AuditResourceStatus::Drift
    );
    let dims: Vec<&str> = a.resources[0]
        .details
        .iter()
        .map(|d| d.dimension.as_str())
        .collect();
    assert_eq!(dims, ["mtu", "zone"]);
    // The two settings are read only because they are declared.
    assert_eq!(
        profile_field_lists(&a),
        [format!(
            "{},802-3-ethernet.mtu,connection.zone",
            crate::nm::PROFILE_FIELDS.join(",")
        )]
    );
    let (r, l) = run(
        rc.model(&body).unwrap(),
        Mode::Plan,
        target(&n, net()),
        ctx(),
    );
    let (ex, ch, why) = outcome(&r, "lan");
    assert_eq!((ex, ch), (Execution::Succeeded, Change::Changed), "{why}");
    assert!(
        why.contains("would_run=modify;set 802-3-ethernet.mtu=9000;set connection.zone=internal"),
        "{why}"
    );
    assert_eq!(
        l.records[0].dynamic, "clear",
        "not the management interface"
    );
    assert_eq!(muts(&n), 0);
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert_eq!(
        outcome(&r, "lan").1,
        Change::Changed,
        "{:?}",
        outcome(&r, "lan")
    );
    let p = n.lock().unwrap().find("lan").unwrap().clone();
    assert_eq!(p["802-3-ethernet.mtu"], "9000");
    assert_eq!(p["connection.zone"], "internal");
    assert_eq!(p["ipv4.dns-search"], "keep.example", "undeclared kept");
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert_eq!(outcome(&r, "lan").1, Change::None, "idempotent");
    assert_eq!(muts(&n), 1);
    let a = audit(rc.model(&body).unwrap(), target(&n, net()));
    assert_eq!(
        a.resources[0].status,
        crate::audit::AuditResourceStatus::Compliant
    );
    // zone "" removes the zone.
    let body = nmres("lan", "name: lan, zone: \"\"");
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    assert_eq!(
        outcome(&r, "lan").1,
        Change::Changed,
        "{:?}",
        outcome(&r, "lan")
    );
    assert_eq!(
        n.lock().unwrap().find("lan").unwrap()["connection.zone"],
        ""
    );
    // A created profile carries both settings in `connection add`.
    let n2 = nm();
    let body = nmres("x", "name: x, ifname: eth1, autoconnect: false, mtu: 1400, zone: dmz, ipv4: { method: disabled }, ipv6: { method: ignore }");
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n2, net()),
        ctx(),
    );
    assert_eq!(
        outcome(&r, "x").1,
        Change::Changed,
        "{:?}",
        outcome(&r, "x")
    );
    let p = n2.lock().unwrap().find("x").unwrap().clone();
    assert_eq!(p["802-3-ethernet.mtu"], "1400");
    assert_eq!(p["connection.zone"], "dmz");
}

#[test]
fn a_recipe_without_mtu_or_zone_reads_and_summarizes_as_before() {
    let rc = Recipe::new();
    let n = nm();
    let a = audit(rc.model(&lan_dns()).unwrap(), target(&n, net()));
    assert_eq!(
        profile_field_lists(&a),
        [crate::nm::PROFILE_FIELDS.join(",")]
    );
    // The observed summary (change digest, approval prompt) names neither.
    let spec_body = lan_dns();
    let (r, l) = run(
        rc.model(&spec_body).unwrap(),
        Mode::Plan,
        target(&n, net()),
        ctx(),
    );
    r.unwrap();
    let rec = format!("{:?}", l.records);
    assert!(!rec.contains("mtu") && !rec.contains("zone"), "{rec}");
}

#[test]
fn mtu_and_zone_on_the_management_interface_need_the_checkpoint_path() {
    let n = nm();
    for with in ["name: mgmt, mtu: 1400", "name: mgmt, zone: drop"] {
        let (dy, why) = dynamic_of(&nmres("m", with), &n, net());
        assert_eq!(dy, "affects", "{with}");
        assert!(why.unwrap().contains("management interface eth0"), "{with}");
    }
    let rc = Recipe::new();
    // Without an approval: refused before any change.
    let body = nmres("m", "name: mgmt, active: true, mtu: 1400");
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, net()),
        ctx(),
    );
    refused(&r, &n, "m", "has no approval");
    assert!(cps(&n).is_empty());
    // Approved but taking effect only at a later activation: refused.
    let later = nmres("m", "name: mgmt, mtu: 1400");
    let (_d, c, _st) = approval_for(&rc, &later, || target(&n, net()));
    let (r, _) = run(rc.model(&later).unwrap(), Mode::Apply, target(&n, net()), c);
    refused(&r, &n, "m", "takes effect only at a later activation");
    assert!(cps(&n).is_empty());
    // Approved and taking effect now: inside a checkpoint.
    let (_d, c, _st) = approval_for(&rc, &body, || target(&n, net()));
    let (r, _) = run(rc.model(&body).unwrap(), Mode::Apply, target(&n, net()), c);
    let (ex, ch, why) = outcome(&r, "m");
    assert_eq!((ex, ch), (Execution::Succeeded, Change::Changed), "{why}");
    assert!(why.contains("procedure=checkpoint"), "{why}");
    assert_eq!(cps(&n), ["create", "destroy"]);
    assert_eq!(
        n.lock().unwrap().find("mgmt").unwrap()["802-3-ethernet.mtu"],
        "1400"
    );
}

#[test]
fn a_failed_probe_rolls_back_an_mtu_change() {
    let rc = Recipe::new();
    let n = nm();
    let body = nmres("m", "name: mgmt, active: true, mtu: 1400");
    let (_d, c, _st) = approval_for(&rc, &body, || target(&n, net()));
    let (r, _) = run(
        rc.model(&body).unwrap(),
        Mode::Apply,
        target(&n, failing_probe(&n)),
        c,
    );
    let (ex, _, why) = outcome(&r, "m");
    assert_ne!(ex, Execution::Succeeded, "{why}");
    assert_eq!(
        n.lock().unwrap().find("mgmt").unwrap()["802-3-ethernet.mtu"],
        "auto",
        "rolled back: {why}"
    );
}

#[test]
fn mtu_and_zone_declarations_are_checked() {
    let rc = Recipe::new();
    for with in [
        "name: lan, mtu: 67",
        "name: lan, mtu: 65536",
        "name: lan, mtu: \"1500\"",
        "name: lan, mtu: true",
        "name: lan, mtu: 0",
        "name: lan, zone: -public",
        "name: lan, zone: \"a b\"",
        "name: lan, zone: \"zone;x\"",
        "name: lan, zone: 1",
    ] {
        let e = rc.model(&nmres("lan", with)).unwrap_err();
        assert!(
            e.message.contains("mtu") || e.message.contains("zone"),
            "{with}: {}",
            e.message
        );
    }
    let long = format!("name: lan, zone: {}", "z".repeat(33));
    assert!(rc.model(&nmres("lan", &long)).is_err());
    for with in [
        "name: lan, mtu: 68",
        "name: lan, mtu: 65535",
        "name: lan, zone: public",
        "name: lan, zone: \"\"",
    ] {
        rc.model(&nmres("lan", with)).unwrap();
    }
}

#[test]
fn observed_mtu_and_zone_forms_are_strict() {
    let base: String = crate::nm::PROFILE_FIELDS
        .iter()
        .map(|f| {
            let v = match *f {
                "connection.id" => "lan",
                "connection.uuid" => "00000000-0000-4000-8000-000000000001",
                "connection.type" => crate::nm::ETHERNET_SETTING,
                "connection.autoconnect" => "yes",
                "ipv4.method" | "ipv6.method" => "auto",
                _ => "",
            };
            format!("{f}:{v}\n")
        })
        .collect();
    let extra = [crate::nm::MTU_SETTING, crate::nm::ZONE_SETTING];
    let parse = |mtu: &str, zone: &str| {
        crate::nm::parse_profile_with(
            &format!("{base}802-3-ethernet.mtu:{mtu}\nconnection.zone:{zone}\n"),
            &extra,
        )
    };
    let p = parse("auto", "").unwrap();
    assert_eq!(
        (p.mtu.as_deref(), p.zone.as_deref()),
        (Some("auto"), Some(""))
    );
    let p = parse("9000", "internal").unwrap();
    assert_eq!(
        (p.mtu.as_deref(), p.zone.as_deref()),
        (Some("9000"), Some("internal"))
    );
    for (m, z) in [
        ("01500", ""),
        ("1500 ", ""),
        ("65536", ""),
        ("", ""),
        ("auto", "a b"),
    ] {
        assert!(parse(m, z).is_err(), "{m:?} {z:?}");
    }
    // A missing declared field is an error; an extra undeclared one too.
    assert!(crate::nm::parse_profile_with(&base, &extra).is_err());
    assert!(crate::nm::parse_profile(&format!("{base}802-3-ethernet.mtu:auto\n")).is_err());
    let p = crate::nm::parse_profile(&base).unwrap();
    assert_eq!((p.mtu, p.zone), (None, None));
}
