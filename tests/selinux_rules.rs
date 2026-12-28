//! `selinux_fcontext` and `selinux_port` against the scripted in-process
//! target (v1.25.0, design `v1.25.0/r1-features-accounts-selinux.md` §2).
//!
//! They prove Sinter's own decisions, argv and order. The scripted `semanage`
//! and `restorecon` answer as measured on Rocky Linux 9 and 10; what the real
//! tools, the policy and a confined service do is checked on real hosts, not
//! here.
#![cfg(unix)]

mod common;

use common::*;
use sinter::audit::{AuditReport, AuditResourceStatus};
use sinter::engine::{AgentSource, Engine, Mode, RunOptions, RunReport, SshSpec, TargetSpec};
use sinter::executor::FakeTarget;
use sinter::fake_el::FakeChange;
use sinter::fake_host::FakeRead;
use sinter::result::{Change, DiffBody, Execution, ResourceResult, Verification};
use std::path::{Path, PathBuf};

const WEB: &str = "target: \"/srv/web(/.*)?\", setype: httpd_sys_content_t";
const VAR: &str = "system_u:object_r:var_t:s0";
/// [`VAR`] with its final NUL, as `getfattr -e base64` prints it.
const VAR_XATTR: &str = "0sc3lzdGVtX3U6b2JqZWN0X3I6dmFyX3Q6czAA";

fn recipe(label: &str, type_: &str, with: &str) -> PathBuf {
    write_recipe(
        &trusted_root(label),
        "r.yaml",
        &format!("version: 1\nresources:\n  - id: s\n    type: {type_}\n    with: {{ {with} }}\n"),
    )
}

fn load_err(label: &str, type_: &str, with: &str) -> String {
    match sinter::model::load_model(&recipe(label, type_, with)) {
        Ok(_) => panic!("{with}: accepted"),
        Err(e) => e.message,
    }
}

/// Rocky Linux 9 as root, enforcing, with these local rules.
fn fake(fcontexts: &str, ports: &str) -> FakeTarget {
    FakeTarget::rocky9()
        .with_fake_fs()
        .as_root()
        .with_selinux_rules("Enforcing", fcontexts, ports)
}

/// `/srv/web` with a file and a link out of it, all with the type `var_t`.
fn web(fcontexts: &str) -> FakeTarget {
    let mut t = fake(fcontexts, "")
        .with_fs_dir("/srv")
        .with_fs_dir("/srv/web");
    let fs = t.fs.as_mut().unwrap();
    fs.put_file("/srv/web/index.html", b"x", 0o644, 0, 0);
    fs.put_symlink("/srv/web/out", "/etc/selinux/config", 0, 0);
    for p in ["/srv/web", "/srv/web/index.html", "/srv/web/out"] {
        t = t.with_policy_label(p, VAR);
        let fs = t.fs.as_mut().unwrap();
        fs.xattrs
            .entry(p.to_string())
            .or_default()
            .insert("security.selinux".to_string(), VAR_XATTR.to_string());
    }
    t
}

fn calls(t: &FakeTarget) -> Vec<String> {
    t.el()
        .lock()
        .unwrap()
        .osbase
        .semanage_calls
        .iter()
        .map(|c| c.join(" "))
        .collect()
}

fn one(rep: &RunReport) -> &ResourceResult {
    find(rep, "s")
}

fn why(rep: &RunReport) -> String {
    one(rep).reason.clone().unwrap_or_default()
}

fn go(r: &Path, mode: Mode, t: FakeTarget, ssh: Option<SshSpec>) -> Result<RunReport, String> {
    let opts = RunOptions {
        mode,
        sudo: false,
        target: TargetSpec { ssh },
        verbose: false,
        fault: None,
        fake_target: Some(t),
    };
    let model = sinter::model::load_model(r).unwrap();
    Engine::new(model, opts)
        .and_then(|e| e.run())
        .map_err(|e| e.message)
}

fn plan(r: &Path, t: FakeTarget) -> RunReport {
    go(r, Mode::Plan, t, None).unwrap()
}

fn apply(r: &Path, t: FakeTarget) -> RunReport {
    go(r, Mode::Apply, t, None).unwrap()
}

fn audit(r: &Path, t: FakeTarget) -> AuditReport {
    let opts = RunOptions {
        mode: Mode::Plan,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(t),
    };
    let model = sinter::model::load_model(r).unwrap();
    sinter::audit::run_audit(Engine::new(model, opts).unwrap()).unwrap()
}

/// Why a run did not succeed; nothing was changed by it.
fn failure(r: &Path, mode: Mode, t: &FakeTarget, ssh: Option<SshSpec>) -> String {
    let text = match go(r, mode, t.clone(), ssh) {
        Err(e) => e,
        Ok(rep) => {
            assert_ne!(one(&rep).execution, Execution::Succeeded, "{:?}", one(&rep));
            assert_eq!(one(&rep).change, Change::None, "{:?}", one(&rep));
            why(&rep)
        }
    };
    assert!(calls(t).is_empty(), "{:?}", calls(t));
    text
}

/// Refused in plan, apply and audit, with `want`, and without a change.
fn refused(r: &Path, t: &FakeTarget, want: &str) {
    for mode in [Mode::Plan, Mode::Apply] {
        let text = failure(r, mode, t, None);
        assert!(text.contains(want), "{mode:?}: {text}");
    }
    let a = audit(r, t.clone());
    assert_eq!(
        a.resources[0].status,
        AuditResourceStatus::Error,
        "{:?}",
        a.resources[0]
    );
    assert!(calls(t).is_empty(), "{:?}", calls(t));
}

#[test]
fn a_port_rule_is_added_changed_and_removed() {
    let r = recipe("sp-add", "selinux_port", "port: 8181, setype: http_port_t");
    let t = fake("", "");
    let p = plan(&r, t.clone());
    assert!(
        matches!(&one(&p).diff.as_ref().unwrap().body, DiffBody::Summary { current, desired }
        if current == "no local rule" && desired == "local rule: http_port_t")
    );
    assert!(calls(&t).is_empty());
    assert_eq!(
        audit(&r, t.clone()).resources[0].status,
        AuditResourceStatus::Drift
    );
    let rep = apply(&r, t.clone());
    assert_eq!(
        (one(&rep).change, one(&rep).verification),
        (Change::Changed, Verification::Verified)
    );
    assert_eq!(calls(&t), ["port -a -t http_port_t -p tcp 8181"]);

    let had = "portcon tcp 8181 system_u:object_r:http_port_t:s0\n";
    let t = fake("", had);
    assert_success(&apply(&r, t.clone()));
    assert_eq!(
        audit(&r, t.clone()).resources[0].status,
        AuditResourceStatus::Compliant
    );
    assert!(calls(&t).is_empty());

    let t = fake("", "portcon tcp 8181 system_u:object_r:ntop_port_t:s0\n");
    assert_success(&apply(&r, t.clone()));
    assert_eq!(calls(&t), ["port -m -t http_port_t -p tcp 8181"]);

    // A range: set, read back as libsemanage writes it, unchanged, removed.
    let range = "port: \"28100-28110\", protocol: udp";
    let r = recipe(
        "sp-range",
        "selinux_port",
        &format!("{range}, setype: http_port_t"),
    );
    let t = fake("", "");
    assert_success(&apply(&r, t.clone()));
    assert_eq!(calls(&t), ["port -a -t http_port_t -p udp 28100-28110"]);
    let there = "portcon udp 28100 - 28110 system_u:object_r:http_port_t:s0\n";
    let t = fake("", there);
    assert_success(&apply(&r, t.clone()));
    assert!(calls(&t).is_empty());
    let gone = recipe(
        "sp-range-del",
        "selinux_port",
        &format!("{range}, state: absent"),
    );
    assert_success(&apply(&gone, t.clone()));
    assert_eq!(calls(&t), ["port -d -p udp 28100-28110"]);
    // Another port on a host that has a local range.
    let r = recipe(
        "sp-beside",
        "selinux_port",
        "port: 8181, setype: http_port_t",
    );
    assert_success(&apply(&r, fake("", there)));

    let gone = recipe("sp-del", "selinux_port", "port: 8181, state: absent");
    let t = fake("", had);
    assert_success(&apply(&gone, t.clone()));
    assert_eq!(calls(&t), ["port -d -p tcp 8181"]);
    // Without a local rule nothing is removed, also not one of the policy.
    for port in ["8181", "80"] {
        let gone = recipe(
            "sp-del2",
            "selinux_port",
            &format!("port: {port}, state: absent"),
        );
        let t = fake("", "");
        assert_success(&apply(&gone, t.clone()));
        assert!(calls(&t).is_empty());
    }
}

#[test]
fn ports_of_the_policy_are_not_covered() {
    // The policy has it already.
    for port in ["80", "9000"] {
        let r = recipe(
            "sp-same",
            "selinux_port",
            &format!("port: {port}, setype: http_port_t"),
        );
        let t = fake("", "");
        let rep = apply(&r, t.clone());
        assert_eq!(one(&rep).change, Change::None);
        assert!(one(&rep)
            .notes
            .iter()
            .any(|n| n.contains("the policy itself has this rule")));
        assert!(calls(&t).is_empty());
    }
    for port in ["8080", "\"8079-8081\"", "10005", "22"] {
        let r = recipe(
            "sp-other",
            "selinux_port",
            &format!("port: {port}, setype: http_port_t"),
        );
        refused(&r, &fake("", ""), "the policy itself gives");
    }
    // The same port of another protocol is another port.
    let r = recipe(
        "sp-udp",
        "selinux_port",
        "port: 8080, protocol: udp, setype: http_port_t",
    );
    assert_success(&apply(&r, fake("", "")));
    let r = recipe(
        "sp-over",
        "selinux_port",
        "port: \"8180-8190\", setype: http_port_t",
    );
    refused(
        &r,
        &fake("", "portcon tcp 8181 system_u:object_r:http_port_t:s0\n"),
        "overlaps",
    );
}

#[test]
fn the_port_of_sshd_is_kept_over_ssh_only() {
    let local = "portcon tcp 2222 system_u:object_r:ssh_port_t:s0\n";
    for with in [
        "port: 2222, state: absent",
        "port: 2222, setype: http_port_t",
    ] {
        let r = recipe("sp-ssh", "selinux_port", with);
        let t = fake("", local);
        let text = failure(&r, Mode::Apply, &t, ssh());
        assert!(text.contains("sshd could not listen"), "{text}");
        let t = fake("", local);
        assert_success(&apply(&r, t.clone()));
        assert_eq!(calls(&t).len(), 1);
    }
}

fn ssh() -> Option<SshSpec> {
    Some(SshSpec {
        host: "192.0.2.7".into(),
        port: 2222,
        user: "deploy".into(),
        known_hosts: PathBuf::from("/nonexistent/known_hosts"),
        identity_files: Vec::new(),
        host_key_alias: None,
        agent: AgentSource::Disabled,
        identities_only: false,
    })
}

#[test]
fn a_file_context_rule_is_added_changed_and_removed() {
    let r = recipe("sf-add", "selinux_fcontext", WEB);
    let t = fake("", "");
    assert_success(&plan(&r, t.clone()));
    assert!(calls(&t).is_empty());
    assert_success(&apply(&r, t.clone()));
    assert_eq!(
        calls(&t),
        ["fcontext -a -f a -t httpd_sys_content_t /srv/web(/.*)?"]
    );

    let local = "/srv/web(/.*)?    system_u:object_r:etc_t:s0\n";
    let t = fake(local, "");
    let a = audit(&r, t.clone());
    assert_eq!(a.resources[0].details[0].dimension, "rule");
    assert_success(&apply(&r, t.clone()));
    assert_eq!(
        calls(&t),
        ["fcontext -m -f a -t httpd_sys_content_t /srv/web(/.*)?"]
    );

    let gone = recipe(
        "sf-del",
        "selinux_fcontext",
        "target: \"/srv/web(/.*)?\", state: absent",
    );
    let t = fake(local, "");
    assert_success(&apply(&gone, t.clone()));
    assert_eq!(calls(&t), ["fcontext -d -f a /srv/web(/.*)?"]);
    // The rule of the policy stays.
    let gone = recipe(
        "sf-del2",
        "selinux_fcontext",
        "target: \"/var/www(/.*)?\", state: absent",
    );
    let t = fake("", "");
    assert_success(&apply(&gone, t.clone()));
    assert!(calls(&t).is_empty());
}

#[test]
fn file_rules_of_the_policy_are_not_covered() {
    let www = |ty: &str, more: &str| {
        recipe(
            "sf-pol",
            "selinux_fcontext",
            &format!("target: \"/var/www(/.*)?\", setype: {ty}{more}"),
        )
    };
    let t = fake("", "");
    let rep = apply(&www("httpd_sys_content_t", ""), t.clone());
    assert_eq!(one(&rep).change, Change::None);
    assert!(calls(&t).is_empty());
    refused(
        &www("etc_t", ""),
        &fake("", ""),
        "the policy itself has a rule for exactly this target",
    );
    // For one file type it would cover the rule for all of them (M-2).
    refused(
        &www("etc_t", ", file_type: file"),
        &fake("", ""),
        "cover 1 rule(s) of the policy with another type, for example /var/www(/.*)? (httpd_sys_content_t)",
    );
    let r = recipe(
        "sf-eq",
        "selinux_fcontext",
        "target: \"/usr/lib64/app(/.*)?\", setype: lib_t",
    );
    refused(&r, &fake("", ""), "below /usr/lib instead");
}

fn target(label: &str, target: &str, more: &str) -> PathBuf {
    let with = format!("target: '{target}', setype: samba_share_t{more}");
    recipe(label, "selinux_fcontext", &with)
}

/// Review finding M-2: a local rule goes before every pattern of the policy,
/// so what lies in its target must not be of another type.
#[test]
fn a_rule_over_rules_of_the_policy_is_refused() {
    let home = |shell: &str| fake("", "").with_user("app", 990, 990, "/srv/app", shell);
    for (p, want) in [
        ("/home/admin(/.*)?", "/home/[^/]+/\\.ssh(/.*)? (ssh_home_t)"),
        (
            "/home/a[a-z]+(/.*)?",
            "/home/[^/]+/\\.ssh(/.*)? (ssh_home_t)",
        ),
        (
            "/var/lib/pg(/.*)?",
            "2 rule(s) of the policy with another type",
        ),
    ] {
        refused(&target("sf-in", p, ""), &fake("", ""), want);
        if !p.contains('[') {
            refused(
                &target("sf-in-r", p, ", relabel: true"),
                &fake("", ""),
                want,
            );
        }
    }
    // Exactly a rule for home directories, with its own type: nothing to do.
    let same = recipe(
        "sf-homes",
        "selinux_fcontext",
        "target: '/home/[^/]+/.+', setype: user_home_t",
    );
    let t = fake("", "");
    assert_success(&apply(&same, t.clone()));
    assert!(calls(&t).is_empty());
    // The home of an account that can log in, or that has keys.
    let key = "the account app could no longer log in with a key";
    let r = target("sf-home", "/srv/app(/.*)?", "");
    refused(&r, &home("/bin/bash"), key);
    assert_success(&apply(&r, home("/usr/sbin/nologin")));
    let keys = home("/usr/sbin/nologin")
        .with_fs_dir("/srv")
        .with_fs_dir("/srv/app")
        .with_fs_dir("/srv/app/.ssh");
    refused(&r, &keys, key);
    assert_success(&apply(
        &target("sf-home-d", "/srv/app/data(/.*)?", ""),
        home("/bin/bash"),
    ));
    // Also when the local rule is there already: it is no "unchanged".
    let there = "/var/lib/pg(/.*)?    system_u:object_r:samba_share_t:s0\n";
    refused(
        &target("sf-there", "/var/lib/pg(/.*)?", ""),
        &fake(there, ""),
        "2 rule(s)",
    );
    let gone = recipe(
        "sf-there-del",
        "selinux_fcontext",
        "target: '/var/lib/pg(/.*)?', state: absent",
    );
    let t = fake(there, "");
    assert_success(&apply(&gone, t.clone()));
    assert_eq!(calls(&t), ["fcontext -d -f a /var/lib/pg(/.*)?"]);
}

/// Review finding L-5: `.` is any character, also in a name.
#[test]
fn a_dot_that_reaches_a_rule_is_refused_with_the_hint() {
    for p in ["/var/lib/p.(/.*)?", "/home/bob/.ss.(/.*)?"] {
        let r = "target: '".to_string() + p + "', setype: samba_share_t";
        if p.contains(".ss.") {
            let m = load_err("sf-dot-l", "selinux_fcontext", &r);
            assert!(m.contains("a .ssh directory"), "{m}");
            assert!(m.contains("write `\\.` for a dot"), "{m}");
            continue;
        }
        let r = recipe("sf-dot", "selinux_fcontext", &r);
        refused(&r, &fake("", ""), "write `\\.` for a dot");
        refused(
            &r,
            &fake("", ""),
            "2 rule(s) of the policy with another type",
        );
    }
    let r = target("sf-dot-ok", "/var/lib/p\\.(/.*)?", "");
    assert_success(&apply(&r, fake("", "")));
}

#[test]
fn ordinary_targets_stay_possible() {
    for p in [
        "/srv/www(/.*)?",
        "/opt/app/data(/.*)?",
        "/etc/app.conf",
        "/etc/app\\.conf",
        "/srv/app.d/x",
        "/home/admin/app.d(/.*)?",
        "/var/lib/app(/.*)?",
        "/home/admin/app(/.*)?",
        "/data/web(/.*)?",
    ] {
        let t = fake("", "");
        let rep = apply(&target("sf-ok", p, ""), t.clone());
        assert_success(&rep);
        assert_eq!(calls(&t).len(), 1, "{p}");
        // What gives way is said.
        let said = one(&rep).notes.iter().any(|n| n.contains("at any place"));
        assert_eq!(said, p == "/srv/www(/.*)?", "{p}");
    }
}

/// What the policy says cannot be told: no rule is set.
#[test]
fn an_unknown_policy_is_never_harmless() {
    let dir = "/etc/selinux/targeted/contexts/files";
    let r = target("sf-unk", "/data/web(/.*)?", "");
    for f in ["file_contexts", "file_contexts.homedirs"] {
        let mut t = fake("", "");
        t.fs.as_mut().unwrap().nodes.remove(&format!("{dir}/{f}"));
        refused(&r, &t, "could not be observed");
    }
    let mut t = fake("", "");
    let odd = b"/opt/x{2}/.*\tsystem_u:object_r:usr_t:s0\n";
    let fs = t.fs.as_mut().unwrap();
    fs.put_file(&format!("{dir}/file_contexts"), odd, 0o644, 0, 0);
    refused(&r, &t, "/opt/x{2}/.* (usr_t)");
}

#[test]
fn a_relabel_follows_the_rule_and_stays_in_its_tree() {
    let r = recipe(
        "sf-rel",
        "selinux_fcontext",
        &format!("{WEB}, relabel: true"),
    );
    let t = web("");
    let p = plan(&r, t.clone());
    assert!(
        one(&p)
            .notes
            .iter()
            .any(|n| n.contains("compared again after the rule is set")),
        "{:?}",
        one(&p).notes
    );
    let rep = apply(&r, t.clone());
    assert_success(&rep);
    assert_eq!(one(&rep).verification, Verification::Verified);

    // The rule is there and the files differ: only the files change.
    let mut t = web("/srv/web(/.*)?    system_u:object_r:httpd_sys_content_t:s0\n");
    for p in ["/srv/web", "/srv/web/index.html", "/srv/web/out"] {
        t = t.with_policy_label(p, "system_u:object_r:httpd_sys_content_t:s0");
    }
    let a = audit(&r, t.clone());
    assert_eq!(a.resources[0].details[0].dimension, "labels");
    assert!(
        a.resources[0].details[0].observed.contains("3 to relabel"),
        "{:?}",
        a.resources[0].details
    );
    let rep = apply(&r, t.clone());
    assert_success(&rep);
    assert_eq!(one(&rep).change, Change::Changed);
    assert!(calls(&t).is_empty());

    // `restorecon` that says yes and does nothing, or fails.
    let rep = apply(&r, t.clone().with_restorecon_noop());
    assert_eq!(
        (one(&rep).execution, one(&rep).verification),
        (Execution::Failed, Verification::Failed)
    );
    refused(
        &r,
        &web("").with_restorecon_exit(255),
        "could not be observed",
    );
}

#[test]
fn a_relabel_path_that_is_missing_or_a_link() {
    let r = recipe(
        "sf-none",
        "selinux_fcontext",
        &format!("{WEB}, relabel: true"),
    );
    let rep = apply(&r, fake("", "").with_fs_dir("/srv"));
    assert_success(&rep);
    assert!(
        one(&rep)
            .notes
            .iter()
            .any(|n| n.contains("nothing to relabel")),
        "{:?}",
        one(&rep).notes
    );
    let mut t = fake("", "").with_fs_dir("/srv");
    t.fs.as_mut().unwrap().put_symlink("/srv/web", "/etc", 0, 0);
    refused(&r, &t, "is a symlink");
}

#[test]
fn the_states_of_selinux_are_told_apart() {
    let host = |mode: &str| {
        FakeTarget::rocky9()
            .with_fake_fs()
            .as_root()
            .with_selinux_rules(mode, "", "")
    };
    for (type_, with) in [
        ("selinux_fcontext", WEB),
        ("selinux_port", "port: 8181, setype: http_port_t"),
    ] {
        let r = recipe("ss", type_, with);
        refused(
            &r,
            &FakeTarget::ubuntu2404().with_fake_fs().as_root(),
            "SELinux is not installed",
        );
        refused(&r, &host("Disabled"), "getenforce reports Disabled");
        refused(
            &r,
            &host("Weird"),
            "whether SELinux is enabled could not be observed",
        );
        let mut t = host("Enforcing");
        t.executables.remove("/usr/sbin/semanage");
        let text = failure(&r, Mode::Apply, &t, None);
        assert!(text.contains("policycoreutils-python-utils"), "{text}");
        let t = FakeTarget::rocky9()
            .with_fake_fs()
            .with_selinux_rules("Enforcing", "", "");
        refused(&r, &t, "needs root, also to read");
        let rep = apply(&r, host("Permissive"));
        assert_success(&rep);
        assert!(one(&rep).notes.iter().any(|n| n.contains("permissive")));
    }
}

#[test]
fn what_cannot_be_read_is_an_error() {
    let port = recipe("se-p", "selinux_port", "port: 8181, setype: http_port_t");
    for m in [
        FakeRead::Fail,
        FakeRead::Empty,
        FakeRead::Truncated,
        FakeRead::Killed,
    ] {
        let t = fake("", "");
        t.el().lock().unwrap().osbase.semanage_reads.push_back(m);
        failure(&port, Mode::Plan, &t, None);
    }
    refused(
        &port,
        &fake("", "portcon tcp\n"),
        "not in the accepted form",
    );
    refused(
        &recipe("se-f", "selinux_fcontext", WEB),
        &fake("/srv/web\n", ""),
        "not in the accepted form",
    );
    let mut t = fake("", "");
    t.fs.as_mut()
        .unwrap()
        .nodes
        .remove("/etc/selinux/targeted/contexts/files/file_contexts");
    refused(
        &recipe("se-g", "selinux_fcontext", WEB),
        &t,
        "file contexts could not be observed",
    );
}

#[test]
fn an_exit_code_is_not_success() {
    let r = recipe("sx", "selinux_port", "port: 8181, setype: http_port_t");
    for (how, exec) in [
        (FakeChange::Fail, Execution::Failed),
        (FakeChange::SucceedWithoutChange, Execution::Failed),
        (FakeChange::KilledAfterChange, Execution::Indeterminate),
        (
            FakeChange::IndeterminateAfterChange,
            Execution::Indeterminate,
        ),
    ] {
        let t = fake("", "");
        t.el().lock().unwrap().osbase.semanage_set = how;
        let rep = apply(&r, t);
        assert_eq!(one(&rep).execution, exec, "{how:?}");
        assert_eq!(one(&rep).change, Change::Possible, "{how:?}");
    }
}

#[test]
fn recipes_are_checked_before_a_host_is_reached() {
    for (type_, with, want) in [
        ("selinux_port", "port: 8181", "setype is required"),
        ("selinux_port", "port: 0, setype: a_t", "port must be"),
        (
            "selinux_port",
            "port: 80, setype: a_t, state: absent",
            "cannot be combined",
        ),
        (
            "selinux_port",
            "port: 80, setype: a_t, relabel: true",
            "unknown field",
        ),
        (
            "selinux_port",
            "port: \"{{ facts.ram_mb }}\", setype: a_t",
            "may not be built from facts",
        ),
        (
            "selinux_fcontext",
            "target: \"/.*\", setype: a_t",
            "fixed directory",
        ),
        (
            "selinux_fcontext",
            "target: \"/srv(/.*)?\", setype: a_t, relabel: true",
            "two levels deep",
        ),
        (
            "selinux_fcontext",
            "target: /srv/a, setype: a_t, relabel: \"{{ true }}\"",
            "literal true or false",
        ),
    ] {
        let m = load_err("sl", type_, with);
        assert!(m.contains(want), "{with}: {m}");
    }
    // Protected directories and whole trees of the operating system.
    for t in [
        "/etc(/.*)?",
        "/etc/.*",
        "/etc/s.*",
        "/etc/ssh(/.*)?",
        "/etc/ssh/sshd_config",
        "/etc/pam.d/su",
        "/etc/ss.(/.*)?",
        "/etc/ss./x",
        "/data/bob/.ss.(/.*)?",
        "/usr(/.*)?",
        "/usr/lib(/.*)?",
        "/usr/lib/systemd/system/x",
        "/usr/local(/.*)?",
        "/var/lib(/.*)?",
        "/home(/.*)?",
        "/home/[^/]+/\\.ssh(/.*)?",
        "/home/admin/.ssh",
        "/root(/.*)?",
        "/root/.*",
        "/boot/x",
    ] {
        let m = load_err(
            "sl-tree",
            "selinux_fcontext",
            &format!("target: '{t}', setype: a_t"),
        );
        assert!(m.contains("target reaches"), "{t}: {m}");
        recipe(
            "sl-tree-del",
            "selinux_fcontext",
            &format!("target: '{t}', state: absent"),
        );
    }
    let m = load_err(
        "sl-form",
        "selinux_fcontext",
        "target: '/srv/a{2}', setype: a_t",
    );
    assert!(m.contains("does not compare"), "{m}");
    // One resource per rule; a variable may hold the number.
    let two = |a: &str, b: &str| {
        let p = write_recipe(
            &trusted_root("sl-own"),
            "r.yaml",
            &format!("version: 1\nvars:\n  p: {{ value: 8181 }}\nresources:\n  - {{ id: a, type: selinux_port, with: {{ port: {a}, setype: a_t }} }}\n  - {{ id: b, type: selinux_port, with: {{ port: {b}, setype: b_t }} }}\n"),
        );
        sinter::model::load_model(&p)
            .map(|_| ())
            .map_err(|e| e.message)
    };
    assert!(two("8181", "\"{{ vars.p }}\"")
        .unwrap_err()
        .contains("conflicting ownership"));
    two("8182", "\"{{ vars.p }}\"").unwrap();
}

#[test]
fn a_sensitive_rule_is_not_named() {
    let p = write_recipe(
        &trusted_root("sn"),
        "r.yaml",
        "version: 1\nresources:\n  - id: s\n    type: selinux_port\n    sensitive: true\n    with: { port: 8080, setype: http_port_t }\n",
    );
    let text = failure(&p, Mode::Apply, &fake("", ""), None);
    assert!(
        !text.contains("8080") && text.contains("withheld"),
        "{text}"
    );
}
