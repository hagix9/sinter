//! The SELinux type of what Sinter makes, and the audit of it, against the
//! scripted in-process target (v1.25.0, design `v1.25.0/r2-files.md`).
//!
//! They prove what Sinter asks for and what it says. What the fixed scripts,
//! the policy and a confined service really do is checked on real hosts.
#![cfg(unix)]

mod common;

use common::*;
use sinter::audit::AuditReport;
use sinter::checks::CheckStatus;
use sinter::engine::{Engine, Mode, RunOptions, RunReport, TargetSpec};
use sinter::executor::FakeTarget;
use sinter::result::Execution;

const VAR: &str = "unconfined_u:object_r:var_t:s0";
const WEB: &str = "system_u:object_r:httpd_sys_content_t:s0";

fn b64(label: &str) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b = label.as_bytes().to_vec();
    b.push(0);
    let mut out = String::from("0s");
    for c in b.chunks(3) {
        let n = c.iter().fold(0u32, |n, x| n << 8 | u32::from(*x)) << (8 * (3 - c.len()));
        for i in 0..4 {
            out.push(if i <= c.len() {
                A[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    out
}

fn labelled(mut t: FakeTarget, path: &str, label: &str) -> FakeTarget {
    t.fs.as_mut()
        .unwrap()
        .xattrs
        .entry(path.to_string())
        .or_default()
        .insert("security.selinux".to_string(), b64(label));
    t
}

/// Rocky Linux 9 as root with labels below `/srv`.
fn host(mode: &str) -> FakeTarget {
    let t = FakeTarget::rocky9()
        .with_fake_fs()
        .as_root()
        .with_selinux_rules(mode, "", "")
        .with_fs_dir("/srv")
        .with_fs_dir("/srv/www");
    let t = labelled(t, "/srv", VAR);
    labelled(t, "/srv/www", WEB).with_policy_label("/srv/www", WEB)
}

fn with_file(mut t: FakeTarget, path: &str, label: &str) -> FakeTarget {
    t.fs.as_mut().unwrap().put_file(path, b"x\n", 0o644, 0, 0);
    labelled(t, path, label).with_policy_label(path, WEB)
}

fn engine(body: &str, mode: Mode, t: FakeTarget) -> Engine {
    let r = write_recipe(
        &trusted_root("labels"),
        "r.yaml",
        &format!("version: 1\nresources:\n{body}"),
    );
    let opts = RunOptions {
        mode,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: true,
        fault: None,
        fake_target: Some(t),
    };
    Engine::new(sinter::model::load_model(&r).unwrap(), opts).unwrap()
}

fn apply(body: &str, t: FakeTarget) -> RunReport {
    engine(body, Mode::Apply, t).run().unwrap()
}

fn audit(body: &str, t: FakeTarget) -> AuditReport {
    sinter::audit::run_audit(engine(body, Mode::Plan, t)).unwrap()
}

fn file(path: &str, more: &str) -> String {
    format!("  - id: f\n    type: file\n    with: {{ path: {path}, content: \"x\\n\", mode: \"0644\"{more} }}\n")
}

/// The arguments of the calls of a program whose arguments hold this one.
fn calls(r: &RunReport, program: &str, arg: &str) -> Vec<Vec<String>> {
    r.commands
        .iter()
        .filter(|c| c.program.ends_with(program) && c.args.iter().any(|a| a == arg))
        .map(|c| c.args.clone())
        .collect()
}

fn labels(a: &AuditReport) -> Vec<&sinter::checks::CheckResult> {
    a.checks
        .iter()
        .filter(|c| c.kind == "selinux_type")
        .collect()
}

#[test]
fn a_new_file_asks_for_the_type_of_the_policy_and_a_new_directory_has_it_from_the_start() {
    let body = format!(
        "  - id: d\n    type: directory\n    with: {{ path: /srv/www/a/b, parents: true }}\n{}",
        file("/srv/www/index.html", "")
    );
    let r = apply(&body, host("Enforcing"));
    assert_eq!(
        find(&r, "f").execution,
        Execution::Succeeded,
        "{:?}",
        find(&r, "f")
    );
    let stage = calls(&r, "/sh", "stage");
    assert_eq!(stage[0].last().unwrap(), "new:index.html");
    let made: Vec<_> = r
        .commands
        .iter()
        .filter(|c| c.program == "/bin/mkdir")
        .collect();
    assert_eq!(made.len(), 2, "{made:?}");
    assert!(made.iter().all(|c| c.args[0] == "-Z"), "{made:?}");
}

#[test]
fn a_replaced_file_keeps_its_label() {
    let odd = "system_u:object_r:samba_share_t:s0";
    let t = with_file(host("Enforcing"), "/srv/www/f", odd);
    let r = apply(&file("/srv/www/f", "").replace("x\\n", "new\\n"), t);
    let stage = calls(&r, "/sh", "stage");
    assert_eq!(stage[0][9..], ["-", "security.selinux", &b64(odd)]);
}

#[test]
fn a_new_link_is_labelled_before_it_has_its_name_only_where_there_are_labels() {
    let body = "  - id: l\n    type: link\n    with: { path: /srv/www/cur, target: a }\n";
    let r = apply(body, host("Enforcing"));
    assert_eq!(
        find(&r, "l").execution,
        Execution::Succeeded,
        "{:?}",
        find(&r, "l")
    );
    // Commands that hold the target of a link are logged without their words:
    // staged and published here, one `ln` in place without labels.
    let hidden = |r: &RunReport| {
        let of = |c: &&sinter::executor::CommandRecord| c.program == "[redacted]";
        r.commands.iter().filter(of).count()
    };
    assert_eq!(hidden(&r), 2);
    let t = FakeTarget::ubuntu2404()
        .with_fake_fs()
        .as_root()
        .with_fs_dir("/srv")
        .with_fs_dir("/srv/www");
    let body = format!("{body}  - id: d\n    type: directory\n    with: {{ path: /srv/www/d }}\n");
    let r = apply(&body, t);
    assert_eq!(find(&r, "l").execution, Execution::Succeeded);
    assert_eq!(hidden(&r), 1);
    let made: Vec<_> = r
        .commands
        .iter()
        .filter(|c| c.program == "/bin/mkdir")
        .collect();
    assert_eq!(
        made[0].args,
        ["--", "/srv/www/d"],
        "a host without labels sees the command it knew"
    );
}

#[test]
fn a_type_that_could_not_be_set_is_said_and_only_for_the_resource_it_belongs_to() {
    let mut t = host("Enforcing");
    t.fs.as_mut().unwrap().label_answer = Some("?unknown".into());
    let body = format!(
        "{}  - id: d\n    type: directory\n    depends_on: [f]\n    with: {{ path: /srv/www/d }}\n",
        file("/srv/www/f", "")
    );
    let r = apply(&body, t);
    assert_eq!(find(&r, "f").execution, Execution::Succeeded);
    let notes = find(&r, "f").notes.join(" ");
    assert!(
        notes.contains("could not be set: the policy gave no answer"),
        "{notes}"
    );
    assert!(!notes.contains("/srv"), "{notes}");
    assert!(!find(&r, "d").notes.join(" ").contains("SELinux"));
}

/// `mkdir -Z` only warns when it cannot set the type, and ends with 0.
#[test]
fn a_directory_that_did_not_get_its_type_is_said_too() {
    let mut t = host("Enforcing");
    t.fs.as_mut().unwrap().mkdir_label_warns = true;
    let body = format!(
        "  - id: d\n    type: directory\n    with: {{ path: /srv/www/d }}\n  - id: p\n    type: directory\n    with: {{ path: /srv/www/a/b, parents: true }}\n{}",
        file("/srv/www/f", "")
    );
    let r = apply(&body, t);
    for id in ["d", "p"] {
        assert_eq!(find(&r, id).execution, Execution::Succeeded);
        let notes = find(&r, id).notes.join(" ");
        assert!(notes.contains("could not be set: mkdir"), "{id}: {notes}");
        assert!(!notes.contains("/srv"), "{id}: {notes}");
    }
    assert!(!find(&r, "f").notes.join(" ").contains("SELinux"));
}

#[test]
fn audit_shows_a_difference_beside_a_compliant_file_and_keeps_its_exit_code() {
    let t = with_file(host("Enforcing"), "/srv/www/f", VAR);
    let a = audit(&file("/srv/www/f", ""), t.clone());
    let l = labels(&a);
    assert_eq!(l.len(), 1, "{:?}", a.checks);
    assert_eq!(l[0].status, CheckStatus::NotConfirmed);
    assert!(!l[0].declared);
    assert_eq!(
        (l[0].observed.as_str(), l[0].expected.as_str()),
        ("var_t", "httpd_sys_content_t")
    );
    assert_eq!(l[0].subject, "/srv/www/f");
    assert_eq!(a.summary.compliant, 1);
    assert_eq!((a.exit_code(), a.unconfirmed()), (0, 1));
    let text = a.render_text();
    assert!(
        text.contains("var_t") && text.contains("selinux_fcontext"),
        "{text}"
    );
    // Declared by the resource itself: the drift it always was, not twice.
    let a = audit(&file("/srv/www/f", ", selinux_relabel: true"), t);
    assert!(labels(&a).is_empty());
    assert_eq!(a.summary.drifted, 1);
}

#[test]
fn audit_says_nothing_when_types_agree_or_the_host_has_none() {
    let same = with_file(
        host("Enforcing"),
        "/srv/www/f",
        "unconfined_u:object_r:httpd_sys_content_t:s0",
    );
    assert!(
        labels(&audit(&file("/srv/www/f", ""), same)).is_empty(),
        "the user is no difference"
    );
    let off = with_file(host("Disabled"), "/srv/www/f", VAR);
    assert!(labels(&audit(&file("/srv/www/f", ""), off)).is_empty());
    let mut one = with_file(
        host("Enforcing"),
        "/srv/www/f",
        "system_u:object_r:nfs_t:s0",
    );
    one.fs
        .as_mut()
        .unwrap()
        .one_label_mounts
        .push("/srv/www".into());
    assert!(
        labels(&audit(&file("/srv/www/f", ""), one)).is_empty(),
        "a mount with one label"
    );
    let absent = audit(&file("/srv/www/none", ""), host("Enforcing"));
    assert!(labels(&absent).is_empty());
}

#[test]
fn a_type_that_cannot_be_compared_is_not_confirmed_and_a_sensitive_path_is_not_shown() {
    let mut t = with_file(host("Enforcing"), "/srv/www/f", VAR);
    t.fs.as_mut().unwrap().policy_labels.remove("/srv/www/f");
    let a = audit(&file("/srv/www/f", ""), t);
    let l = labels(&a);
    assert_eq!((l.len(), l[0].status), (1, CheckStatus::NotConfirmed));
    assert_eq!(l[0].observed, "not known");
    assert_eq!(a.unconfirmed(), 1);
    let t = with_file(host("Enforcing"), "/srv/www/secretname", VAR);
    let body =
        file("/srv/www/secretname", "").replace("    with:", "    sensitive: true\n    with:");
    let a = audit(&body, t);
    assert_eq!(labels(&a)[0].subject, "f");
    assert!(!format!("{:?}", labels(&a)).contains("secretname"));
}
