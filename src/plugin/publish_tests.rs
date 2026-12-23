//! v1.18.0 P2 tests: the validator class, the publication pipeline against a
//! scripted target (every step and reason code of plugin-platform §6.3, §10),
//! and the TargetFs adapter's fail-closed permit (plan mode).

use super::exec::ValidatorCall;
use super::include::{Family, Form, Include};
use super::publish::*;
use super::reason::ReasonCode;
use super::verify::{verify_catalog_text_trusted_for_test, OpClass, VerifiedCatalog};
use crate::executor::Completion;
use crate::fsvtree::{Cleanup, Tree};
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------------------
// validator class
// ---------------------------------------------------------------------------

const VCAT: &str = r#"format = 1
id = "firewalld"
version = "0.3.0"

[[op]]
id = "state"
class = "observe"
program = "/usr/bin/firewall-cmd"
argv = ["--state"]
timeout_secs = 30
exit = { "0" = "running", "252" = "not_running" }

[[op]]
id = "check"
class = "validator"
program = "/usr/sbin/nginx"
argv = ["-t", "-q", "-c", "{staged_root_conf}"]
timeout_secs = 30
exit = { "0" = "ok" }
"#;

fn vcat(validators: &[&str]) -> VerifiedCatalog {
    verify_catalog_text_trusted_for_test(VCAT, &[], &[], validators).unwrap()
}

fn verr(text: &str, validators: &[&str]) -> String {
    verify_catalog_text_trusted_for_test(text, &[], &[], validators)
        .unwrap_err()
        .message
}

#[test]
fn validator_class_verifies_and_is_enabled_only_when_attested() {
    let c = vcat(&["check"]);
    let op = c.op("check").unwrap();
    assert_eq!(op.class(), OpClass::Validator);
    assert!(op.is_enabled());
    assert_eq!(OpClass::Validator.as_str(), "validator");
    let c = vcat(&[]);
    assert!(!c.op("check").unwrap().is_enabled());
}

#[test]
fn validator_class_rules_are_refused_at_load() {
    // The staged-tree token is for validators only.
    let bad = VCAT.replace(
        "argv = [\"--state\"]",
        "argv = [\"--state\", \"{staged_root_conf}\"]",
    );
    assert!(verr(&bad, &[]).contains("validator operations only"));
    // A validator names it exactly once.
    let none = VCAT.replace(", \"{staged_root_conf}\"]", "]");
    assert!(verr(&none, &[]).contains("exactly once"));
    let twice = VCAT.replace(
        "\"{staged_root_conf}\"]",
        "\"{staged_root_conf}\", \"{staged_root_conf}\"]",
    );
    assert!(verr(&twice, &[]).contains("exactly once"));
    // No declared slots, no non-ok exit, no stdout_map, no mutating token.
    let slots = VCAT.replace(
        "exit = { \"0\" = \"ok\" }",
        "slots = { zone = { class = \"ident\", max_len = 17 } }\nexit = { \"0\" = \"ok\" }",
    );
    let e = verr(&slots, &[]);
    assert!(
        e.contains("no declared slots") || e.contains("slot"),
        "{}",
        e
    );
    let exit = VCAT.replace("exit = { \"0\" = \"ok\" }", "exit = { \"0\" = \"valid\" }");
    assert!(verr(&exit, &[]).contains("a validator operation maps exit codes"));
    let lint = VCAT.replace("\"-t\", \"-q\"", "\"-t\", \"--delete\"");
    assert!(verr(&lint, &[]).contains("mutating-looking"));
    // An unknown class is still refused.
    let unknown = VCAT.replace("class = \"validator\"", "class = \"checker\"");
    assert!(verr(&unknown, &[]).contains("observe, mutate or validator"));
}

#[test]
fn trust_lists_keep_validators_in_their_class() {
    // Attesting a validator as observe, or an observe op as validator, is
    // refused.
    let e = verify_catalog_text_trusted_for_test(VCAT, &["check"], &[], &[])
        .unwrap_err()
        .message;
    assert!(
        e.contains("validator operation check under the wrong class"),
        "{}",
        e
    );
    let e = verify_catalog_text_trusted_for_test(VCAT, &[], &[], &["state"])
        .unwrap_err()
        .message;
    assert!(e.contains("under the wrong class"), "{}", e);
    let e = verify_catalog_text_trusted_for_test(VCAT, &[], &[], &["nope"])
        .unwrap_err()
        .message;
    assert!(e.contains("does not define"), "{}", e);
}

fn tree_at(root: &str) -> Tree {
    let out = crate::executor::Output {
        completion: Completion::Exited(0),
        stdout: b".sinter-vtree.AbCd1234 1000123 64769:777\n".to_vec(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    };
    crate::fsvtree::parse_made(&out, root, "64769:1").expect("tree answer")
}

#[test]
fn validator_call_renders_only_the_staged_main_file() {
    let c = vcat(&["check"]);
    let tree = tree_at("/etc/nginx");
    let call = ValidatorCall::new(c.op("check").unwrap(), &tree, "nginx.conf", false).unwrap();
    assert_eq!(call.program(), "/usr/sbin/nginx");
    assert_eq!(
        call.argv(),
        [
            "-t",
            "-q",
            "-c",
            "/etc/nginx/.sinter-vtree.AbCd1234/nginx.conf"
        ]
    );
    assert_eq!(call.op_id(), "check");
    // Not attested, not a validator, or a bad tree path: refused.
    let un = vcat(&[]);
    assert!(ValidatorCall::new(un.op("check").unwrap(), &tree, "nginx.conf", false).is_err());
    assert!(ValidatorCall::new(c.op("state").unwrap(), &tree, "nginx.conf", false).is_err());
    assert!(ValidatorCall::new(c.op("check").unwrap(), &tree, "../nginx.conf", false).is_err());
    assert!(ValidatorCall::new(c.op("check").unwrap(), &tree, "/etc/x", false).is_err());
}

#[test]
fn validator_ops_cannot_be_dispatched_as_observe_or_mutate() {
    let c = vcat(&["check"]);
    let op = c.op("check").unwrap();
    let none = BTreeMap::new();
    assert!(super::exec::ObserveCall::new(op, &none, false).is_err());
    assert!(super::exec::MutateCall::new(op, &none, false).is_err());
}

// ---------------------------------------------------------------------------
// the pipeline against a scripted target
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct St {
    path: String,
    bytes: Vec<u8>,
    mode: u32,
    uid: u32,
    gid: u32,
    xattrs: Vec<(String, String)>,
    n: u32,
}

/// A scripted target. `log` records every operation in order; `live_writes`
/// counts operations that change a live name.
struct Fake {
    permit: bool,
    files: BTreeMap<String, FileState>,
    dirs: BTreeMap<String, Vec<String>>,
    log: Vec<String>,
    live_writes: usize,
    next_ino: u64,
    next_stage: u32,
    observe_fail: BTreeSet<String>,
    observe_calls: BTreeMap<String, usize>,
    /// (path, observe call number from which it fails)
    observe_fail_from: Option<(String, usize)>,
    stage_fail: BTreeMap<String, StageFail>,
    discard_answer: Cleanup,
    publish_answer: BTreeMap<String, Published>,
    tree_make: Option<Fail>,
    tree_put_fail: Option<(String, Fail)>,
    tree_discard_answer: Cleanup,
    tree_files: Vec<(String, Vec<u8>, u32)>,
    validate_answer: Result<Completion, Fail>,
    validate_argv: Vec<Vec<String>>,
    /// Someone edits this file while the validator runs.
    edit_during_validate: Option<String>,
    selinux: SelinuxMode,
    /// The label a newly published file gets.
    new_label: Option<String>,
    /// Override of the label a replaced file has after publication.
    replaced_label: Option<String>,
    policy: Result<String, String>,
    /// Published bytes differ from the staged ones (verification).
    corrupt_publish: bool,
    /// The answer of `remove` (restore of a created file).
    remove_fail: Option<Fail>,
}

const ROOT: &str = "/etc/nginx";
const CONFD: &str = "/etc/nginx/conf.d";

fn file(bytes: &[u8], ino: u64, label: Option<&str>) -> FileState {
    FileState {
        exists: true,
        bytes: bytes.to_vec(),
        dev: 64769,
        ino,
        size: bytes.len() as u64,
        mtime: "2026-12-01 00:00:00".into(),
        ctime: "2026-12-01 00:00:00".into(),
        mode: 0o100644,
        uid: 0,
        gid: 0,
        xattrs: label
            .map(|l| vec![("security.selinux".to_string(), format!("label:{}", l))])
            .unwrap_or_default(),
        label: label.map(String::from),
        nlink: 1,
    }
}

const MAIN: &[u8] = b"http {\n    include /etc/nginx/conf.d/sinter-*.conf;\n}\n";
const LBL: &str = "system_u:object_r:httpd_config_t:s0";

impl Fake {
    fn new() -> Fake {
        let mut files = BTreeMap::new();
        files.insert(format!("{}/nginx.conf", ROOT), file(MAIN, 10, Some(LBL)));
        files.insert(
            format!("{}/sinter-site.conf", CONFD),
            file(b"server { listen 80; }\n", 11, Some(LBL)),
        );
        files.insert(
            format!("{}/mime.types", ROOT),
            file(b"types { text/html html; }\n", 12, Some(LBL)),
        );
        let mut dirs = BTreeMap::new();
        dirs.insert(
            ROOT.to_string(),
            vec!["nginx.conf".into(), "conf.d".into(), "mime.types".into()],
        );
        dirs.insert(
            CONFD.to_string(),
            vec![
                "sinter-site.conf".into(),
                "sinter-other.conf".into(),
                "README".into(),
            ],
        );
        files.insert(
            format!("{}/sinter-other.conf", CONFD),
            file(b"server { listen 81; }\n", 13, Some(LBL)),
        );
        Fake {
            permit: true,
            files,
            dirs,
            log: Vec::new(),
            live_writes: 0,
            next_ino: 100,
            next_stage: 0,
            observe_fail: BTreeSet::new(),
            observe_calls: BTreeMap::new(),
            observe_fail_from: None,
            stage_fail: BTreeMap::new(),
            discard_answer: Cleanup::Clean,
            publish_answer: BTreeMap::new(),
            tree_make: None,
            tree_put_fail: None,
            tree_discard_answer: Cleanup::Clean,
            tree_files: Vec::new(),
            validate_answer: Ok(Completion::Exited(0)),
            validate_argv: Vec::new(),
            edit_during_validate: None,
            selinux: SelinuxMode::Enforcing,
            new_label: Some(LBL.into()),
            replaced_label: None,
            policy: Ok(LBL.into()),
            corrupt_publish: false,
            remove_fail: None,
        }
    }
    fn ops(&self) -> Vec<&str> {
        self.log
            .iter()
            .map(|l| l.split_whitespace().next().unwrap_or(""))
            .collect()
    }
    fn has(&self, op: &str) -> bool {
        self.ops().contains(&op)
    }
}

impl PublishTarget for Fake {
    type Staged = St;

    fn mutation_allowed(&mut self) -> Result<(), String> {
        if self.permit {
            Ok(())
        } else {
            Err("plan mode: the target may not be changed".into())
        }
    }
    fn observe(&mut self, path: &str) -> Result<FileState, Fail> {
        self.log.push(format!("observe {}", path));
        let n = {
            let c = self.observe_calls.entry(path.to_string()).or_insert(0);
            *c += 1;
            *c
        };
        if self.observe_fail.contains(path) {
            return Err(Fail::failed("permission denied"));
        }
        if let Some((p, from)) = &self.observe_fail_from {
            if p == path && n >= *from {
                return Err(Fail::failed("observation failed later"));
            }
        }
        Ok(self
            .files
            .get(path)
            .cloned()
            .unwrap_or_else(FileState::absent))
    }
    fn dir_id(&mut self, dir: &str) -> Result<String, Fail> {
        self.log.push(format!("dir_id {}", dir));
        Ok("64769:1".into())
    }
    fn entries(&mut self, dir: &str) -> Result<Vec<String>, Fail> {
        self.log.push(format!("entries {}", dir));
        self.dirs
            .get(dir)
            .cloned()
            .ok_or_else(|| Fail::failed("no such directory"))
    }
    fn stage(
        &mut self,
        path: &str,
        bytes: &[u8],
        mode: u32,
        uid: u32,
        gid: u32,
        xattrs: &[(String, String)],
    ) -> Result<St, StageFail> {
        assert!(self.permit, "staging without the permit");
        self.log.push(format!("stage {}", path));
        if let Some(f) = self.stage_fail.get(path) {
            return Err(f.clone());
        }
        self.next_stage += 1;
        Ok(St {
            path: path.to_string(),
            bytes: bytes.to_vec(),
            mode,
            uid,
            gid,
            xattrs: xattrs.to_vec(),
            n: self.next_stage,
        })
    }
    fn discard(&mut self, s: &St) -> Cleanup {
        self.log.push(format!("discard {}", s.path));
        self.discard_answer.clone()
    }
    fn staged_path(&self, s: &St) -> String {
        let (d, _) = s.path.rsplit_once('/').unwrap();
        format!("{}/.sinter-stage.{:08}", d, s.n)
    }
    fn publish(&mut self, s: &St, new: bool, base: &str) -> Published {
        assert!(self.permit, "publishing without the permit");
        assert!(s.path.ends_with(&format!("/{}", base)));
        self.log.push(format!(
            "publish {} {}",
            s.path,
            if new { "new" } else { "replace" }
        ));
        let ans = self
            .publish_answer
            .get(&s.path)
            .cloned()
            .unwrap_or(Published::Yes(Cleanup::Clean));
        if matches!(ans, Published::Yes(_)) {
            self.live_writes += 1;
            self.next_ino += 1;
            let label = if new {
                self.new_label.clone()
            } else {
                self.replaced_label.clone().or_else(|| {
                    s.xattrs
                        .iter()
                        .find(|(n, _)| n == "security.selinux")
                        .map(|(_, v)| v.trim_start_matches("label:").to_string())
                })
            };
            let mut bytes = s.bytes.clone();
            if self.corrupt_publish {
                bytes.push(b'#');
            }
            self.files.insert(
                s.path.clone(),
                FileState {
                    exists: true,
                    size: bytes.len() as u64,
                    bytes,
                    dev: 64769,
                    ino: self.next_ino,
                    mtime: "2026-12-04 00:00:00".into(),
                    ctime: "2026-12-04 00:00:00".into(),
                    mode: 0o100000 | s.mode,
                    uid: s.uid,
                    gid: s.gid,
                    xattrs: s.xattrs.clone(),
                    label,
                    nlink: 1,
                },
            );
        }
        ans
    }
    fn tree_make(&mut self, root: &str, root_id: &str) -> Result<Tree, Fail> {
        assert!(self.permit, "tree without the permit");
        self.log.push(format!("tree_make {} {}", root, root_id));
        if let Some(f) = &self.tree_make {
            return Err(f.clone());
        }
        Ok(tree_at(root))
    }
    fn tree_put(&mut self, _t: &Tree, rel: &str, mode: u32, bytes: &[u8]) -> Result<(), Fail> {
        self.log.push(format!("tree_put {}", rel));
        if let Some((r, f)) = &self.tree_put_fail {
            if r == rel {
                return Err(f.clone());
            }
        }
        self.tree_files
            .push((rel.to_string(), bytes.to_vec(), mode));
        Ok(())
    }
    fn tree_discard(&mut self, _t: &Tree) -> Cleanup {
        self.log.push("tree_discard".into());
        self.tree_discard_answer.clone()
    }
    fn validate(&mut self, call: &ValidatorCall) -> Result<Completion, Fail> {
        assert!(self.permit, "validator without the permit");
        self.log.push(format!("validate {}", call.op_id()));
        self.validate_argv.push(call.argv().to_vec());
        if let Some(p) = self.edit_during_validate.clone() {
            let f = self.files.get_mut(&p).unwrap();
            f.bytes.extend_from_slice(b"# edited\n");
            f.size = f.bytes.len() as u64;
            f.ctime = "2026-12-04 00:00:01".into();
        }
        self.validate_answer.clone()
    }
    fn selinux(&mut self) -> SelinuxMode {
        self.log.push("selinux".into());
        self.selinux
    }
    fn policy_label(&mut self, path: &str) -> Result<String, String> {
        self.log.push(format!("policy_label {}", path));
        self.policy.clone()
    }
    fn remove(&mut self, path: &str) -> Result<(), Fail> {
        assert!(self.permit, "removing without the permit");
        self.log.push(format!("remove {}", path));
        if let Some(f) = self.remove_fail.clone() {
            return Err(f);
        }
        self.live_writes += 1;
        self.files.remove(path);
        Ok(())
    }
}

fn rewrite(src: &[u8], tree: &str) -> Result<Vec<u8>, String> {
    let s = std::str::from_utf8(src).map_err(|_| "not UTF-8".to_string())?;
    let from = "include /etc/nginx/conf.d/sinter-*.conf;";
    if !s.contains(from) {
        return Err(ReasonCode::PathRefused.msg("the managed include is not in the main file"));
    }
    Ok(
        s.replace(from, &format!("include {}/conf.d/sinter-*.conf;", tree))
            .into_bytes(),
    )
}

fn site(bytes: &[u8]) -> Candidate {
    Candidate {
        path: format!("{}/sinter-site.conf", CONFD),
        bytes: bytes.to_vec(),
        uid: None,
        gid: None,
        mode: None,
        includes: vec![],
        tree_rel: Some("conf.d/sinter-site.conf".into()),
    }
}

fn tree_plan() -> TreePlan {
    TreePlan {
        root: ROOT.into(),
        main_rel: "nginx.conf".into(),
        main_path: format!("{}/nginx.conf", ROOT),
        rewrite: std::sync::Arc::new(rewrite),
        mirrors: vec![("mime.types".into(), format!("{}/mime.types", ROOT))],
        managed_dir: CONFD.into(),
        managed_rel: "conf.d".into(),
        managed_glob: "sinter-*.conf".into(),
        link_source: None,
    }
}

fn inputs<'a>(cat: &'a VerifiedCatalog, cands: Vec<Candidate>) -> Inputs<'a> {
    Inputs {
        candidates: cands,
        tree: Some(tree_plan()),
        validator: Some(cat.op("check").unwrap()),
        managed_roots: vec![ROOT.into(), CONFD.into()],
        live_includes: vec![],
        candidate_includes: vec![],
        sensitive: false,
        revalidate: false,
    }
}

fn code(o: &Outcome) -> &str {
    o.reason
        .as_deref()
        .and_then(|r| r.split(':').next())
        .unwrap_or("")
}

#[test]
fn unchanged_runs_nothing_but_observation() {
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    let o = run(
        &mut t,
        &inputs(&cat, vec![site(b"server { listen 80; }\n")]),
    );
    assert_eq!(o.status, Status::Unchanged);
    assert_eq!(o.change, Change::None);
    assert!(o.reason.is_none());
    assert!(!t.has("stage") && !t.has("tree_make") && !t.has("validate") && !t.has("publish"));
    assert_eq!(t.live_writes, 0);
}

#[test]
fn a_changed_file_is_staged_validated_published_and_verified() {
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    let o = run(
        &mut t,
        &inputs(&cat, vec![site(b"server { listen 8080; }\n")]),
    );
    assert_eq!(o.status, Status::Published, "{:?}", o.reason);
    assert_eq!(o.change, Change::Changed);
    assert!(o.validated);
    assert_eq!(o.published, [format!("{}/sinter-site.conf", CONFD)]);
    // Order: stage, tree, validate, tree discard, re-check, publish, verify.
    let ops = t.ops();
    let pos = |op: &str| ops.iter().position(|x| *x == op).unwrap();
    assert!(pos("stage") < pos("tree_make"));
    assert!(pos("tree_make") < pos("validate"));
    assert!(pos("validate") < pos("tree_discard"));
    assert!(pos("tree_discard") < pos("publish"));
    assert!(pos("publish") < pos("selinux"));
    // The tree holds the rewritten main file, the mirror, the unmanaged
    // managed-dir file that matches the glob, and the candidate; never the
    // README (does not match) and never the live candidate bytes.
    let rels: Vec<&str> = t.tree_files.iter().map(|(r, _, _)| r.as_str()).collect();
    assert_eq!(
        rels,
        [
            "nginx.conf",
            "mime.types",
            "conf.d/sinter-other.conf",
            "conf.d/sinter-site.conf"
        ]
    );
    let main = String::from_utf8(t.tree_files[0].1.clone()).unwrap();
    assert!(main.contains("include /etc/nginx/.sinter-vtree.AbCd1234/conf.d/sinter-*.conf;"));
    assert!(t.tree_files.iter().all(|(_, _, m)| *m == 0o600));
    assert_eq!(t.tree_files[3].1, b"server { listen 8080; }\n");
    assert_eq!(
        t.validate_argv,
        [vec![
            "-t".to_string(),
            "-q".into(),
            "-c".into(),
            "/etc/nginx/.sinter-vtree.AbCd1234/nginx.conf".into()
        ]]
    );
    // Pre-image in memory: the old bytes, metadata and label.
    assert_eq!(o.pre_images.len(), 1);
    assert_eq!(o.pre_images[0].bytes, b"server { listen 80; }\n");
    assert_eq!(o.pre_images[0].label.as_deref(), Some(LBL));
    // Staged with the preserved label and the live metadata.
    assert!(t
        .log
        .iter()
        .any(|l| l == &format!("publish {}/sinter-site.conf replace", CONFD)));
    assert_eq!(t.live_writes, 1);
}

#[test]
fn a_new_file_is_published_exclusively_and_gets_the_policy_default_type() {
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    let mut c = site(b"server { listen 82; }\n");
    c.path = format!("{}/sinter-new.conf", CONFD);
    c.tree_rel = Some("conf.d/sinter-new.conf".into());
    let o = run(&mut t, &inputs(&cat, vec![c]));
    assert_eq!(o.status, Status::Published, "{:?}", o.reason);
    assert!(t.log.iter().any(|l| l.ends_with("sinter-new.conf new")));
    assert!(t.has("policy_label"));
    assert!(o.pre_images.is_empty());
    // A new file without owner/mode is root:root 0644.
    let f = &t.files[&format!("{}/sinter-new.conf", CONFD)];
    assert_eq!((f.uid, f.gid, f.mode & 0o7777), (0, 0, 0o644));
}

#[test]
fn plan_mode_and_missing_validator_refuse_before_anything() {
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    t.permit = false;
    let o = run(&mut t, &inputs(&cat, vec![site(b"x\n")]));
    assert_eq!(code(&o), "publish_failed");
    assert_eq!(o.change, Change::None);
    assert!(t.log.is_empty(), "{:?}", t.log);
    // A tree without a validator, or a validator without a tree: no fallback
    // to an unvalidated publication.
    let mut t = Fake::new();
    let mut i = inputs(&cat, vec![site(b"x\n")]);
    i.validator = None;
    let o = run(&mut t, &i);
    assert_eq!(code(&o), "schema_refused");
    assert!(t.log.is_empty());
    let mut t = Fake::new();
    let mut i = inputs(&cat, vec![site(b"x\n")]);
    i.tree = None;
    let o = run(&mut t, &i);
    assert_eq!(code(&o), "schema_refused");
    assert!(t.log.is_empty());
}

#[test]
fn candidate_shape_is_checked_before_anything() {
    let cat = vcat(&["check"]);
    for (mutate, want) in [
        (
            Box::new(|c: &mut Candidate| c.path = "etc/x".into()) as Box<dyn Fn(&mut Candidate)>,
            "path_refused",
        ),
        (
            Box::new(|c: &mut Candidate| c.path = "/etc/nginx/../x".into()),
            "path_refused",
        ),
        (
            Box::new(|c: &mut Candidate| c.mode = Some(0o4755)),
            "schema_refused",
        ),
        (
            Box::new(|c: &mut Candidate| c.tree_rel = None),
            "schema_refused",
        ),
        (
            Box::new(|c: &mut Candidate| c.tree_rel = Some("../x".into())),
            "schema_refused",
        ),
        (
            Box::new(|c: &mut Candidate| c.bytes = vec![b'x'; crate::fsvtree::MAX_PUT_BYTES + 1]),
            "schema_refused",
        ),
        (
            Box::new(|c: &mut Candidate| c.includes = vec!["/etc/other".into()]),
            "schema_refused",
        ),
    ] {
        let mut t = Fake::new();
        let mut c = site(b"y\n");
        mutate(&mut c);
        let o = run(&mut t, &inputs(&cat, vec![c]));
        assert_eq!(code(&o), want, "{:?}", o.reason);
        assert_eq!(o.change, Change::None);
        assert!(!t.has("stage") && !t.has("observe"), "{:?}", t.log);
    }
    // No candidate at all.
    let mut t = Fake::new();
    let o = run(&mut t, &inputs(&cat, vec![]));
    assert_eq!(code(&o), "schema_refused");
}

#[test]
fn publish_order_puts_included_files_first_and_refuses_cycles() {
    let mk = |p: &str, inc: &[&str]| Candidate {
        path: p.into(),
        bytes: vec![],
        uid: None,
        gid: None,
        mode: None,
        includes: inc.iter().map(|x| x.to_string()).collect(),
        tree_rel: None,
    };
    let c = vec![
        mk("/etc/a/main.conf", &["/etc/a/b.conf", "/etc/a/c.conf"]),
        mk("/etc/a/b.conf", &["/etc/a/c.conf"]),
        mk("/etc/a/c.conf", &[]),
    ];
    assert_eq!(publish_order(&c).unwrap(), [2, 1, 0]);
    let cyc = vec![mk("/etc/a/x", &["/etc/a/y"]), mk("/etc/a/y", &["/etc/a/x"])];
    assert!(publish_order(&cyc)
        .unwrap_err()
        .starts_with("schema_refused:"));
    let dup = vec![mk("/etc/a/x", &[]), mk("/etc/a/x", &[])];
    assert!(publish_order(&dup).unwrap_err().contains("same path"));
}

#[test]
fn several_files_publish_in_order_and_partial_failure_reports_changed() {
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    let mut main = site(b"");
    main.path = format!("{}/nginx.conf", ROOT);
    main.tree_rel = Some("nginx.conf".into());
    main.bytes = MAIN.iter().chain(b"# v2\n").copied().collect();
    main.includes = vec![format!("{}/sinter-site.conf", CONFD)];
    let s = site(b"server { listen 8081; }\n");
    // The main file is put by the plan; a candidate for it would duplicate
    // the main relpath, so use a tree without the main-file candidate.
    let mut i = inputs(&cat, vec![main.clone(), s.clone()]);
    i.tree = None;
    i.validator = None;
    let o = run(&mut t, &i);
    assert_eq!(o.status, Status::Published, "{:?}", o.reason);
    let pubs: Vec<&String> = t.log.iter().filter(|l| l.starts_with("publish")).collect();
    assert!(pubs[0].contains("sinter-site.conf") && pubs[1].contains("nginx.conf"));
    // The second (including) file fails: changed, with the first published.
    let mut t = Fake::new();
    t.publish_answer.insert(
        format!("{}/nginx.conf", ROOT),
        Published::No("exit 4: rename failed".into()),
    );
    let o = run(&mut t, &i);
    assert_eq!(code(&o), "publish_failed");
    assert_eq!(o.change, Change::Changed);
    assert!(o.reason.as_ref().unwrap().contains("published before"));
    // OD-P4 (WA-08 scenario 10, a failure partway through a multi-file
    // publication): the file published so far is restored at once and the
    // outcome stays publish_failed.
    assert!(
        o.reason.as_ref().unwrap().contains("; restored: "),
        "{:?}",
        o.reason
    );
    assert_eq!(
        t.files[&format!("{}/sinter-site.conf", CONFD)].bytes,
        b"server { listen 80; }\n"
    );
    // The first file fails: nothing published, the other staged file is
    // discarded.
    let mut t = Fake::new();
    t.publish_answer.insert(
        format!("{}/sinter-site.conf", CONFD),
        Published::No("exit 4".into()),
    );
    let o = run(&mut t, &i);
    assert_eq!(code(&o), "publish_failed");
    assert_eq!(o.change, Change::None);
    assert!(t
        .log
        .iter()
        .any(|l| l == &format!("discard {}/nginx.conf", ROOT)));
    assert_eq!(t.live_writes, 0);
}

#[test]
fn leftovers_block_apply_and_are_never_swept() {
    let cat = vcat(&["check"]);
    for name in [".sinter-stage.AbCdEf12", ".sinter-vtree.AbCd1234"] {
        let mut t = Fake::new();
        t.dirs.get_mut(CONFD).unwrap().push(name.into());
        let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
        assert_eq!(code(&o), "path_refused");
        assert!(o.reason.as_ref().unwrap().contains(name));
        assert_eq!(o.change, Change::None);
        assert!(!t.has("stage") && !t.has("discard") && !t.has("tree_discard"));
    }
    // An unreadable root: observe_failed, nothing written.
    let mut t = Fake::new();
    t.dirs.remove(CONFD);
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(code(&o), "observe_failed");
    assert!(!t.has("stage"));
}

#[test]
fn an_include_that_could_read_a_staging_place_is_refused() {
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    let mut i = inputs(&cat, vec![site(b"z\n")]);
    i.live_includes = vec![Include {
        arg: "/etc/nginx/conf.d/*".into(),
        resolved: "/etc/nginx/conf.d/*".into(),
        relative: false,
        form: Form::Glob,
        context: vec!["http".into()],
        span: (0, 0),
        quote: None,
        line: 2,
        recursive: false,
    }];
    let o = run(&mut t, &i);
    assert_eq!(code(&o), "path_refused", "{:?}", o.reason);
    assert!(!t.has("stage") && !t.has("observe"));
    let _ = Family::Block;
}

#[test]
fn p3_a_managed_file_with_several_hard_links_is_refused_before_any_change() {
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    let path = format!("{}/sinter-site.conf", CONFD);
    t.files.insert(path.clone(), {
        let mut f = file(b"server { listen 80; }\n", 21, Some(LBL));
        f.nlink = 2;
        f
    });
    let o = run(
        &mut t,
        &inputs(&cat, vec![site(b"server { listen 8080; }\n")]),
    );
    assert_eq!(code(&o), "path_refused", "{:?}", o.reason);
    assert!(o.reason.as_deref().unwrap().contains("has 2 hard links"));
    assert_eq!(o.change, Change::None);
    assert!(!t.has("stage") && !t.has("tree_make") && !t.has("validate") && !t.has("publish"));
    assert_eq!(t.live_writes, 0);
}

#[test]
fn observation_failure_refuses_before_any_change() {
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    t.observe_fail.insert(format!("{}/sinter-site.conf", CONFD));
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(code(&o), "observe_failed");
    assert_eq!(o.change, Change::None);
    assert!(!t.has("stage"));
}

#[test]
fn staging_failures_discard_and_report() {
    let cat = vcat(&["check"]);
    let p = format!("{}/sinter-site.conf", CONFD);
    for (f, want, status) in [
        (
            StageFail::Rejected("setgid".into()),
            "publish_failed",
            Status::Failed,
        ),
        (
            StageFail::Failed("exit 4".into()),
            "publish_failed",
            Status::Failed,
        ),
        (
            StageFail::Unknown("lost".into()),
            "publish_unknown",
            Status::Indeterminate,
        ),
    ] {
        let mut t = Fake::new();
        t.stage_fail.insert(p.clone(), f);
        let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
        assert_eq!(code(&o), want);
        assert_eq!(o.status, status);
        assert_eq!(o.change, Change::None);
        assert!(!t.has("tree_make") && !t.has("publish"));
    }
}

#[test]
fn validation_failure_discards_everything_and_publishes_nothing() {
    let cat = vcat(&["check"]);
    for ans in [
        Ok(Completion::Exited(1)),
        Ok(Completion::Signaled(9)),
        Err(Fail::failed("program not found")),
    ] {
        let mut t = Fake::new();
        t.validate_answer = ans;
        let o = run(&mut t, &inputs(&cat, vec![site(b"bad {\n")]));
        assert_eq!(code(&o), "validation_failed", "{:?}", o.reason);
        assert_eq!(o.change, Change::None);
        assert_eq!(o.status, Status::Failed);
        assert!(!o.validated);
        assert!(t.has("tree_discard") && t.has("discard"));
        assert!(!t.has("publish"));
        assert_eq!(t.live_writes, 0);
        assert!(o.pre_images.is_empty());
    }
}

#[test]
fn validation_unknown_keeps_evidence_and_lists_leftovers() {
    let cat = vcat(&["check"]);
    for ans in [
        Ok(Completion::Indeterminate {
            started: true,
            reason: "timeout".into(),
        }),
        Err(Fail::unknown("connection lost")),
    ] {
        let mut t = Fake::new();
        t.validate_answer = ans;
        let o = run(&mut t, &inputs(&cat, vec![site(b"slow\n")]));
        assert_eq!(code(&o), "validation_unknown");
        assert_eq!(o.change, Change::None);
        assert_eq!(o.status, Status::Indeterminate);
        // No cleanup that could destroy evidence.
        assert!(!t.has("tree_discard") && !t.has("discard") && !t.has("publish"));
        assert!(o.leftovers.iter().any(|l| l.contains(".sinter-vtree.")));
        assert!(o.leftovers.iter().any(|l| l.contains(".sinter-stage.")));
    }
}

#[test]
fn tree_build_failures_are_refused_before_publication() {
    let cat = vcat(&["check"]);
    // make refused.
    let mut t = Fake::new();
    t.tree_make = Some(Fail::failed("the configuration root is writable by others"));
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(code(&o), "publish_failed");
    assert!(!t.has("validate") && !t.has("publish") && t.has("discard"));
    // make indeterminate: validation_unknown, nothing discarded.
    let mut t = Fake::new();
    t.tree_make = Some(Fail::unknown("lost"));
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(code(&o), "validation_unknown");
    assert!(!t.has("discard") && !t.has("tree_discard"));
    // put refused: tree discarded, staged discarded.
    let mut t = Fake::new();
    t.tree_put_fail = Some(("mime.types".into(), Fail::failed("exists")));
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(code(&o), "publish_failed");
    assert!(t.has("tree_discard") && t.has("discard") && !t.has("validate"));
    // The main file lost its managed include: refused by the rewrite.
    let mut t = Fake::new();
    t.files
        .get_mut(&format!("{}/nginx.conf", ROOT))
        .unwrap()
        .bytes = b"http {}\n".to_vec();
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(code(&o), "publish_failed");
    assert!(o.reason.as_ref().unwrap().contains("path_refused"));
    assert!(t.has("tree_discard") && !t.has("validate"));
    // A mirrored file that does not exist.
    let mut t = Fake::new();
    t.files.remove(&format!("{}/mime.types", ROOT));
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(code(&o), "publish_failed");
    assert!(!t.has("tree_make"));
    // The tree discard left something: listed as a leftover on success
    // (§6.8 rule 5, audit P2 L-3), not only as a note.
    let mut t = Fake::new();
    t.tree_discard_answer = Cleanup::Left("/etc/nginx/.sinter-vtree.AbCd1234".into());
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(o.status, Status::Published);
    assert!(
        o.leftovers.iter().any(|n| n.contains(".sinter-vtree.")),
        "{:?}",
        o.leftovers
    );
    assert!(!o.notes.iter().any(|n| n.contains(".sinter-vtree.")));
}

#[test]
fn a_file_edited_during_validation_is_not_overwritten() {
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    t.edit_during_validate = Some(format!("{}/sinter-site.conf", CONFD));
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(code(&o), "observe_failed");
    assert!(o
        .reason
        .as_ref()
        .unwrap()
        .contains("changed after it was observed"));
    assert_eq!(o.change, Change::None);
    assert!(!t.has("publish") && t.has("discard"));
    // The re-check itself fails.
    let mut t = Fake::new();
    t.observe_fail_from = Some((format!("{}/sinter-site.conf", CONFD), 2));
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(code(&o), "observe_failed");
    assert!(!t.has("publish"));
}

#[test]
fn indeterminate_publication_is_possible_and_cleans_nothing() {
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    t.publish_answer.insert(
        format!("{}/sinter-site.conf", CONFD),
        Published::Unknown("signal 9".into()),
    );
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(code(&o), "publish_unknown");
    assert_eq!(o.change, Change::Possible);
    assert_eq!(o.status, Status::Indeterminate);
    assert!(!t.has("discard"));
    assert!(o.leftovers.iter().any(|l| l.contains(".sinter-stage.")));
}

#[test]
fn a_published_file_whose_staging_link_remains_needs_attention() {
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    t.publish_answer.insert(
        format!("{}/sinter-site.conf", CONFD),
        Published::Yes(Cleanup::LinkRemains(
            "/etc/nginx/conf.d/.sinter-stage.x".into(),
        )),
    );
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(code(&o), "publish_failed");
    assert_eq!(o.change, Change::Changed);
    assert!(!o.leftovers.is_empty());
}

#[test]
fn an_empty_staging_directory_left_after_publication_is_a_leftover() {
    // §6.8 rule 5 (audit P2 L-3): listed in leftovers, the publication stands.
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    t.publish_answer.insert(
        format!("{}/sinter-site.conf", CONFD),
        Published::Yes(Cleanup::Left("/etc/nginx/conf.d/.sinter-stage.x".into())),
    );
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(o.status, Status::Published, "{:?}", o.reason);
    assert!(
        o.leftovers.iter().any(|l| l.contains(".sinter-stage.x")),
        "{:?}",
        o.leftovers
    );
}

#[test]
fn the_tree_mirrors_no_dot_file_the_product_glob_would_skip() {
    // Audit P2 L-1: Nginx glob(3) and Apache fnmatch do not let a wildcard
    // match a leading dot, so the validator must not read such a file either.
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    t.dirs
        .get_mut(CONFD)
        .unwrap()
        .extend([".sinter-hidden.conf".to_string(), "zz.conf".to_string()]);
    t.files.insert(
        format!("{}/.sinter-hidden.conf", CONFD),
        file(b"broken {\n", 20, Some(LBL)),
    );
    t.files.insert(
        format!("{}/zz.conf", CONFD),
        file(b"server { listen 83; }\n", 21, Some(LBL)),
    );
    let mut i = inputs(&cat, vec![site(b"z\n")]);
    i.tree.as_mut().unwrap().managed_glob = "*.conf".into();
    let o = run(&mut t, &i);
    assert_eq!(o.status, Status::Published, "{:?}", o.reason);
    let rels: Vec<&str> = t.tree_files.iter().map(|(r, _, _)| r.as_str()).collect();
    assert!(rels.contains(&"conf.d/zz.conf"), "{rels:?}");
    assert!(
        !rels.iter().any(|r| r.contains(".sinter-hidden")),
        "{rels:?}"
    );
}

#[test]
fn verification_after_publication_fails_before_any_handler() {
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    t.corrupt_publish = true;
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(code(&o), "publish_failed");
    assert_eq!(o.change, Change::Changed);
    assert!(o
        .reason
        .as_ref()
        .unwrap()
        .contains("does not have the bytes"));
}

#[test]
fn label_checks_follow_section_6_5() {
    let cat = vcat(&["check"]);
    // Replaced file whose label changed: mismatch, changed, no advice to
    // disable SELinux.
    let mut t = Fake::new();
    t.replaced_label = Some("system_u:object_r:etc_t:s0".into());
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(code(&o), "publish_failed");
    assert_eq!(o.change, Change::Changed);
    let r = o.reason.unwrap().to_lowercase();
    assert!(r.contains("selinux label"));
    assert!(!r.contains("permissive") && !r.contains("setenforce") && !r.contains("disable"));
    // Permissive mode is checked like enforcing.
    let mut t = Fake::new();
    t.selinux = SelinuxMode::Permissive;
    t.replaced_label = Some("system_u:object_r:etc_t:s0".into());
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(code(&o), "publish_failed");
    // Disabled: nothing to check.
    let mut t = Fake::new();
    t.selinux = SelinuxMode::Disabled;
    t.replaced_label = Some("system_u:object_r:etc_t:s0".into());
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(o.status, Status::Published);
    // Unknown mode: NOT VERIFIED note, never claimed.
    let mut t = Fake::new();
    t.selinux = SelinuxMode::Unknown;
    let o = run(&mut t, &inputs(&cat, vec![site(b"z\n")]));
    assert_eq!(o.status, Status::Published);
    assert!(o.notes.iter().any(|n| n.contains("NOT VERIFIED")));
    // New file with the wrong type, or an unreadable policy default.
    let new = || {
        let mut c = site(b"n\n");
        c.path = format!("{}/sinter-new.conf", CONFD);
        c.tree_rel = Some("conf.d/sinter-new.conf".into());
        c
    };
    let mut t = Fake::new();
    t.new_label = Some("unconfined_u:object_r:user_tmp_t:s0".into());
    let o = run(&mut t, &inputs(&cat, vec![new()]));
    assert_eq!(code(&o), "publish_failed");
    assert!(o.reason.unwrap().contains("policy default"));
    let mut t = Fake::new();
    t.policy = Err("matchpathcon not found".into());
    let o = run(&mut t, &inputs(&cat, vec![new()]));
    assert_eq!(o.status, Status::Published);
    assert!(o.notes.iter().any(|n| n.contains("NOT VERIFIED")));
    // A different level with the same type is accepted for a new file.
    let mut t = Fake::new();
    t.new_label = Some("system_u:object_r:httpd_config_t:s0:c1".into());
    let o = run(&mut t, &inputs(&cat, vec![new()]));
    assert_eq!(o.status, Status::Published);
}

#[test]
fn check_label_unit_rows() {
    let pre = PreImage {
        path: "/etc/x".into(),
        bytes: vec![],
        mode: 0o644,
        uid: 0,
        gid: 0,
        xattrs: vec![],
        label: Some(LBL.into()),
    };
    assert_eq!(
        check_label(
            "/etc/x",
            SelinuxMode::Enforcing,
            Some(&pre),
            Some(LBL),
            None
        ),
        LabelCheck::Ok
    );
    assert!(matches!(
        check_label("/etc/x", SelinuxMode::Enforcing, Some(&pre), None, None),
        LabelCheck::Mismatch(_)
    ));
    let mut nolabel = pre.clone();
    nolabel.label = None;
    assert!(matches!(
        check_label(
            "/etc/x",
            SelinuxMode::Enforcing,
            Some(&nolabel),
            Some(LBL),
            None
        ),
        LabelCheck::NotVerified(_)
    ));
    assert!(matches!(
        check_label("/etc/x", SelinuxMode::Enforcing, None, Some(LBL), None),
        LabelCheck::NotVerified(_)
    ));
    assert!(matches!(
        check_label(
            "/etc/x",
            SelinuxMode::Enforcing,
            None,
            Some(LBL),
            Some(Ok("garbage".into()))
        ),
        LabelCheck::NotVerified(_)
    ));
    assert_eq!(label_type(LBL), Some("httpd_config_t"));
    assert_eq!(label_type("a:b"), None);
    assert_eq!(label_type("a:b::s0"), None);
}

#[test]
fn pre_images_are_never_written_to_the_target() {
    // A successful run writes no pre-image: every write is the staged
    // candidate itself (a pre-image is staged only by a restore, OD-P4).
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    let o = run(&mut t, &inputs(&cat, vec![site(b"new\n")]));
    assert_eq!(o.status, Status::Published);
    let stages: Vec<&String> = t.log.iter().filter(|l| l.starts_with("stage")).collect();
    assert_eq!(stages.len(), 1);
    // The old content of the replaced file is only in controller memory.
    assert_eq!(o.pre_images[0].bytes, b"server { listen 80; }\n");
    assert!(t
        .tree_files
        .iter()
        .all(|(_, b, _)| b.as_slice() != b"server { listen 80; }\n"));
}

#[test]
fn leftover_names_follow_section_6_8_rule_5() {
    let mut t = Fake::new();
    t.dirs
        .insert("/etc/a".into(), vec![".sinter-stage.x".into(), "ok".into()]);
    assert_eq!(
        leftovers(&mut t, &["/etc/a".into()]).unwrap(),
        ["/etc/a/.sinter-stage.x"]
    );
    assert!(leftovers(&mut t, &["/nope".into()])
        .unwrap_err()
        .starts_with("observe_failed:"));
}

// ---------------------------------------------------------------------------
// the TargetFs adapter fails closed in plan mode
// ---------------------------------------------------------------------------

#[test]
fn targetfs_adapter_refuses_every_mutation_without_the_permit() {
    use crate::executor::{Executor, FakeExecutor, FakeTarget};
    let mut t = crate::targetfs::TargetFs::new_for(
        Executor::Fake(Box::new(FakeExecutor::new(
            FakeTarget::ubuntu2404().with_fake_fs(),
            false,
        ))),
        false,
        0,
        0,
        crate::executor::FAKE_HOME.to_string(),
        Some(crate::platform::PackageBackend::Apt),
        true,
        false,
        false, // plan: no mutation permit
        None,
    );
    assert!(PublishTarget::mutation_allowed(&mut t).is_err());
    let tree = tree_at("/etc/nginx");
    assert!(PublishTarget::tree_make(&mut t, "/etc/nginx", "1:2").is_err());
    assert!(PublishTarget::tree_put(&mut t, &tree, "a", 0o600, b"x").is_err());
    assert_eq!(PublishTarget::tree_discard(&mut t, &tree), Cleanup::Unknown);
    assert!(matches!(
        PublishTarget::stage(&mut t, "/etc/nginx/x", b"x", 0o644, 0, 0, &[]),
        Err(StageFail::Rejected(_))
    ));
    let cat = vcat(&["check"]);
    let call = ValidatorCall::new(cat.op("check").unwrap(), &tree, "nginx.conf", false).unwrap();
    assert!(PublishTarget::validate(&mut t, &call).is_err());
    // Nothing was dispatched.
    assert!(t.log().is_empty(), "{:?}", t.log());
    // The whole pipeline refuses before observing.
    let o = run(&mut t, &inputs(&cat, vec![site(b"x\n")]));
    assert_eq!(code(&o), "publish_failed");
    assert!(t.log().is_empty());
}

#[test]
fn selinux_label_of_decodes_getfattr_values() {
    use crate::targetfs::selinux_label_of;
    // "system_u:object_r:etc_t:s0\0"
    let raw = format!(
        "0s{}",
        crate::targetfs::b64_encode(b"system_u:object_r:etc_t:s0\0")
    );
    assert_eq!(
        selinux_label_of(&raw).as_deref(),
        Some("system_u:object_r:etc_t:s0")
    );
    assert_eq!(selinux_label_of("system_u:object_r:etc_t:s0"), None);
    assert_eq!(selinux_label_of("0s!!!"), None);
    let sp = format!("0s{}", crate::targetfs::b64_encode(b"a b"));
    assert_eq!(selinux_label_of(&sp), None);
}

// ---------------------------------------------------------------------------
// v1.18.0 P3: the config runner's outcome mapping (`config_run::apply_view`)
// ---------------------------------------------------------------------------

fn p3_view(desired: &[u8], live: FileState) -> super::config_run::ConfigView {
    use super::v2::{ConfigPaths, ConfigSpec};
    let spec = ConfigSpec {
        render: "nginx.server".into(),
        file_suffix: ".conf".into(),
        dir: "confd".into(),
        conf_root: "conf_root".into(),
        main: "main_conf".into(),
        live_read: vec![],
        mode: 0o644,
        validator: "check".into(),
        handler: "reload".into(),
        probe: super::probe::ProbeKind::WorkerGeneration,
        pidfile: "pidfile".into(),
        error_log: None,
        deadline_secs: 10,
        drain_secs: 0,
        server_root: None,
        process: None,
        start: None,
        link_source: None,
        unit: None,
    };
    let paths = ConfigPaths {
        dir: CONFD.into(),
        conf_root: ROOT.into(),
        main: format!("{}/nginx.conf", ROOT),
        live_read: vec![],
        pidfile: "/run/nginx.pid".into(),
        error_log: None,
        server_root: None,
        link_source: None,
        process: None,
        defines: Default::default(),
        aliases: vec![],
        unit: None,
    };
    let derived =
        super::config_run::derive_config(&spec, &paths, MAIN, "sinter-site.conf", desired).unwrap();
    super::config_run::ConfigView {
        provenance: "plugin=nginx@0.1.0".into(),
        path: format!("{}/sinter-site.conf", CONFD),
        desired: desired.to_vec(),
        live,
        mode: 0o644,
        changed: true,
        sensitive: false,
        derived,
        spec,
        paths,
        validator: "check".into(),
        runtime: None,
        unit_state: None,
    }
}

fn p3_res() -> crate::model::FrozenResource {
    crate::model::FrozenResource {
        id: "site".into(),
        type_: "nginx.site".into(),
        with: Default::default(),
        when: None,
        depends_on: vec![],
        allow_skipped: Default::default(),
        resource_refs: Default::default(),
        notify: vec![],
        sensitive: false,
        derived_sensitive: false,
        origin: "r.yml".into(),
        loop_index: None,
        loop_item: None,
        path: None,
        program: None,
        creates: None,
        removes: None,
        package_name: None,
        service_name: None,
        account_name: None,
        controller_source: None,
        controller_file: None,
        secret: None,
        register: None,
        mode: None,
        register_refs: Default::default(),
        plugin_origin: None,
        fact_refs: Default::default(),
        accept_risk: Default::default(),
    }
}

#[test]
fn p3_apply_view_maps_every_pipeline_outcome_without_turning_a_failure_into_success() {
    use crate::result::{Change as RC, Execution, Verification};
    let cat = vcat(&["check"]);
    let op = cat.op("check").unwrap();
    let live = || file(b"server { listen 80; }\n", 11, Some(LBL));
    let res = p3_res();

    // Published: changed, verified.
    let mut t = Fake::new();
    let r = super::config_run::apply_view(
        &mut t,
        &res,
        &p3_view(b"server { listen 81; }\n", live()),
        op,
        false,
    )
    .unwrap();
    assert_eq!((r.execution, r.change), (Execution::Succeeded, RC::Changed));
    assert_eq!(r.verification, Verification::Verified);
    assert!(r.notes[0].contains("validated=yes"), "{:?}", r.notes);

    // Validation failure: an error with no change; the live file is intact.
    let mut t = Fake::new();
    t.validate_answer = Ok(Completion::Exited(1));
    let e = super::config_run::apply_view(
        &mut t,
        &res,
        &p3_view(b"server { listen 81; }\n", live()),
        op,
        false,
    )
    .unwrap_err();
    assert!(e.message.contains("validation_failed: "), "{}", e.message);
    assert_eq!(e.mutation, crate::error::MutationState::None);
    assert_eq!(t.live_writes, 0);

    // Verification after publication fails: an error that says changed.
    let mut t = Fake::new();
    t.corrupt_publish = true;
    let e = super::config_run::apply_view(
        &mut t,
        &res,
        &p3_view(b"server { listen 81; }\n", live()),
        op,
        false,
    )
    .unwrap_err();
    assert!(e.message.contains("publish_failed: "), "{}", e.message);
    assert_eq!(e.mutation, crate::error::MutationState::Changed);

    // Label mismatch on the replaced file: publish_failed, changed.
    let mut t = Fake::new();
    t.replaced_label = Some("system_u:object_r:etc_t:s0".into());
    let e = super::config_run::apply_view(
        &mut t,
        &res,
        &p3_view(b"server { listen 81; }\n", live()),
        op,
        false,
    )
    .unwrap_err();
    assert!(e.message.contains("publish_failed: "), "{}", e.message);
    assert_eq!(e.mutation, crate::error::MutationState::Changed);

    // Indeterminate publication: indeterminate, possibly changed.
    let mut t = Fake::new();
    t.publish_answer.insert(
        format!("{}/sinter-site.conf", CONFD),
        Published::Unknown("signal 9".into()),
    );
    let e = super::config_run::apply_view(
        &mut t,
        &res,
        &p3_view(b"server { listen 81; }\n", live()),
        op,
        false,
    )
    .unwrap_err();
    assert_eq!(e.kind, crate::error::ErrorKind::Indeterminate);
    assert!(e.message.contains("publish_unknown: "), "{}", e.message);
    assert_eq!(e.mutation, crate::error::MutationState::Possible);

    // Reload pending (`revalidate`): the unchanged live tree is validated
    // again, nothing is written; a refusal is an error.
    let same = b"server { listen 80; }\n";
    let mut t = Fake::new();
    let r = super::config_run::apply_view(&mut t, &res, &p3_view(same, live()), op, true).unwrap();
    assert_eq!(r.change, RC::None);
    assert!(
        r.notes[0].contains("validated=yes published=none"),
        "{:?}",
        r.notes
    );
    assert_eq!(t.live_writes, 0);
    assert_eq!(t.validate_argv.len(), 1);
    let mut t = Fake::new();
    t.validate_answer = Ok(Completion::Exited(1));
    let e =
        super::config_run::apply_view(&mut t, &res, &p3_view(same, live()), op, true).unwrap_err();
    assert!(e.message.contains("validation_failed: "), "{}", e.message);
    assert_eq!(t.live_writes, 0);
    // Without `revalidate` an unchanged file runs no validator.
    let mut t = Fake::new();
    super::config_run::apply_view(&mut t, &res, &p3_view(same, live()), op, false).unwrap();
    assert!(t.validate_argv.is_empty());
}

// ---------------------------------------------------------------------------
// OD-P4: the common restore base (FakeTarget-free scripted target)
// ---------------------------------------------------------------------------

const SITE_P: &str = "/etc/nginx/conf.d/sinter-site.conf";

/// Publish `bytes` over the fake's sinter-site.conf (replace) and return
/// the restore plan.
fn published(t: &mut Fake, cat: &VerifiedCatalog, cands: Vec<Candidate>) -> RestorePlan {
    let i = inputs(cat, cands);
    let o = run(t, &i);
    assert_eq!(o.status, Status::Published, "{:?}", o.reason);
    RestorePlan::of(&i, &o).expect("a plan after a publication")
}

#[test]
fn od_p4_a_restore_puts_back_the_previous_bytes_metadata_and_label() {
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    let plan = published(&mut t, &cat, vec![site(b"server { listen 8080; }\n")]);
    assert!(
        !format!("{:?}", plan).contains("8080"),
        "Debug never shows bytes"
    );
    t.log.clear();
    t.tree_files.clear();
    let r = restore(&mut t, &plan);
    assert_eq!(r.code(), ReasonCode::Restored, "{:?}", r);
    let f = &t.files[SITE_P];
    assert_eq!(f.bytes, b"server { listen 80; }\n");
    assert_eq!((f.uid, f.gid, f.mode & 0o7777), (0, 0, 0o644));
    assert_eq!(f.label.as_deref(), Some(LBL));
    // The previous configuration was validated as a whole first, with the
    // previous bytes in the tree, and nothing was published before that.
    let ops = t.ops();
    let pos = |op: &str| ops.iter().position(|x| *x == op).unwrap();
    assert!(pos("validate") < pos("publish"));
    assert!(t
        .tree_files
        .iter()
        .any(|(r, b, _)| r == "conf.d/sinter-site.conf" && b == b"server { listen 80; }\n"));
    assert!(t
        .log
        .iter()
        .any(|l| l == &format!("publish {} replace", SITE_P)));
    // Unmanaged files were read for the tree, never written.
    assert!(!t
        .log
        .iter()
        .any(|l| l.starts_with("stage") && l.contains("sinter-other")));
}

#[test]
fn od_p4_a_file_the_publication_created_is_removed_and_excluded_from_validation() {
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    let mut c = site(b"server { listen 82; }\n");
    c.path = format!("{}/sinter-new.conf", CONFD);
    c.tree_rel = Some("conf.d/sinter-new.conf".into());
    t.dirs
        .get_mut(CONFD)
        .unwrap()
        .push("sinter-new.conf".into());
    let plan = published(&mut t, &cat, vec![c]);
    t.tree_files.clear();
    let r = restore(&mut t, &plan);
    assert_eq!(r.code(), ReasonCode::Restored, "{:?}", r);
    assert!(
        r.reason().contains("created by this run, removed"),
        "{}",
        r.reason()
    );
    assert!(!t.files.contains_key(&format!("{}/sinter-new.conf", CONFD)));
    assert!(
        !t.tree_files
            .iter()
            .any(|(r, _, _)| r.contains("sinter-new")),
        "the created file is not part of the previous configuration"
    );
}

#[test]
fn od_p4_a_file_changed_by_someone_else_is_never_overwritten() {
    // WA-08 scenario 7.
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    let plan = published(&mut t, &cat, vec![site(b"server { listen 8080; }\n")]);
    let f = t.files.get_mut(SITE_P).unwrap();
    f.bytes = b"server { listen 9999; } # by hand\n".to_vec();
    f.size = f.bytes.len() as u64;
    f.ctime = "2026-12-05 00:00:09".into();
    let writes = t.live_writes;
    t.log.clear();
    let r = restore(&mut t, &plan);
    assert_eq!(r.code(), ReasonCode::RestoreImpossible, "{:?}", r);
    assert!(
        r.reason().contains("it is not overwritten"),
        "{}",
        r.reason()
    );
    assert_eq!(t.live_writes, writes);
    assert!(!t.has("stage") && !t.has("validate") && !t.has("publish"));
    // Removed by someone else: also never touched.
    let mut t = Fake::new();
    let plan = published(&mut t, &cat, vec![site(b"server { listen 8080; }\n")]);
    t.files.remove(SITE_P);
    let r = restore(&mut t, &plan);
    assert_eq!(r.code(), ReasonCode::RestoreImpossible, "{:?}", r);
}

#[test]
fn od_p4_a_previous_configuration_that_does_not_validate_is_not_restored() {
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    let plan = published(&mut t, &cat, vec![site(b"server { listen 8080; }\n")]);
    t.validate_answer = Ok(Completion::Exited(1));
    let writes = t.live_writes;
    let r = restore(&mut t, &plan);
    assert_eq!(r.code(), ReasonCode::RestoreImpossible, "{:?}", r);
    assert!(r.reason().contains("was not accepted"), "{}", r.reason());
    assert_eq!(t.live_writes, writes);
    assert_eq!(t.files[SITE_P].bytes, b"server { listen 8080; }\n");
    // A validator that does not finish: unknown, the tree kept as evidence.
    let mut t = Fake::new();
    let plan = published(&mut t, &cat, vec![site(b"server { listen 8080; }\n")]);
    t.validate_answer = Ok(Completion::Indeterminate {
        started: true,
        reason: "timeout".into(),
    });
    let r = restore(&mut t, &plan);
    assert_eq!(r.code(), ReasonCode::RestoreUnknown, "{:?}", r);
    assert!(!r.leftovers().is_empty());
}

#[test]
fn od_p4_restore_failures_are_failed_or_unknown_never_restored() {
    // WA-08 scenario 6 at the pipeline layer.
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    let plan = published(&mut t, &cat, vec![site(b"server { listen 8080; }\n")]);
    t.publish_answer
        .insert(SITE_P.into(), Published::No("exit 4: rename failed".into()));
    let r = restore(&mut t, &plan);
    assert_eq!(r.code(), ReasonCode::RestoreFailed, "{:?}", r);
    assert!(
        r.reason().contains("nothing was restored"),
        "{}",
        r.reason()
    );
    let mut t = Fake::new();
    let plan = published(&mut t, &cat, vec![site(b"server { listen 8080; }\n")]);
    t.publish_answer
        .insert(SITE_P.into(), Published::Unknown("lost connection".into()));
    assert_eq!(restore(&mut t, &plan).code(), ReasonCode::RestoreUnknown);
    let mut t = Fake::new();
    let plan = published(&mut t, &cat, vec![site(b"server { listen 8080; }\n")]);
    t.corrupt_publish = true;
    let r = restore(&mut t, &plan);
    assert_eq!(r.code(), ReasonCode::RestoreFailed, "{:?}", r);
    assert!(r.reason().contains("does not have the previous bytes"));
    // A created file whose removal fails.
    let mut t = Fake::new();
    let mut c = site(b"server { listen 82; }\n");
    c.path = format!("{}/sinter-new.conf", CONFD);
    c.tree_rel = Some("conf.d/sinter-new.conf".into());
    let plan = published(&mut t, &cat, vec![c]);
    t.remove_fail = Some(Fail::failed("rm: permission denied"));
    assert_eq!(restore(&mut t, &plan).code(), ReasonCode::RestoreFailed);
    t.remove_fail = Some(Fail::unknown("timeout"));
    assert_eq!(restore(&mut t, &plan).code(), ReasonCode::RestoreUnknown);
}

#[test]
fn od_p4_a_restore_needs_apply_and_no_leftover() {
    // WA-08 scenario 12: a plan or audit target cannot restore.
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    let plan = published(&mut t, &cat, vec![site(b"server { listen 8080; }\n")]);
    t.permit = false;
    t.log.clear();
    let r = restore(&mut t, &plan);
    assert_eq!(r.code(), ReasonCode::RestoreImpossible, "{:?}", r);
    assert!(t.log.is_empty(), "{:?}", t.log);
    let mut t = Fake::new();
    let plan = published(&mut t, &cat, vec![site(b"server { listen 8080; }\n")]);
    t.dirs
        .get_mut(CONFD)
        .unwrap()
        .push(".sinter-stage.Zz".into());
    let r = restore(&mut t, &plan);
    assert_eq!(r.code(), ReasonCode::RestoreImpossible, "{:?}", r);
    assert!(r.reason().contains("leftover"));
}

#[test]
fn od_p4_publications_of_one_notification_restore_together() {
    // Caddy recheck R3-M1: two sites notify one reload; their plans merge,
    // are validated as one previous configuration and restored together.
    let cat = vcat(&["check"]);
    let mut t = Fake::new();
    let a = published(&mut t, &cat, vec![site(b"server { listen 8080; }\n")]);
    let mut c = site(b"server { listen 8181; }\n");
    c.path = format!("{}/sinter-other.conf", CONFD);
    c.tree_rel = Some("conf.d/sinter-other.conf".into());
    let b = published(&mut t, &cat, vec![c]);
    let m = RestorePlan::merge(&[a.clone(), b.clone()]).unwrap();
    assert_eq!(m.paths().len(), 2);
    t.tree_files.clear();
    let r = restore(&mut t, &m);
    assert_eq!(r.code(), ReasonCode::Restored, "{:?}", r);
    assert_eq!(t.files[SITE_P].bytes, b"server { listen 80; }\n");
    assert_eq!(
        t.files[&format!("{}/sinter-other.conf", CONFD)].bytes,
        b"server { listen 81; }\n"
    );
    // One validation with both previous versions (not one with the other
    // resource's new file mirrored).
    assert_eq!(t.ops().iter().filter(|o| **o == "validate").count(), 3);
    assert!(t
        .tree_files
        .iter()
        .any(|(r, b, _)| r == "conf.d/sinter-other.conf" && b == b"server { listen 81; }\n"));
    // A file in two plans or another tree: refused (nothing restored).
    assert!(RestorePlan::merge(&[a.clone(), a.clone()]).is_err());
    let mut other = b.clone();
    other.tree.as_mut().unwrap().managed_dir = "/etc/nginx/other.d".into();
    assert!(RestorePlan::merge(&[a, other]).is_err());
    // One member changed by someone else: the whole restore is impossible
    // and nothing is written (never a partial restore).
    let mut t = Fake::new();
    let a = published(&mut t, &cat, vec![site(b"server { listen 8080; }\n")]);
    let mut c = site(b"server { listen 8181; }\n");
    c.path = format!("{}/sinter-other.conf", CONFD);
    c.tree_rel = Some("conf.d/sinter-other.conf".into());
    let b = published(&mut t, &cat, vec![c]);
    let f = t
        .files
        .get_mut(&format!("{}/sinter-other.conf", CONFD))
        .unwrap();
    f.ctime = "2026-12-05 00:00:09".into();
    let writes = t.live_writes;
    let r = restore(&mut t, &RestorePlan::merge(&[a, b]).unwrap());
    assert_eq!(r.code(), ReasonCode::RestoreImpossible, "{:?}", r);
    assert_eq!(t.live_writes, writes);
    assert_eq!(t.files[SITE_P].bytes, b"server { listen 8080; }\n");
}
