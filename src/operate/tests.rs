//! Tests of tunnel apply (ADR 0005 §9, §11 C-7): end to end on the fake
//! target (request through MCP → approval signed with `ssh-keygen -Y sign`
//! and a throw-away test key → runner → result), and the required negative
//! cases. No network, no tunnel and no real host are used: every engine runs
//! against Sinter's in-process fake target; `ssh-keygen` runs locally on
//! test keys generated in a private temporary directory (their contents are
//! never printed).
//!
//! The store needs a file system that keeps ownership. When `TMPDIR` is on
//! a volume mounted with ownership ignored (macOS `noowners`), the test
//! stores are created under `/tmp` (a few KiB, removed at the end of each
//! test); that refusal itself is tested where it applies.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value as J};

use super::accounts::Accounts;
use super::approve::{self, Ctx};
use super::fsx::Dir;
use super::layout;
use super::ledger::Ledger;
use super::policy::{Executor, Policy};
use super::request::{HostPlan, Request, TextFile};
use super::runner::{Connector, Outcome, Runner};
use super::sshsig;
use super::tools::{self, ReadConnector};
use crate::engine::{Mode, RunOptions, TargetSpec};
use crate::error::SinterError;
use crate::executor::FakeTarget;
use crate::targets::TargetRegistry;

const HOST_KEY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// A synthetic marker in the host's current file content (observed by the
/// plan): it must never reach MCP responses, public run views or ledgers;
/// only the approver's review shows it.
const MARKER: &str = "host-observed-marker-9c1e";

const RECIPE: &str = "version: 1\nresources:\n  - id: app-conf\n    type: file\n    with:\n      path: /etc/app/app.conf\n      content: \"greeting=synthetic-content-marker-7f3a\\n\"\n  - id: app-extra\n    type: file\n    with:\n      path: /etc/app/extra.conf\n      content: \"x=1\\n\"\n";

fn keeps_ownership(p: &Path) -> bool {
    let f = std::fs::File::open(p).unwrap();
    super::fsx::fs_keeps_ownership(std::os::fd::AsRawFd::as_raw_fd(&f)).is_ok()
}

fn owned_base() -> tempfile::TempDir {
    let tmp = std::env::temp_dir();
    let base = if keeps_ownership(&tmp) {
        tmp
    } else {
        PathBuf::from("/tmp")
    };
    tempfile::Builder::new()
        .prefix("sop-")
        .tempdir_in(base)
        .unwrap()
}

fn keygen(dir: &Path, name: &str) -> (PathBuf, String) {
    let k = dir.join(name);
    let st = Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "sinter-test", "-f"])
        .arg(&k)
        .status()
        .unwrap();
    assert!(st.success());
    let pubtext = std::fs::read_to_string(k.with_extension("pub")).unwrap();
    let b64 = pubtext.split_whitespace().nth(1).unwrap().to_string();
    (k, b64)
}

fn policy_text(root: &Path, opt_in_non_sk: bool, extra: &str) -> String {
    let approval = if opt_in_non_sk {
        "[approval]\nrequire_sk = []\nrequire_verify_required = []\naccept_non_sk_keys = true\n"
    } else {
        ""
    };
    format!(
        "[operate]\nenabled = true\nrunner_user = \"runner\"\nmcp_user = \"mcp\"\napprover_user = \"approver\"\nrunview_group = \"runview\"\nrecipe_roots = [\"{}\"]\n{}\n[targets.web01]\nread_ssh_user = \"sinter-ro\"\nwrite_ssh_user = \"sinter-w\"\nresource_types = [\"file\", \"directory\"]\npaths = [\"/etc/app/**\"]\nprincipals = [\"owner\", \"second\"]\n{}",
        root.display(),
        approval,
        extra
    )
}

const EXECUTOR: &str = "host_lock_dir = \"@HOSTLOCKS@\"\nrunner_id = \"0123456789abcdef0123456789abcdef\"\nwrite_key = \"/nonexistent/write_key\"\nwrite_key_sha256 = \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\nknown_hosts = \"/nonexistent/known_hosts\"\n[targets.web01]\nhost = \"fake.invalid\"\nssh_user = \"sinter-w\"\nsudo = true\nhost_key_sha256 = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n";

fn executor_with_locks(dir: &Path) -> String {
    EXECUTOR.replace("@HOSTLOCKS@", &dir.display().to_string())
}

type Fake = Arc<Mutex<FakeTarget>>;

fn fake_target() -> FakeTarget {
    let mut t = FakeTarget::rocky9()
        .with_fake_fs()
        .with_fs_dir("/etc/app")
        .with_fs_file("/etc/app/app.conf", "greeting=host-observed-marker-9c1e\n");
    t.manager.net.host_key_sha256 = Some(HOST_KEY.to_string());
    t
}

struct FakeRead(Fake);
impl ReadConnector for FakeRead {
    fn options(&self, _reg: &TargetRegistry, _t: &str) -> Result<RunOptions, SinterError> {
        Ok(RunOptions {
            mode: Mode::Plan,
            sudo: false,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(self.0.lock().unwrap().clone()),
        })
    }
}

/// The runner's fake; records the commands of every apply.
struct FakeWrite {
    fake: Fake,
    applies: Arc<Mutex<usize>>,
}
impl Connector for FakeWrite {
    fn options(&self, exec: &Executor, t: &str, mode: Mode) -> crate::error::Result<RunOptions> {
        if mode == Mode::Apply {
            *self.applies.lock().unwrap() += 1;
        }
        Ok(RunOptions {
            mode,
            sudo: exec.target(t)?.sudo,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(self.fake.lock().unwrap().clone()),
        })
    }
}

struct Env {
    _base: tempfile::TempDir,
    base: PathBuf,
    /// The host lock directory named by executor.toml (ADR 0007 D5).
    hostlocks: PathBuf,
    store: PathBuf,
    acc: Accounts,
    key: PathBuf,
    key2: PathBuf,
    stranger: PathBuf,
    /// In allowed_signers, but not a principal of any target.
    third: PathBuf,
    read_fake: Fake,
    write_fake: Fake,
    applies: Arc<Mutex<usize>>,
    reg_path: PathBuf,
}

fn env_with(opt_in: bool, extra_policy: &str, recipe: &str) -> Env {
    let b = owned_base();
    let base = b.path().to_path_buf();
    let keys = base.join("keys");
    std::fs::create_dir(&keys).unwrap();
    let (key, pub1) = keygen(&keys, "owner");
    let (key2, pub2) = keygen(&keys, "second");
    let (stranger, _) = keygen(&keys, "stranger");
    let (third, pub3) = keygen(&keys, "third");
    let recipes = base.join("recipes");
    std::fs::create_dir(&recipes).unwrap();
    std::fs::write(recipes.join("app.yaml"), recipe).unwrap();
    std::fs::write(recipes.join("app.vars.yaml"), "vars: {}\n").unwrap();
    let store = base.join("store");
    std::fs::create_dir(&store).unwrap();
    let hostlocks = base.join("hostlocks");
    std::fs::create_dir(&hostlocks).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hostlocks, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let acc = Accounts::single_user_for_tests();
    std::os::unix::fs::chown(&hostlocks, Some(acc.runner_uid), Some(acc.runner_gid)).unwrap();
    let signers = format!(
        "owner namespaces=\"sinter-approval@1,sinter-cancel@1\" ssh-ed25519 {}\nsecond namespaces=\"sinter-approval@1,sinter-cancel@1\" ssh-ed25519 {}\nthird namespaces=\"sinter-approval@1,sinter-cancel@1\" ssh-ed25519 {}\n",
        pub1, pub2, pub3
    );
    layout::create(
        &store,
        &acc,
        policy_text(&recipes, opt_in, extra_policy).as_bytes(),
        signers.as_bytes(),
        executor_with_locks(&hostlocks).as_bytes(),
    )
    .unwrap();
    let reg_path = base.join("targets.toml");
    std::fs::write(
        &reg_path,
        "[targets.web01]\nhost = \"fake.invalid\"\nuser = \"sinter-ro\"\nknown_hosts = \"/nonexistent\"\nsudo = false\n",
    )
    .unwrap();
    Env {
        _base: b,
        base,
        hostlocks,
        store,
        acc,
        key,
        key2,
        stranger,
        third,
        read_fake: Arc::new(Mutex::new(fake_target())),
        write_fake: Arc::new(Mutex::new(fake_target())),
        applies: Arc::new(Mutex::new(0)),
        reg_path,
    }
}

fn env() -> Env {
    env_with(true, "", RECIPE)
}

impl Env {
    fn reg(&self) -> TargetRegistry {
        TargetRegistry::load(&self.reg_path).unwrap()
    }
    fn open(&self) -> layout::Store {
        layout::open(&self.store, &self.acc).unwrap()
    }
    fn mcp(&self) -> crate::mcp::modern::ServerState {
        let ctx = tools::open_checked(
            self.open(),
            &self.reg(),
            Box::new(FakeRead(self.read_fake.clone())),
        )
        .unwrap();
        crate::mcp::modern::ServerState {
            targets: self.reg(),
            skills: None,
            operate: Some(ctx),
            allowed_tools: None,
        }
    }
    fn call(&self, st: &crate::mcp::modern::ServerState, tool: &str, args: J) -> J {
        let msg = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}});
        let frames = crate::mcp::process_frame(msg, st);
        let r = &frames.last().unwrap()["result"];
        let text = r["content"][0]["text"].as_str().unwrap();
        let mut v: J = serde_json::from_str(text).unwrap();
        v["_is_error"] = r["isError"].clone();
        v["_raw"] = J::String(text.to_string());
        v
    }
    fn request(&self) -> String {
        let st = self.mcp();
        let v = self.call(
            &st,
            "sinter_request_apply",
            json!({"recipe": "app.yaml", "targets": ["web01"]}),
        );
        assert_eq!(v["_is_error"], false, "{}", v);
        v["request_id"].as_str().unwrap().to_string()
    }
    fn approver(&self, now: u64) -> Ctx {
        let store = self.open();
        let (policy, exec, signers) = approve::load_config(&store).unwrap();
        let ld = self.base.join("approver-state");
        let _ = std::fs::create_dir(&ld);
        let d = Dir::from_fd(std::fs::File::open(&ld).unwrap().into(), "approver-state");
        Ctx {
            store,
            policy,
            exec,
            signers,
            keygen: PathBuf::from(super::SSH_KEYGEN),
            ledger: Ledger::new(d, "approver-ledger.jsonl", 0o600, None),
            now,
        }
    }
    fn sign(&self, id: &str, key: &Path) -> crate::error::Result<String> {
        let ctx = self.approver(super::now());
        let p = approve::prepare(&ctx, id, None)?;
        approve::sign(&ctx, &p, key, |_, _| Ok(true))
    }
    fn runner_at(&self, clock: fn() -> u64) -> Runner {
        // A runner just dropped by this test has closed its lock descriptor,
        // but a child process forked at that moment by another test running in
        // parallel (ssh-keygen and the like) can still hold an inherited copy
        // until its exec closes it, so the flock is briefly seen as held. Retry
        // for a bounded time; any other error, or a lock that stays held,
        // fails the test as before.
        let mut tries = 0;
        loop {
            match Runner::with_store(
                self.open(),
                Box::new(FakeWrite {
                    fake: self.write_fake.clone(),
                    applies: self.applies.clone(),
                }),
                Box::new(clock),
            ) {
                Ok(r) => return r,
                Err(e) if e.message.contains("runner.lock is held") && tries < 40 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(e) => panic!("runner start: {}", e.message),
            }
        }
    }
    fn try_runner(&self) -> crate::error::Result<Runner> {
        Runner::with_store(
            self.open(),
            Box::new(FakeWrite {
                fake: self.write_fake.clone(),
                applies: self.applies.clone(),
            }),
            Box::new(super::now),
        )
    }
    fn runner(&self) -> Runner {
        self.runner_at(super::now)
    }
    fn state(&self, digest: &str) -> J {
        let store = self.open();
        let runs = store.dir(layout::RUNS).unwrap();
        super::runs::read_public(&runs, &self.acc, &digest[..32])
            .unwrap()
            .0
    }
    fn result(&self, digest: &str) -> Option<J> {
        let store = self.open();
        let runs = store.dir(layout::RUNS).unwrap();
        super::runs::read_public(&runs, &self.acc, &digest[..32])
            .unwrap()
            .1
    }
    fn applies(&self) -> usize {
        *self.applies.lock().unwrap()
    }
    fn file(&self, rel: &str) -> PathBuf {
        self.store.join(rel)
    }
    fn ledger_events(&self) -> Vec<String> {
        let t = std::fs::read_to_string(self.file("ledger/runner.jsonl")).unwrap_or_default();
        t.lines()
            .map(|l| {
                serde_json::from_str::<J>(l).unwrap()["event"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect()
    }
}

fn outcome_state(o: &[(String, Outcome)], d: &str) -> String {
    match o.iter().find(|(x, _)| x == d).map(|(_, o)| o.clone()) {
        Some(Outcome::State(s)) => s,
        other => format!("{:?}", other),
    }
}

// ---------------------------------------------------------------------------
// End to end
// ---------------------------------------------------------------------------

// v1.18.0 OD-C69-DIGEST-1 (Owner decision (c)): `sinter_get_run` returns no
// `approval_digest` and no other form of it; the run id tracks the run. The
// internal records keep the full digest (public/state.json for
// sinter-runview, the runner ledger, the approval file names).
#[test]
fn c70_get_run_never_returns_the_approval_digest() {
    let e = env();
    let st = e.mcp();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "succeeded");
    let run = e.call(&st, "sinter_get_run", json!({"run_id": &d[..32]}));
    assert_eq!(run["_is_error"], false, "{}", run);
    let raw = run["_raw"].as_str().unwrap();
    // The field is gone from the run and the result, and no shortened or
    // full form of the digest beyond the run id is in the response.
    assert!(
        run["run"].get("approval_digest").is_none(),
        "{}",
        run["run"]
    );
    assert!(run["result"].get("approval_digest").is_none());
    assert!(!raw.contains("approval_digest"), "{}", raw);
    assert!(!raw.contains(&d[32..]), "no digest digit after the run id");
    assert!(!raw.contains(&d), "no full digest");
    // The run id still tracks the run; state, progress and result are kept.
    assert_eq!(run["run"]["run_id"], json!(&d[..32]));
    assert_eq!(run["run"]["state"], "succeeded");
    assert_eq!(run["run"]["current"]["done"], json!(2));
    assert!(run["result"]["hosts"].is_array());
    // Field set: exactly the internal state's fields minus the withheld one.
    let internal = e.state(&d);
    assert_eq!(
        internal["approval_digest"],
        json!(&d),
        "internal state unchanged"
    );
    let mut want: Vec<String> = internal.as_object().unwrap().keys().cloned().collect();
    want.retain(|k| !tools::RUN_WITHHELD_FIELDS.contains(&k.as_str()));
    want.sort();
    let mut got: Vec<String> = run["run"].as_object().unwrap().keys().cloned().collect();
    got.sort();
    assert_eq!(got, want);
    // Reading through MCP does not change the stored state.
    let again = e.state(&d);
    assert_eq!(again, internal);
    // The runner ledger keeps the full digest, and its chain verifies; the
    // run id found in MCP matches the ledger's claimed event.
    let lt = std::fs::read_to_string(e.file("ledger/runner.jsonl")).unwrap();
    assert!(lt.contains(&d));
    super::ledger::verify_text(&lt).unwrap();
    assert!(lt
        .lines()
        .any(|l| l.contains("\"claimed\"") && l.contains(&format!("\"run_id\":\"{}\"", &d[..32]))));
    // The approval files keep their names (the digest).
    assert!(e.file(&format!("approvals/{}.json", d)).exists());
    // No other operate tool returns the digest either.
    for (tool, args) in [
        ("sinter_get_request", json!({"request_id": id})),
        ("sinter_list_requests", json!({})),
        ("sinter_list_runs", json!({})),
        ("sinter_list_backups", json!({})),
    ] {
        let v = e.call(&st, tool, args);
        let t = v["_raw"].as_str().unwrap();
        assert!(
            !t.contains(&d[32..]) && !t.contains("approval_digest"),
            "{} returns the digest",
            tool
        );
    }
}

#[test]
fn c70_withheld_fields_are_only_the_approval_digest() {
    assert_eq!(tools::RUN_WITHHELD_FIELDS, &["approval_digest"]);
}

#[test]
fn e2e_request_approve_run_result() {
    let e = env();
    let st = e.mcp();
    // tools/list carries the operate tools only with the profile.
    let frames =
        crate::mcp::process_frame(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}), &st);
    let names: Vec<String> = frames[0]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(names.contains(&"sinter_request_apply".to_string()));
    assert_eq!(names.len(), 8 + tools::NAMES.len());
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": ["web01"]}),
    );
    assert_eq!(v["_is_error"], false, "{}", v);
    assert!(
        !v["_raw"].as_str().unwrap().contains(MARKER),
        "content must not reach MCP"
    );
    let id = v["request_id"].as_str().unwrap().to_string();
    let d = e.sign(&id, &e.key).unwrap();
    // The MCP side sees no run yet.
    let g = e.call(&st, "sinter_get_request", json!({"request_id": id}));
    assert!(g["status"].as_str().unwrap().starts_with("queued"));
    let r = e.runner();
    let out = r.process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "succeeded");
    assert_eq!(e.applies(), 1);
    // Reconnect: a new MCP state finds the run and its redacted result.
    let st2 = e.mcp();
    let run = e.call(&st2, "sinter_get_run", json!({"run_id": &d[..32]}));
    assert_eq!(run["run"]["state"], "succeeded");
    assert!(!run["_raw"].as_str().unwrap().contains(MARKER));
    assert_no_principal(run["_raw"].as_str().unwrap());
    assert!(
        !run["_raw"].as_str().unwrap().contains("\"owner\""),
        "approver principal not in MCP views"
    );
    let g = e.call(&st2, "sinter_get_request", json!({"request_id": id}));
    assert_eq!(g["status"], "succeeded");
    // Public views and ledger never carry the content; the full view does.
    for f in [
        format!("runs/{}/public/result.json", &d[..32]),
        format!("runs/{}/public/events.jsonl", &d[..32]),
        format!("runs/{}/public/state.json", &d[..32]),
        "ledger/runner.jsonl".into(),
    ] {
        let t = std::fs::read_to_string(e.file(&f)).unwrap();
        assert!(!t.contains(MARKER), "{} leaks content", f);
    }
    // The approver's snapshot carries the observed diff (reviewed there).
    let snap = std::fs::read_to_string(e.file(&format!("approvals/{}.json", d))).unwrap();
    assert!(snap.contains(MARKER));
    let rendering = approve::render(
        &approve::parse_snapshot(snap.as_bytes(), &d).unwrap().1,
        &approve::parse_snapshot(snap.as_bytes(), &d).unwrap().0,
        &d,
    )
    .0;
    assert!(rendering.contains(MARKER));
    // Progress events: one per resource.
    let ev =
        std::fs::read_to_string(e.file(&format!("runs/{}/public/events.jsonl", &d[..32]))).unwrap();
    assert_eq!(ev.lines().count(), 2);
    // O-1: the finished run's progress is the stage's final count, with no
    // resource in flight; `sinter_get_run` and the public state.json (which
    // `sinter runs show` prints through the same `runs::read_public`) agree.
    assert_eq!(
        e.state(&d)["current"],
        json!({"host": "web01", "done": 2, "total": 2, "resource": null})
    );
    assert_eq!(run["run"]["current"], e.state(&d)["current"]);
    // Ledger chain verifies and records the lifecycle.
    let lt = std::fs::read_to_string(e.file("ledger/runner.jsonl")).unwrap();
    super::ledger::verify_text(&lt).unwrap();
    let evs = e.ledger_events();
    assert_eq!(evs, vec!["claimed", "preflight", "applying", "succeeded"]);
    // Modes of the run store (C-6).
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &str| {
        std::fs::symlink_metadata(e.file(p))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    };
    assert_eq!(mode(&format!("runs/{}", &d[..32])), 0o750);
    assert_eq!(
        mode(&format!("runs/{}/public/result.json", &d[..32])),
        0o640
    );
    assert_eq!(mode(&format!("runs/{}/full", &d[..32])), 0o700);
    assert_eq!(mode(&format!("runs/{}/full/result.json", &d[..32])), 0o600);
    assert_eq!(mode(&format!("used/{}", d)), 0o600);
    assert_eq!(mode(&format!("approvals/{}.json", d)), 0o640);
    assert_eq!(mode(&format!("requests/{}.json", id)), 0o644);
    // Replay: processing again does nothing (single use).
    let out = r.process_once().unwrap();
    assert!(out.is_empty());
    assert_eq!(e.applies(), 1);
    assert_eq!(e.ledger_events().len(), 4);
}

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

/// Publish a snapshot with arbitrary signature bytes (bypassing the
/// approver CLI, as an attacker able to write approvals/ only through bugs
/// would).
fn publish_raw(e: &Env, id: &str, sig: Option<Vec<u8>>, edit: impl FnOnce(&mut J)) -> String {
    let ctx = e.approver(super::now());
    let p = approve::prepare(&ctx, id, None).unwrap();
    let mut snap: J = serde_json::from_slice(&approve::snapshot_bytes(&p)).unwrap();
    edit(&mut snap);
    let d = super::digest(&snap["approval"]);
    let appr = ctx.store.dir(layout::APPROVALS).unwrap();
    if let Some(s) = sig {
        appr.publish_excl(&format!("{}.sig", d), &s, 0o640, None)
            .unwrap();
    }
    appr.publish_excl(
        &format!("{}.json", d),
        super::canonical(&snap).as_bytes(),
        0o640,
        None,
    )
    .unwrap();
    d
}

fn sign_bytes(key: &Path, ns: &str, msg: &[u8]) -> Vec<u8> {
    sshsig::keygen_sign(Path::new(super::SSH_KEYGEN), key, ns, msg).unwrap()
}

/// The detailed reason of a run: the full view when there is one (refusals
/// before the claim keep their detail there), else the public state.
fn reason_of(e: &Env, d: &str) -> String {
    let full = e.file(&format!("runs/{}/full/result.json", &d[..32]));
    if let Ok(t) = std::fs::read_to_string(&full) {
        let v: J = serde_json::from_str(&t).unwrap();
        if let Some(r) = v["reason"].as_str() {
            return r.to_string();
        }
    }
    e.state(d)["reason"].as_str().unwrap_or("").to_string()
}

/// No principal name in a JSON text readable through MCP.
fn assert_no_principal(text: &str) {
    for p in [
        "\"owner\"",
        "\"second\"",
        "\"third\"",
        "principal ",
        "cancelled_by",
    ] {
        assert!(
            !text.contains(p),
            "MCP-readable text names a principal: {}",
            text
        );
    }
}

/// Process once; the approval must end in `state` for a reason containing
/// `why`, nothing may be applied, and the MCP-readable state must not name
/// any principal.
fn expect_refused(e: &Env, d: &str, state: &str, why: &str) {
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, d), state, "{:?}", out);
    assert_eq!(e.applies(), 0, "nothing may be applied");
    let r = reason_of(e, d);
    assert!(r.contains(why), "reason {:?} lacks {:?}", r, why);
    assert_no_principal(&serde_json::to_string(&e.state(d)).unwrap());
}

#[test]
fn unsigned_approval_is_refused() {
    let e = env();
    let id = e.request();
    let d = publish_raw(&e, &id, None, |_| {});
    expect_refused(&e, &d, "refused", "no signature");
    assert!(!e.file(&format!("used/{}", d)).exists(), "not claimed");
}

#[test]
fn forged_signature_is_refused() {
    let e = env();
    let id = e.request();
    // A valid signature over other bytes.
    let d = publish_raw(
        &e,
        &id,
        Some(sign_bytes(&e.key, super::NS_APPROVAL, b"something else")),
        |_| {},
    );
    expect_refused(&e, &d, "refused", "ssh-keygen -Y verify did not accept");
}

#[test]
fn wrong_namespace_is_refused() {
    let e = env();
    let id = e.request();
    let ctx = e.approver(super::now());
    let p = approve::prepare(&ctx, &id, None).unwrap();
    let msg = super::canonical(&p.body).into_bytes();
    let d = publish_raw(
        &e,
        &id,
        Some(sign_bytes(&e.key, super::NS_CANCEL, &msg)),
        |s| s["approval"] = p.body.clone(),
    );
    expect_refused(&e, &d, "refused", "namespace");
}

#[test]
fn key_not_in_allowed_signers_is_refused() {
    let e = env();
    let id = e.request();
    let err = e.sign(&id, &e.stranger).unwrap_err();
    assert!(
        err.message.contains("not in allowed_signers"),
        "{}",
        err.message
    );
    let ctx = e.approver(super::now());
    let p = approve::prepare(&ctx, &id, None).unwrap();
    let msg = super::canonical(&p.body).into_bytes();
    let d = publish_raw(
        &e,
        &id,
        Some(sign_bytes(&e.stranger, super::NS_APPROVAL, &msg)),
        |s| s["approval"] = p.body.clone(),
    );
    expect_refused(&e, &d, "refused", "not in allowed_signers");
}

#[test]
fn non_sk_key_is_refused_by_the_default_policy() {
    let e = env_with(false, "", RECIPE);
    let id = e.request();
    // The approver CLI refuses before publishing.
    let err = e.sign(&id, &e.key).unwrap_err();
    assert!(err.message.contains("sk-*"), "{}", err.message);
    assert!(std::fs::read_dir(e.file("approvals"))
        .unwrap()
        .next()
        .is_none());
    // And the runner refuses a non-sk signature published anyway.
    let ctx = e.approver(super::now());
    let p = approve::prepare(&ctx, &id, None).unwrap();
    let msg = super::canonical(&p.body).into_bytes();
    let d = publish_raw(
        &e,
        &id,
        Some(sign_bytes(&e.key, super::NS_APPROVAL, &msg)),
        |s| s["approval"] = p.body.clone(),
    );
    expect_refused(&e, &d, "refused", "sk-*");
}

#[test]
fn policy_without_all_needs_explicit_non_sk_opt_in() {
    let p = "[operate]\nrunner_user=\"r\"\nmcp_user=\"m\"\napprover_user=\"a\"\n[approval]\nrequire_sk = [\"high\"]\n";
    let e = Policy::parse(p.as_bytes()).unwrap_err();
    assert!(e.message.contains("accept_non_sk_keys"));
    let d = "[operate]\nrunner_user=\"r\"\nmcp_user=\"m\"\napprover_user=\"a\"\n";
    let l = Policy::parse(d.as_bytes()).unwrap();
    assert!(!l.policy.operate.enabled, "operate is off by default");
    assert_eq!(l.policy.approval.require_sk, vec!["all".to_string()]);
    assert!(l.policy.needs_sk(false) && l.policy.needs_uv(true) && !l.policy.needs_uv(false));
}

#[test]
fn sshsig_parser_is_strict() {
    let e = env();
    let sig = sign_bytes(&e.key, super::NS_APPROVAL, b"m");
    let s = sshsig::parse(&sig, super::NS_APPROVAL).unwrap();
    assert_eq!(s.key_type, "ssh-ed25519");
    assert!(sshsig::parse(&sig, super::NS_CANCEL).is_err());
    let text = String::from_utf8(sig.clone()).unwrap();
    for bad in [
        text.replace(
            "-----BEGIN SSH SIGNATURE-----",
            "-----BEGIN SSH SIGNATURE----",
        ),
        format!("{}trailing\n", text),
        text.replace('\n', "\r\n"),
        text.replacen('A', "*", 1),
        format!("{}\n", text),
    ] {
        assert!(sshsig::parse(bad.as_bytes(), super::NS_APPROVAL).is_err());
    }
    // A synthetic sk-ed25519 signature: flags are read from the blob.
    let blob = synthetic_sk_sig(0x05);
    let s = sshsig::parse(&blob, super::NS_APPROVAL).unwrap();
    assert!(s.is_sk());
    assert_eq!(s.sk_flags, Some(0x05));
    // allowed_signers: cert-authority and options other than namespaces refused.
    assert!(sshsig::parse_signers(b"owner cert-authority ssh-ed25519 AAAA\n").is_err());
    assert!(sshsig::parse_signers(b"-owner namespaces=\"x\" ssh-ed25519 AAAA\n").is_err());
    assert!(sshsig::parse_signers(b"a,b namespaces=\"x\" ssh-ed25519 AAAA\n").is_err());
}

fn synthetic_sk_sig(flags: u8) -> Vec<u8> {
    fn s(v: &[u8]) -> Vec<u8> {
        let mut o = (v.len() as u32).to_be_bytes().to_vec();
        o.extend_from_slice(v);
        o
    }
    let mut pk = s(b"sk-ssh-ed25519@openssh.com");
    pk.extend(s(&[7u8; 32]));
    pk.extend(s(b"ssh:"));
    let mut sig = s(b"sk-ssh-ed25519@openssh.com");
    sig.extend(s(&[9u8; 64]));
    sig.push(flags);
    sig.extend(1u32.to_be_bytes());
    let mut blob = b"SSHSIG".to_vec();
    blob.extend(1u32.to_be_bytes());
    blob.extend(s(&pk));
    blob.extend(s(super::NS_APPROVAL.as_bytes()));
    blob.extend(s(b""));
    blob.extend(s(b"sha512"));
    blob.extend(s(&sig));
    let b64 = b64(&blob);
    let mut out = String::from("-----BEGIN SSH SIGNATURE-----\n");
    for c in b64.as_bytes().chunks(70) {
        out.push_str(std::str::from_utf8(c).unwrap());
        out.push('\n');
    }
    out.push_str("-----END SSH SIGNATURE-----\n");
    out.into_bytes()
}

fn b64(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                o.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                o.push('=');
            }
        }
    }
    o
}

// ---------------------------------------------------------------------------
// Expiry, single use, replay
// ---------------------------------------------------------------------------

fn far_future() -> u64 {
    super::now() + 10 * 24 * 3600
}

#[test]
fn expired_approval_is_refused_on_the_runner_clock() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let out = e.runner_at(far_future).process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "expired");
    assert_eq!(e.applies(), 0);
}

#[test]
fn second_approval_of_the_same_request_is_refused() {
    let e = env();
    let id = e.request();
    let d1 = e.sign(&id, &e.key).unwrap();
    // The approver CLI refuses to sign it again.
    let err = e.sign(&id, &e.key).unwrap_err();
    assert!(
        err.message.contains("already has an approval"),
        "{}",
        err.message
    );
    // A second valid approval made by bypassing the CLI (other nonce).
    let ctx = e.approver(super::now());
    let p = approve::prepare(&ctx, &id, None).unwrap();
    let msg = super::canonical(&p.body).into_bytes();
    let d2 = publish_raw(
        &e,
        &id,
        Some(sign_bytes(&e.key, super::NS_APPROVAL, &msg)),
        |s| s["approval"] = p.body.clone(),
    );
    let out = e.runner().process_once();
    // The first runs; the second is refused by the per-request marker.
    let st1 = e.state(&d1)["state"].as_str().unwrap().to_string();
    let st2 = e.state(&d2)["state"].as_str().unwrap().to_string();
    let _ = out;
    let mut states = vec![st1, st2];
    states.sort();
    assert_eq!(states, vec!["refused".to_string(), "succeeded".to_string()]);
    assert_eq!(e.applies(), 1);
}

// ---------------------------------------------------------------------------
// Tampering (digest binding) and H-3 / C-7
// ---------------------------------------------------------------------------

fn signed_then_tampered(edit: impl FnOnce(&mut J)) -> (Env, String) {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let p = e.file(&format!("approvals/{}.json", d));
    let mut snap: J = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    edit(&mut snap);
    // Rewrite in place (same inode) as an attacker with write access would.
    std::fs::write(&p, super::canonical(&snap)).unwrap();
    (e, d)
}

#[test]
fn tampered_recipe_text_is_refused() {
    let (e, d) = signed_then_tampered(|s| {
        let t = s["request"]["recipe"]["text"]
            .as_str()
            .unwrap()
            .replace("x=1", "x=2");
        s["request"]["recipe"]["text"] = json!(t);
    });
    expect_refused(&e, &d, "refused", "does not hash to its listed");
}

#[test]
fn tampered_recipe_text_and_hash_is_refused() {
    let (e, d) = signed_then_tampered(|s| {
        let t = s["request"]["recipe"]["text"]
            .as_str()
            .unwrap()
            .replace("x=1", "x=2");
        s["request"]["recipe"]["sha256"] = json!(super::sha256_hex(t.as_bytes()));
        s["request"]["recipe"]["text"] = json!(t);
    });
    expect_refused(&e, &d, "refused", "differs from the request");
}

#[test]
fn tampered_vars_is_refused() {
    let (e, d) = signed_then_tampered(|s| {
        s["request"]["vars"] = json!({"name": "app.vars.yaml", "text": "vars: {}\n", "sha256": super::sha256_hex(b"vars: {}\n")});
    });
    expect_refused(&e, &d, "refused", "differs from the request");
}

#[test]
fn tampered_targets_are_refused() {
    let (e, d) = signed_then_tampered(|s| {
        s["approval"]["targets"][0]["ssh_user"] = json!("root");
    });
    expect_refused(&e, &d, "refused", "does not hash to its name");
}

#[test]
fn tampered_change_record_is_refused() {
    let (e, d) = signed_then_tampered(|s| {
        s["request"]["hosts"][0]["resources"][0]["observed"]["change"] = json!("none");
    });
    expect_refused(&e, &d, "refused", "change_digest");
}

#[test]
fn hmac_style_record_is_refused() {
    let e = env();
    let appr = e.open().dir(layout::APPROVALS).unwrap();
    let rec = json!({"schema": "sinter-approval/1", "approval_id": "0".repeat(32), "mac": "ab".repeat(32)});
    let d = "c".repeat(64);
    appr.publish_excl(
        &format!("{}.json", d),
        super::canonical(&rec).as_bytes(),
        0o640,
        None,
    )
    .unwrap();
    expect_refused(&e, &d, "refused", "snapshot schema");
}

/// LOW-3 stage 1: a local approval record of the new schema is no tunnel
/// approval either (the tunnel's own formats are unchanged, OD-L3-3).
#[test]
fn hmac_style_record_v2_is_refused() {
    let e = env();
    let appr = e.open().dir(layout::APPROVALS).unwrap();
    let rec = json!({"schema": crate::risk::approval::RECORD_SCHEMA, "approval_id": "0".repeat(32), "vars": {}, "mac": "ab".repeat(32)});
    let d = "e".repeat(64);
    appr.publish_excl(
        &format!("{}.json", d),
        super::canonical(&rec).as_bytes(),
        0o640,
        None,
    )
    .unwrap();
    expect_refused(&e, &d, "refused", "snapshot schema");
}

/// Rewrite the queued request file (as a compromised sinter-mcp could).
fn edit_request(e: &Env, id: &str, edit: impl FnOnce(&mut J)) {
    let p = e.file(&format!("requests/{}.json", id));
    let mut v: J = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    edit(&mut v);
    std::fs::write(&p, super::canonical(&v)).unwrap();
}

#[test]
fn c7_displayed_change_differs_from_change_digest_refused_before_prompt() {
    let e = env();
    let id = e.request();
    edit_request(&e, &id, |v| {
        v["hosts"][0]["resources"][0]["observed"]["diff"]["added"] = json!(["harmless=1"]);
    });
    let ctx = e.approver(super::now());
    let err = approve::prepare(&ctx, &id, None).err().unwrap();
    assert!(err.message.contains("change_digest"), "{}", err.message);
}

#[test]
fn c7_desired_differs_from_recipe_refused_before_prompt() {
    let e = env();
    let id = e.request();
    // A consistent record (digest recomputed) whose desired value is not
    // what the recipe says.
    edit_request(&e, &id, |v| {
        let r = &mut v["hosts"][0]["resources"][0];
        r["desired"]["with"]["path"] = json!("/etc/app/other.conf");
        let d = super::plan::change_digest(r);
        r["change_digest"] = json!(d);
    });
    let err = approve::prepare(&e.approver(super::now()), &id, None)
        .err()
        .unwrap();
    assert!(err.message.contains("desired"), "{}", err.message);
}

#[test]
fn c7_recipe_text_not_matching_hash_or_published_file_refused() {
    let e = env();
    let id = e.request();
    edit_request(&e, &id, |v| {
        let t = v["recipe"]["text"].as_str().unwrap().replace("x=1", "x=9");
        v["recipe"]["text"] = json!(t);
    });
    let err = approve::prepare(&e.approver(super::now()), &id, None)
        .err()
        .unwrap();
    assert!(err.message.contains("does not hash"), "{}", err.message);
    let e = env();
    let id = e.request();
    edit_request(&e, &id, |v| {
        let t = v["recipe"]["text"].as_str().unwrap().replace("x=1", "x=9");
        v["recipe"]["sha256"] = json!(super::sha256_hex(t.as_bytes()));
        v["recipe"]["text"] = json!(t);
    });
    let err = approve::prepare(&e.approver(super::now()), &id, None)
        .err()
        .unwrap();
    assert!(err.message.contains("published file"), "{}", err.message);
}

#[test]
fn c7_request_edited_between_display_and_signing_cannot_change_what_is_signed() {
    let e = env();
    let id = e.request();
    let ctx = e.approver(super::now());
    let p = approve::prepare(&ctx, &id, None).unwrap();
    let shown = p.request.clone();
    edit_request(&e, &id, |v| v["targets"] = json!(["web01", "web02"]));
    let d = approve::sign(&ctx, &p, &e.key, |_, _| Ok(true)).unwrap();
    let snap = std::fs::read(e.file(&format!("approvals/{}.json", d))).unwrap();
    let (_, req) = approve::parse_snapshot(&snap, &d).unwrap();
    assert_eq!(req, shown);
    assert_eq!(
        e.runner().process_once().unwrap()[0].1,
        Outcome::State("succeeded".into())
    );
}

#[test]
fn tampering_or_deleting_the_request_after_approval_has_no_effect() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    std::fs::remove_file(e.file(&format!("requests/{}.json", id))).unwrap();
    let st = e.mcp();
    let w = e.call(&st, "sinter_withdraw_request", json!({"request_id": id}));
    assert_eq!(w["_is_error"], true, "unknown after deletion");
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "succeeded");
}

#[test]
fn withdrawn_request_cannot_be_signed() {
    let e = env();
    let id = e.request();
    let st = e.mcp();
    let w = e.call(&st, "sinter_withdraw_request", json!({"request_id": id}));
    assert_eq!(w["withdrawn"], true);
    let err = e.sign(&id, &e.key).unwrap_err();
    assert!(err.message.contains("withdrawn"));
}

// ---------------------------------------------------------------------------
// Re-verification before execution
// ---------------------------------------------------------------------------

#[test]
fn policy_change_after_approval_is_refused() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let p = e.file("policy.toml");
    let t = std::fs::read_to_string(&p).unwrap() + "# changed\n";
    std::fs::write(&p, t).unwrap();
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "refused");
    assert!(e.state(&d)["reason"]
        .as_str()
        .unwrap()
        .contains("policy changed"));
    assert_eq!(e.applies(), 0);
    assert!(
        e.file(&format!("used/{}", d)).exists(),
        "spent: claimed before the re-check"
    );
}

#[test]
fn revoked_signer_is_refused() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    // The approver's principal loses the target in the policy: the policy
    // digest changes too, either check refuses.
    let p = e.file("allowed_signers");
    let t = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, t.lines().nth(1).unwrap().to_string() + "\n").unwrap();
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "refused");
    assert_eq!(e.applies(), 0);
}

#[test]
fn drift_after_approval_is_a_mismatch_and_nothing_changes() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    {
        let mut f = e.write_fake.lock().unwrap();
        *f = fake_target().with_fs_file("/etc/app/extra.conf", "x=1\n");
    }
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "mismatch");
    assert_eq!(e.applies(), 0, "no apply engine was started");
    let s = e.state(&d);
    assert_eq!(s["mismatch"]["resources"], json!(["app-extra"]));
    assert!(!e.ledger_events().contains(&"applying".to_string()));
}

#[test]
fn changed_host_key_is_refused_before_anything() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    e.write_fake.lock().unwrap().manager.net.host_key_sha256 = Some("dd".repeat(32));
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "mismatch");
    assert!(e.state(&d)["reason"].as_str().unwrap().contains("host key"));
    assert_eq!(e.applies(), 0);
}

// ---------------------------------------------------------------------------
// Restart, fault injection, unknown states
// ---------------------------------------------------------------------------

#[test]
fn crash_after_claim_is_claimed_no_run_and_never_rerun() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let mut r = e.runner();
    r.faults.crash_after_claim = true;
    assert!(r.process_once().is_err());
    assert_eq!(e.applies(), 0);
    // One runner per store: a second one cannot start while the first
    // holds the lock; it starts once the first is gone ("died").
    assert!(e.try_runner().is_err());
    drop(r);
    let r2 = e.runner();
    let swept = r2.sweep().unwrap();
    assert_eq!(
        swept,
        vec![(d[..32].to_string(), "claimed_no_run".to_string())]
    );
    assert!(r2.process_once().unwrap().is_empty());
    assert_eq!(e.applies(), 0);
    assert_eq!(e.state(&d)["state"], "claimed_no_run");
}

#[test]
fn ledger_failure_at_claim_aborts_before_contact() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let mut r = e.runner();
    r.faults.ledger_claimed = true;
    assert!(r.process_once().is_err());
    assert_eq!(e.applies(), 0);
    assert!(e.file(&format!("used/{}", d)).exists());
    // One runner per store: a second one cannot start while the first
    // holds the lock; it starts once the first is gone ("died").
    assert!(e.try_runner().is_err());
    drop(r);
    let r2 = e.runner();
    assert_eq!(r2.sweep().unwrap()[0].1, "claimed_no_run");
}

#[test]
fn crash_during_apply_is_indeterminate_after_restart_and_never_rerun() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let mut r = e.runner();
    r.faults.crash_during_apply = Some(1);
    assert!(r.process_once().is_err());
    assert_eq!(e.state(&d)["state"], "applying");
    // One runner per store: a second one cannot start while the first
    // holds the lock; it starts once the first is gone ("died").
    assert!(e.try_runner().is_err());
    drop(r);
    let r2 = e.runner();
    let swept = r2.sweep().unwrap();
    assert_eq!(
        swept,
        vec![(d[..32].to_string(), "indeterminate".to_string())]
    );
    assert_eq!(e.state(&d)["interrupted_in"], "applying");
    let before = e.applies();
    assert!(r2.process_once().unwrap().is_empty());
    assert_eq!(e.applies(), before, "no automatic re-execution");
}

#[test]
fn failure_to_record_progress_stops_before_the_next_resource() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let mut r = e.runner();
    r.faults.events_fail_after = Some(1);
    let out = r.process_once().unwrap();
    assert!(
        outcome_state(&out, &d).contains("progress could not be recorded"),
        "{:?}",
        out
    );
    let s = e.state(&d);
    assert_eq!(s["state"], "indeterminate");
    // Only the first resource's start was recorded; the second never ran.
    let ev =
        std::fs::read_to_string(e.file(&format!("runs/{}/public/events.jsonl", &d[..32]))).unwrap();
    assert_eq!(ev.lines().count(), 1);
    // O-1: a failed store is not written again at the end of the stage;
    // the progress is left where recording stopped (never done = total).
    assert_eq!(
        s["current"],
        json!({"host": "web01", "done": 0, "total": 2, "resource": "app-conf"})
    );
}

/// O-1: only the last progress record (the end of the resource stage)
/// fails. Every resource ran and was recorded, but the run is not reported
/// as succeeded: the host is failed, the run and the ledger end as
/// `indeterminate` (the existing recording-failure outcome), no result is
/// published and the progress is not advanced past what was recorded.
#[test]
fn o1_failure_to_record_the_end_of_the_stage_fails_the_run() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let mut r = e.runner();
    r.faults.stage_end_fail = true;
    let out = r.process_once().unwrap();
    // The existing recording-failure path: the run is indeterminate (never
    // re-executed), the host failed.
    assert!(
        outcome_state(&out, &d).contains("progress could not be recorded"),
        "{:?}",
        out
    );
    let s = e.state(&d);
    assert_eq!(s["state"], "indeterminate");
    assert_eq!(s["hosts"][0]["state"], "failed", "{s}");
    assert_eq!(
        s["current"],
        json!({"host": "web01", "done": 1, "total": 2, "resource": "app-extra"})
    );
    let ev =
        std::fs::read_to_string(e.file(&format!("runs/{}/public/events.jsonl", &d[..32]))).unwrap();
    assert_eq!(ev.lines().count(), 2);
    assert!(e.result(&d).is_none(), "no result is published");
    assert_eq!(e.ledger_events().last().unwrap(), "indeterminate");
    let s = serde_json::to_string(&s).unwrap();
    assert!(!s.contains("cancelled by the Owner"), "{}", s);
}

/// O-1: a recipe with no resource ends its resource stage at 0 of 0.
#[test]
fn o1_zero_resources_end_at_zero_of_zero() {
    let e = env_with(true, "", "version: 1\nresources: []\n");
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "succeeded", "{:?}", out);
    assert_eq!(
        e.state(&d)["current"],
        json!({"host": "web01", "done": 0, "total": 0, "resource": null})
    );
    // No resource event: no events file (it is created by the first event).
    assert!(!e
        .file(&format!("runs/{}/public/events.jsonl", &d[..32]))
        .exists());
}

/// O-1: two hosts, applied one after the other. Each host's events carry
/// its own counts; the final progress is the last host's own end of stage.
#[test]
fn o1_two_hosts_keep_their_progress_apart() {
    let e = env();
    rewrite(&e, "policy.toml", |t| {
        t + "\n[targets.web02]\nread_ssh_user = \"sinter-ro\"\nwrite_ssh_user = \"sinter-w\"\nresource_types = [\"file\", \"directory\"]\npaths = [\"/etc/app/**\"]\nprincipals = [\"owner\", \"second\"]\n"
    });
    rewrite(&e, "executor.toml", |t| {
        t + "[targets.web02]\nhost = \"fake2.invalid\"\nssh_user = \"sinter-w\"\nsudo = true\nhost_key_sha256 = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n"
    });
    // The fake target answers with web01's host key for every host.
    let reg = std::fs::read_to_string(&e.reg_path).unwrap()
        + "[targets.web02]\nhost = \"fake2.invalid\"\nuser = \"sinter-ro\"\nknown_hosts = \"/nonexistent\"\nsudo = false\n";
    std::fs::write(&e.reg_path, reg).unwrap();
    let st = e.mcp();
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": ["web01", "web02"]}),
    );
    assert_eq!(v["_is_error"], false, "{}", v);
    let id = v["request_id"].as_str().unwrap().to_string();
    let d = e.sign(&id, &e.key).unwrap();
    let out = e.runner().process_once().unwrap();
    assert_eq!(
        outcome_state(&out, &d),
        "succeeded",
        "{:?} {}",
        out,
        e.state(&d)
    );
    let ev: Vec<J> =
        std::fs::read_to_string(e.file(&format!("runs/{}/public/events.jsonl", &d[..32])))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
    let seen: Vec<(String, u64, u64)> = ev
        .iter()
        .map(|x| {
            (
                x["host"].as_str().unwrap().to_string(),
                x["done"].as_u64().unwrap(),
                x["total"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        vec![
            ("web01".to_string(), 0, 2),
            ("web01".to_string(), 1, 2),
            ("web02".to_string(), 0, 2),
            ("web02".to_string(), 1, 2),
        ]
    );
    assert_eq!(
        e.state(&d)["current"],
        json!({"host": "web02", "done": 2, "total": 2, "resource": null})
    );
    let run = e.call(&e.mcp(), "sinter_get_run", json!({"run_id": &d[..32]}));
    assert_eq!(run["run"]["current"], e.state(&d)["current"]);
    assert_eq!(e.ledger_events().last().unwrap(), "succeeded");
}

// ---------------------------------------------------------------------------
// Cancellation
// ---------------------------------------------------------------------------

fn sign_cancel(e: &Env, run: &str, key: &Path) -> crate::error::Result<String> {
    let ctx = e.approver(super::now());
    approve::sign_cancel(&ctx, run, key, 10, false, |_| Ok(true))
}

#[test]
fn cancel_wish_alone_does_not_stop_anything() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let st = e.mcp();
    let w = e.call(&st, "sinter_request_cancel", json!({"run_id": &d[..32]}));
    assert_eq!(w["wish_recorded"], true);
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "succeeded");
}

#[test]
fn signed_cancel_before_claim_means_it_never_runs() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    sign_cancel(&e, &d[..32], &e.key2).unwrap();
    let out = e.runner().process_once().unwrap();
    assert!(out.is_empty(), "{:?}", out);
    assert_eq!(e.state(&d)["state"], "cancelled");
    assert_eq!(e.applies(), 0);
    // After a cancellation the request may be approved again.
    let d2 = e.sign(&id, &e.key).unwrap();
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d2), "succeeded");
}

#[test]
fn cancel_by_someone_not_allowed_is_refused() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    // The approver CLI refuses a key outside allowed_signers ...
    assert!(sign_cancel(&e, &d[..32], &e.stranger).is_err());
    // ... and the runner refuses one published anyway.
    let ctx = e.approver(super::now());
    let nonce = super::fsx::random_hex(16).unwrap();
    let b = approve::cancel_body(
        &d[..32],
        &d,
        &nonce,
        super::now(),
        super::now() + 600,
        false,
    );
    let msg = super::canonical(&b).into_bytes();
    let appr = ctx.store.dir(layout::APPROVALS).unwrap();
    appr.publish_excl(
        &format!("cancel-{}.sig", nonce),
        &sign_bytes(&e.stranger, super::NS_CANCEL, &msg),
        0o640,
        None,
    )
    .unwrap();
    appr.publish_excl(&format!("cancel-{}.json", nonce), &msg, 0o640, None)
        .unwrap();
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "succeeded");
    assert!(e.ledger_events().contains(&"cancel_refused".to_string()));
}

#[test]
fn cancel_during_apply_stops_before_the_next_resource() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let mut r = e.runner();
    // The cancellation is raised while the second resource is announced:
    // the first is applied, the second never runs.
    r.faults.cancel_after = Some(2);
    let out = r.process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "cancelled_partial");
    let res = e.result(&d).unwrap();
    let rs = &res["hosts"][0]["report"]["resources"];
    assert_eq!(rs[0]["execution"], "succeeded");
    assert_eq!(rs[1]["disposition"], "blocked_by_fail_fast");
    // O-1: `done` counts announced items that are terminal (StageTracker),
    // the blocked second one included; it is not a success count.
    assert_eq!(
        e.state(&d)["current"],
        json!({"host": "web01", "done": 2, "total": 2, "resource": null})
    );
}

// ---------------------------------------------------------------------------
// Two-person
// ---------------------------------------------------------------------------

#[test]
fn two_person_waits_for_a_second_principal_and_key() {
    let e = env();
    // Make the target two-person (policy edited before the request).
    let p = e.file("policy.toml");
    let t = std::fs::read_to_string(&p).unwrap() + "two_person = true\n";
    std::fs::write(&p, t).unwrap();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let out = e.runner().process_once().unwrap();
    assert_eq!(out, vec![(d.clone(), Outcome::Pending)]);
    // The same principal cannot co-sign.
    let ctx = e.approver(super::now());
    assert!(approve::cosign(&ctx, &d, &e.key, |_, _| Ok(true)).is_err());
    approve::cosign(&ctx, &d, &e.key2, |_, _| Ok(true)).unwrap();
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "succeeded");
}

// ---------------------------------------------------------------------------
// Policy refusals through the tunnel
// ---------------------------------------------------------------------------

fn request_err(recipe: &str, extra_policy: &str) -> String {
    let e = env_with(true, extra_policy, recipe);
    let st = e.mcp();
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": ["web01"]}),
    );
    assert_eq!(v["_is_error"], true, "{}", v);
    assert!(
        std::fs::read_dir(e.file("requests"))
            .unwrap()
            .next()
            .is_none(),
        "no request stored"
    );
    v["error"]["message"].as_str().unwrap().to_string()
}

#[test]
fn command_resources_are_refused() {
    let m = request_err(
        "version: 1\nresources:\n  - id: c\n    type: command\n    with: { program: /usr/bin/true }\n",
        "",
    );
    assert!(m.contains("command"), "{}", m);
}

#[test]
fn sensitive_resources_are_refused() {
    let m = request_err(
        "version: 1\nresources:\n  - id: s\n    type: file\n    sensitive: true\n    with: { path: /etc/app/s.conf, content: x }\n",
        "",
    );
    assert!(m.contains("sensitive"), "{}", m);
}

#[test]
fn plugin_recipes_are_refused() {
    let m = request_err(
        "version: 1\nplugins:\n  - firewalld\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/app/f, content: x }\n",
        "",
    );
    assert!(m.contains("plugins") || m.contains("Plugin"), "{}", m);
}

/// An external API plugin (plugin format 2): refused when the change is
/// requested, and by the loader the approver and the runner use, before the
/// recipe is loaded and before any host is looked at.
#[test]
fn external_api_plugin_recipes_are_refused() {
    let recipe = "version: 1\nplugins:\n  - { id: example_api, version: 0.1.0 }\nresources:\n  - id: m\n    type: example_api.project_mode\n    with: { project: p, mode: strict }\n";
    let want = "may not use \"plugins:\"";
    let m = request_err(recipe, "");
    assert!(m.contains(want), "{}", m);
    let load = |text: &str| {
        super::plan::load_for_hosts(
            "a.yaml",
            text,
            &super::plan::TunnelVars::default(),
            &["web01".to_string()].into(),
            &["web01".to_string()],
        )
        .map(|m| m.len())
        .map_err(|e| e.message)
    };
    let m = load(recipe).unwrap_err();
    assert!(m.contains(want), "{}", m);
    let plain = "version: 1\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/app/f, content: x }\n";
    assert_eq!(load(plain), Ok(1), "control");
}

#[test]
fn denied_and_unlisted_paths_are_refused() {
    let m = request_err(
        "version: 1\nresources:\n  - id: s\n    type: file\n    with: { path: /etc/sudoers.d/x, content: x }\n",
        "",
    );
    assert!(m.contains("always-refused"), "{}", m);
    let m = request_err(
        "version: 1\nresources:\n  - id: s\n    type: file\n    with: { path: /srv/x, content: x }\n",
        "",
    );
    assert!(m.contains("allow-list"), "{}", m);
}

#[test]
fn plan_refusals_cover_unknown_results() {
    let mut rep = {
        let m = super::plan::load_for_host("a.yaml", RECIPE, None, "web01").unwrap();
        let o = RunOptions {
            mode: Mode::Plan,
            sudo: false,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(fake_target()),
        };
        crate::engine::Engine::new(m, o).unwrap().run().unwrap()
    };
    assert!(super::policy::plan_refusals(&rep).is_empty());
    rep.resources[0].unknown = true;
    assert!(super::policy::plan_refusals(&rep)[0].contains("unknown"));
}

// ---------------------------------------------------------------------------
// Identity, read profiles, store layout
// ---------------------------------------------------------------------------

fn distinct_accounts() -> Accounts {
    let mut a = Accounts::single_user_for_tests();
    a.runner_uid = 900;
    a.runner_gid = 900;
    a.mcp_uid = 901;
    a.mcp_gid = 901;
    a.approver_uid = 1000;
    a.approver_gid = 1000;
    a.runview_gid = 902;
    a
}

#[test]
fn operate_refuses_the_approver_and_runner_uids() {
    use super::accounts::{check_identity, Role};
    let a = distinct_accounts();
    let e = check_identity(Role::Mcp, 1000, &a).unwrap_err();
    assert!(e.message.contains("approver or runner"), "{}", e.message);
    assert!(check_identity(Role::Mcp, 900, &a).is_err());
    assert!(check_identity(Role::Mcp, 901, &a).is_ok());
    assert!(check_identity(Role::Runner, 901, &a).is_err());
    assert!(check_identity(Role::Approver, 901, &a).is_err());
    a.check_separation().unwrap();
    let mut same = a.clone();
    same.mcp_uid = same.approver_uid;
    assert!(same.check_separation().is_err());
    // sinter-mcp in the runner group or the approver's group is refused.
    assert!(a
        .check_memberships(&[900, 902], &[901, 902, 900], &[1000, 902, 900])
        .is_err());
    assert!(a
        .check_memberships(&[900, 902], &[901, 902, 1000], &[1000, 902, 900])
        .is_err());
    assert!(a
        .check_memberships(&[900, 902], &[901, 902], &[1000, 902, 900])
        .is_ok());
}

#[test]
fn read_profile_with_sudo_is_refused() {
    let e = env();
    std::fs::write(
        &e.reg_path,
        "[targets.web01]\nhost = \"fake.invalid\"\nuser = \"sinter-ro\"\nknown_hosts = \"/nonexistent\"\nsudo = true\n",
    )
    .unwrap();
    let err = tools::open_checked(e.open(), &e.reg(), Box::new(FakeRead(e.read_fake.clone())))
        .unwrap_err();
    assert!(err.message.contains("sudo = false"), "{}", err.message);
    // The write account as read account is refused too.
    std::fs::write(
        &e.reg_path,
        "[targets.web01]\nhost = \"fake.invalid\"\nuser = \"sinter-w\"\nknown_hosts = \"/nonexistent\"\n",
    )
    .unwrap();
    assert!(
        tools::open_checked(e.open(), &e.reg(), Box::new(FakeRead(e.read_fake.clone()))).is_err()
    );
}

#[test]
fn executor_using_the_read_account_is_refused() {
    let e = env();
    let p = e.file("executor.toml");
    std::fs::write(
        &p,
        executor_with_locks(&e.hostlocks)
            .replace("ssh_user = \"sinter-w\"", "ssh_user = \"sinter-ro\""),
    )
    .unwrap();
    let err = Runner::with_store(
        e.open(),
        Box::new(FakeWrite {
            fake: e.write_fake.clone(),
            applies: e.applies.clone(),
        }),
        Box::new(super::now),
    )
    .err()
    .unwrap();
    assert!(
        err.message.contains("write_ssh_user") || err.message.contains("H-1"),
        "{}",
        err.message
    );
}

#[test]
fn disabled_operate_is_refused() {
    let e = env();
    let p = e.file("policy.toml");
    let t = std::fs::read_to_string(&p)
        .unwrap()
        .replace("enabled = true", "enabled = false");
    std::fs::write(&p, t).unwrap();
    assert!(
        tools::open_checked(e.open(), &e.reg(), Box::new(FakeRead(e.read_fake.clone()))).is_err()
    );
    // Without the profile, MCP lists exactly the eight read-only tools.
    let st = crate::mcp::modern::ServerState {
        targets: e.reg(),
        skills: None,
        operate: None,
        allowed_tools: None,
    };
    let f = crate::mcp::process_frame(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}), &st);
    assert_eq!(f[0]["result"]["tools"].as_array().unwrap().len(), 8);
    let f = crate::mcp::process_frame(
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sinter_request_apply","arguments":{}}}),
        &st,
    );
    assert_eq!(f[0]["error"]["code"], -32602);
}

#[test]
fn store_layout_deviations_are_fatal() {
    use std::os::unix::fs::PermissionsExt;
    let e = env();
    layout::open(&e.store, &e.acc).unwrap();
    // Widened mode.
    std::fs::set_permissions(e.file("requests"), std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(layout::open(&e.store, &e.acc)
        .unwrap_err()
        .message
        .contains("mode"));
    std::fs::set_permissions(e.file("requests"), std::fs::Permissions::from_mode(0o750)).unwrap();
    // setgid bit.
    std::fs::set_permissions(e.file("approvals"), std::fs::Permissions::from_mode(0o2750)).unwrap();
    assert!(layout::open(&e.store, &e.acc).is_err());
    std::fs::set_permissions(e.file("approvals"), std::fs::Permissions::from_mode(0o750)).unwrap();
    // A symbolic link in place of a directory.
    std::fs::rename(e.file("runs"), e.base.join("runs-real")).unwrap();
    std::os::unix::fs::symlink(e.base.join("runs-real"), e.file("runs")).unwrap();
    assert!(layout::open(&e.store, &e.acc)
        .unwrap_err()
        .message
        .contains("symbolic"));
    std::fs::remove_file(e.file("runs")).unwrap();
    std::fs::rename(e.base.join("runs-real"), e.file("runs")).unwrap();
    // An unexpected entry.
    std::fs::write(e.file("extra"), "x").unwrap();
    assert!(layout::open(&e.store, &e.acc)
        .unwrap_err()
        .message
        .contains("unexpected"));
    std::fs::remove_file(e.file("extra")).unwrap();
    // A second hard link to the policy.
    std::fs::hard_link(e.file("policy.toml"), e.base.join("policy-link")).unwrap();
    assert!(layout::open(&e.store, &e.acc)
        .unwrap_err()
        .message
        .contains("hard link"));
    std::fs::remove_file(e.base.join("policy-link")).unwrap();
    // The store itself as a symbolic link.
    let link = e.base.join("store-link");
    std::os::unix::fs::symlink(&e.store, &link).unwrap();
    assert!(layout::open(&link, &e.acc).is_err());
    // A different owner expected (as another account would see it).
    let mut other = e.acc.clone();
    other.runner_uid += 1;
    assert!(layout::open(&e.store, &other)
        .unwrap_err()
        .message
        .contains("owner"));
    layout::open(&e.store, &e.acc).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn store_with_an_acl_is_refused() {
    let e = env();
    let st = Command::new("/bin/chmod")
        .args(["+a", "everyone deny delete"])
        .arg(e.file("approvals"))
        .status()
        .unwrap();
    assert!(st.success());
    assert!(layout::open(&e.store, &e.acc)
        .unwrap_err()
        .message
        .contains("ACL"));
    // Remove the ACL again, or the temporary store could not be deleted.
    let st = Command::new("/bin/chmod")
        .arg("-N")
        .arg(e.file("approvals"))
        .status()
        .unwrap();
    assert!(st.success());
}

#[test]
fn store_on_a_volume_ignoring_ownership_is_refused() {
    let tmp = std::env::temp_dir();
    if keeps_ownership(&tmp) {
        eprintln!("skipped: TMPDIR keeps ownership (the refusal is exercised where it does not)");
        return;
    }
    let d = tempfile::Builder::new()
        .prefix("sop-noown-")
        .tempdir_in(&tmp)
        .unwrap();
    let acc = Accounts::single_user_for_tests();
    layout::create(d.path(), &acc, b"x", b"x", b"x").unwrap();
    // Refused by the ancestor check or the file system check, whichever
    // comes first on this volume; the file system check alone refuses too.
    assert!(layout::open(d.path(), &acc).is_err());
    let f = std::fs::File::open(d.path()).unwrap();
    let e = super::fsx::fs_keeps_ownership(std::os::fd::AsRawFd::as_raw_fd(&f)).unwrap_err();
    assert!(e.contains("ignores ownership"), "{}", e);
}

// ---------------------------------------------------------------------------
// Safe rendering of hostile recipe text (§10 M-5)
// ---------------------------------------------------------------------------

#[test]
fn approver_rendering_escapes_controls_and_bidi() {
    let hostile = "version: 1\nresources:\n  - id: app-conf\n    type: file\n    with:\n      path: /etc/app/app.conf\n      content: \"\\e[2J\\u202Eevil\\u200B\\r\\n\"\n# \u{1b}]0;title\u{7} \u{202e}reversed\u{2066} comment\r\n";
    let e = env_with(true, "", hostile);
    let id = e.request();
    let ctx = e.approver(super::now());
    let p = approve::prepare(&ctx, &id, None).unwrap();
    assert!(!p.truncated);
    let r = &p.rendering;
    assert!(r.is_ascii());
    assert!(!r.bytes().any(|b| b.is_ascii_control() && b != b'\n'));
    assert!(r.contains("\\u{1b}]0;title\\u{7}"));
    assert!(r.contains("\\u{202e}reversed\\u{2066}"));
    assert!(r.contains("\\u{d}"));
    assert!(r.contains(&p.digest));
}

// ---------------------------------------------------------------------------
// Ledgers
// ---------------------------------------------------------------------------

#[test]
fn ledger_chain_detects_edits() {
    let e = env();
    let id = e.request();
    e.sign(&id, &e.key).unwrap();
    e.runner().process_once().unwrap();
    let t = std::fs::read_to_string(e.file("ledger/runner.jsonl")).unwrap();
    let (n, head) = super::ledger::verify_text(&t).unwrap();
    assert_eq!(n, 4);
    assert_eq!(head.len(), 64);
    let edited = t.replacen("claimed", "clamed", 1);
    assert!(super::ledger::verify_text(&edited).is_err());
    let dropped: String = t.lines().skip(1).map(|l| format!("{}\n", l)).collect();
    assert!(super::ledger::verify_text(&dropped).is_err());
    // The approver ledger records the request and the approval.
    let a = std::fs::read_to_string(e.base.join("approver-state/approver-ledger.jsonl")).unwrap();
    let ev: Vec<String> = a
        .lines()
        .map(|l| {
            serde_json::from_str::<J>(l).unwrap()["event"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(ev, vec!["requested", "approved"]);
}

#[test]
fn quota_limits_pending_requests() {
    let e = env_with(true, "", RECIPE);
    let p = e.file("policy.toml");
    let t = std::fs::read_to_string(&p).unwrap().replace(
        "enabled = true",
        "enabled = true\nrequest_quota_per_target = 2",
    );
    std::fs::write(&p, t).unwrap();
    e.request();
    e.request();
    let st = e.mcp();
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": ["web01"]}),
    );
    assert_eq!(v["_is_error"], true);
    assert!(v["error"]["message"].as_str().unwrap().contains("pending"));
}

#[test]
fn request_tool_rejects_connection_parameters() {
    let e = env();
    let st = e.mcp();
    for extra in ["host", "user", "sudo", "identity", "targets_file"] {
        let mut a = json!({"recipe": "app.yaml", "targets": ["web01"]});
        a[extra] = json!("x");
        let v = e.call(&st, "sinter_request_apply", a);
        assert_eq!(v["_is_error"], true, "{}", extra);
    }
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "../app.yaml", "targets": ["web01"]}),
    );
    assert_eq!(v["_is_error"], true);
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": ["web02"]}),
    );
    assert_eq!(v["_is_error"], true);
}

#[test]
fn init_plan_and_unit_are_hardened() {
    let n = super::init::InitNames {
        runner: "sinter-runner".into(),
        mcp: "sinter-mcp".into(),
        approver: "owner".into(),
        runview: "sinter-runview".into(),
        store: "/var/lib/sinter-apply".into(),
        sinter: "/usr/local/bin/sinter".into(),
        profile: None,
    };
    let u = super::init::unit(&n);
    for k in [
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ReadWritePaths=/var/lib/sinter-apply",
        "PrivateTmp=yes",
        "UMask=0077",
        "KillMode=control-group",
        "StartLimitBurst=3",
        "User=sinter-runner",
    ] {
        assert!(u.contains(k), "{}", k);
    }
    assert!(!u.contains("Restart=always"));
    let steps = super::init::steps(&n, &"0".repeat(32));
    let d = super::init::describe(&steps);
    assert!(d.contains("/var/lib/sinter-apply/approvals owner:sinter-runner 0750"));
    assert!(d.contains("/var/lib/sinter-apply/requests sinter-mcp:owner 0750"));
    assert!(d.contains("/var/lib/sinter-apply/used sinter-runner:sinter-runner 0700"));
    assert!(super::init::policy_template(&n).contains("enabled = false"));
    Policy::parse(super::init::policy_template(&n).as_bytes()).unwrap();
}

// ---------------------------------------------------------------------------
// Independent audit remediation (AUDIT-PHASE2 C-1..C-4 and LOW items)
// ---------------------------------------------------------------------------

/// The runner's fake target with a one-shot hook called when the runner
/// asks for engine options in `on` mode (a preflight re-plan or an apply).
struct HookWrite {
    inner: FakeWrite,
    on: Mode,
    hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Connector for HookWrite {
    fn options(&self, exec: &Executor, t: &str, mode: Mode) -> crate::error::Result<RunOptions> {
        if mode == self.on {
            if let Some(h) = self.hook.lock().unwrap().take() {
                h();
            }
        }
        self.inner.options(exec, t, mode)
    }
}

impl Env {
    fn hooked_runner(&self, on: Mode, hook: Box<dyn FnOnce() + Send>) -> Runner {
        Runner::with_store(
            self.open(),
            Box::new(HookWrite {
                inner: FakeWrite {
                    fake: self.write_fake.clone(),
                    applies: self.applies.clone(),
                },
                on,
                hook: Mutex::new(Some(hook)),
            }),
            Box::new(super::now),
        )
        .unwrap()
    }

    fn ledger_text(&self) -> String {
        std::fs::read_to_string(self.file("ledger/runner.jsonl")).unwrap_or_default()
    }

    fn ledger_count(&self, event: &str) -> usize {
        self.ledger_events().iter().filter(|e| *e == event).count()
    }
}

/// A signed cancellation of approval `digest`, as `sinter runs cancel --sign`
/// writes it: (nonce, body, signature).
fn cancel_files(digest: &str, key: &Path, issued: u64, expires: u64) -> (String, Vec<u8>, Vec<u8>) {
    let nonce = super::fsx::random_hex(16).unwrap();
    let b = approve::cancel_body(&digest[..32], digest, &nonce, issued, expires, false);
    let msg = super::canonical(&b).into_bytes();
    let sig = sign_bytes(key, super::NS_CANCEL, &msg);
    (nonce, msg, sig)
}

/// Publish a cancellation into approvals/ (signature first, as the CLI).
fn put_cancel(appr: &Path, c: &(String, Vec<u8>, Vec<u8>)) {
    use std::os::unix::fs::PermissionsExt;
    for (name, data) in [
        (format!("cancel-{}.sig", c.0), &c.2),
        (format!("cancel-{}.json", c.0), &c.1),
    ] {
        let p = appr.join(name);
        std::fs::write(&p, data).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
    }
}

/// Block until the runner has acted on a signed cancellation of the run it is
/// executing, i.e. until the `cancel_requested` ledger event exists. The
/// runner raises its stop flag *before* it appends that event, so once the
/// event is visible the flag is set: the caller then continues from a
/// reached state instead of a guessed delay (the watcher polls every 100 ms,
/// runs `ssh-keygen -Y verify` and fsyncs, which is slow under load).
///
/// Bounded; on timeout it just returns. It must not panic: this runs inside
/// the runner's thread scope, where a panic would leave the watcher thread
/// polling forever. The caller's assertions then fail explicitly (the run is
/// not "cancelled before any change"), they are not weakened.
fn wait_cancel_requested(ledger: &Path) {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while std::time::Instant::now() < end {
        let t = std::fs::read_to_string(ledger).unwrap_or_default();
        if t.contains("\"event\":\"cancel_requested\"") {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn valid_cancel(digest: &str, key: &Path) -> (String, Vec<u8>, Vec<u8>) {
    cancel_files(digest, key, super::now(), super::now() + 600)
}

fn two_approvals(e: &Env) -> (String, String, String, String) {
    let id1 = e.request();
    let id2 = e.request();
    let d1 = e.sign(&id1, &e.key).unwrap();
    let d2 = e.sign(&id2, &e.key).unwrap();
    // The runner handles approvals in name order.
    if d1 < d2 {
        (d1, id1, d2, id2)
    } else {
        (d2, id2, d1, id1)
    }
}

/// C-1 (audit H-1, probe P1): a signed cancellation of approval B published
/// while approval A of the same pass is applied: B is never claimed and no
/// host is contacted for it; A is not affected (the cancellation names B).
#[test]
fn c1_cancel_of_another_approval_during_a_run_means_it_is_never_claimed() {
    let e = env();
    let (first, _, second, second_id) = two_approvals(&e);
    let c = valid_cancel(&second, &e.key2);
    let appr = e.file("approvals");
    let r = e.hooked_runner(
        Mode::Apply,
        Box::new(move || {
            put_cancel(&appr, &c);
            // Longer than the cancel watcher's poll.
            std::thread::sleep(std::time::Duration::from_millis(600));
        }),
    );
    let out = r.process_once().unwrap();
    assert_eq!(outcome_state(&out, &first), "succeeded", "{:?}", out);
    assert_eq!(e.state(&second)["state"], "cancelled");
    assert_eq!(e.applies(), 1, "only the first approval was applied");
    // B was never claimed: no request marker, no claimed/preflight record.
    assert!(!e.file(&format!("used/request/{}", second_id)).exists());
    let lt = e.ledger_text();
    for l in lt.lines() {
        let v: J = serde_json::from_str(l).unwrap();
        if v["run_id"] == second[..32] {
            assert!(
                !["claimed", "preflight", "applying"].contains(&v["event"].as_str().unwrap()),
                "{}",
                l
            );
        }
    }
    // Repeated passes change nothing.
    assert!(r.process_once().unwrap().is_empty());
    assert_eq!(e.applies(), 1);
}

/// C-1: a cancellation published between two approvals of one pass is seen
/// immediately before the claim (no runner restart, no apply).
#[test]
fn c1_cancel_published_after_the_pass_started_is_checked_before_the_claim() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let r = e.runner();
    put_cancel(&e.file("approvals"), &valid_cancel(&d, &e.key2));
    let appr = r.store.dir(layout::APPROVALS).unwrap();
    // handle() of this approval, as a pass that listed it before the cancel.
    assert_eq!(
        r.handle(&appr, &d).unwrap(),
        Outcome::State("cancelled".into())
    );
    assert_eq!(e.applies(), 0);
    assert_eq!(e.ledger_count("claimed"), 0);
}

/// L-R2: the approver CLI allows a new approval of the same request only
/// when the earlier one was cancelled before the claim. After a cancel that
/// came after the claim, the request's single-use marker is spent, so the
/// CLI refuses instead of producing an approval the runner would refuse.
#[test]
fn lr2_reapproval_only_after_a_cancel_before_the_claim() {
    // Cancelled before the claim: approvable again, and the new one runs.
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    put_cancel(&e.file("approvals"), &valid_cancel(&d, &e.key2));
    e.runner().process_once().unwrap();
    assert_eq!(e.state(&d)["state"], "cancelled");
    assert_eq!(e.state(&d)["claimed"], false);
    let d2 = e
        .sign(&id, &e.key)
        .expect("re-approval after a pre-claim cancel");
    e.runner().process_once().unwrap();
    assert_eq!(e.state(&d2)["state"], "succeeded");
    assert_eq!(e.applies(), 1);

    // Cancelled after the claim (during preflight): the CLI refuses.
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let c = valid_cancel(&d, &e.key2);
    let appr = e.file("approvals");
    let ledger = e.file("ledger/runner.jsonl");
    let r = e.hooked_runner(
        Mode::Plan,
        Box::new(move || {
            put_cancel(&appr, &c);
            wait_cancel_requested(&ledger);
        }),
    );
    r.process_once().unwrap();
    assert_eq!(e.state(&d)["state"], "cancelled");
    assert!(e.state(&d).get("claimed").is_none_or(|v| v != false));
    let err = e.sign(&id, &e.key).unwrap_err();
    assert!(
        err.message.contains("before the runner claimed it"),
        "{}",
        err.message
    );
    assert_eq!(e.applies(), 0);
}

/// C-1: a cancellation arriving during the preflight re-plan (after the
/// claim) stops the run before any change.
#[test]
fn c1_cancel_during_preflight_cancels_before_any_change() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let c = valid_cancel(&d, &e.key2);
    let appr = e.file("approvals");
    let ledger = e.file("ledger/runner.jsonl");
    let r = e.hooked_runner(
        Mode::Plan,
        Box::new(move || {
            put_cancel(&appr, &c);
            wait_cancel_requested(&ledger);
        }),
    );
    let out = r.process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "cancelled", "{:?}", out);
    assert_eq!(e.applies(), 0, "no apply engine was started");
    assert!(e.state(&d)["reason"]
        .as_str()
        .unwrap()
        .contains("before any change"));
    assert_eq!(e.ledger_count("cancel_requested"), 1);
}

/// C-4 (d): a signed cancellation during apply, through the real path
/// (approvals/ → watcher → signature check → stop flag): no resource runs
/// after it.
#[test]
fn c4_signed_cancel_during_apply_stops_through_the_signature_path() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let c = valid_cancel(&d, &e.key2);
    let appr = e.file("approvals");
    let ledger = e.file("ledger/runner.jsonl");
    let r = e.hooked_runner(
        Mode::Apply,
        Box::new(move || {
            put_cancel(&appr, &c);
            wait_cancel_requested(&ledger);
        }),
    );
    let out = r.process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "cancelled_partial", "{:?}", out);
    assert_eq!(e.ledger_count("cancel_requested"), 1);
    let res = e.result(&d).unwrap();
    for rr in res["hosts"][0]["report"]["resources"].as_array().unwrap() {
        assert_eq!(rr["disposition"], "blocked_by_fail_fast", "{}", rr);
        assert_eq!(rr["execution"], "not_run");
    }
    // O-1: stopped before the first resource started: 0 of 2, nothing in
    // flight, no resource event.
    assert_eq!(
        e.state(&d)["current"],
        json!({"host": "web01", "done": 0, "total": 2, "resource": null})
    );
    // No resource event: no events file (it is created by the first event).
    assert!(!e
        .file(&format!("runs/{}/public/events.jsonl", &d[..32]))
        .exists());
}

/// C-2 (audit M-1, probe P5): one runner per store; a second one cannot
/// start (so cannot sweep) while the first applies.
#[test]
fn c2_second_runner_cannot_start_while_one_runs() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let refused = Arc::new(Mutex::new(None::<String>));
    let (store, acc, fake, applies) = (
        e.store.clone(),
        e.acc.clone(),
        e.write_fake.clone(),
        e.applies.clone(),
    );
    let seen = refused.clone();
    let r = e.hooked_runner(
        Mode::Apply,
        Box::new(move || {
            let second = Runner::with_store(
                layout::open(&store, &acc).unwrap(),
                Box::new(FakeWrite { fake, applies }),
                Box::new(super::now),
            );
            *seen.lock().unwrap() = Some(match second {
                Ok(_) => "started".into(),
                Err(e) => e.message,
            });
        }),
    );
    let out = r.process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "succeeded");
    let msg = refused.lock().unwrap().clone().unwrap();
    assert!(msg.contains("another sinter runner"), "{}", msg);
    assert_eq!(
        e.ledger_events(),
        vec!["claimed", "preflight", "applying", "succeeded"]
    );
    drop(r);
    // Once the first is gone, a runner starts and its sweep changes nothing.
    assert!(e.runner().sweep().unwrap().is_empty());
}

/// C-3 (audit M-2, probes P2b and P3): no MCP-readable view names an
/// approver principal, also for refused and cancelled runs; the ledger
/// (readable by sinter-runview) carries key fingerprints only.
#[test]
fn c3_mcp_views_and_ledger_name_no_principal() {
    let e = env();
    // A run cancelled before its claim.
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    sign_cancel(&e, &d[..32], &e.key2).unwrap();
    // An approval refused because its principal may not approve the target.
    let id2 = e.request();
    let ctx = e.approver(super::now());
    let p = approve::prepare(&ctx, &id2, None).unwrap();
    let msg = super::canonical(&p.body).into_bytes();
    let d2 = publish_raw(
        &e,
        &id2,
        Some(sign_bytes(&e.third, super::NS_APPROVAL, &msg)),
        |s| s["approval"] = p.body.clone(),
    );
    // A succeeded run.
    let id3 = e.request();
    let d3 = e.sign(&id3, &e.key).unwrap();
    e.runner().process_once().unwrap();
    assert_eq!(e.state(&d)["state"], "cancelled");
    assert_eq!(e.state(&d2)["state"], "refused");
    assert_eq!(e.state(&d3)["state"], "succeeded");
    let st = e.mcp();
    for dd in [&d, &d2, &d3] {
        let v = e.call(&st, "sinter_get_run", json!({"run_id": &dd[..32]}));
        assert_no_principal(v["_raw"].as_str().unwrap());
    }
    for t in ["sinter_list_runs", "sinter_list_requests"] {
        let v = e.call(&st, t, json!({}));
        assert_no_principal(v["_raw"].as_str().unwrap());
    }
    // The detail stays in the full view.
    assert!(reason_of(&e, &d2).contains("may not approve"));
    let full =
        std::fs::read_to_string(e.file(&format!("runs/{}/full/result.json", &d[..32]))).unwrap();
    assert!(full.contains("cancelled_by"));
    let lt = e.ledger_text();
    assert!(!lt.contains("\"principal"), "{}", lt);
    assert_no_principal(&lt);
}

/// C-4 (a, audit mutant M2): a principal in allowed_signers that the
/// target's policy does not list can neither approve nor cancel.
#[test]
fn c4_principal_not_allowed_for_the_target_cannot_approve() {
    let e = env();
    let id = e.request();
    let err = e.sign(&id, &e.third).unwrap_err();
    assert!(err.message.contains("may not approve"), "{}", err.message);
    let ctx = e.approver(super::now());
    let p = approve::prepare(&ctx, &id, None).unwrap();
    let msg = super::canonical(&p.body).into_bytes();
    let d = publish_raw(
        &e,
        &id,
        Some(sign_bytes(&e.third, super::NS_APPROVAL, &msg)),
        |s| s["approval"] = p.body.clone(),
    );
    expect_refused(&e, &d, "refused", "may not approve for target");
}

#[test]
fn c4_principal_not_allowed_for_the_target_cannot_cancel() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    assert!(sign_cancel(&e, &d[..32], &e.third).is_err());
    put_cancel(&e.file("approvals"), &valid_cancel(&d, &e.third));
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "succeeded");
    assert_eq!(e.ledger_count("cancel_refused"), 1);
    assert_eq!(e.ledger_count("cancelled"), 0);
}

/// C-4 (b, audit mutant M1): the live executor configuration must equal
/// the approved targets immediately before contact.
#[test]
fn c4_executor_change_after_approval_is_refused() {
    for (what, from, to) in [
        ("host key", HOST_KEY.to_string(), "cc".repeat(32)),
        (
            "sudo",
            "sudo = true".to_string(),
            "sudo = false".to_string(),
        ),
    ] {
        let e = env();
        let id = e.request();
        let d = e.sign(&id, &e.key).unwrap();
        let p = e.file("executor.toml");
        let t = std::fs::read_to_string(&p).unwrap();
        assert!(t.contains(&from), "{}", what);
        std::fs::write(&p, t.replace(&from, &to)).unwrap();
        let out = e.runner().process_once().unwrap();
        assert_eq!(outcome_state(&out, &d), "refused", "{}: {:?}", what, out);
        assert_eq!(e.applies(), 0, "{}", what);
        assert!(
            reason_of(&e, &d).contains("live executor configuration differs"),
            "{}",
            what
        );
    }
}

/// C-4 (c, audit mutant M3): a cancellation naming another run does not
/// stop the running run.
#[test]
fn c4_cancel_of_another_run_does_not_stop_the_running_run() {
    // Covered with the same scenario as C-1 (A applies while B is cancelled):
    // A must succeed with every resource applied.
    let e = env();
    let (first, _, second, _) = two_approvals(&e);
    let c = valid_cancel(&second, &e.key);
    let appr = e.file("approvals");
    let r = e.hooked_runner(
        Mode::Apply,
        Box::new(move || {
            put_cancel(&appr, &c);
            std::thread::sleep(std::time::Duration::from_millis(600));
        }),
    );
    r.process_once().unwrap();
    assert_eq!(e.state(&first)["state"], "succeeded");
    let res = e.result(&first).unwrap();
    for rr in res["hosts"][0]["report"]["resources"].as_array().unwrap() {
        assert_eq!(rr["execution"], "succeeded", "{}", rr);
    }
    assert_eq!(e.ledger_count("cancel_requested"), 0);
}

/// L-2: a cancellation whose expiry precedes its issue time is refused
/// (no arithmetic underflow).
#[test]
fn l2_cancel_with_expiry_before_issue_is_refused() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let now = super::now();
    put_cancel(
        &e.file("approvals"),
        &cancel_files(&d, &e.key2, now + 100, now + 50),
    );
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "succeeded");
    assert_eq!(e.ledger_count("cancel_refused"), 1);
}

/// L-3: a cancellation naming an approval that does not exist is refused
/// once and not retried every pass.
#[test]
fn l3_cancel_of_a_missing_approval_is_refused_once() {
    let e = env();
    put_cancel(&e.file("approvals"), &valid_cancel(&"d".repeat(64), &e.key));
    let r = e.runner();
    r.process_once().unwrap();
    r.process_once().unwrap();
    assert_eq!(e.ledger_count("cancel_refused"), 1);
}

/// L-1: a stop because progress could not be recorded is not shown as an
/// Owner cancellation.
#[test]
fn l1_record_failure_is_not_an_owner_cancellation() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let mut r = e.runner();
    r.faults.events_fail_after = Some(1);
    r.process_once().unwrap();
    assert_eq!(e.ledger_count("cancel_requested"), 0);
    let s = serde_json::to_string(&e.state(&d)).unwrap();
    assert!(!s.contains("cancelled by the Owner"), "{}", s);
}

/// L-4: the handlers a plan would run are bound by the digest.
#[test]
fn l4_pending_handlers_are_in_the_approval_body() {
    let e = env();
    let id = e.request();
    let ctx = e.approver(super::now());
    let p = approve::prepare(&ctx, &id, None).unwrap();
    assert!(p.body["plan"][0]["handlers_pending"].is_array());
}

/// L-5: an approval file carrying an ACL is refused when it is read.
#[cfg(target_os = "macos")]
#[test]
fn l5_approval_file_with_an_acl_is_refused() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let f = e.file(&format!("approvals/{}.json", d));
    assert!(Command::new("/bin/chmod")
        .args(["+a", "everyone deny write"])
        .arg(&f)
        .status()
        .unwrap()
        .success());
    expect_refused(&e, &d, "refused", "ACL");
    assert!(Command::new("/bin/chmod")
        .arg("-N")
        .arg(&f)
        .status()
        .unwrap()
        .success());
}

// ---------------------------------------------------------------------------
// ADR 0007: per-profile stores, the profile binding and the host lock
// ---------------------------------------------------------------------------

/// A lock just released can still be held for a moment by a child process
/// that another test running in parallel forked at that instant (until its
/// exec closes the inherited descriptor; see `runner_at`). Retry briefly.
fn eventually<T>(mut f: impl FnMut() -> Option<T>) -> Option<T> {
    for _ in 0..60 {
        if let Some(v) = f() {
            return Some(v);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    None
}

/// `try_runner`'s error, retried while only the inherited runner.lock race
/// (see `runner_at`) is seen.
fn runner_error(e: &Env) -> String {
    eventually(|| match e.try_runner() {
        Ok(_) => Some("started".to_string()),
        Err(x) if x.message.contains("runner.lock is held") => None,
        Err(x) => Some(x.message),
    })
    .unwrap()
}

/// Rewrite a store configuration file of `e` (mode and owner are kept).
fn rewrite(e: &Env, name: &str, f: impl FnOnce(String) -> String) {
    let p = e.file(name);
    let t = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, f(t)).unwrap();
}

/// Copy an approval (snapshot and signatures) of store `a` into store `b`
/// with the layout's owner and mode, as someone with access to both could.
fn copy_approval(a: &Env, b: &Env, d: &str) {
    use std::os::unix::fs::PermissionsExt;
    for ext in ["json", "sig", "sig2"] {
        let from = a.file(&format!("approvals/{}.{}", d, ext));
        if !from.exists() {
            continue;
        }
        let to = b.file(&format!("approvals/{}.{}", d, ext));
        std::fs::write(&to, std::fs::read(&from).unwrap()).unwrap();
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::os::unix::fs::chown(&to, Some(b.acc.approver_uid), Some(b.acc.runner_gid)).unwrap();
    }
}

/// A second store whose only target is `alias`, the same host (same pinned
/// host key) as `a`'s `web01`, using `a`'s host lock directory and its own
/// runner id.
fn alias_store(a: &Env, alias: &str) -> Env {
    let b = env();
    for f in ["policy.toml", "executor.toml"] {
        rewrite(&b, f, |t| t.replace("web01", alias));
    }
    rewrite(&b, "executor.toml", |t| {
        t.replace(
            &b.hostlocks.display().to_string(),
            &a.hostlocks.display().to_string(),
        )
        .replace(
            "0123456789abcdef0123456789abcdef",
            "fedcba9876543210fedcba9876543210",
        )
    });
    let r = std::fs::read_to_string(&b.reg_path)
        .unwrap()
        .replace("web01", alias);
    std::fs::write(&b.reg_path, r).unwrap();
    b
}

fn request_on(e: &Env, target: &str) -> String {
    let st = e.mcp();
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": [target]}),
    );
    assert_eq!(v["_is_error"], false, "{}", v);
    v["request_id"].as_str().unwrap().to_string()
}

#[test]
fn mt_requests_runs_withdrawals_and_cancels_of_another_store_are_not_found() {
    let a = env();
    let b = env();
    let id_b = b.request();
    let d_b = b.sign(&id_b, &b.key).unwrap();
    assert_eq!(
        outcome_state(&b.runner().process_once().unwrap(), &d_b),
        "succeeded"
    );
    let id_b2 = b.request();
    let st_a = a.mcp();
    let list = |e: &Env| {
        let mut v: Vec<String> = std::fs::read_dir(e.file("requests"))
            .unwrap()
            .map(|x| x.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    };
    let b_requests = list(&b);
    let b_state = b.state(&d_b);
    for (tool, args) in [
        ("sinter_get_request", json!({"request_id": id_b})),
        ("sinter_withdraw_request", json!({"request_id": id_b2})),
        ("sinter_get_run", json!({"run_id": &d_b[..32]})),
    ] {
        let v = a.call(&st_a, tool, args);
        assert_eq!(v["_is_error"], true, "{tool}: {v}");
        assert!(!v["_raw"].as_str().unwrap().contains(MARKER));
    }
    // A cancel wish naming B's run id is only an inert record in A's own
    // requests/ (wishes are never read by any runner, ADR 0005): store B
    // is untouched and its run unchanged.
    let v = a.call(
        &st_a,
        "sinter_request_cancel",
        json!({"run_id": &d_b[..32]}),
    );
    assert!(
        v["effect"]
            .as_str()
            .unwrap_or("")
            .contains("none until the Owner signs"),
        "{v}"
    );
    assert_eq!(list(&b), b_requests, "nothing written into store B");
    assert_eq!(b.state(&d_b), b_state);
    let lr = a.call(&st_a, "sinter_list_requests", json!({}));
    assert!(!lr["_raw"].as_str().unwrap().contains(&id_b));
    let lu = a.call(&st_a, "sinter_list_runs", json!({}));
    assert!(!lu["_raw"].as_str().unwrap().contains(&d_b[..32]));
    // Store B's request is untouched by A's withdraw attempt.
    let st_b = b.mcp();
    let g = b.call(&st_b, "sinter_get_request", json!({"request_id": id_b2}));
    assert_eq!(g["_is_error"], false, "{g}");
    assert!(!g["status"].as_str().unwrap().contains("withdrawn"), "{g}");
    // No operate tool takes a profile, store or host argument.
    for extra in ["profile", "store", "tunnel_profile", "host"] {
        let mut args = json!({"recipe": "app.yaml", "targets": ["web01"]});
        args[extra] = json!("other");
        let v = a.call(&st_a, "sinter_request_apply", args);
        assert_eq!(v["_is_error"], true, "{extra}: {v}");
    }
}

#[test]
fn mt_profile_binding_of_the_store() {
    let e = env();
    let st = e.mcp();
    let ctx = st.operate.as_ref().unwrap();
    tools::check_tunnel_profile(ctx, None).unwrap();
    assert!(tools::check_tunnel_profile(ctx, Some("prod"))
        .unwrap_err()
        .message
        .contains("no [operate] profile"));
    rewrite(&e, "policy.toml", |t| {
        t.replacen("[operate]\n", "[operate]\nprofile = \"prod\"\n", 1)
    });
    let st = e.mcp();
    let ctx = st.operate.as_ref().unwrap();
    tools::check_tunnel_profile(ctx, Some("prod")).unwrap();
    let m = tools::check_tunnel_profile(ctx, Some("staging"))
        .unwrap_err()
        .message;
    assert!(
        m.contains("another tunnel profile") && !m.contains("prod"),
        "{m}"
    );
    assert!(tools::check_tunnel_profile(ctx, None).is_err());
    for bad in ["Prod", "../x", "a b", ""] {
        let t = policy_text(Path::new("/r"), true, "").replacen(
            "[operate]\n",
            &format!("[operate]\nprofile = \"{}\"\n", bad),
            1,
        );
        assert!(Policy::parse(t.as_bytes()).is_err(), "{bad}");
    }
    // The approver sees the profile.
    let id = e.request();
    let ctx = e.approver(super::now());
    let p = approve::prepare(&ctx, &id, None).unwrap();
    assert!(
        p.rendering.contains("tunnel profile: prod"),
        "{}",
        p.rendering
    );
}

#[test]
fn mt_profile_change_after_approval_is_refused() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    rewrite(&e, "policy.toml", |t| {
        t.replacen("[operate]\n", "[operate]\nprofile = \"prod\"\n", 1)
    });
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "refused");
    assert!(e.state(&d)["reason"]
        .as_str()
        .unwrap()
        .contains("policy changed"));
    assert_eq!(e.applies(), 0);
}

/// An approval made for store A, copied into store B, never runs there:
/// another runner id, another policy (another profile) or other
/// allowed_signers each refuse it, and no host is contacted.
#[test]
fn mt_approval_from_another_store_is_refused() {
    // Same policy and signers, another runner id.
    let a = env();
    let id = a.request();
    let d = a.sign(&id, &a.key).unwrap();
    let b = env();
    std::fs::write(
        b.file("policy.toml"),
        std::fs::read(a.file("policy.toml")).unwrap(),
    )
    .unwrap();
    std::fs::write(
        b.file("allowed_signers"),
        std::fs::read(a.file("allowed_signers")).unwrap(),
    )
    .unwrap();
    rewrite(&b, "executor.toml", |t| {
        t.replace(
            "0123456789abcdef0123456789abcdef",
            "fedcba9876543210fedcba9876543210",
        )
    });
    copy_approval(&a, &b, &d);
    let out = b.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "refused");
    assert!(
        b.state(&d)["reason"]
            .as_str()
            .unwrap()
            .contains("another runner"),
        "{}",
        b.state(&d)
    );
    assert_eq!(b.applies(), 0);

    // Same runner id and signers, another policy (the profile key).
    let c = env();
    let pa = std::fs::read_to_string(a.file("policy.toml")).unwrap();
    std::fs::write(
        c.file("policy.toml"),
        pa.replacen("[operate]\n", "[operate]\nprofile = \"staging\"\n", 1),
    )
    .unwrap();
    std::fs::write(
        c.file("allowed_signers"),
        std::fs::read(a.file("allowed_signers")).unwrap(),
    )
    .unwrap();
    copy_approval(&a, &c, &d);
    let out = c.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "refused");
    assert!(
        c.state(&d)["reason"]
            .as_str()
            .unwrap()
            .contains("policy changed"),
        "{}",
        c.state(&d)
    );
    assert_eq!(c.applies(), 0);

    // Same policy and runner id, other allowed_signers: refused before any claim.
    let f = env();
    std::fs::write(
        f.file("policy.toml"),
        std::fs::read(a.file("policy.toml")).unwrap(),
    )
    .unwrap();
    copy_approval(&a, &f, &d);
    let out = f.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "refused");
    assert!(!f.file(&format!("used/{}", d)).exists(), "never claimed");
    assert_eq!(f.applies(), 0);
    // The approval still runs in its own store.
    assert_eq!(
        outcome_state(&a.runner().process_once().unwrap(), &d),
        "succeeded"
    );
}

/// Two stores reach the same host under different target names (same
/// pinned host key): while A applies, B's approval is not claimed and B
/// contacts nothing; after A's run B runs (its live re-plan sees A's change
/// as the current state).
#[test]
fn mt_host_lock_serialises_two_stores_on_one_host_under_two_aliases() {
    let a = env();
    let b = alias_store(&a, "db-alias");
    let id_a = a.request();
    let d_a = a.sign(&id_a, &a.key).unwrap();
    let id_b = request_on(&b, "db-alias");
    let d_b = b.sign(&id_b, &b.key).unwrap();
    let rb = b.runner();
    type Seen = Option<Vec<(String, Outcome)>>;
    let seen: Arc<Mutex<Seen>> = Arc::new(Mutex::new(None));
    let seen2 = seen.clone();
    let ra = a.hooked_runner(
        Mode::Apply,
        Box::new(move || {
            *seen2.lock().unwrap() = Some(rb.process_once().unwrap());
        }),
    );
    let out_a = ra.process_once().unwrap();
    assert_eq!(outcome_state(&out_a, &d_a), "succeeded");
    let during = seen.lock().unwrap().take().unwrap();
    assert_eq!(during, vec![(d_b.clone(), Outcome::HostBusy)]);
    assert_eq!(b.applies(), 0, "B contacted nothing while A applied");
    assert!(
        !b.file(&format!("used/{}", d_b)).exists(),
        "B claimed nothing"
    );
    assert!(!b.file(&format!("runs/{}", &d_b[..32])).exists());
    drop(ra);
    // A's locks are released after its run: B runs now.
    let out_b = eventually(|| {
        let o = b.runner().process_once().unwrap();
        (o != vec![(d_b.clone(), Outcome::HostBusy)]).then_some(o)
    })
    .unwrap();
    assert_eq!(outcome_state(&out_b, &d_b), "succeeded", "{:?}", out_b);
    assert_eq!(b.applies(), 1);
    // And B released its lock too.
    let acc = Accounts::single_user_for_tests();
    let dir = super::hostlock::HostLockDir::open(&a.hostlocks, &acc).unwrap();
    assert!(eventually(|| dir.try_lock_all(&[HOST_KEY.to_string()]).unwrap()).is_some());
}

/// A host lock held by someone else: no claim, retried every poll until the
/// approval expires, then refused as expired (never run late).
#[test]
fn mt_busy_host_is_retried_until_expiry_without_a_claim() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let dir = super::hostlock::HostLockDir::open(&e.hostlocks, &e.acc).unwrap();
    let held = eventually(|| dir.try_lock_all(&[HOST_KEY.to_string()]).unwrap()).unwrap();
    let r = e.runner();
    for _ in 0..3 {
        assert_eq!(
            r.process_once().unwrap(),
            vec![(d.clone(), Outcome::HostBusy)]
        );
    }
    assert!(!e.file(&format!("used/{}", d)).exists());
    assert_eq!(e.applies(), 0);
    drop(r);
    fn later() -> u64 {
        super::now() + 25 * 3600
    }
    let out = e.runner_at(later).process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "expired");
    drop(held);
    assert_eq!(e.applies(), 0);
}

/// A program started by another thread holds a copy of the lock descriptor
/// until its `exec`: a dropped runner or host lock is free all the same.
#[test]
fn dropped_locks_are_free_while_a_child_still_has_the_descriptor() {
    let e = env();
    let r = e.runner();
    let copy = r._lock.inherited_copy();
    assert!(e.try_runner().is_err(), "held by a live runner");
    drop(r);
    // Without a retry: the copy is still open.
    let r = e.try_runner().unwrap_or_else(|x| panic!("{}", x.message));
    drop((r, copy));

    let k = "3".repeat(64);
    let d = super::hostlock::HostLockDir::open(&e.hostlocks, &e.acc).unwrap();
    let g = d.try_lock_all(std::slice::from_ref(&k)).unwrap().unwrap();
    let copy = g._files[0].inherited_copy();
    assert!(d.try_lock_all(std::slice::from_ref(&k)).unwrap().is_none());
    drop(g);
    assert!(d.try_lock_all(std::slice::from_ref(&k)).unwrap().is_some());
    drop(copy);
}

#[test]
fn mt_host_locks_are_all_or_nothing_sorted_and_stale_files_are_fine() {
    let e = env();
    let acc = &e.acc;
    let k1 = "1".repeat(64);
    let k2 = "2".repeat(64);
    // A stale lock file without a holder is harmless.
    std::fs::write(e.hostlocks.join(format!("{}.lock", k1)), b"").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            e.hostlocks.join(format!("{}.lock", k1)),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    let d1 = super::hostlock::HostLockDir::open(&e.hostlocks, acc).unwrap();
    let d2 = super::hostlock::HostLockDir::open(&e.hostlocks, acc).unwrap();
    let g = d1
        .try_lock_all(&[k2.clone(), k1.clone(), k2.clone()])
        .unwrap()
        .unwrap();
    assert_eq!(
        g.keys,
        vec![k1.clone(), k2.clone()],
        "deduplicated and sorted"
    );
    drop(g);
    // Holding k2: asking for [k2, k1] gets nothing and keeps nothing (k1
    // stays free), so two runners can never wait on each other.
    let h2 = eventually(|| d1.try_lock_all(std::slice::from_ref(&k2)).unwrap()).unwrap();
    assert!(d2
        .try_lock_all(&[k2.clone(), k1.clone()])
        .unwrap()
        .is_none());
    let h1 = eventually(|| d2.try_lock_all(std::slice::from_ref(&k1)).unwrap());
    assert!(h1.is_some(), "k1 was released by the failed attempt");
    drop((h1, h2));
    // Concurrent attempts in opposite orders terminate (no deadlock) and
    // never both hold the pair.
    let both = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hl = e.hostlocks.clone();
    let threads: Vec<_> = (0..2)
        .map(|i| {
            let hl = hl.clone();
            let both = both.clone();
            let (x, y) = if i == 0 {
                (k1.clone(), k2.clone())
            } else {
                (k2.clone(), k1.clone())
            };
            let acc = Accounts::single_user_for_tests();
            std::thread::spawn(move || {
                let d = super::hostlock::HostLockDir::open(&hl, &acc).unwrap();
                let mut got = 0;
                for _ in 0..200 {
                    if let Some(g) = d.try_lock_all(&[x.clone(), y.clone()]).unwrap() {
                        let n = both.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        assert_eq!(n, 0, "two holders of the same host locks");
                        both.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                        drop(g);
                        got += 1;
                    }
                }
                got
            })
        })
        .collect();
    let total: usize = threads.into_iter().map(|t| t.join().unwrap()).sum();
    assert!(total > 0);
    // Bad keys and a planted symbolic link are refused.
    assert!(d1.try_lock_all(&["x".to_string()]).is_err());
    let k3 = "3".repeat(64);
    std::os::unix::fs::symlink("/etc/passwd", e.hostlocks.join(format!("{}.lock", k3))).unwrap();
    assert!(d1.try_lock_all(&[k3]).is_err());
}

#[test]
fn mt_host_lock_dir_is_checked_fail_closed_at_runner_start() {
    use std::os::unix::fs::PermissionsExt;
    let e = env();
    // Mode 0755: refused.
    std::fs::set_permissions(&e.hostlocks, std::fs::Permissions::from_mode(0o755)).unwrap();
    let m = runner_error(&e);
    assert!(m.contains("host_lock_dir") && m.contains("mode"), "{m}");
    std::fs::set_permissions(&e.hostlocks, std::fs::Permissions::from_mode(0o700)).unwrap();
    // A symbolic link: refused.
    let link = e.base.join("hl-link");
    std::os::unix::fs::symlink(&e.hostlocks, &link).unwrap();
    rewrite(&e, "executor.toml", |t| {
        t.replace(
            &e.hostlocks.display().to_string(),
            &link.display().to_string(),
        )
    });
    let m = runner_error(&e);
    assert!(m.contains("symbolic link"), "{m}");
    // Missing: refused with the setup hint.
    rewrite(&e, "executor.toml", |t| {
        t.replace(&link.display().to_string(), "/nonexistent/sinter-hostlocks")
    });
    let m = runner_error(&e);
    assert!(m.contains("host_lock_dir"), "{m}");
    // Relative: a configuration error.
    rewrite(&e, "executor.toml", |t| {
        t.replace("/nonexistent/sinter-hostlocks", "rel")
    });
    let m = runner_error(&e);
    assert!(m.contains("absolute"), "{m}");
}

#[test]
fn mt_runner_init_for_a_profile_uses_the_template_and_its_own_key() {
    let n = super::init::InitNames {
        runner: "sinter-runner".into(),
        mcp: "sinter-mcp-prod".into(),
        approver: "owner".into(),
        runview: "sinter-runview-prod".into(),
        store: super::init::profile_store("prod"),
        sinter: "/usr/local/bin/sinter".into(),
        profile: Some("prod".into()),
    };
    assert_eq!(n.store, "/var/lib/sinter-apply-prod");
    let steps = super::init::steps(&n, &"0".repeat(32));
    let d = super::init::describe(&steps);
    assert!(
        d.contains("/etc/systemd/system/sinter-runner@.service"),
        "{d}"
    );
    assert!(
        !d.contains("/etc/systemd/system/sinter-runner.service"),
        "{d}"
    );
    assert!(
        d.contains("/var/lib/sinter-apply-hostlocks sinter-runner:sinter-runner 0700"),
        "{d}"
    );
    assert!(
        d.contains("usermod --append --groups sinter-runview-prod sinter-runner"),
        "{d}"
    );
    assert!(
        d.contains("usermod --append --groups sinter-runview-prod sinter-mcp-prod"),
        "{d}"
    );
    assert!(d.contains("id_ed25519-prod"), "{d}");
    let t = super::init::template_unit(&n);
    assert!(
        t.contains("ExecStart=/usr/local/bin/sinter runner --store /var/lib/sinter-apply-%i"),
        "{t}"
    );
    assert!(
        t.contains("ReadWritePaths=/var/lib/sinter-apply-%i /var/lib/sinter-apply-hostlocks"),
        "{t}"
    );
    assert!(t.contains("ProtectSystem=strict") && t.contains("NoNewPrivileges=yes"));
    let pol = super::init::policy_template(&n);
    assert!(pol.contains("profile = \"prod\""), "{pol}");
    assert_eq!(
        Policy::parse(pol.as_bytes())
            .unwrap()
            .policy
            .operate
            .profile
            .as_deref(),
        Some("prod")
    );
    // The single-store unit names the host lock directory too.
    let legacy = super::init::InitNames {
        profile: None,
        store: "/var/lib/sinter-apply".into(),
        ..n
    };
    assert!(super::init::unit(&legacy)
        .contains("ReadWritePaths=/var/lib/sinter-apply /var/lib/sinter-apply-hostlocks"));
}

// ---------------------------------------------------------------------------
// Audit remediation M-2 / L-3 (AUDIT-MULTI-TUNNEL)
// ---------------------------------------------------------------------------

fn host_key(dir: &Path, name: &str, kind: &str) -> (String, String, String) {
    let k = dir.join(name);
    let st = Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", kind, "-N", "", "-C", "host", "-f"])
        .arg(&k)
        .status()
        .unwrap();
    assert!(st.success());
    let pubtext = std::fs::read_to_string(k.with_extension("pub")).unwrap();
    let mut it = pubtext.split_whitespace();
    let t = it.next().unwrap().to_string();
    let b64 = it.next().unwrap().to_string();
    let blob = crate::targetfs::b64_decode(&b64).unwrap();
    (t, b64, super::sha256_hex(&blob))
}

fn exec_with(known: &Path, host: &str, port: u16, sha: &str) -> Executor {
    Executor::parse(
        format!(
            "runner_id = \"0123456789abcdef0123456789abcdef\"\nwrite_key = \"/k\"\nwrite_key_sha256 = \"{}\"\nknown_hosts = \"{}\"\n[targets.web01]\nhost = \"{}\"\nport = {}\nssh_user = \"w\"\nhost_key_sha256 = \"{}\"\n",
            "b".repeat(64),
            known.display(),
            host,
            port,
            sha
        )
        .as_bytes(),
    )
    .unwrap()
}

/// The runner's known_hosts must hold exactly the pinned key for the
/// target identity (so the negotiated key is the pinned one).
#[test]
fn m2_known_hosts_must_hold_exactly_the_pinned_key() {
    let d = tempfile::tempdir().unwrap();
    let (t1, b1, s1) = host_key(d.path(), "ed", "ed25519");
    let (t2, b2, s2) = host_key(d.path(), "ec", "ecdsa");
    let kh = d.path().join("known_hosts");
    let check = |host: &str, port: u16, sha: &str| {
        super::hostlock::check_known_hosts_pin(&exec_with(&kh, host, port, sha), "web01")
    };
    std::fs::write(&kh, format!("db.example,192.0.2.10 {} {}\n", t1, b1)).unwrap();
    check("db.example", 22, &s1).unwrap();
    check("192.0.2.10", 22, &s1).unwrap();
    assert!(check("db.example", 22, &s2)
        .unwrap_err()
        .message
        .contains("not the pinned"));
    assert!(check("other.example", 22, &s1)
        .unwrap_err()
        .message
        .contains("no key"));
    // A second key type for the same name: refused (the negotiated type
    // would not be fixed).
    std::fs::write(
        &kh,
        format!("db.example {} {}\ndb.example {} {}\n", t1, b1, t2, b2),
    )
    .unwrap();
    assert!(check("db.example", 22, &s1)
        .unwrap_err()
        .message
        .contains("2 keys"));
    // A non-default port uses [host]:port only.
    std::fs::write(&kh, format!("[db.example]:2222 {} {}\n", t2, b2)).unwrap();
    check("db.example", 2222, &s2).unwrap();
    assert!(check("db.example", 22, &s2).is_err());
    // Hashed entries are matched too.
    std::fs::write(&kh, format!("db.example {} {}\n", t1, b1)).unwrap();
    let st = Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-H", "-f"])
        .arg(&kh)
        .status()
        .unwrap();
    assert!(st.success());
    assert!(std::fs::read_to_string(&kh).unwrap().starts_with("|1|"));
    check("db.example", 22, &s1).unwrap();
}

#[test]
fn m2_pin_conflicts_and_sibling_stores() {
    let d = tempfile::tempdir().unwrap();
    let kh = d.path().join("kh");
    std::fs::write(&kh, "").unwrap();
    let a = "a".repeat(64);
    let c = "c".repeat(64);
    let base = d.path().join("lib");
    for s in [
        "sinter-apply-prod",
        "sinter-apply-staging",
        "sinter-apply-hostlocks",
        "unrelated",
    ] {
        std::fs::create_dir_all(base.join(s)).unwrap();
    }
    let write_exec = |store: &str, host: &str, sha: &str, lock: Option<&str>| {
        let mut t = format!(
            "runner_id = \"0123456789abcdef0123456789abcdef\"\nwrite_key = \"/k\"\nwrite_key_sha256 = \"{}\"\nknown_hosts = \"{}\"\n",
            "b".repeat(64),
            kh.display()
        );
        if let Some(l) = lock {
            t.push_str(&format!("host_lock_dir = \"{}\"\n", l));
        }
        t.push_str(&format!(
            "[targets.t1]\nhost = \"{}\"\nssh_user = \"w\"\nhost_key_sha256 = \"{}\"\n",
            host, sha
        ));
        std::fs::write(base.join(store).join("executor.toml"), &t).unwrap();
        Executor::parse(t.as_bytes()).unwrap()
    };
    let own = write_exec("sinter-apply-prod", "DB.example", &a, None);
    write_exec("sinter-apply-staging", "db.example", &a, None);
    std::fs::write(base.join("unrelated/executor.toml"), "garbage").unwrap();
    let store = base.join("sinter-apply-prod");
    assert!(super::hostlock::check_sibling_stores(&store, &own)
        .unwrap()
        .is_empty());
    // Another lock directory in a neighbouring store: refused.
    write_exec(
        "sinter-apply-staging",
        "db.example",
        &a,
        Some("/var/lib/elsewhere"),
    );
    let e = super::hostlock::check_sibling_stores(&store, &own)
        .unwrap_err()
        .message;
    assert!(e.contains("host_lock_dir"), "{e}");
    // The same host name and port pinned with another key: refused (case
    // of the name is ignored).
    write_exec("sinter-apply-staging", "db.example", &c, None);
    let e = super::hostlock::check_sibling_stores(&store, &own)
        .unwrap_err()
        .message;
    assert!(
        e.contains("db.example:22 is pinned with different host keys"),
        "{e}"
    );
    // An unreadable neighbour is a note, not a silent pass of a conflict.
    std::fs::write(base.join("sinter-apply-staging/executor.toml"), "broken").unwrap();
    let notes = super::hostlock::check_sibling_stores(&store, &own).unwrap();
    assert_eq!(notes.len(), 1, "{notes:?}");
    // Within one store.
    let pins = vec![
        super::hostlock::Pin {
            store: "s".into(),
            target: "x".into(),
            host: "h".into(),
            port: 22,
            host_key_sha256: a.clone(),
        },
        super::hostlock::Pin {
            store: "s".into(),
            target: "y".into(),
            host: "h".into(),
            port: 22,
            host_key_sha256: c.clone(),
        },
        super::hostlock::Pin {
            store: "s".into(),
            target: "z".into(),
            host: "h".into(),
            port: 2222,
            host_key_sha256: c.clone(),
        },
    ];
    assert_eq!(super::hostlock::pin_conflict_pairs(&pins), vec![(0, 1)]);
}

/// A connector whose pin check fails (the production check reads the
/// runner's known_hosts).
struct PinFails(FakeWrite);
impl Connector for PinFails {
    fn options(&self, exec: &Executor, t: &str, mode: Mode) -> crate::error::Result<RunOptions> {
        self.0.options(exec, t, mode)
    }
    fn check_pin(&self, _exec: &Executor, t: &str) -> crate::error::Result<()> {
        Err(super::err(format!(
            "target {}: known_hosts holds 2 keys for this host",
            t
        )))
    }
}

#[test]
fn m2_runner_refuses_before_any_claim_when_the_pin_is_not_fixed() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let r = eventually(|| {
        Runner::with_store(
            e.open(),
            Box::new(PinFails(FakeWrite {
                fake: e.write_fake.clone(),
                applies: e.applies.clone(),
            })),
            Box::new(super::now),
        )
        .ok()
    })
    .unwrap();
    let out = r.process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "refused");
    assert!(!e.file(&format!("used/{}", d)).exists(), "never claimed");
    assert_eq!(e.applies(), 0);
    // Pins of one host name with two keys inside the store: refused too.
    drop(r);
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    rewrite(&e, "executor.toml", |t| {
        t + "[targets.web02]\nhost = \"fake.invalid\"\nssh_user = \"sinter-w\"\nhost_key_sha256 = \"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\"\n"
    });
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "refused");
    assert!(!e.file(&format!("used/{}", d)).exists());
    assert_eq!(e.applies(), 0);
}

#[test]
fn l3_lock_dir_is_probed_for_writing_at_start() {
    let e = env();
    std::os::unix::fs::symlink("/etc/passwd", e.hostlocks.join("runner-probe.lock")).unwrap();
    let m = runner_error(&e);
    assert!(
        m.contains("cannot create a lock file") || m.contains("probe"),
        "{m}"
    );
    std::fs::remove_file(e.hostlocks.join("runner-probe.lock")).unwrap();
    assert_eq!(runner_error(&e), "started");
}

// ---------------------------------------------------------------------------
// F-1 (v1.18.0 P0): `validate` through the tunnel (plugin-platform §13.1,
// R1–R7; the independent audit's reproduction inverted)
// ---------------------------------------------------------------------------

/// A `file` whose `validate` names a shell with free arguments, in a path the
/// policy allows. The arguments are synthetic: the fake target never runs
/// anything, and no test runs the program on this machine.
const F1_RECIPE: &str = "version: 1\nresources:\n  - id: app-conf\n    type: file\n    with:\n      path: /etc/app/app.conf\n      content: \"greeting=f1\\n\"\n      validate:\n        program: /bin/sh\n        args: [\"-c\", \"f1-synthetic-validate-marker\", \"{{ staged }}\"]\n";

/// The same file without `validate` (control R6).
const F1_PLAIN: &str = "version: 1\nresources:\n  - id: app-conf\n    type: file\n    with:\n      path: /etc/app/app.conf\n      content: \"greeting=f1\\n\"\n";

/// The refusal names the field and the rule (one text through MCP, the
/// approver CLI and the runner).
fn assert_validate_refusal(m: &str) {
    assert!(
        m.contains("validate") && m.contains("refused through the tunnel"),
        "the refusal must name validate: {}",
        m
    );
}

/// A read connector that counts every contact of a target (read profile).
struct CountRead(Fake, Arc<Mutex<usize>>);
impl ReadConnector for CountRead {
    fn options(&self, reg: &TargetRegistry, t: &str) -> Result<RunOptions, SinterError> {
        *self.1.lock().unwrap() += 1;
        FakeRead(self.0.clone()).options(reg, t)
    }
}

impl Env {
    /// The operate MCP state with a read connector that counts contacts.
    fn mcp_counting(&self) -> (crate::mcp::modern::ServerState, Arc<Mutex<usize>>) {
        let n = Arc::new(Mutex::new(0));
        let ctx = tools::open_checked(
            self.open(),
            &self.reg(),
            Box::new(CountRead(self.read_fake.clone(), n.clone())),
        )
        .unwrap();
        (
            crate::mcp::modern::ServerState {
                targets: self.reg(),
                skills: None,
                operate: Some(ctx),
                allowed_tools: None,
            },
            n,
        )
    }

    fn publish_recipe(&self, name: &str, text: &str) {
        std::fs::write(self.base.join("recipes").join(name), text).unwrap();
    }

    fn requests_stored(&self) -> usize {
        std::fs::read_dir(self.file("requests")).unwrap().count()
    }

    /// A request built exactly as `sinter_request_apply` builds one, but
    /// without the operate policy (as a request made before the F-1 fix, or
    /// written into `requests/` by something other than the request tool).
    /// `class` overrides the class of every record (`None`: the current
    /// `class_of`), with the change digests recomputed, so the request is
    /// consistent in every other respect.
    fn forge_request(&self, recipe: &str, vars: Option<&str>, class: Option<&str>) -> Request {
        let rtext = std::fs::read_to_string(self.base.join("recipes").join(recipe)).unwrap();
        let vtext =
            vars.map(|v| std::fs::read_to_string(self.base.join("recipes").join(v)).unwrap());
        let mut model =
            super::plan::load_for_host(recipe, &rtext, vars.zip(vtext.as_deref()), "web01")
                .unwrap();
        // v1.18.0 F3: the engine refuses to bind a plan of a recipe with
        // probes; a forged request is planned without its (unreferenced)
        // probes, so the approver and the runner are the ones that refuse.
        model.probes.clear();
        // v1.18.0 W1: the same for resource results and allow_skipped (a
        // forged plan of such a `when` records an error, OD-W2), so the
        // approver and the runner are the ones that refuse.
        for r in &mut model.resources {
            r.resource_refs.clear();
            r.allow_skipped.clear();
            // v1.18.0 R1: and register reads.
            r.register_refs.clear();
        }
        let report = crate::engine::Engine::new(
            model.clone(),
            RunOptions {
                mode: Mode::Plan,
                sudo: false,
                target: TargetSpec { ssh: None },
                verbose: false,
                fault: None,
                fake_target: Some(self.read_fake.lock().unwrap().clone()),
            },
        )
        .unwrap()
        .with_approval_binding(crate::approved_plan::Binding::Unkeyed)
        .run()
        .unwrap();
        let rvd = super::plan::resolved_vars_digest(None, recipe, "web01", &model).unwrap();
        let mut hp = super::plan::host_plan("web01", &model, &report, &rvd).unwrap();
        if let Some(c) = class {
            for r in hp["resources"].as_array_mut().unwrap() {
                r["class"] = json!(c);
                let d = super::plan::change_digest(r);
                r["change_digest"] = json!(d);
            }
        }
        let hp: HostPlan = serde_json::from_value(hp).unwrap();
        let ctx = self.approver(super::now());
        Request {
            schema: super::REQUEST_SCHEMA.into(),
            request_id: super::fsx::random_hex(16).unwrap(),
            created_at: super::now(),
            sinter_version: env!("CARGO_PKG_VERSION").into(),
            operation: "apply".into(),
            recipe: TextFile {
                name: recipe.into(),
                sha256: super::sha256_hex(rtext.as_bytes()),
                text: rtext,
            },
            environment: None,
            environment_files: Vec::new(),
            vars: vars.zip(vtext).map(|(n, t)| TextFile {
                name: n.into(),
                sha256: super::sha256_hex(t.as_bytes()),
                text: t,
            }),
            targets: vec!["web01".into()],
            hosts: vec![hp],
            policy_digest: ctx.policy.digest.clone(),
        }
    }

    /// Store a forged request where `sinter mcp` stores requests.
    fn store_request(&self, req: &Request) {
        let reqs = self.open().dir(layout::REQUESTS).unwrap();
        assert!(reqs
            .publish_excl(
                &format!("{}.json", req.request_id),
                &req.canonical_bytes(),
                layout::REQUEST_FILE_MODE,
                None,
            )
            .unwrap());
    }

    /// An approval snapshot of `req` with a VALID signature of the owner's
    /// test key, published in `approvals/` without the approver CLI (audit
    /// L-1: only a valid signature lets the test reach the policy check).
    fn signed_snapshot(&self, req: &Request) -> String {
        let ctx = self.approver(super::now());
        let now = super::now();
        let body = approve::body(
            req,
            &ctx.exec,
            &ctx.policy.policy.operate.runner_user,
            &ctx.policy.digest,
            &super::fsx::random_hex(16).unwrap(),
            now,
            now + 300,
        )
        .unwrap();
        approve::body_matches_request(&body, req).unwrap();
        let d = super::digest(&body);
        let snap = json!({
            "schema": super::SNAPSHOT_SCHEMA,
            "approval": body,
            "request": req.to_json(),
        });
        let sig = sign_bytes(
            &self.key,
            super::NS_APPROVAL,
            super::canonical(&snap["approval"]).as_bytes(),
        );
        let appr = ctx.store.dir(layout::APPROVALS).unwrap();
        assert!(appr
            .publish_excl(&format!("{}.sig", d), &sig, 0o640, None)
            .unwrap());
        assert!(appr
            .publish_excl(
                &format!("{}.json", d),
                super::canonical(&snap).as_bytes(),
                0o640,
                None,
            )
            .unwrap());
        d
    }
}

/// The model of `text` loaded the way the CLI loads a recipe (no MCP
/// manifest boundary), for the policy functions themselves.
fn cli_model(dir: &Path, name: &str, text: &str) -> crate::model::Model {
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    crate::model::load_model(&p).unwrap_or_else(|e| panic!("{}", e.message))
}

/// R1: a published recipe with a `file` whose `validate` names `/bin/sh -c`
/// is refused by `sinter_request_apply` before any host is contacted; no
/// request is stored.
#[test]
fn f1_r1_request_with_file_validate_is_refused_before_contact() {
    let e = env_with(true, "", F1_RECIPE);
    let (st, contacts) = e.mcp_counting();
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": ["web01"]}),
    );
    assert_eq!(v["_is_error"], true, "{}", v);
    assert_validate_refusal(v["error"]["message"].as_str().unwrap());
    assert!(v["error"]["message"].as_str().unwrap().contains("app-conf"));
    assert_eq!(e.requests_stored(), 0, "no request stored");
    assert_eq!(*contacts.lock().unwrap(), 0, "no host contacted");
}

/// v1.21.0: `file_merge` takes `validate` too, and the policy refuses it and
/// classes it high like the other two.
#[test]
fn f1_r2_file_merge_validate_is_refused() {
    let e = env();
    let dir = e.base.join("cli-merge");
    std::fs::create_dir(&dir).unwrap();
    let text = "version: 1\nresources:\n  - id: m\n    type: file_merge\n    with:\n      path: /etc/app/app.conf\n      merge: line\n      line: x\n      validate:\n        program: /bin/sh\n        args: [\"-c\", \"f1-synthetic-validate-marker\", \"{{ staged }}\"]\n";
    let model = cli_model(&dir, "m.yaml", text);
    let ctx = e.approver(super::now());
    let tp = ctx.policy.policy.target("web01").unwrap();
    let r = super::policy::refusals(&model, "web01", tp);
    assert!(
        r.iter()
            .any(|x| x.starts_with("m: ") && x.contains("validate runs a program")),
        "{:?}",
        r
    );
    assert_eq!(super::policy::class_of(&model.resources[0]), "high");
}

/// P1-R02 (v1.21.0): the official journald recipe needs commands, so it is a
/// recipe of the plain CLI. Every one of its commands is refused by the
/// policy, its probes on every approval path, and MCP takes neither, with or
/// without `probe_paths`; nothing about the recipe's name or path changes it.
#[test]
fn the_journald_recipe_is_refused_through_the_tunnel() {
    let e = env();
    let dir = e.base.join("cli-journald");
    std::fs::create_dir(&dir).unwrap();
    let text = include_str!("../../examples/recipes/journald-storage.yaml");
    let model = cli_model(&dir, "journald-storage.yaml", text);
    let ctx = e.approver(super::now());
    let tp = ctx.policy.policy.target("web01").unwrap();
    let r = super::policy::refusals(&model, "web01", tp);
    let commands: Vec<_> = model
        .resources
        .iter()
        .filter(|r| r.type_ == "command")
        .collect();
    assert_eq!(commands.len(), 7);
    for c in commands {
        assert!(
            r.iter().any(|x| x.starts_with(&format!("{}: ", c.id))
                && x.contains("command resources are never run through the tunnel")),
            "{}: {:?}",
            c.id,
            r
        );
    }
    assert!(crate::probes::approval_refusal(&model).is_some());
    let all = ["/**".to_string()];
    for paths in [None, Some(&[][..]), Some(&all[..])] {
        assert!(!crate::probes::mcp_refusals(&model, paths).is_empty());
    }
}

/// R2: the same with `template`. Through MCP a template is refused already
/// by the `source:` boundary; the policy itself refuses its `validate` too
/// (checked on the model the CLI loads), so a later relaxation of `source`
/// cannot open the path.
#[test]
fn f1_r2_template_validate_is_refused() {
    let tmpl = "version: 1\nresources:\n  - id: app-tmpl\n    type: template\n    with:\n      path: /etc/app/app.conf\n      source: app.conf.tmpl\n      validate:\n        program: /bin/sh\n        args: [\"-c\", \"f1-synthetic-validate-marker\", \"{{ staged }}\"]\n";
    let m = request_err(tmpl, "");
    assert!(m.contains("source"), "{}", m);
    let e = env();
    let dir = e.base.join("cli");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("app.conf.tmpl"), "x={{ vars.x }}\n").unwrap();
    let model = cli_model(
        &dir,
        "t.yaml",
        &tmpl.replace("version: 1\n", "version: 1\nvars:\n  x:\n    value: 1\n"),
    );
    assert_eq!(model.resources[0].type_, "template");
    let ctx = e.approver(super::now());
    let tp = ctx.policy.policy.target("web01").unwrap();
    let r = super::policy::refusals(&model, "web01", tp);
    assert!(
        r.iter()
            .any(|x| x.starts_with("app-tmpl: ") && x.contains("validate")),
        "{:?}",
        r
    );
    assert_eq!(super::policy::class_of(&model.resources[0]), "high");
}

/// R3: `validate` whose program and arguments come from variables, with a
/// published variables file: refused on the field's presence (no
/// evaluation needed).
#[test]
fn f1_r3_validate_built_from_variables_is_refused() {
    let recipe = "version: 1\nvars:\n  vprog:\n    value: /usr/bin/true\n  varg:\n    value: \"--x\"\nresources:\n  - id: app-conf\n    type: file\n    with:\n      path: /etc/app/app.conf\n      content: \"greeting=f1\\n\"\n      validate:\n        program: \"{{ vars.vprog }}\"\n        args: [\"{{ vars.varg }}\", \"f1-synthetic-validate-marker\", \"{{ staged }}\"]\n";
    let e = env_with(true, "", recipe);
    e.publish_recipe(
        "f1.vars.yaml",
        "version: 1\nvars:\n  vprog: /bin/sh\n  varg: \"-c\"\n",
    );
    let (st, contacts) = e.mcp_counting();
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": ["web01"], "vars": "f1.vars.yaml"}),
    );
    assert_eq!(v["_is_error"], true, "{}", v);
    assert_validate_refusal(v["error"]["message"].as_str().unwrap());
    assert_eq!(e.requests_stored(), 0);
    assert_eq!(*contacts.lock().unwrap(), 0);
}

/// R4: an approval snapshot with a valid signature of an allowed key,
/// created directly in `approvals/` (as one made before the fix, or by
/// something bypassing the request tool and the approver CLI): the runner
/// refuses it before any host is contacted, the ledger records `refused`,
/// and the reason names `validate`. Both a snapshot consistent with the
/// current classes (only the refusal stands in the way) and one with the
/// pre-fix class `low` are refused.
#[test]
fn f1_r4_signed_snapshot_with_validate_is_refused_by_the_runner() {
    for class in [None, Some("low")] {
        let e = env_with(true, "", F1_RECIPE);
        let req = e.forge_request("app.yaml", None, class);
        let d = e.signed_snapshot(&req);
        let replanned = Arc::new(Mutex::new(false));
        let flag = replanned.clone();
        let r = e.hooked_runner(Mode::Plan, Box::new(move || *flag.lock().unwrap() = true));
        let out = r.process_once().unwrap();
        assert_eq!(outcome_state(&out, &d), "refused", "{:?} {:?}", class, out);
        assert!(
            !*replanned.lock().unwrap(),
            "no read-only re-plan (no contact)"
        );
        assert_eq!(e.applies(), 0, "nothing applied");
        let why = reason_of(&e, &d);
        assert_validate_refusal(&why);
        let ev = e.ledger_events();
        assert_eq!(ev.last().map(String::as_str), Some("refused"), "{:?}", ev);
        assert!(!ev.iter().any(|x| x == "applying"), "{:?}", ev);
        assert_no_principal(&serde_json::to_string(&e.state(&d)).unwrap());
    }
}

/// The approver CLI refuses such a request before anything is shown as
/// signable (a request written into `requests/` without the request tool).
#[test]
fn f1_approver_prepare_refuses_validate() {
    for class in [None, Some("low")] {
        let e = env_with(true, "", F1_RECIPE);
        let req = e.forge_request("app.yaml", None, class);
        e.store_request(&req);
        let ctx = e.approver(super::now());
        let p = approve::prepare(&ctx, &req.request_id, None);
        let m = match p {
            Ok(_) => panic!("prepare accepted a validate request ({:?})", class),
            Err(er) => er.message,
        };
        assert_validate_refusal(&m);
        assert!(std::fs::read_dir(e.file("approvals"))
            .unwrap()
            .next()
            .is_none());
    }
}

/// R5: the class of a `file` (or `template`) with `validate` is `high`,
/// whatever its value (also `null`).
#[test]
fn f1_r5_validate_is_high_class() {
    let m = super::plan::load_for_host("a.yaml", F1_RECIPE, None, "web01").unwrap();
    assert_eq!(super::policy::class_of(&m.resources[0]), "high");
    let null = F1_PLAIN.to_string() + "      validate: null\n";
    let m = super::plan::load_for_host("a.yaml", &null, None, "web01").unwrap();
    assert!(m.resources[0].with.contains_key("validate"));
    assert_eq!(super::policy::class_of(&m.resources[0]), "high");
    let e = env();
    let tp = e
        .approver(super::now())
        .policy
        .policy
        .target("web01")
        .unwrap()
        .clone();
    let r = super::policy::refusals(&m, "web01", &tp);
    assert!(r.iter().any(|x| x.contains("validate")), "{:?}", r);
}

/// R6: the same `file` without `validate` is accepted, class unchanged.
#[test]
fn f1_r6_file_without_validate_is_accepted() {
    let m = super::plan::load_for_host("a.yaml", F1_PLAIN, None, "web01").unwrap();
    assert_eq!(super::policy::class_of(&m.resources[0]), "low");
    let e = env_with(true, "", F1_PLAIN);
    let id = e.request();
    let req = std::fs::read_to_string(e.file(&format!("requests/{}.json", id))).unwrap();
    let v: J = serde_json::from_str(&req).unwrap();
    assert_eq!(v["hosts"][0]["resources"][0]["class"], "low");
    let d = e.sign(&id, &e.key).unwrap();
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "succeeded");
}

/// R7: the CLI path (`sinter apply`: recipe loaded by the ordinary loader,
/// engine in apply mode) is unchanged: the validator of the same recipe runs
/// against the staged file; a validator the target accepts publishes.
#[test]
fn f1_r7_cli_apply_still_runs_validate() {
    let e = env();
    let dir = e.base.join("cli");
    std::fs::create_dir(&dir).unwrap();
    let run = |text: &str, t: FakeTarget| {
        let model = cli_model(&dir, "r.yaml", text);
        crate::engine::Engine::new(
            model,
            RunOptions {
                mode: Mode::Apply,
                sudo: true,
                target: TargetSpec { ssh: None },
                verbose: false,
                fault: None,
                fake_target: Some(t),
            },
        )
        .unwrap()
        .run()
        .unwrap()
    };
    // The same recipe: the validator is dispatched (the fake target does not
    // model /bin/sh -c, so it refuses the content, as a failing validator).
    let rep = run(F1_RECIPE, fake_target());
    let v: Vec<_> = rep
        .commands
        .iter()
        .filter(|c| {
            c.program == "/bin/sh" && c.args.iter().any(|a| a == "f1-synthetic-validate-marker")
        })
        .collect();
    assert_eq!(v.len(), 1, "the validator ran once");
    assert!(
        v[0].args.last().unwrap().ends_with("/payload"),
        "{:?}",
        v[0].args
    );
    // A validator the target accepts: published, as before the fix.
    let ok = F1_RECIPE.replace(
        "program: /bin/sh\n        args: [\"-c\", \"f1-synthetic-validate-marker\", \"{{ staged }}\"]",
        "program: /usr/sbin/app-check\n        args: [\"-t\"]",
    );
    let rep = run(&ok, fake_target().with_executable("/usr/sbin/app-check"));
    assert_eq!(
        rep.status,
        crate::engine::AggregateStatus::Success,
        "{:?}",
        rep.resources[0].reason
    );
    assert_eq!(
        rep.commands
            .iter()
            .filter(|c| c.program == "/usr/sbin/app-check")
            .count(),
        1
    );
}

/// A read-only plan (the read-only MCP tools, and the request tool's plan)
/// never dispatches the validator: it runs only at publication.
#[test]
fn f1_read_only_plan_never_runs_validate() {
    let m = super::plan::load_for_host("a.yaml", F1_RECIPE, None, "web01").unwrap();
    let rep = crate::engine::Engine::new(
        m,
        RunOptions {
            mode: Mode::Plan,
            sudo: false,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(fake_target()),
        },
    )
    .unwrap()
    .run()
    .unwrap();
    assert!(!rep
        .commands
        .iter()
        .any(|c| c.args.iter().any(|a| a == "f1-synthetic-validate-marker")));
}

/// Indirect paths: loops, `when`, a `validate` value from a variable, a
/// bundle or an include in place of a recipe, a Resource Plugin type. Each is
/// refused, and no request is stored.
#[test]
fn f1_indirect_paths_are_refused() {
    // A loop expands into several resources, each refused.
    let looped = "version: 1\nresources:\n  - id: confs\n    type: file\n    loop: [a, b]\n    with:\n      path: \"/etc/app/{{ item }}.conf\"\n      content: \"x\\n\"\n      validate:\n        program: /usr/bin/true\n";
    let m = request_err(looped, "");
    assert_validate_refusal(&m);
    assert!(m.matches("validate runs a program").count() >= 2, "{}", m);
    // A resource that would be skipped at run time is still refused.
    let when = F1_RECIPE.replace("    type: file\n", "    type: file\n    when: \"false\"\n");
    assert_validate_refusal(&request_err(&when, ""));
    // The whole validate map from a variable: refused at load (schema).
    let from_var = "version: 1\nvars:\n  v:\n    value: x\nresources:\n  - id: a\n    type: file\n    with:\n      path: /etc/app/a.conf\n      content: x\n      validate: \"{{ vars.v }}\"\n";
    assert!(request_err(from_var, "").contains("validate"));
    // A bundle (also a nested one) that names a recipe with validate: the
    // bundle is not a recipe and is refused; the recipe it names is refused
    // for its validate.
    let e = env_with(true, "", F1_RECIPE);
    e.publish_recipe("site.yaml", "version: 1\nname: site\nrecipes: [app.yaml]\n");
    e.publish_recipe("top.yaml", "version: 1\nname: top\nrecipes: [site.yaml]\n");
    let st = e.mcp();
    for name in ["site.yaml", "top.yaml"] {
        let v = e.call(
            &st,
            "sinter_request_apply",
            json!({"recipe": name, "targets": ["web01"]}),
        );
        assert_eq!(v["_is_error"], true, "{}", v);
    }
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": ["web01"]}),
    );
    assert_validate_refusal(v["error"]["message"].as_str().unwrap());
    assert_eq!(e.requests_stored(), 0);
    // include of a file whose resource has validate (and env): refused at the
    // MCP manifest boundary; the model with the include resolved (as the CLI
    // loads it) is refused by the policy itself for both.
    let inc = "version: 1\nresources:\n  - id: inc-conf\n    type: file\n    with:\n      path: /etc/app/inc.conf\n      content: x\n      validate: { program: /bin/sh, args: [\"-c\", \"m\"] }\n  - id: inc-pkg\n    type: package\n    with:\n      name: tree\n      state: present\n      env: { PYTHONPATH: /etc/app }\n";
    let main = "version: 1\ninclude: [inc.yaml]\n";
    let e = env_with(true, "", main);
    e.publish_recipe("inc.yaml", inc);
    let m = request_err_in(&e, "app.yaml", None);
    assert!(m.contains("include"), "{}", m);
    let dir = e.base.join("cli");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("inc.yaml"), inc).unwrap();
    let model = cli_model(&dir, "main.yaml", main);
    let r = super::policy::refusals(&model, "web01", &pkg_policy(&e));
    assert!(
        r.iter().any(|x| x.starts_with("inc-conf: validate")),
        "{:?}",
        r
    );
    assert!(r.iter().any(|x| x.starts_with("inc-pkg: env")), "{:?}", r);
    // A Resource Plugin type: refused through MCP (plugins: and the type);
    // should a plugin type ever reach the policy carrying validate or env
    // (its expansion), the policy reports both, whatever the type.
    let m = request_err(
        "version: 1\nplugins:\n  - firewalld\nresources:\n  - id: z\n    type: firewalld.zone\n    with: { name: public, validate: { program: /bin/sh } }\n",
        "",
    );
    assert!(m.contains("plugins") || m.contains("Plugin"), "{}", m);
    let mut model = super::plan::load_for_host("a.yaml", F1_RECIPE, None, "web01").unwrap();
    model.resources[0].type_ = "firewalld.zone".into();
    model.resources[0].with.insert(
        "env".into(),
        crate::value::Value::Map(
            [(
                "LD_PRELOAD".to_string(),
                crate::value::Value::Str("/x".into()),
            )]
            .into_iter()
            .collect(),
        ),
    );
    let r = super::policy::refusals(&model, "web01", &pkg_policy(&e));
    assert!(
        r.iter().any(|x| x.contains("validate runs a program")),
        "{:?}",
        r
    );
    assert!(
        r.iter()
            .any(|x| x.contains("env sets environment variables")),
        "{:?}",
        r
    );
    assert!(
        r.iter().any(|x| x.contains("Resource Plugin type")),
        "{:?}",
        r
    );
}

/// v1.18.0 T1: a `syntax: 2` template is refused through the tunnel like
/// every template (`source:` is a controller file; design §14.8, §16).
#[test]
fn t1_syntax_2_template_is_refused_through_the_tunnel() {
    let tmpl = "version: 1\nresources:\n  - id: app-tmpl\n    type: template\n    with:\n      path: /etc/app/app.conf\n      source: app.conf.tmpl\n      syntax: 2\n";
    let m = request_err(tmpl, "");
    assert!(m.contains("source"), "{}", m);
    let e = env();
    let dir = e.base.join("cli-t1");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(
        dir.join("app.conf.tmpl"),
        "{% for x in template.l %}{{ x }}{% endfor %}\n",
    )
    .unwrap();
    let model = cli_model(
        &dir,
        "t.yaml",
        &tmpl.replace(
            "      syntax: 2\n",
            "      syntax: 2\n      vars: { l: [a] }\n",
        ),
    );
    let ctx = e.approver(super::now());
    let tp = ctx.policy.policy.target("web01").unwrap();
    let r = super::policy::refusals(&model, "web01", tp);
    assert!(
        r.iter()
            .any(|x| x == "app-tmpl: source: is refused through the tunnel"),
        "{:?}",
        r
    );
}

/// v1.22.0 (DESIGN §1.5, §1.6): `accept_risk` is refused through the tunnel
/// by key, before load (the MCP manifest boundary the request passes) and
/// again by the policy on a model loaded from the CLI (defence in depth),
/// for every rule.
#[test]
fn accept_risk_is_refused_through_the_tunnel() {
    for (rule, ty, with) in [
        (
            "writable-parent",
            "file",
            "      path: /etc/app/a.conf\n      content: x\n",
        ),
        (
            "package-trust",
            "file",
            "      path: /etc/app/b.conf\n      content: x\n",
        ),
    ] {
        let recipe = format!(
            "version: 1\nresources:\n  - id: a\n    type: {ty}\n    accept_risk: [{rule}]\n    with:\n{with}"
        );
        let m = request_err(&recipe, "");
        assert!(m.contains("accept_risk"), "{rule}: {}", m);
        let e = env();
        let dir = e.base.join(format!("cli-accept-{rule}"));
        std::fs::create_dir(&dir).unwrap();
        let model = cli_model(&dir, "t.yaml", &recipe);
        let ctx = e.approver(super::now());
        let tp = ctx.policy.policy.target("web01").unwrap();
        let r = super::policy::refusals(&model, "web01", tp);
        assert!(
            r.iter()
                .any(|x| x.starts_with("a: accept_risk is not accepted through the tunnel")),
            "{rule}: {:?}",
            r
        );
    }
}

/// No policy setting re-enables `validate` through the tunnel: a target that
/// allows every offered type and the path still refuses it.
#[test]
fn f1_no_policy_setting_allows_validate() {
    let e = env_with(true, "", F1_RECIPE);
    let mut ctx = e.approver(super::now());
    let tp = ctx.policy.policy.targets.get_mut("web01").unwrap();
    tp.resource_types = [
        "file",
        "directory",
        "link",
        "template",
        "package",
        "service",
        "systemd_timer",
        "file_merge",
        "dnf_repository",
        "dnf_module",
        "crypto_policy",
        "sysctl",
        "hostname",
        "timezone",
        "locale",
        "kernel_module",
        "tuned",
        "group",
        "user",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    tp.paths = vec!["/**".into()];
    let tp = tp.clone();
    let m = super::plan::load_for_host("a.yaml", F1_RECIPE, None, "web01").unwrap();
    let r = super::policy::refusals(&m, "web01", &tp);
    assert_eq!(r.len(), 1, "{:?}", r);
    assert_validate_refusal(&r[0]);
}

// ---------------------------------------------------------------------------
// P0-R1 (audit A-1): a non-empty `env` through the tunnel, and the audit's
// probes kept as regression tests (M-1/L-1: spellings without "validate:")
// ---------------------------------------------------------------------------

/// A `package` whose `env` reaches the package manager (synthetic values).
const A1_PKG: &str = "version: 1\nresources:\n  - id: pkg\n    type: package\n    with:\n      name: tree\n      state: present\n      env:\n        PYTHONPATH: /etc/app\n        LD_PRELOAD: /etc/app/x.so\n";

/// The same package without `env` (control).
const A1_PKG_PLAIN: &str = "version: 1\nresources:\n  - id: pkg\n    type: package\n    with:\n      name: tree\n      state: present\n";

fn assert_env_refusal(m: &str) {
    assert!(
        m.contains("env sets environment variables") && m.contains("refused through the tunnel"),
        "the refusal must name env: {}",
        m
    );
}

/// The target policy of `e` widened to `package` (tree) and `dnf_module`
/// (nodejs), so only the env rule stands in the way.
fn pkg_policy(e: &Env) -> super::policy::TargetPolicy {
    let mut tp = e
        .approver(super::now())
        .policy
        .policy
        .target("web01")
        .unwrap()
        .clone();
    tp.resource_types = vec![
        "file".into(),
        "directory".into(),
        "package".into(),
        "dnf_module".into(),
    ];
    tp.packages = vec!["tree".into()];
    tp
}

/// An environment whose stored policy allows `package` (tree) and
/// `dnf_module` for web01.
fn env_pkg(recipe: &str) -> Env {
    let e = env_with(true, "packages = [\"tree\"]\n", recipe);
    rewrite(&e, "policy.toml", |t| {
        t.replace(
            "resource_types = [\"file\", \"directory\"]",
            "resource_types = [\"file\", \"directory\", \"package\", \"dnf_module\"]",
        )
    });
    e
}

/// A request through MCP that must be refused; returns the message.
fn request_err_in(e: &Env, recipe: &str, vars: Option<&str>) -> String {
    let (st, contacts) = e.mcp_counting();
    let mut args = json!({"recipe": recipe, "targets": ["web01"]});
    if let Some(v) = vars {
        args["vars"] = json!(v);
    }
    let v = e.call(&st, "sinter_request_apply", args);
    assert_eq!(v["_is_error"], true, "{}", v);
    assert_eq!(e.requests_stored(), 0, "no request stored");
    assert_eq!(*contacts.lock().unwrap(), 0, "no host contacted");
    v["error"]["message"].as_str().unwrap().to_string()
}

/// A1-R1: a `package` with `env` is refused by `sinter_request_apply`
/// before contact (target allows the type and the package).
#[test]
fn a1_r1_request_with_package_env_is_refused_before_contact() {
    let e = env_pkg(A1_PKG);
    let m = request_err_in(&e, "app.yaml", None);
    assert_env_refusal(&m);
    assert!(m.contains("pkg: "), "{}", m);
    assert!(
        !m.contains("allow-list"),
        "only env stands in the way: {}",
        m
    );
}

/// A1-R1b: the recipe-wide `env:` (merged into the package) is refused too.
#[test]
fn a1_r1b_recipe_wide_env_is_refused() {
    let e = env_pkg(
        &A1_PKG_PLAIN.replace("version: 1\n", "version: 1\nenv:\n  PYTHONPATH: /etc/app\n"),
    );
    assert_env_refusal(&request_err_in(&e, "app.yaml", None));
}

/// A1-R2: the other types that take `env` (`dnf_module`; `command` is
/// refused as a type) are refused for it as well.
#[test]
fn a1_r2_dnf_module_env_is_refused() {
    let r = "version: 1\nresources:\n  - id: mod\n    type: dnf_module\n    with:\n      name: nodejs\n      stream: \"20\"\n      state: enabled\n      env: { PYTHONPATH: /etc/app }\n";
    let e = env_pkg(r);
    let m = request_err_in(&e, "app.yaml", None);
    assert_env_refusal(&m);
    let m = super::plan::load_for_host("a.yaml", r, None, "web01").unwrap();
    assert_eq!(super::policy::class_of(&m.resources[0]), "high");
    let c = "version: 1\nresources:\n  - id: c\n    type: command\n    with: { program: /usr/bin/true, env: { A: b } }\n";
    let m = request_err(c, "");
    assert!(m.contains("command resources are never run"), "{}", m);
}

/// A1-R3: env values from a published variables file are refused on the
/// key's presence (the names stay the recipe's).
#[test]
fn a1_r3_env_built_from_variables_is_refused() {
    let r = "version: 1\nvars:\n  pp:\n    value: /usr/share/empty\nresources:\n  - id: pkg\n    type: package\n    with:\n      name: tree\n      state: present\n      env:\n        PYTHONPATH: \"{{ vars.pp }}\"\n";
    let e = env_pkg(r);
    e.publish_recipe("a1.vars.yaml", "version: 1\nvars:\n  pp: /etc/app\n");
    assert_env_refusal(&request_err_in(&e, "app.yaml", Some("a1.vars.yaml")));
}

/// A1-R4: an approval snapshot with a valid signature (made before the fix,
/// or bypassing the request tool and the approver CLI) is refused by the
/// runner after the claim and before any contact; the approver CLI refuses
/// the request before anything is signable.
#[test]
fn a1_r4_signed_snapshot_with_env_is_refused_by_the_runner_and_approver() {
    for class in [None, Some("low")] {
        let e = env_pkg(A1_PKG);
        let req = e.forge_request("app.yaml", None, class);
        e.store_request(&req);
        let d = e.signed_snapshot(&req);
        let replanned = Arc::new(Mutex::new(false));
        let flag = replanned.clone();
        let r = e.hooked_runner(Mode::Plan, Box::new(move || *flag.lock().unwrap() = true));
        let out = r.process_once().unwrap();
        assert_eq!(outcome_state(&out, &d), "refused", "{:?} {:?}", class, out);
        assert!(
            !*replanned.lock().unwrap(),
            "no read-only re-plan (no contact)"
        );
        assert_eq!(e.applies(), 0);
        assert_env_refusal(&reason_of(&e, &d));
        let ev = e.ledger_events();
        assert_eq!(ev.last().map(String::as_str), Some("refused"), "{:?}", ev);
        assert!(!ev.iter().any(|x| x == "applying"), "{:?}", ev);
        let ctx = e.approver(super::now());
        match approve::prepare(&ctx, &req.request_id, None) {
            Ok(_) => panic!("prepare accepted an env request ({:?})", class),
            Err(er) => assert_env_refusal(&er.message),
        }
    }
}

/// A1-R5/R6: class high with env; without env (or with an empty one) the
/// package is accepted, class low.
#[test]
fn a1_r5_r6_class_and_controls() {
    let m = super::plan::load_for_host("a.yaml", A1_PKG, None, "web01").unwrap();
    assert_eq!(super::policy::class_of(&m.resources[0]), "high");
    for plain in [
        A1_PKG_PLAIN.to_string(),
        A1_PKG_PLAIN.to_string() + "      env: {}\n",
    ] {
        let m = super::plan::load_for_host("a.yaml", &plain, None, "web01").unwrap();
        assert_eq!(super::policy::class_of(&m.resources[0]), "low");
        let e = env_pkg(&plain);
        assert!(super::policy::refusals(&m, "web01", &pkg_policy(&e)).is_empty());
        let id = e.request();
        let v: J = serde_json::from_str(
            &std::fs::read_to_string(e.file(&format!("requests/{}.json", id))).unwrap(),
        )
        .unwrap();
        assert_eq!(v["hosts"][0]["resources"][0]["class"], "low");
    }
}

/// The audit's probe inverted (`audit_package_env_is_low_and_unrefused`):
/// the policy now refuses and classifies high; the CLI path (R7) still
/// passes the env to the package manager, unchanged.
#[test]
fn a1_audit_probe_inverted_and_cli_unchanged() {
    let r = "version: 1\nresources:\n  - id: pkg\n    type: package\n    with:\n      name: tree\n      state: present\n      env:\n        PYTHONWARNINGS: \"all:0:antigravity.x:0:0\"\n        BROWSER: \"/bin/sh -c audit-synthetic-marker #%s\"\n        LD_PRELOAD: /etc/app/x.so\n        PYTHONPATH: /etc/app\n";
    let m = super::plan::load_for_host("a.yaml", r, None, "web01").unwrap();
    let e = env();
    let refs = super::policy::refusals(&m, "web01", &pkg_policy(&e));
    assert_eq!(refs.len(), 1, "{:?}", refs);
    assert_env_refusal(&refs[0]);
    assert_eq!(super::policy::class_of(&m.resources[0]), "high");
    let dir = e.base.join("cli");
    std::fs::create_dir(&dir).unwrap();
    let model = cli_model(&dir, "r.yaml", r);
    let rep = crate::engine::Engine::new(
        model,
        RunOptions {
            mode: Mode::Apply,
            sudo: true,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(fake_target()),
        },
    )
    .unwrap()
    .run()
    .unwrap();
    assert!(rep.commands.iter().any(|c| c.program == "/usr/bin/dnf"
        && c.env
            .get("BROWSER")
            .is_some_and(|v| v.contains("audit-synthetic-marker"))));
}

/// The audit's spelling probes: a TOML recipe and quoted, flow, explicit and
/// tagged keys carry no "validate:" text yet are refused on the parsed key.
#[test]
fn a1_spellings_without_the_literal_text_are_refused() {
    let e = env_with(true, "", F1_PLAIN);
    e.publish_recipe(
        "app.toml",
        "version = 1\n[[resources]]\nid = \"app-conf\"\ntype = \"file\"\n[resources.with]\npath = \"/etc/app/app.conf\"\ncontent = \"x\\n\"\n[resources.with.validate]\nprogram = \"/bin/sh\"\nargs = [\"-c\", \"m\"]\n",
    );
    assert_validate_refusal(&request_err_in(&e, "app.toml", None));
    for r in [
        "version: 1\nresources:\n  - id: a\n    type: file\n    with:\n      path: /etc/app/app.conf\n      content: x\n      \"validate\": {program: /bin/sh, args: [\"-c\", \"m\"]}\n",
        "version: 1\nresources:\n  - id: a\n    type: file\n    with: {path: /etc/app/app.conf, content: x, 'validate': {program: /bin/sh}}\n",
        "version: 1\nresources:\n  - id: a\n    type: file\n    with:\n      path: /etc/app/app.conf\n      content: x\n      ? validate\n      : program: /bin/sh\n",
        "version: 1\nresources:\n  - id: a\n    type: file\n    with:\n      path: /etc/app/app.conf\n      content: x\n      !!str validate: {program: /bin/sh}\n",
    ] {
        assert_validate_refusal(&request_err(r, ""));
    }
    let e = env_pkg(A1_PKG_PLAIN);
    e.publish_recipe(
        "pkg.toml",
        "version = 1\n[[resources]]\nid = \"pkg\"\ntype = \"package\"\n[resources.with]\nname = \"tree\"\nstate = \"present\"\n[resources.with.env]\nPYTHONPATH = \"/etc/app\"\n",
    );
    assert_env_refusal(&request_err_in(&e, "pkg.toml", None));
}

/// The audit's loop-item and variables-file probes.
#[test]
fn a1_loop_item_and_vars_file_injection() {
    let r = "version: 1\nresources:\n  - id: a\n    type: file\n    loop: [\"/bin/sh\"]\n    with:\n      path: /etc/app/app.conf\n      content: x\n      validate:\n        program: \"{{ item }}\"\n        args: [\"-c\", \"m\"]\n";
    assert_validate_refusal(&request_err(r, ""));
    let e = env_with(true, "", F1_PLAIN);
    e.publish_recipe(
        "inj.vars.yaml",
        "version: 1\nvars: {}\nresources:\n  - id: b\n    type: file\n    with: {path: /etc/app/b.conf, content: x, validate: {program: /bin/sh}}\n",
    );
    let m = request_err_in(&e, "app.yaml", Some("inj.vars.yaml"));
    assert!(m.contains("variables file"), "{}", m);
}

// ---------------------------------------------------------------------------
// P0-R2 (re-check S-1, S-3, S-4): setuid/setgid modes, privileged groups and
// shells, and kernel parameters that run programs as root
// ---------------------------------------------------------------------------

fn s1_file(mode: &str) -> String {
    format!(
        "version: 1\nresources:\n  - id: tool\n    type: file\n    with:\n      path: /etc/app/tool\n      content: \"x\\n\"\n      owner: root\n      group: root\n      mode: \"{}\"\n",
        mode
    )
}

fn assert_setid_refusal(m: &str) {
    assert!(
        m.contains("setuid or setgid mode") && m.contains("refused through the tunnel"),
        "the refusal must name the setuid/setgid mode: {}",
        m
    );
}

/// The target policy of `e` widened to every type these rules cover.
fn wide_policy(e: &Env) -> super::policy::TargetPolicy {
    let mut tp = pkg_policy(e);
    tp.resource_types
        .extend(["user", "group", "sysctl"].iter().map(|s| s.to_string()));
    tp
}

/// S1-R1: a `file` (also without content: metadata of an existing file)
/// and a `directory` with a setuid or setgid mode are refused by the
/// request tool before contact; nothing is stored.
#[test]
fn s1_r1_setid_mode_is_refused_before_contact() {
    for mode in ["4755", "2755", "6755", "4644"] {
        let e = env_with(true, "", &s1_file(mode));
        assert_setid_refusal(&request_err_in(&e, "app.yaml", None));
    }
    let meta = "version: 1\nresources:\n  - id: conf\n    type: file\n    with:\n      path: /etc/app/app.conf\n      owner: root\n      mode: \"4755\"\n";
    let e = env_with(true, "", meta);
    assert_setid_refusal(&request_err_in(&e, "app.yaml", None));
    let dir = "version: 1\nresources:\n  - id: d\n    type: directory\n    with:\n      path: /etc/app/d\n      mode: \"2775\"\n";
    let e = env_with(true, "", dir);
    assert_setid_refusal(&request_err_in(&e, "app.yaml", None));
}

/// S1-R2: the rule also covers `template` (refused through MCP already by
/// `source:`; checked on the model the CLI loads).
#[test]
fn s1_r2_template_setid_mode_is_refused_by_the_policy() {
    let e = env();
    let dir = e.base.join("cli");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("t.tmpl"), "x\n").unwrap();
    let model = cli_model(
        &dir,
        "t.yaml",
        "version: 1\nresources:\n  - id: t\n    type: template\n    with:\n      path: /etc/app/t\n      source: t.tmpl\n      mode: \"4755\"\n",
    );
    let r = super::policy::refusals(&model, "web01", &wide_policy(&e));
    assert!(r.iter().any(|x| x.starts_with("t: a setuid")), "{:?}", r);
}

/// S1-R3: a mode cannot come from a variable (the loader requires a
/// literal), so a published variables file cannot add the bits.
#[test]
fn s1_r3_mode_from_a_variable_cannot_pass() {
    let r = "version: 1\nvars:\n  m:\n    value: \"0644\"\nresources:\n  - id: tool\n    type: file\n    with:\n      path: /etc/app/tool\n      content: x\n      mode: \"{{ vars.m }}\"\n";
    let e = env_with(true, "", r);
    e.publish_recipe("m.vars.yaml", "version: 1\nvars:\n  m: \"4755\"\n");
    let m = request_err_in(&e, "app.yaml", Some("m.vars.yaml"));
    assert!(m.contains("mode"), "{}", m);
}

/// S1-R4: a validly signed snapshot with a setuid mode is refused by the
/// runner after the claim and before any contact, and by the approver CLI.
#[test]
fn s1_r4_signed_snapshot_with_setid_mode_is_refused() {
    for class in [None, Some("low")] {
        let e = env_with(true, "", &s1_file("4755"));
        let req = e.forge_request("app.yaml", None, class);
        e.store_request(&req);
        let d = e.signed_snapshot(&req);
        let replanned = Arc::new(Mutex::new(false));
        let flag = replanned.clone();
        let r = e.hooked_runner(Mode::Plan, Box::new(move || *flag.lock().unwrap() = true));
        let out = r.process_once().unwrap();
        assert_eq!(outcome_state(&out, &d), "refused", "{:?} {:?}", class, out);
        assert!(
            !*replanned.lock().unwrap(),
            "no read-only re-plan (no contact)"
        );
        assert_eq!(e.applies(), 0);
        assert_setid_refusal(&reason_of(&e, &d));
        let ev = e.ledger_events();
        assert_eq!(ev.last().map(String::as_str), Some("refused"), "{:?}", ev);
        let ctx = e.approver(super::now());
        match approve::prepare(&ctx, &req.request_id, None) {
            Ok(_) => panic!("prepare accepted a setuid request ({:?})", class),
            Err(er) => assert_setid_refusal(&er.message),
        }
    }
}

/// S1-R5/R6: a mode others can write is high; ordinary modes (also an
/// executable one) stay low and are accepted, sticky bit included.
#[test]
fn s1_r5_r6_classes_and_controls() {
    for (mode, class) in [
        ("0644", "low"),
        ("0755", "low"),
        ("1777", "high"),
        ("0666", "high"),
        ("0602", "high"),
        ("4755", "high"),
        ("2755", "high"),
    ] {
        let m = super::plan::load_for_host("a.yaml", &s1_file(mode), None, "web01").unwrap();
        assert_eq!(super::policy::class_of(&m.resources[0]), class, "{}", mode);
    }
    let e = env_with(true, "", &s1_file("0755"));
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "succeeded");
}

/// S1-R7: the CLI is unchanged: a setuid mode is applied by the terminal.
#[test]
fn s1_r7_cli_still_applies_a_setid_mode() {
    let e = env();
    let dir = e.base.join("cli");
    std::fs::create_dir(&dir).unwrap();
    let model = cli_model(&dir, "r.yaml", &s1_file("4755"));
    let rep = crate::engine::Engine::new(
        model,
        RunOptions {
            mode: Mode::Apply,
            sudo: true,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(fake_target()),
        },
    )
    .unwrap()
    .run()
    .unwrap();
    assert_eq!(
        rep.status,
        crate::engine::AggregateStatus::Success,
        "{:?}",
        rep.resources[0].reason
    );
    assert!(rep
        .commands
        .iter()
        .any(|c| c.args.iter().any(|a| a == "4755")));
}

fn user_recipe(with: &str) -> String {
    format!(
        "version: 1\nresources:\n  - id: u\n    type: user\n    with:\n      name: appuser\n{}",
        with
    )
}

/// S-3: privileged groups (primary or supplementary), shells outside the
/// fixed list and the root account are refused with reasons; ordinary
/// values pass the policy.
#[test]
fn s3_privileged_groups_shells_and_root_are_refused() {
    let e = env();
    let tp = wide_policy(&e);
    let refs = |text: &str| {
        let m = super::plan::load_for_host("a.yaml", text, None, "web01").unwrap();
        super::policy::refusals(&m, "web01", &tp)
    };
    for g in [
        "wheel", "sudo", "docker", "libvirt", "disk", "shadow", "adm", "root",
    ] {
        let r = refs(&user_recipe(&format!("      groups: [users, {}]\n", g)));
        assert!(
            r.iter()
                .any(|x| x.contains("privileged group") && x.contains(g)),
            "{}: {:?}",
            g,
            r
        );
    }
    let r = refs(&user_recipe("      group: wheel\n"));
    assert!(
        r.iter().any(|x| x.contains("privileged group wheel")),
        "{:?}",
        r
    );
    let r = refs(&user_recipe("      shell: /etc/app/shell\n"));
    assert!(
        r.iter().any(|x| x.contains("login shell /etc/app/shell")),
        "{:?}",
        r
    );
    for kind in ["user", "group"] {
        let r = refs(&format!(
            "version: 1\nresources:\n  - id: r\n    type: {}\n    with:\n      name: root\n",
            kind
        ));
        assert!(
            r.iter().any(|x| x.contains("root account")),
            "{}: {:?}",
            kind,
            r
        );
    }
    // Controls.
    assert!(refs(&user_recipe(
        "      groups: [users, app]\n      shell: /bin/bash\n"
    ))
    .is_empty());
    assert!(refs(&user_recipe("      shell: /sbin/nologin\n")).is_empty());
    // Through MCP: refused before contact.
    let e = env_with(true, "", &user_recipe("      groups: [wheel]\n"));
    rewrite(&e, "policy.toml", |t| {
        t.replace(
            "resource_types = [\"file\", \"directory\"]",
            "resource_types = [\"file\", \"directory\", \"user\"]",
        )
    });
    let m = request_err_in(&e, "app.yaml", None);
    assert!(m.contains("privileged group wheel"), "{}", m);
}

/// v1.19.0 C (OD-5): any `groups_absent` is refused through the tunnel,
/// whatever it names (also an empty list or a non-privileged group), like the
/// privileged-group refusal above; a user without it is still accepted.
#[test]
fn c_groups_absent_is_refused_through_the_tunnel() {
    let e = env();
    let tp = wide_policy(&e);
    let refs = |text: &str| {
        let m = super::plan::load_for_host("a.yaml", text, None, "web01").unwrap();
        super::policy::refusals(&m, "web01", &tp)
    };
    for w in [
        "      groups_absent: [legacy]\n",
        "      groups_absent: [wheel]\n",
        "      groups_absent: []\n",
        "      groups_absent: null\n",
        "      groups: [users]\n      groups_absent: [Legacy]\n",
    ] {
        let r = refs(&user_recipe(w));
        assert!(
            r.iter()
                .any(|x| x.contains("groups_absent") && x.contains("refused through the tunnel")),
            "{}: {:?}",
            w,
            r
        );
    }
    // Control: the same user without groups_absent.
    assert!(refs(&user_recipe("      groups: [users]\n")).is_empty());
    // Through MCP: refused before contact.
    let e = env_with(true, "", &user_recipe("      groups_absent: [legacy]\n"));
    rewrite(&e, "policy.toml", |t| {
        t.replace(
            "resource_types = [\"file\", \"directory\"]",
            "resource_types = [\"file\", \"directory\", \"user\"]",
        )
    });
    let m = request_err_in(&e, "app.yaml", None);
    assert!(m.contains("groups_absent"), "{}", m);
}

/// S-3 and S-4 (and their re-check-2 additions) with a VALID signature: a
/// snapshot signed with an allowed key (as one made before the fix, or by
/// something bypassing the request tool) is refused by the runner before any
/// contact, and the approver CLI refuses the stored request before anything
/// is signable, like F-1, A-1, S-1 and S-5 (`*_r4_*`).
#[test]
fn s3_s4_r4_signed_snapshot_is_refused_by_the_runner_and_approver() {
    let sysctl = |n: &str| {
        format!(
            "version: 1\nresources:\n  - id: k\n    type: sysctl\n    with: {{ name: {}, value: \"1\", persist: false }}\n",
            n
        )
    };
    let cases: Vec<(String, &str, FakeTarget)> = vec![
        (
            user_recipe("      groups: [wheel]\n"),
            "privileged group wheel",
            fake_target().with_group("wheel", 10),
        ),
        (
            user_recipe("      groups: [kmem]\n"),
            "privileged group kmem",
            fake_target().with_group("kmem", 9),
        ),
        (
            sysctl("kernel.core_pattern"),
            "kernel parameter",
            fake_target().with_sysctl(&[("kernel.core_pattern", "core")]),
        ),
        (
            sysctl("fs.binfmt_misc.register"),
            "kernel parameter",
            fake_target().with_sysctl(&[("fs.binfmt_misc.register", "0")]),
        ),
    ];
    for (recipe, why, target) in cases {
        let e = env_with(true, "", &recipe);
        rewrite(&e, "policy.toml", |t| {
            t.replace(
                "resource_types = [\"file\", \"directory\"]",
                "resource_types = [\"file\", \"directory\", \"user\", \"sysctl\"]",
            )
        });
        *e.read_fake.lock().unwrap() = target.clone();
        *e.write_fake.lock().unwrap() = target;
        let req = e.forge_request("app.yaml", None, None);
        e.store_request(&req);
        let d = e.signed_snapshot(&req);
        let replanned = Arc::new(Mutex::new(false));
        let flag = replanned.clone();
        let r = e.hooked_runner(Mode::Plan, Box::new(move || *flag.lock().unwrap() = true));
        let out = r.process_once().unwrap();
        assert_eq!(outcome_state(&out, &d), "refused", "{}: {:?}", why, out);
        assert!(!*replanned.lock().unwrap(), "{}: no contact", why);
        assert_eq!(e.applies(), 0, "{}", why);
        assert!(reason_of(&e, &d).contains(why), "{}", reason_of(&e, &d));
        let ev = e.ledger_events();
        assert_eq!(ev.last().map(String::as_str), Some("refused"), "{:?}", ev);
        let ctx = e.approver(super::now());
        match approve::prepare(&ctx, &req.request_id, None) {
            Ok(_) => panic!("prepare accepted a {} request", why),
            Err(er) => assert!(er.message.contains(why), "{}", er.message),
        }
    }
}

/// S-4: kernel parameters that run programs as root or weaken protections
/// are refused (dotted and slash forms, prefixes); ordinary ones pass.
#[test]
fn s4_dangerous_kernel_parameters_are_refused() {
    let e = env();
    let tp = wide_policy(&e);
    let refs = |name: &str| {
        let text = format!(
            "version: 1\nresources:\n  - id: k\n    type: sysctl\n    with: {{ name: {}, value: \"1\", persist: false }}\n",
            name
        );
        let m = super::plan::load_for_host("a.yaml", &text, None, "web01").unwrap();
        super::policy::refusals(&m, "web01", &tp)
    };
    for n in [
        "kernel.core_pattern",
        "kernel.modprobe",
        "kernel.hotplug",
        "kernel.poweroff_cmd",
        "fs.suid_dumpable",
        "kernel.unprivileged_bpf_disabled",
        "kernel.yama.ptrace_scope",
        "kernel.usermodehelper.bset",
        "fs.protected_symlinks",
    ] {
        let r = refs(n);
        assert!(
            r.iter().any(|x| x.contains("kernel parameter")),
            "{}: {:?}",
            n,
            r
        );
    }
    assert!(refs("vm.swappiness").is_empty());
    assert!(refs("net.ipv4.ip_forward").is_empty());
    // Through MCP: refused before contact.
    let e = env_with(
        true,
        "",
        "version: 1\nresources:\n  - id: k\n    type: sysctl\n    with: { name: kernel.core_pattern, value: \"|/etc/app/x\", persist: false }\n",
    );
    rewrite(&e, "policy.toml", |t| {
        t.replace(
            "resource_types = [\"file\", \"directory\"]",
            "resource_types = [\"file\", \"directory\", \"sysctl\"]",
        )
    });
    let m = request_err_in(&e, "app.yaml", None);
    assert!(m.contains("kernel parameter kernel.core_pattern"), "{}", m);
}

/// S-3/S-4 values from a published variables file are judged as frozen (or
/// refused when not literal): a group or a kernel parameter supplied by a
/// variable cannot pass.
#[test]
fn s3_s4_values_from_variables_are_refused() {
    let e = env();
    let tp = wide_policy(&e);
    let user = "version: 1\nvars:\n  g:\n    value: users\nresources:\n  - id: u\n    type: user\n    with:\n      name: appuser\n      groups: [\"{{ vars.g }}\"]\n";
    let vars = "version: 1\nvars:\n  g: wheel\n";
    let m = super::plan::load_for_host("a.yaml", user, Some(("v.yaml", vars)), "web01").unwrap();
    let r = super::policy::refusals(&m, "web01", &tp);
    assert!(
        r.iter()
            .any(|x| x.contains("privileged group wheel") || x.contains("literal")),
        "{:?}",
        r
    );
    let sys = "version: 1\nvars:\n  k:\n    value: vm.swappiness\nresources:\n  - id: k\n    type: sysctl\n    with: { name: \"{{ vars.k }}\", value: \"1\", persist: false }\n";
    match super::plan::load_for_host(
        "a.yaml",
        sys,
        Some(("v.yaml", "version: 1\nvars:\n  k: kernel.core_pattern\n")),
        "web01",
    ) {
        Err(er) => assert!(!er.message.is_empty()),
        Ok(m) => {
            let r = super::policy::refusals(&m, "web01", &tp);
            assert!(
                r.iter()
                    .any(|x| x.contains("kernel parameter") || x.contains("literal")),
                "{:?}",
                r
            );
        }
    }
}

// ---------------------------------------------------------------------------
// P0-R3 (re-check S-5): dnf_repository is refused through the tunnel
// ---------------------------------------------------------------------------

const S5_REPO: &str = "version: 1\nresources:\n  - id: repo\n    type: dnf_repository\n    with:\n      name: example\n      baseurl: \"https://repo.example.invalid/el9/\"\n      gpgcheck: true\n      gpgkey: \"https://repo.example.invalid/RPM-GPG-KEY\"\n";

fn assert_repo_refusal(m: &str) {
    assert!(
        m.contains("dnf_repository is refused through the tunnel"),
        "the refusal must name dnf_repository: {}",
        m
    );
}

/// A fake target with the repository directory and the dnf link.
fn repo_fake() -> FakeTarget {
    let mut t = fake_target()
        .with_fs_dir("/etc/yum.repos.d")
        .with_fs_dir("/usr/bin");
    t.fs.as_mut()
        .unwrap()
        .put_symlink("/usr/bin/dnf", "dnf-3", 0, 0);
    t
}

/// An environment whose policy allows `dnf_repository` (so only the type
/// rule stands in the way) with repository-capable fakes.
fn env_repo(recipe: &str) -> Env {
    let e = env_with(true, "", recipe);
    rewrite(&e, "policy.toml", |t| {
        t.replace(
            "resource_types = [\"file\", \"directory\"]",
            "resource_types = [\"file\", \"directory\", \"dnf_repository\"]",
        )
    });
    *e.read_fake.lock().unwrap() = repo_fake();
    *e.write_fake.lock().unwrap() = repo_fake();
    e
}

/// S5-R1: a published recipe with a `dnf_repository` is refused by the
/// request tool before contact even where the policy allows the type.
#[test]
fn s5_r1_dnf_repository_is_refused_before_contact() {
    let e = env_repo(S5_REPO);
    let m = request_err_in(&e, "app.yaml", None);
    assert_repo_refusal(&m);
    assert!(!m.contains("allow-list"), "only the type rule: {}", m);
}

/// S5-R2/R3: also with values from a published variables file, and next to
/// an allowed resource (the whole request is refused).
#[test]
fn s5_r2_r3_variables_and_mixed_recipes_are_refused() {
    let r = "version: 1\nvars:\n  u:\n    value: \"https://repo.example.invalid/\"\nresources:\n  - id: repo\n    type: dnf_repository\n    with:\n      name: example\n      baseurl: \"{{ vars.u }}\"\n      gpgcheck: true\n";
    let e = env_repo(r);
    e.publish_recipe(
        "u.vars.yaml",
        "version: 1\nvars:\n  u: \"https://other.example.invalid/\"\n",
    );
    assert_repo_refusal(&request_err_in(&e, "app.yaml", Some("u.vars.yaml")));
    let mixed = F1_PLAIN.to_string() + &S5_REPO["version: 1\nresources:\n".len()..];
    let e = env_repo(&mixed);
    assert_repo_refusal(&request_err_in(&e, "app.yaml", None));
}

/// S5-R4: a validly signed snapshot with a `dnf_repository` is refused by
/// the runner after the claim and before any contact, and by the approver
/// CLI.
#[test]
fn s5_r4_signed_snapshot_with_dnf_repository_is_refused() {
    let e = env_repo(S5_REPO);
    let req = e.forge_request("app.yaml", None, None);
    e.store_request(&req);
    let d = e.signed_snapshot(&req);
    let replanned = Arc::new(Mutex::new(false));
    let flag = replanned.clone();
    let r = e.hooked_runner(Mode::Plan, Box::new(move || *flag.lock().unwrap() = true));
    let out = r.process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "refused", "{:?}", out);
    assert!(
        !*replanned.lock().unwrap(),
        "no read-only re-plan (no contact)"
    );
    assert_eq!(e.applies(), 0);
    assert_repo_refusal(&reason_of(&e, &d));
    let ev = e.ledger_events();
    assert_eq!(ev.last().map(String::as_str), Some("refused"), "{:?}", ev);
    let ctx = e.approver(super::now());
    match approve::prepare(&ctx, &req.request_id, None) {
        Ok(_) => panic!("prepare accepted a dnf_repository request"),
        Err(er) => assert_repo_refusal(&er.message),
    }
}

/// S5-R5: still high (defence in depth), and no policy setting re-enables
/// the type.
#[test]
fn s5_r5_class_and_no_policy_setting() {
    let m = super::plan::load_for_host("a.yaml", S5_REPO, None, "web01").unwrap();
    assert_eq!(super::policy::class_of(&m.resources[0]), "high");
    let e = env();
    let mut tp = wide_policy(&e);
    tp.resource_types.push("dnf_repository".into());
    tp.paths = vec!["/**".into()];
    let r = super::policy::refusals(&m, "web01", &tp);
    assert_eq!(r.len(), 1, "{:?}", r);
    assert_repo_refusal(&r[0]);
}

/// S5-R7: the CLI is unchanged: `sinter apply` writes the repository file.
#[test]
fn s5_r7_cli_still_applies_dnf_repository() {
    let e = env();
    let dir = e.base.join("cli");
    std::fs::create_dir(&dir).unwrap();
    let model = cli_model(&dir, "r.yaml", S5_REPO);
    let rep = crate::engine::Engine::new(
        model,
        RunOptions {
            mode: Mode::Apply,
            sudo: true,
            target: TargetSpec { ssh: None },
            verbose: false,
            fault: None,
            fake_target: Some(repo_fake()),
        },
    )
    .unwrap()
    .run()
    .unwrap();
    assert_eq!(
        rep.status,
        crate::engine::AggregateStatus::Success,
        "{:?}",
        rep.resources[0].reason
    );
    let fs = rep.fake_fs.as_ref().expect("scripted filesystem");
    assert!(
        fs.nodes.contains_key("/etc/yum.repos.d/example.repo"),
        "the repository file is written"
    );
}

/// The LOW additions of re-check 2: kmem/video groups, binfmt_misc and
/// unprivileged userfaultfd.
#[test]
fn r3_low_additions_are_refused() {
    let e = env();
    let tp = wide_policy(&e);
    for g in ["kmem", "video"] {
        let m = super::plan::load_for_host(
            "a.yaml",
            &user_recipe(&format!("      groups: [{}]\n", g)),
            None,
            "web01",
        )
        .unwrap();
        let r = super::policy::refusals(&m, "web01", &tp);
        assert!(
            r.iter().any(|x| x.contains("privileged group")),
            "{}: {:?}",
            g,
            r
        );
    }
    for n in [
        "fs.binfmt_misc.register",
        "fs.binfmt_misc.status",
        "vm.unprivileged_userfaultfd",
    ] {
        let text = format!(
            "version: 1\nresources:\n  - id: k\n    type: sysctl\n    with: {{ name: {}, value: \"1\", persist: false }}\n",
            n
        );
        let m = super::plan::load_for_host("a.yaml", &text, None, "web01").unwrap();
        let r = super::policy::refusals(&m, "web01", &tp);
        assert!(
            r.iter().any(|x| x.contains("kernel parameter")),
            "{}: {:?}",
            n,
            r
        );
    }
}

/// S-2 additions of re-check 2 are classed high (a file there through the
/// tunnel needs the high-risk signature rules).
#[test]
fn r3_more_high_paths_are_high_class() {
    for p in [
        "/etc/anacrontab",
        "/etc/rsyslog.d/x.conf",
        "/etc/dbus-1/system.d/x.conf",
        "/etc/xinetd.d/x",
        "/etc/kernel/postinst.d/x",
        "/etc/acpi/events/x",
        "/etc/network/if-up.d/x",
        "/etc/dhcp/dhclient.conf",
        "/etc/pki/ca-trust/source/anchors/x.pem",
        "/etc/ssl/certs/x.pem",
        "/usr/local/lib/x.so",
    ] {
        let text = format!(
            "version: 1\nresources:\n  - id: f\n    type: file\n    with:\n      path: {}\n      content: x\n",
            p
        );
        let m = super::plan::load_for_host("a.yaml", &text, None, "web01").unwrap();
        assert_eq!(super::policy::class_of(&m.resources[0]), "high", "{}", p);
    }
}

// ---------------------------------------------------------------------------
// Z0 (v1.18.0, finding Z-1): the variables file of a tunnel apply. A `groups`
// layer, a `hosts` key that is not a policy target and a name the recipe
// does not declare are refused (reason `vars_refused`) at the request tool,
// the approver and the runner, before any contact; nothing is ignored
// silently. The terminal's rules are unchanged (varsfile tests and
// tests/cli_vars.rs).
// ---------------------------------------------------------------------------

/// A recipe with one declared variable used in a file's content.
const Z0_RECIPE: &str = "version: 1\nvars:\n  greeting:\n    value: hello\nresources:\n  - id: app-conf\n    type: file\n    with:\n      path: /etc/app/app.conf\n      content: \"greeting={{ vars.greeting }}\\n\"\n";

const Z0_VARS: &str = "z0.vars.yaml";

fn z0_env(vars: &str) -> Env {
    let e = env_with(true, "", Z0_RECIPE);
    e.publish_recipe(Z0_VARS, vars);
    e
}

/// A second operate target, `web02`, in the policy and the read registry
/// (not in executor.toml: it is never run here).
fn z0_add_web02(e: &Env) {
    rewrite(e, "policy.toml", |t| {
        t + "\n[targets.web02]\nread_ssh_user = \"sinter-ro\"\nwrite_ssh_user = \"sinter-w\"\nresource_types = [\"file\", \"directory\"]\npaths = [\"/etc/app/**\"]\nprincipals = [\"owner\", \"second\"]\n"
    });
    let r = std::fs::read_to_string(&e.reg_path).unwrap()
        + "[targets.web02]\nhost = \"fake2.invalid\"\nuser = \"sinter-ro\"\nknown_hosts = \"/nonexistent\"\nsudo = false\n";
    std::fs::write(&e.reg_path, r).unwrap();
}

/// A request through MCP with the variables file; returns the answer and
/// the number of host contacts.
fn z0_request(e: &Env, targets: &[&str]) -> (J, usize) {
    let (st, contacts) = e.mcp_counting();
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": targets, "vars": Z0_VARS}),
    );
    let n = *contacts.lock().unwrap();
    (v, n)
}

/// A refused request: no request stored, no host contacted; the message.
fn z0_refused(e: &Env, targets: &[&str]) -> String {
    let (v, n) = z0_request(e, targets);
    assert_eq!(v["_is_error"], true, "{}", v);
    assert_eq!(v["error"]["category"], "refused", "{}", v);
    assert_eq!(e.requests_stored(), 0, "no request stored");
    assert_eq!(n, 0, "no host contacted");
    let m = v["error"]["message"].as_str().unwrap().to_string();
    assert!(
        m.contains("vars_refused: variables file z0.vars.yaml cannot be used through the tunnel: "),
        "{}",
        m
    );
    m
}

/// The content the stored request plans for host `i` (the rendered text
/// the diff adds; `desired` keeps the template text).
fn z0_planned_content(e: &Env, id: &str, i: usize) -> String {
    let t = std::fs::read_to_string(e.file(&format!("requests/{}.json", id))).unwrap();
    let v: J = serde_json::from_str(&t).unwrap();
    let diff = &v["hosts"][i]["resources"][0]["observed"]["diff"];
    assert_eq!(diff["kind"], "text", "{}", diff);
    diff["added"].to_string()
}

/// A request as the request tool before Z0 would have stored it: the model
/// digest is that of the recipe defaults (which is what the old code froze
/// when it ignored a groups layer or an undeclared name), with the published
/// variables file attached.
fn z0_forged(e: &Env) -> Request {
    let text = std::fs::read_to_string(e.base.join("recipes").join(Z0_VARS)).unwrap();
    let mut req = e.forge_request("app.yaml", None, None);
    req.vars = Some(TextFile {
        name: Z0_VARS.into(),
        sha256: super::sha256_hex(text.as_bytes()),
        text,
    });
    req
}

/// Z0-1: a groups layer is refused (also a group with no variables), naming
/// the file and the layer.
#[test]
fn z0_groups_layer_is_refused_before_contact() {
    for body in [
        "version: 1\ngroups:\n  web:\n    greeting: from-group\n",
        "version: 1\nvars:\n  greeting: common\ngroups:\n  web: {}\n",
    ] {
        let e = z0_env(body);
        let m = z0_refused(&e, &["web01"]);
        assert!(m.contains("vars_groups_layer: groups.web: "), "{}", m);
        assert!(!m.contains("from-group") && !m.contains("common"), "{}", m);
    }
}

/// Z0-2: no groups layer (absent, `groups: {}`), a declared variable left
/// unset (default), common and host values: accepted, with the values the
/// terminal's precedence gives.
#[test]
fn z0_accepted_files_plan_the_expected_values() {
    for (body, want) in [
        ("version: 1\n", "greeting=hello\n"),
        ("version: 1\ngroups: {}\nhosts: {}\n", "greeting=hello\n"),
        (
            "version: 1\nvars:\n  greeting: common\n",
            "greeting=common\n",
        ),
        (
            "version: 1\nvars:\n  greeting: common\nhosts:\n  web01:\n    greeting: host\n",
            "greeting=host\n",
        ),
    ] {
        let e = z0_env(body);
        let (v, _) = z0_request(&e, &["web01"]);
        assert_eq!(v["_is_error"], false, "{}: {}", body, v);
        let id = v["request_id"].as_str().unwrap();
        let got = z0_planned_content(&e, id, 0);
        assert!(got.contains(want.trim_end()), "{}: {}", body, got);
        assert!(!got.contains("{{"), "{}", got);
    }
}

/// Z0-3: names the recipe does not declare are refused, also certain typos
/// (case, swapped letters) and names in the requested target's entry.
#[test]
fn z0_undeclared_names_are_refused() {
    for (body, name) in [
        ("version: 1\nvars:\n  unrelated: x\n", "unrelated"),
        ("version: 1\nvars:\n  Greeting: x\n", "Greeting"),
        ("version: 1\nvars:\n  greetign: x\n", "greetign"),
        (
            "version: 1\nhosts:\n  web01:\n    greeting: ok\n    extra: x\n",
            "extra",
        ),
    ] {
        let e = z0_env(body);
        let m = z0_refused(&e, &["web01"]);
        assert!(
            m.contains("vars_undeclared: ")
                && m.contains(&format!(
                    "variable {} is not declared by recipe app.yaml",
                    name
                )),
            "{}: {}",
            body,
            m
        );
        if name != "unrelated" && name != "extra" {
            assert!(m.contains("did you mean greeting?"), "{}", m);
        }
    }
}

/// Z0-4: a hosts key that is not an operate policy target is refused (also a
/// case variant of a target's name).
#[test]
fn z0_hosts_key_not_a_policy_target_is_refused() {
    for name in ["web99", "Web01", "WEB01"] {
        let e = z0_env(&format!(
            "version: 1\nhosts:\n  {}:\n    greeting: x\n",
            name
        ));
        let m = z0_refused(&e, &["web01"]);
        assert!(
            m.contains(&format!(
                "vars_unknown_host: hosts.{0}: host {0} is not a target of the operate policy",
                name
            )),
            "{}",
            m
        );
    }
}

/// Z0-5: a type mismatch is refused with its own code.
#[test]
fn z0_type_mismatch_is_refused() {
    let e = z0_env("version: 1\nvars:\n  greeting: 5\n");
    let m = z0_refused(&e, &["web01"]);
    assert!(m.contains("vars_type: vars: variable greeting"), "{}", m);
}

/// Z0-6: the entry of another policy target that the request does not name
/// is ignored (not used, names and types not checked), so one published file
/// can serve requests for a part of the targets; requesting that target too
/// checks its entry before any host is contacted.
#[test]
fn z0_entry_of_an_unrequested_policy_target_is_ignored() {
    let body = "version: 1\nvars:\n  greeting: common\nhosts:\n  web02:\n    greeting: 5\n    unrelated: x\n";
    let e = z0_env(body);
    z0_add_web02(&e);
    let (v, _) = z0_request(&e, &["web01"]);
    assert_eq!(v["_is_error"], false, "{}", v);
    let id = v["request_id"].as_str().unwrap().to_string();
    let got = z0_planned_content(&e, &id, 0);
    assert!(
        got.contains("greeting=common") && !got.contains("greeting=5"),
        "{}",
        got
    );
    // Both targets: web02's entry is checked first, nothing is contacted.
    let e = z0_env(body);
    z0_add_web02(&e);
    let m = z0_refused(&e, &["web01", "web02"]);
    assert!(
        m.contains("vars_type: hosts.web02: variable greeting"),
        "{}",
        m
    );
    assert!(
        m.contains("vars_undeclared: hosts.web02: variable unrelated"),
        "{}",
        m
    );
}

/// Z0-7: the approver CLI refuses a stored request with such a file before
/// anything is shown as signable (a request made before Z0, or written into
/// `requests/` without the request tool).
#[test]
fn z0_approver_prepare_refuses() {
    for (body, code) in [
        (
            "version: 1\ngroups:\n  web:\n    greeting: g\n",
            "vars_groups_layer",
        ),
        ("version: 1\nvars:\n  unrelated: x\n", "vars_undeclared"),
        (
            "version: 1\nhosts:\n  web99:\n    greeting: x\n",
            "vars_unknown_host",
        ),
    ] {
        let e = z0_env(body);
        let req = z0_forged(&e);
        e.store_request(&req);
        let ctx = e.approver(super::now());
        let m = match approve::prepare(&ctx, &req.request_id, None) {
            Ok(_) => panic!("prepare accepted {}", body),
            Err(er) => er.message,
        };
        assert!(m.contains("vars_refused") && m.contains(code), "{}", m);
        assert!(std::fs::read_dir(e.file("approvals"))
            .unwrap()
            .next()
            .is_none());
    }
}

/// Z0-8: a validly signed approval of such a request (made before Z0) is
/// refused by the runner before any host is contacted, and by the approver's
/// co-sign step.
#[test]
fn z0_runner_and_cosign_refuse_a_signed_snapshot_before_contact() {
    for (body, code) in [
        (
            "version: 1\ngroups:\n  web:\n    greeting: g\n",
            "vars_groups_layer",
        ),
        ("version: 1\nvars:\n  unrelated: x\n", "vars_undeclared"),
        (
            "version: 1\nhosts:\n  web99:\n    greeting: x\n",
            "vars_unknown_host",
        ),
    ] {
        let e = z0_env(body);
        let req = z0_forged(&e);
        let d = e.signed_snapshot(&req);
        let ctx = e.approver(super::now());
        let m = approve::cosign(&ctx, &d, &e.key2, |_, _| Ok(true))
            .err()
            .map(|er| er.message)
            .unwrap_or_default();
        assert!(
            m.contains("vars_refused") && m.contains(code),
            "cosign: {}",
            m
        );
        let replanned = Arc::new(Mutex::new(false));
        let flag = replanned.clone();
        let r = e.hooked_runner(Mode::Plan, Box::new(move || *flag.lock().unwrap() = true));
        let out = r.process_once().unwrap();
        assert_eq!(outcome_state(&out, &d), "refused", "{:?}", out);
        assert!(!*replanned.lock().unwrap(), "no re-plan (no contact)");
        assert_eq!(e.applies(), 0, "nothing applied");
        let why = reason_of(&e, &d);
        assert!(
            why.contains("vars_refused") && why.contains(code),
            "{}",
            why
        );
        let ev = e.ledger_events();
        assert_eq!(ev.last().map(String::as_str), Some("refused"), "{:?}", ev);
        assert!(!ev.iter().any(|x| x == "applying"), "{:?}", ev);
    }
}

/// Z0-9: the same request and policy give the same refusal at every point.
#[test]
fn z0_same_refusal_at_every_point() {
    let body =
        "version: 1\nvars:\n  Greeting: x\ngroups:\n  web: {}\nhosts:\n  web99:\n    greeting: y\n";
    let tail = |m: &str| m[m.find("vars_refused").expect(m)..].to_string();
    let e = z0_env(body);
    let at_request = tail(&z0_refused(&e, &["web01"]));
    let req = z0_forged(&e);
    e.store_request(&req);
    let ctx = e.approver(super::now());
    let at_approver = tail(
        &approve::prepare(&ctx, &req.request_id, None)
            .err()
            .unwrap()
            .message,
    );
    let d = e.signed_snapshot(&req);
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "refused");
    let at_runner = tail(&reason_of(&e, &d));
    assert_eq!(at_request, at_approver);
    assert_eq!(at_request, at_runner);
    for code in ["vars_undeclared", "vars_groups_layer", "vars_unknown_host"] {
        assert!(at_request.contains(code), "{}", at_request);
    }
}

/// Z0-10: an accepted file runs end to end with the planned value, and the
/// runner (which re-checks) agrees with the request tool.
#[test]
fn z0_accepted_file_runs_end_to_end() {
    let e = z0_env("version: 1\nvars:\n  greeting: common\nhosts:\n  web01:\n    greeting: host\n");
    let (v, _) = z0_request(&e, &["web01"]);
    assert_eq!(v["_is_error"], false, "{}", v);
    let id = v["request_id"].as_str().unwrap().to_string();
    let d = e.sign(&id, &e.key).unwrap();
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "succeeded", "{:?}", out);
    assert_eq!(e.applies(), 1);
}

// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// v1.18.0 V2: typed variable schemas through the tunnel. The schema is part
// of the recipe text (bound by the recipe set digest); the final value of a
// typed variable is checked at the request tool, the approver and the
// runner, before any host is contacted. No value is shown.
// ---------------------------------------------------------------------------

const V2_RECIPE: &str = "version: 1\nvars:\n  greeting:\n    type: string\n    enum: [hello, hi]\n    value: hello\nresources:\n  - id: app-conf\n    type: file\n    with:\n      path: /etc/app/app.conf\n      content: \"greeting={{ vars.greeting }}\\n\"\n";

fn v2_env(vars: &str) -> Env {
    let e = env_with(true, "", V2_RECIPE);
    e.publish_recipe(Z0_VARS, vars);
    e
}

/// V2-T1: a value outside the schema is refused by the request tool, and a
/// signed snapshot carrying it is refused by the runner, before contact.
#[test]
fn v2_schema_violations_are_refused_before_contact() {
    let bad = "version: 1\nvars:\n  greeting: V2-TUNNEL-CANARY\n";
    let e = v2_env(bad);
    let (v, n) = z0_request(&e, &["web01"]);
    assert_eq!(v["_is_error"], true, "{}", v);
    assert_eq!(n, 0, "no host contacted");
    assert_eq!(e.requests_stored(), 0, "no request stored");
    let m = v["error"]["message"].as_str().unwrap();
    assert!(m.contains("schema_enum: variable greeting"), "{}", m);
    assert!(!m.contains("V2-TUNNEL-CANARY"), "{}", m);
    let req = z0_forged(&e);
    e.store_request(&req);
    let ctx = e.approver(super::now());
    let m = approve::prepare(&ctx, &req.request_id, None)
        .err()
        .map(|er| er.message)
        .unwrap_or_default();
    assert!(m.contains("schema_enum"), "{}", m);
    assert!(!m.contains("V2-TUNNEL-CANARY"), "{}", m);
    let e = v2_env(bad);
    let req = z0_forged(&e);
    let d = e.signed_snapshot(&req);
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "refused", "{:?}", out);
    let why = reason_of(&e, &d);
    assert!(why.contains("schema_enum"), "{}", why);
    assert!(!why.contains("V2-TUNNEL-CANARY"), "{}", why);
    assert_eq!(e.applies(), 0);
    assert!(!e.ledger_events().iter().any(|x| x == "applying"));
    // A value inside the schema runs.
    let e = v2_env("version: 1\nvars:\n  greeting: hi\n");
    let (v, _) = z0_request(&e, &["web01"]);
    assert_eq!(v["_is_error"], false, "{}", v);
}

// v1.18.0 V1: environments through the tunnel (DESIGN §43.4). A target's
// policy names its environment; the request names it too and carries the
// environment files the policy derives (environment_common, then the
// environment), each equal to its published file; every host's
// resolved-variables digest is bound. Every refusal comes before any host is
// contacted, at the request tool, the approver and the runner.
// ---------------------------------------------------------------------------

const V1_COMMON: &str = "environment-common.yaml";
const V1_PROD: &str = "environment-prod.yaml";

/// Target web01 bound to environment `prod`, with `environment_common =
/// "common"`; both environment files published.
fn v1_env(common: &str, prod: &str) -> Env {
    let e = env_with(true, "environment = \"prod\"\n", Z0_RECIPE);
    rewrite(&e, "policy.toml", |t| {
        t.replacen(
            "[operate]\n",
            "[operate]\nenvironment_common = \"common\"\n",
            1,
        )
    });
    e.publish_recipe(V1_COMMON, common);
    e.publish_recipe(V1_PROD, prod);
    e
}

/// A request through MCP; the answer and the number of host contacts.
fn v1_request(e: &Env, args: J) -> (J, usize) {
    let (st, contacts) = e.mcp_counting();
    let v = e.call(&st, "sinter_request_apply", args);
    let n = *contacts.lock().unwrap();
    (v, n)
}

/// A refused request: nothing stored, nothing contacted; the message.
fn v1_refused(e: &Env, args: J) -> String {
    let (v, n) = v1_request(e, args);
    assert_eq!(v["_is_error"], true, "{}", v);
    assert_eq!(e.requests_stored(), 0, "no request stored");
    assert_eq!(n, 0, "no host contacted");
    v["error"]["message"].as_str().unwrap().to_string()
}

fn v1_stored(e: &Env, id: &str) -> Request {
    let t = std::fs::read(e.file(&format!("requests/{}.json", id))).unwrap();
    super::request::parse(&t).unwrap()
}

/// A valid request for `prod` made by the request tool, read back.
fn v1_valid(e: &Env) -> Request {
    let (v, _) = v1_request(
        e,
        json!({"recipe": "app.yaml", "targets": ["web01"], "environment": "prod"}),
    );
    assert_eq!(v["_is_error"], false, "{}", v);
    v1_stored(e, v["request_id"].as_str().unwrap())
}

/// V1-T1: the environment's values are planned, the request binds the
/// environment, its files in the policy's order and the resolved-variables
/// digest; the approval body binds them; the run succeeds.
#[test]
fn v1_environment_request_runs_end_to_end() {
    let e = v1_env(
        "version: 1\nvars:\n  greeting: from-common\n",
        "version: 1\nhosts:\n  web01:\n    greeting: from-prod\n",
    );
    let (v, _) = v1_request(
        &e,
        json!({"recipe": "app.yaml", "targets": ["web01"], "environment": "prod"}),
    );
    assert_eq!(v["_is_error"], false, "{}", v);
    let id = v["request_id"].as_str().unwrap().to_string();
    let req = v1_stored(&e, &id);
    assert_eq!(req.environment.as_deref(), Some("prod"));
    let names: Vec<&str> = req
        .environment_files
        .iter()
        .map(|f| f.name.as_str())
        .collect();
    assert_eq!(names, vec![V1_COMMON, V1_PROD]);
    assert!(super::is_hex(&req.hosts[0].resolved_vars_digest, 64));
    let got = z0_planned_content(&e, &id, 0);
    assert!(got.contains("greeting=from-prod"), "{}", got);
    let ctx = e.approver(super::now());
    let p = approve::prepare(&ctx, &id, None).unwrap();
    assert_eq!(p.body["schema"], super::APPROVAL_SCHEMA);
    assert_eq!(p.body["environment"], "prod");
    assert_eq!(
        p.body["plan"][0]["resolved_vars_digest"],
        req.hosts[0].resolved_vars_digest.as_str()
    );
    assert_eq!(
        p.body["vars_digest"],
        approve::vars_list_digest(&req).as_str()
    );
    assert!(p.rendering.contains("environment: prod"), "{}", p.rendering);
    assert!(p
        .rendering
        .contains("environment file: environment-common.yaml"));
    let d = e.sign(&id, &e.key).unwrap();
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "succeeded", "{:?}", out);
    assert_eq!(e.applies(), 1);
}

/// V1-T2: a target bound to an environment takes only requests for it: no
/// environment, another one, and an environment for an unbound target are
/// refused at the request tool before anything is read or contacted.
#[test]
fn v1_request_tool_environment_rules() {
    let e = v1_env("version: 1\n", "version: 1\n");
    let m = v1_refused(&e, json!({"recipe": "app.yaml", "targets": ["web01"]}));
    assert!(
        m.contains("environment_required_by_target: target web01"),
        "{}",
        m
    );
    let m = v1_refused(
        &e,
        json!({"recipe": "app.yaml", "targets": ["web01"], "environment": "dev"}),
    );
    assert!(m.contains("environment_mismatch: target web01"), "{}", m);
    for bad in [json!("../prod"), json!(""), json!(5)] {
        let m = v1_refused(
            &e,
            json!({"recipe": "app.yaml", "targets": ["web01"], "environment": bad}),
        );
        assert!(m.contains("invalid environment name"), "{}", m);
    }
    // A target without an environment takes no request that names one.
    let e = z0_env("version: 1\n");
    let m = v1_refused(
        &e,
        json!({"recipe": "app.yaml", "targets": ["web01"], "environment": "prod"}),
    );
    assert!(
        m.contains("environment_not_configured: target web01"),
        "{}",
        m
    );
    // An environment file is never the variables file.
    let e = v1_env("version: 1\n", "version: 1\n");
    let m = v1_refused(
        &e,
        json!({"recipe": "app.yaml", "targets": ["web01"], "environment": "prod", "vars": V1_PROD}),
    );
    assert!(
        m.contains("an environment file cannot be the variables file"),
        "{}",
        m
    );
}

/// V1-T3: a missing or ambiguous published environment file is refused
/// before contact.
#[test]
fn v1_missing_or_ambiguous_environment_file_is_refused() {
    let e = v1_env("version: 1\n", "version: 1\n");
    std::fs::remove_file(e.base.join("recipes").join(V1_PROD)).unwrap();
    let args = json!({"recipe": "app.yaml", "targets": ["web01"], "environment": "prod"});
    let m = v1_refused(&e, args.clone());
    assert!(m.contains("environment_file_missing"), "{}", m);
    let e = v1_env("version: 1\n", "version: 1\n");
    e.publish_recipe("environment-prod.yml", "version: 1\n");
    let m = v1_refused(&e, args);
    assert!(m.contains("environment_file_ambiguous"), "{}", m);
}

/// V1-T4: the static gate of the environment files: (b+) a later file may
/// not override an environment value, `environment` is reserved, and the
/// Z0 refusals apply to environment files too (undeclared, groups, type,
/// sensitive). No value is shown.
#[test]
fn v1_environment_files_static_gate() {
    let args = |vars: Option<&str>| {
        let mut a = json!({"recipe": "app.yaml", "targets": ["web01"], "environment": "prod"});
        if let Some(v) = vars {
            a["vars"] = json!(v);
        }
        a
    };
    // (b+): the request's variables file overrides the environment's value.
    let e = v1_env(
        "version: 1\n",
        "version: 1\nvars:\n  greeting: prod-SECRETISH\n",
    );
    e.publish_recipe(
        Z0_VARS,
        "version: 1\nhosts:\n  web01:\n    greeting: other-SECRETISH\n",
    );
    let m = v1_refused(&e, args(Some(Z0_VARS)));
    assert!(
        m.contains("vars_refused") && m.contains("environment_value_shadowed"),
        "{}",
        m
    );
    assert!(!m.contains("SECRETISH"), "{}", m);
    // The common file is overridden by the environment's own file: allowed.
    let e = v1_env(
        "version: 1\nvars:\n  greeting: c\n",
        "version: 1\nvars:\n  greeting: p\n",
    );
    let (v, _) = v1_request(&e, args(None));
    assert_eq!(v["_is_error"], false, "{}", v);
    for (common, code) in [
        (
            "version: 1\nvars:\n  environment: x\n",
            "environment_reserved",
        ),
        ("version: 1\nvars:\n  unrelated: x\n", "vars_undeclared"),
        (
            "version: 1\ngroups:\n  web:\n    greeting: g\n",
            "vars_groups_layer",
        ),
        ("version: 1\nvars:\n  greeting: 5\n", "vars_type"),
        (
            "version: 1\nhosts:\n  web99:\n    greeting: x\n",
            "vars_unknown_host",
        ),
    ] {
        let e = v1_env(common, "version: 1\n");
        let m = v1_refused(&e, args(None));
        assert!(
            m.contains("vars_refused") && m.contains(code),
            "{}: {}",
            common,
            m
        );
    }
    // A recipe declaring `environment` cannot run with an environment.
    let e = v1_env("version: 1\n", "version: 1\n");
    e.publish_recipe(
        "app.yaml",
        "version: 1\nvars:\n  environment:\n    value: mine\nresources:\n  - id: d\n    type: directory\n    with:\n      path: /etc/app/d\n",
    );
    let m = v1_refused(&e, args(None));
    assert!(m.contains("reserved_variable_name"), "{}", m);
    // A variables file setting `environment` is refused without an
    // environment too.
    let e = z0_env("version: 1\nvars:\n  environment: x\n");
    let m = z0_refused(&e, &["web01"]);
    assert!(m.contains("environment_reserved"), "{}", m);
}

/// V1-T5: the approver refuses a stored request whose environment or files
/// are not the policy's: another environment, the files reordered or one
/// left out, a file text that differs from the published one, a tampered
/// resolved-variables digest. Nothing becomes signable.
#[test]
fn v1_approver_refuses_tampered_environment_requests() {
    let e = v1_env(
        "version: 1\nvars:\n  greeting: c\n",
        "version: 1\nvars:\n  greeting: p\n",
    );
    let base = v1_valid(&e);
    let fresh = |mut r: Request| {
        r.request_id = super::fsx::random_hex(16).unwrap();
        r
    };
    let mut cases: Vec<(Request, &str)> = Vec::new();
    let mut r = fresh(base.clone());
    r.environment = Some("dev".into());
    cases.push((r, "environment_mismatch"));
    let mut r = fresh(base.clone());
    r.environment_files.reverse();
    cases.push((r, "environment_files_mismatch"));
    let mut r = fresh(base.clone());
    r.environment_files.remove(0);
    cases.push((r, "environment_files_mismatch"));
    let mut r = fresh(base.clone());
    r.environment_files[1].text = "version: 1\nvars:\n  greeting: swapped\n".into();
    r.environment_files[1].sha256 = super::sha256_hex(r.environment_files[1].text.as_bytes());
    cases.push((r, "differs from the published file"));
    let mut r = fresh(base.clone());
    r.hosts[0].resolved_vars_digest = "0".repeat(64);
    cases.push((r, "resolved-variables digest differs"));
    let mut r = fresh(base.clone());
    r.environment = None;
    r.environment_files.clear();
    cases.push((r, "environment_required_by_target"));
    for (req, want) in cases {
        e.store_request(&req);
        let ctx = e.approver(super::now());
        let m = match approve::prepare(&ctx, &req.request_id, None) {
            Ok(_) => panic!("prepare accepted ({})", want),
            Err(er) => er.message,
        };
        assert!(m.contains(want), "{}: {}", want, m);
    }
    assert!(std::fs::read_dir(e.file("approvals"))
        .unwrap()
        .next()
        .is_none());
}

/// V1-T6: a validly signed approval of a request whose environment rules do
/// not hold (signed before a policy change, or forged into the store) is
/// refused by the runner before any host is contacted.
#[test]
fn v1_runner_refuses_signed_snapshots_before_contact() {
    let e = v1_env(
        "version: 1\nvars:\n  greeting: c\n",
        "version: 1\nvars:\n  greeting: p\n",
    );
    let base = v1_valid(&e);
    let mut cases: Vec<(Request, &str)> = Vec::new();
    let mut r = base.clone();
    r.environment_files.reverse();
    cases.push((r, "environment_files_mismatch"));
    let mut r = base.clone();
    r.hosts[0].resolved_vars_digest = "0".repeat(64);
    cases.push((r, "resolved-variables digest differs"));
    let mut r = base.clone();
    r.environment = None;
    r.environment_files.clear();
    cases.push((r, "environment_required_by_target"));
    let mut r = base.clone();
    r.environment = Some("dev".into());
    cases.push((r, "environment_mismatch"));
    for (mut req, want) in cases {
        req.request_id = super::fsx::random_hex(16).unwrap();
        let d = e.signed_snapshot(&req);
        let replanned = Arc::new(Mutex::new(false));
        let flag = replanned.clone();
        let r = e.hooked_runner(Mode::Plan, Box::new(move || *flag.lock().unwrap() = true));
        let out = r.process_once().unwrap();
        drop(r);
        assert_eq!(outcome_state(&out, &d), "refused", "{}: {:?}", want, out);
        assert!(
            !*replanned.lock().unwrap(),
            "{}: no re-plan (no contact)",
            want
        );
        let why = reason_of(&e, &d);
        assert!(why.contains(want), "{}: {}", want, why);
    }
    assert_eq!(e.applies(), 0, "nothing applied");
}

/// V1-T7: the resolved-variables digest changes with a value, a layer, a
/// file's bytes and the environment's name, and not with anything else.
#[test]
fn v1_resolved_vars_digest_binds_values_layers_files_and_environment() {
    let d = |env: Option<&str>, files: &[(&str, &str)], vars: Option<(&str, &str)>| {
        let only: std::collections::BTreeSet<String> =
            std::iter::once("web01".to_string()).collect();
        let m = super::plan::load_for_hosts(
            "a.yaml",
            Z0_RECIPE,
            &super::plan::TunnelVars {
                environment: env,
                environment_files: files,
                vars,
            },
            &only,
            &["web01".to_string()],
        )
        .unwrap()
        .pop()
        .unwrap();
        super::plan::resolved_vars_digest(env, "a.yaml", "web01", &m).unwrap()
    };
    let a = "version: 1\nvars:\n  greeting: a\n";
    let base = d(Some("prod"), &[(V1_PROD, a)], None);
    assert_eq!(
        base,
        d(Some("prod"), &[(V1_PROD, a)], None),
        "deterministic"
    );
    // Another value.
    assert_ne!(
        base,
        d(
            Some("prod"),
            &[(V1_PROD, "version: 1\nvars:\n  greeting: b\n")],
            None
        )
    );
    // Same value, another layer.
    assert_ne!(
        base,
        d(
            Some("prod"),
            &[(V1_PROD, "version: 1\nhosts:\n  web01:\n    greeting: a\n")],
            None
        )
    );
    // Same value and layer, other file bytes.
    assert_ne!(
        base,
        d(
            Some("prod"),
            &[(V1_PROD, "version: 1\nvars:\n  greeting: a\n# x\n")],
            None
        )
    );
    // Another environment name (same files).
    assert_ne!(base, d(Some("dev"), &[("environment-dev.yaml", a)], None));
    // No environment at all.
    assert_ne!(base, d(None, &[], Some(("v.yaml", a))));
}

/// Z0 LOW-2 (v1.18.0 V1): a variables or environment file that does not
/// parse is refused with the reason code `vars_refused` (`vars_parse`), at
/// the request tool before contact; its content is not shown.
#[test]
fn v1_unparsable_files_carry_the_reason_code() {
    let e = z0_env("version: 1\nvars: [PARSE-CANARY\n");
    let m = v1_refused(
        &e,
        json!({"recipe": "app.yaml", "targets": ["web01"], "vars": Z0_VARS}),
    );
    assert!(
        m.contains("vars_refused: vars_parse: variables file z0.vars.yaml"),
        "{}",
        m
    );
    assert!(!m.contains("PARSE-CANARY"), "{}", m);
    let e = v1_env("version: 1\nvars: [PARSE-CANARY\n", "version: 1\n");
    let m = v1_refused(
        &e,
        json!({"recipe": "app.yaml", "targets": ["web01"], "environment": "prod"}),
    );
    assert!(
        m.contains("vars_refused: vars_parse: environment file environment-common.yaml"),
        "{}",
        m
    );
    assert!(!m.contains("PARSE-CANARY"), "{}", m);
}

/// V1-T9 (M-13): a value from an environment file cannot reach a field the
/// operate policy requires to be literal (S-1 `mode`); the request is
/// refused before contact, as with a variables file (S1-R3).
#[test]
fn v1_environment_value_cannot_fill_a_literal_field() {
    let r = "version: 1\nvars:\n  m:\n    value: \"0644\"\nresources:\n  - id: tool\n    type: file\n    with:\n      path: /etc/app/tool\n      content: x\n      mode: \"{{ vars.m }}\"\n";
    let e = env_with(true, "environment = \"prod\"\n", r);
    e.publish_recipe(V1_PROD, "version: 1\nvars:\n  m: \"4755\"\n");
    let m = v1_refused(
        &e,
        json!({"recipe": "app.yaml", "targets": ["web01"], "environment": "prod"}),
    );
    assert!(m.contains("mode"), "{}", m);
}

/// V1-T8: the policy's environment fields are checked when it is loaded.
#[test]
fn v1_policy_environment_fields_are_checked() {
    let dir = tempfile::tempdir().unwrap();
    let ok = policy_text(dir.path(), true, "environment = \"prod\"\n");
    assert!(Policy::parse(ok.as_bytes()).is_ok());
    for (extra, common) in [
        ("environment = \"../x\"\n", None),
        ("environment = \"\"\n", None),
        ("environment = \"prod\"\n", Some("prod")),
        ("", Some("bad name")),
    ] {
        let mut t = policy_text(dir.path(), true, extra);
        if let Some(c) = common {
            t = t.replacen(
                "[operate]\n",
                &format!("[operate]\nenvironment_common = \"{}\"\n", c),
                1,
            );
        }
        assert!(Policy::parse(t.as_bytes()).is_err(), "{}", t);
    }
}

// ---------------------------------------------------------------------------
// V118-L3-HIGHPATH-ROOT: the root of a `/x/**` high-risk path is high too
// ---------------------------------------------------------------------------

/// A `directory` (or `file`) whose path is `p`, changing owner and group.
fn root_recipe(ty: &str, p: &str) -> String {
    format!(
        "version: 1\nresources:\n  - id: r\n    type: {}\n    with:\n      path: {}\n      owner: app\n      group: app\n",
        ty, p
    )
}

fn class_of_text(text: &str) -> &'static str {
    let m = super::plan::load_for_host("a.yaml", text, None, "web01").unwrap();
    super::policy::class_of(&m.resources[0])
}

/// The tree root itself is high as a `directory` and as a `file`: its owner
/// or group could replace the configuration root loads below it. (A
/// trailing slash never reaches `class_of` through the tunnel: the model
/// refuses it; `is_high_path` covers it in the policy unit tests.)
#[test]
fn highpath_root_directory_and_file_are_high_class() {
    for p in ["/etc/systemd/", "/root/", "/etc/pam.d/"] {
        let e = super::plan::load_for_host("a.yaml", &root_recipe("directory", p), None, "web01")
            .err()
            .unwrap_or_else(|| panic!("{} loaded", p));
        assert!(e.message.contains("trailing slash"), "{}", e.message);
    }
    for p in [
        "/etc/systemd",
        "/usr/lib/systemd",
        "/root",
        "/etc/pam.d",
        "/usr/local/bin",
        "/usr/local/sbin",
        "/etc/yum.repos.d",
        "/etc/profile.d",
        "/etc/sysctl.d",
        "/etc/modprobe.d",
        "/etc/security",
        "/etc/apt",
        "/etc/logrotate.d",
        "/etc/tmpfiles.d",
        "/etc/udev",
        "/etc/polkit-1",
        "/etc/NetworkManager/dispatcher.d",
        "/etc/rc.d",
        "/etc/xdg/autostart",
        "/boot",
        "/etc/sysconfig",
        "/etc/default",
        "/etc/dnf",
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/sbin",
        "/usr/lib64",
        "/lib64",
        "/usr/libexec",
        "/etc/pki",
        "/etc/ssl",
        "/usr/local/lib",
    ] {
        for ty in ["directory", "file"] {
            assert_eq!(class_of_text(&root_recipe(ty, p)), "high", "{} {}", ty, p);
        }
    }
}

/// Boundaries: a sibling sharing the prefix is not the root and keeps its
/// class (low); a nested path stays high; an ordinary directory stays low.
#[test]
fn highpath_root_siblings_stay_low_and_nested_stay_high() {
    for p in [
        "/etc/systemdX",
        "/etc/systemd-x",
        "/rootX",
        "/root2",
        "/etc/pam.dX",
        "/usr/local/binX",
        "/etc/yum.repos.dX",
        "/srv/root",
        "/etc/app",
        "/etc/app/systemd",
        "/opt/etc/systemd",
    ] {
        assert_eq!(class_of_text(&root_recipe("directory", p)), "low", "{}", p);
    }
    for p in [
        "/etc/systemd/system",
        "/etc/systemd/system/x.service",
        "/root/.bashrc",
        "/etc/pam.d/sshd",
        "/usr/local/bin/x",
        "/etc/yum.repos.d/x.repo",
    ] {
        assert_eq!(class_of_text(&root_recipe("directory", p)), "high", "{}", p);
    }
}

/// Through the tunnel: a request for the tree root records class `high`
/// (needs the high-risk signature rules); no refusal is added or removed.
/// A request or signed snapshot made with the pre-fix class `low` is
/// refused by the approver CLI and by the runner before any contact.
#[test]
fn highpath_root_through_the_tunnel_is_high() {
    let recipe = "version: 1\nresources:\n  - id: r\n    type: directory\n    with:\n      path: /etc/systemd\n      mode: \"0755\"\n";
    let allow = |e: &Env| {
        rewrite(e, "policy.toml", |t| {
            t.replace(
                "paths = [\"/etc/app/**\"]",
                "paths = [\"/etc/app/**\", \"/etc/systemd\"]",
            )
        })
    };
    let e = env_with(true, "", recipe);
    allow(&e);
    let id = e.request();
    let req = std::fs::read_to_string(e.file(&format!("requests/{}.json", id))).unwrap();
    let v: J = serde_json::from_str(&req).unwrap();
    assert_eq!(v["hosts"][0]["resources"][0]["class"], "high", "{}", v);
    // The policy itself: no refusal for the allowed root.
    let tp = e
        .approver(super::now())
        .policy
        .policy
        .target("web01")
        .unwrap()
        .clone();
    let m = super::plan::load_for_host("a.yaml", recipe, None, "web01").unwrap();
    assert!(
        super::policy::refusals(&m, "web01", &tp).is_empty(),
        "{:?}",
        super::policy::refusals(&m, "web01", &tp)
    );
    // Pre-fix class `low`: the approver refuses before anything is signable.
    let e = env_with(true, "", recipe);
    allow(&e);
    let req = e.forge_request("app.yaml", None, Some("low"));
    e.store_request(&req);
    let ctx = e.approver(super::now());
    match approve::prepare(&ctx, &req.request_id, None) {
        Ok(_) => panic!("prepare accepted a pre-fix low class"),
        Err(er) => assert!(er.message.contains("class differs"), "{}", er.message),
    }
    // Pre-fix class `low` in a validly signed snapshot: the runner refuses
    // before any contact and applies nothing.
    let e = env_with(true, "", recipe);
    allow(&e);
    let req = e.forge_request("app.yaml", None, Some("low"));
    let d = e.signed_snapshot(&req);
    let replanned = Arc::new(Mutex::new(false));
    let flag = replanned.clone();
    let r = e.hooked_runner(Mode::Plan, Box::new(move || *flag.lock().unwrap() = true));
    let out = r.process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "refused", "{:?}", out);
    assert!(!*replanned.lock().unwrap(), "no contact");
    assert_eq!(e.applies(), 0, "nothing applied");
}

// ---------------------------------------------------------------------------
// v1.17.1 independent audit H-1: every path rule reads the applied value
// ---------------------------------------------------------------------------

/// The audit's reproduction: a `file` whose `path` is built from a
/// variable whose recipe default (or a variables file) points into the
/// always-refused `**/.ssh/**`, under an allow-list `/etc/app/**`.
const H1_SSH: &str = "version: 1\nvars:\n  s: { value: \".ssh/authorized_keys\" }\nresources:\n  - id: k\n    type: file\n    with:\n      path: \"/etc/app/{{ vars.s }}\"\n      content: \"ssh-ed25519 AAAAsynthetic audit\\n\"\n";

/// The same recipe with a harmless default (`app.conf`): only a variables
/// file can point it elsewhere.
const H1_OVERRIDABLE: &str = "version: 1\nvars:\n  s: { value: \"app.conf\" }\nresources:\n  - id: k\n    type: file\n    with:\n      path: \"/etc/app/{{ vars.s }}\"\n      content: \"x=1\\n\"\n";

fn h1_refusals(text: &str, vars: Option<&str>, tp: &super::policy::TargetPolicy) -> Vec<String> {
    let m = super::plan::load_for_host("a.yaml", text, vars.map(|v| ("v.yaml", v)), "web01")
        .unwrap_or_else(|e| panic!("{}", e.message));
    super::policy::refusals(&m, "web01", tp)
}

fn h1_tp(e: &Env, paths: &[&str], types: &[&str]) -> super::policy::TargetPolicy {
    let mut tp = pkg_policy(e);
    tp.paths = paths.iter().map(|s| s.to_string()).collect();
    tp.resource_types
        .extend(types.iter().map(|s| s.to_string()));
    tp
}

/// H-1 at the request tool, recipe-default variant: refused before any
/// contact, nothing stored, with the always-refused reason.
#[test]
fn h1_request_templated_path_default_into_ssh_is_refused_before_contact() {
    let e = env_with(true, "", H1_SSH);
    let m = request_err_in(&e, "app.yaml", None);
    assert!(
        m.contains("k: path is in the always-refused path list"),
        "{}",
        m
    );
}

/// H-1 at the request tool, variables-file variant: the recipe's default
/// is allowed, the published variables file points into `.ssh/` (and, in a
/// second file, outside the allow-list); both are refused before contact.
#[test]
fn h1_request_templated_path_vars_file_override_is_refused_before_contact() {
    let e = env_with(true, "", H1_OVERRIDABLE);
    e.publish_recipe(
        "k.vars.yaml",
        "version: 1\nvars:\n  s: \".ssh/authorized_keys\"\n",
    );
    let m = request_err_in(&e, "app.yaml", Some("k.vars.yaml"));
    assert!(m.contains("always-refused"), "{}", m);
    let e = env_with(true, "", "version: 1\nvars:\n  d: { value: app }\nresources:\n  - id: k\n    type: file\n    with:\n      path: \"/etc/{{ vars.d }}/x.conf\"\n      content: \"x=1\\n\"\n");
    e.publish_recipe("d.vars.yaml", "version: 1\nvars:\n  d: other\n");
    let m = request_err_in(&e, "app.yaml", Some("d.vars.yaml"));
    assert!(m.contains("k: path is not in the allow-list"), "{}", m);
}

/// H-1 positive: a templated path whose applied value is allowed is
/// accepted; the record carries the applied value under `resolved`, the
/// approver's rendering shows it, and the run applies it.
#[test]
fn h1_allowed_templated_path_is_accepted_and_the_approver_sees_the_applied_value() {
    let e = env_with(true, "", H1_OVERRIDABLE);
    e.publish_recipe("k.vars.yaml", "version: 1\nvars:\n  s: extra.conf\n");
    let st = e.mcp();
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": ["web01"], "vars": "k.vars.yaml"}),
    );
    assert_eq!(v["_is_error"], false, "{}", v);
    let id = v["request_id"].as_str().unwrap().to_string();
    let req: J = serde_json::from_str(
        &std::fs::read_to_string(e.file(&format!("requests/{}.json", id))).unwrap(),
    )
    .unwrap();
    let rec = &req["hosts"][0]["resources"][0];
    assert_eq!(rec["class"], "low", "{}", rec);
    assert_eq!(rec["desired"]["with"]["path"], "/etc/app/{{ vars.s }}");
    assert_eq!(rec["desired"]["resolved"]["path"], "/etc/app/extra.conf");
    let ctx = e.approver(super::now());
    let p = approve::prepare(&ctx, &id, None).unwrap();
    assert!(
        p.rendering
            .contains("    applies to: path = /etc/app/extra.conf (declared with variables"),
        "{}",
        p.rendering
    );
    let d = e.sign(&id, &e.key).unwrap();
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "succeeded", "{:?}", out);
    assert_eq!(e.applies(), 1);
    // A literal path adds no `resolved` (the record is as before).
    let m = super::plan::load_for_host("a.yaml", RECIPE, None, "web01").unwrap();
    assert!(super::plan::desired(&m.resources[0])
        .get("resolved")
        .is_none());
}

/// H-1 class: a templated path whose applied value is high-risk is classed
/// high (the declared text alone looks low); the pre-fix class `low` is
/// refused by the approver and, in a signed snapshot, by the runner before
/// any contact.
#[test]
fn h1_templated_high_path_is_high_and_prefix_low_is_refused_at_approver_and_runner() {
    let recipe = "version: 1\nvars:\n  m: { value: \"systemd/system/x.service\" }\nresources:\n  - id: u\n    type: file\n    with:\n      path: \"/etc/{{ vars.m }}\"\n      content: \"[Unit]\\n\"\n";
    let allow = |e: &Env| {
        rewrite(e, "policy.toml", |t| {
            t.replace(
                "paths = [\"/etc/app/**\"]",
                "paths = [\"/etc/app/**\", \"/etc/systemd/system/**\"]",
            )
        });
        let t = fake_target().with_fs_dir("/etc/systemd/system");
        *e.read_fake.lock().unwrap() = t.clone();
        *e.write_fake.lock().unwrap() = t;
    };
    let e = env_with(true, "", recipe);
    allow(&e);
    let id = e.request();
    let req: J = serde_json::from_str(
        &std::fs::read_to_string(e.file(&format!("requests/{}.json", id))).unwrap(),
    )
    .unwrap();
    assert_eq!(req["hosts"][0]["resources"][0]["class"], "high", "{}", req);
    let e = env_with(true, "", recipe);
    allow(&e);
    let req = e.forge_request("app.yaml", None, Some("low"));
    e.store_request(&req);
    let ctx = e.approver(super::now());
    match approve::prepare(&ctx, &req.request_id, None) {
        Ok(_) => panic!("prepare accepted the pre-fix low class"),
        Err(er) => assert!(er.message.contains("class differs"), "{}", er.message),
    }
    let e = env_with(true, "", recipe);
    allow(&e);
    let req = e.forge_request("app.yaml", None, Some("low"));
    let d = e.signed_snapshot(&req);
    let replanned = Arc::new(Mutex::new(false));
    let flag = replanned.clone();
    let r = e.hooked_runner(Mode::Plan, Box::new(move || *flag.lock().unwrap() = true));
    let out = r.process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "refused", "{:?}", out);
    assert!(!*replanned.lock().unwrap(), "no contact");
    assert_eq!(e.applies(), 0);
}

/// H-1 at the approver and the runner: the audit's request, made without
/// the policy (as v1.17.0 accepted it) and validly signed, is refused by
/// `prepare` and by the runner before any contact; nothing is applied. A
/// record without `resolved` (as v1.17.0 wrote it) is refused as a desired
/// value that differs from the recipe.
#[test]
fn h1_signed_templated_ssh_path_is_refused_by_the_approver_and_the_runner() {
    for vars in [None, Some("k.vars.yaml")] {
        let recipe = if vars.is_some() {
            H1_OVERRIDABLE
        } else {
            H1_SSH
        };
        let mk = || {
            let e = env_with(true, "", recipe);
            e.publish_recipe(
                "k.vars.yaml",
                "version: 1\nvars:\n  s: \".ssh/authorized_keys\"\n",
            );
            let t = fake_target().with_fs_dir("/etc/app/.ssh");
            *e.read_fake.lock().unwrap() = t.clone();
            *e.write_fake.lock().unwrap() = t;
            e
        };
        let e = mk();
        let req = e.forge_request("app.yaml", vars, None);
        e.store_request(&req);
        let ctx = e.approver(super::now());
        match approve::prepare(&ctx, &req.request_id, None) {
            Ok(_) => panic!("prepare accepted {:?}", vars),
            Err(er) => assert!(er.message.contains("always-refused"), "{}", er.message),
        }
        let e = mk();
        let req = e.forge_request("app.yaml", vars, None);
        let d = e.signed_snapshot(&req);
        let replanned = Arc::new(Mutex::new(false));
        let flag = replanned.clone();
        let r = e.hooked_runner(Mode::Plan, Box::new(move || *flag.lock().unwrap() = true));
        let out = r.process_once().unwrap();
        assert_eq!(outcome_state(&out, &d), "refused", "{:?}: {:?}", vars, out);
        assert!(!*replanned.lock().unwrap(), "{:?}: no contact", vars);
        assert_eq!(e.applies(), 0, "{:?}", vars);
        assert!(
            reason_of(&e, &d).contains("always-refused"),
            "{}",
            reason_of(&e, &d)
        );
    }
    // v1.17.0-shaped record (no `resolved`) of an allowed templated path.
    let e = env_with(true, "", H1_OVERRIDABLE);
    let id = e.request();
    edit_request(&e, &id, |v| {
        v["hosts"][0]["resources"][0]["desired"]
            .as_object_mut()
            .unwrap()
            .remove("resolved");
    });
    let ctx = e.approver(super::now());
    match approve::prepare(&ctx, &id, None) {
        Ok(_) => panic!("prepare accepted a record without resolved"),
        Err(er) => assert!(
            er.message.contains("desired values differ"),
            "{}",
            er.message
        ),
    }
}

/// H-1 sweep at the policy level: `link` `target`, `user` `home` (audit
/// L-5) and `state` must be literals (they have no frozen value); a
/// literal `home` is under the path rules; a templated `package` name is
/// checked (and shown) as its applied value.
#[test]
fn h1_sweep_target_home_state_and_names_use_the_applied_value() {
    let e = env();
    let tp = h1_tp(&e, &["/etc/app/**", "/home/**"], &["link", "user", "group"]);
    let link = |target: &str| {
        format!(
            "version: 1\nvars:\n  t: {{ value: \"/etc/app/b\" }}\nresources:\n  - id: l\n    type: link\n    with:\n      path: /etc/app/a\n      target: \"{}\"\n",
            target
        )
    };
    assert!(h1_refusals(&link("/etc/app/b"), None, &tp).is_empty());
    let r = h1_refusals(&link("{{ vars.t }}"), None, &tp);
    assert!(
        r.iter()
            .any(|x| x.contains("l: target must be a literal path through the tunnel")),
        "{:?}",
        r
    );
    let r = h1_refusals(&link("/root/.ssh/authorized_keys"), None, &tp);
    assert!(r.iter().any(|x| x.contains("always-refused")), "{:?}", r);
    let home = |h: &str| {
        format!(
            "version: 1\nvars:\n  h: {{ value: /home/appuser }}\nresources:\n  - id: u\n    type: user\n    with:\n      name: appuser\n      home: \"{}\"\n      create_home: true\n",
            h
        )
    };
    assert!(h1_refusals(&home("/home/appuser"), None, &tp).is_empty());
    let r = h1_refusals(&home("/etc/systemd/system/x.service.d"), None, &tp);
    assert!(
        r.iter()
            .any(|x| x.contains("u: home is not in the allow-list")),
        "{:?}",
        r
    );
    let r = h1_refusals(&home("/home/appuser/.ssh"), None, &tp);
    assert!(
        r.iter()
            .any(|x| x.contains("u: home is in the always-refused")),
        "{:?}",
        r
    );
    let r = h1_refusals(&home("{{ vars.h }}"), None, &tp);
    assert!(
        r.iter()
            .any(|x| x.contains("u: home must be a literal path")),
        "{:?}",
        r
    );
    let state = "version: 1\nvars:\n  st: { value: absent }\nresources:\n  - id: f\n    type: file\n    with:\n      path: /etc/app/app.conf\n      state: \"{{ vars.st }}\"\n";
    let r = h1_refusals(state, None, &tp);
    assert!(
        r.iter().any(|x| x.contains("f: state must be a literal")),
        "{:?}",
        r
    );
    let m = super::plan::load_for_host("a.yaml", state, None, "web01").unwrap();
    assert_eq!(super::policy::class_of(&m.resources[0]), "high");
    let pkg = "version: 1\nvars:\n  p: { value: tree }\nresources:\n  - id: p\n    type: package\n    with:\n      name: \"{{ vars.p }}\"\n      state: present\n";
    assert!(h1_refusals(pkg, None, &tp).is_empty());
    let m = super::plan::load_for_host("a.yaml", pkg, None, "web01").unwrap();
    assert_eq!(
        super::plan::desired(&m.resources[0])["resolved"]["name"],
        "tree"
    );
    let r = h1_refusals(pkg, Some("version: 1\nvars:\n  p: nmap\n"), &tp);
    assert!(
        r.iter()
            .any(|x| x.contains("package is not in the allow-list")),
        "{:?}",
        r
    );
}

/// `applied_path` fails closed: a declared literal that differs from the
/// frozen path, a missing frozen path, a frozen path that still holds an
/// interpolation and a non-string path are all `Err`.
#[test]
fn h1_applied_path_fails_closed() {
    let m = super::plan::load_for_host("a.yaml", H1_SSH, None, "web01").unwrap();
    let r = &m.resources[0];
    assert_eq!(
        super::policy::applied_path(r),
        Ok(Some("/etc/app/.ssh/authorized_keys"))
    );
    let mut x = r.clone();
    x.path = None;
    assert_eq!(super::policy::applied_path(&x), Err(()));
    let mut x = r.clone();
    x.path = Some("/etc/app/{{ vars.s }}".into());
    assert_eq!(super::policy::applied_path(&x), Err(()));
    let mut x = r.clone();
    x.with.insert(
        "path".into(),
        crate::value::Value::Str("/etc/app/other".into()),
    );
    assert_eq!(super::policy::applied_path(&x), Err(()));
    let mut x = r.clone();
    x.with.insert("path".into(), crate::value::Value::Null);
    assert_eq!(super::policy::applied_path(&x), Err(()));
    let mut x = r.clone();
    x.with.remove("path");
    assert_eq!(super::policy::applied_path(&x), Ok(None));
    // Fail closed in the policy: such a resource is refused and high.
    let tp = h1_tp(&env(), &["/etc/app/**"], &[]);
    let mut m2 = m.clone();
    m2.resources[0].path = None;
    let refs = super::policy::refusals(&m2, "web01", &tp);
    assert!(
        refs.iter()
            .any(|x| x.contains("path must be a literal path or resolve")),
        "{:?}",
        refs
    );
    assert_eq!(super::policy::class_of(&m2.resources[0]), "high");
}

/// The terminal is unchanged: the CLI still plans and applies a templated
/// path that the tunnel refuses.
#[test]
fn h1_cli_still_applies_a_templated_path() {
    let e = env();
    let dir = e.base.join("cli-h1");
    std::fs::create_dir(&dir).unwrap();
    for mode in [Mode::Plan, Mode::Apply] {
        let model = cli_model(&dir, "k.yaml", H1_SSH);
        let rep = crate::engine::Engine::new(
            model,
            RunOptions {
                mode,
                sudo: true,
                target: TargetSpec { ssh: None },
                verbose: false,
                fault: None,
                fake_target: Some(fake_target().with_fs_dir("/etc/app/.ssh")),
            },
        )
        .unwrap()
        .run()
        .unwrap();
        assert_eq!(
            rep.status,
            crate::engine::AggregateStatus::Success,
            "{:?}: {:?}",
            mode,
            rep.resources[0].reason
        );
    }
}

// v1.18.0 E0: the new expression syntax opens no new value source to the
// tunnel (design vars-facts-when-register-template §11.7, §16)
// ---------------------------------------------------------------------------

/// The reserved namespaces (`outputs`, `resources`) are refused by
/// the parser, so a recipe using them never becomes a tunnel model; through
/// MCP the request is refused before any contact and nothing is stored.
#[test]
fn e0_reserved_namespaces_are_refused_before_contact() {
    // v1.18.0 W1: `resources.<id>` is a reference now; `outputs` stays
    // reserved. A `resources.<id>` that is not a direct dependency is a load
    // error (below, and tests/when_w1.rs for the tunnel refusal of the
    // allowed form).
    for when in [
        "outputs.app.web.addr == \"x\"",
        "vars.v ?? outputs.app.web.addr",
    ] {
        let recipe = format!(
            "version: 1\nvars:\n  v:\n    value: true\nresources:\n  - id: f\n    type: file\n    when: {when:?}\n    with:\n      path: /etc/app/a.conf\n      content: x\n"
        );
        match super::plan::load_for_host("a.yaml", &recipe, None, "web01") {
            Err(er) => assert!(er.message.contains("reserved_namespace"), "{}", er.message),
            Ok(_) => panic!("{when}: a reserved namespace loaded"),
        }
        let e = env_with(true, "", &recipe);
        let m = request_err_in(&e, "app.yaml", None);
        assert!(m.contains("reserved_namespace"), "{when}: {m}");
    }
    for when in ["resources.web.changed", "vars.v ?? resources.web.changed"] {
        let recipe = format!(
            "version: 1\nvars:\n  v:\n    value: true\nresources:\n  - id: f\n    type: file\n    when: {when:?}\n    with:\n      path: /etc/app/a.conf\n      content: x\n"
        );
        match super::plan::load_for_host("a.yaml", &recipe, None, "web01") {
            Err(er) => assert!(
                er.message.contains("must be listed directly in depends_on"),
                "{when}: {}",
                er.message
            ),
            Ok(_) => panic!("{when}: a resources reference without depends_on loaded"),
        }
        let e = env_with(true, "", &recipe);
        let m = request_err_in(&e, "app.yaml", None);
        assert!(
            m.contains("must be listed directly in depends_on"),
            "{when}: {m}"
        );
    }
    // Since v1.18.0 F3 `probes.<name>.<field>` is a reference, not a reserved
    // name: an undeclared probe is a load error, refused through the tunnel
    // before any contact as well (audit F3PG1A L-3).
    for when in ["probes.data.empty", "defined(probes.data.empty)"] {
        let recipe = format!(
            "version: 1\nvars:\n  v:\n    value: true\nresources:\n  - id: f\n    type: file\n    when: {when:?}\n    with:\n      path: /etc/app/a.conf\n      content: x\n"
        );
        match super::plan::load_for_host("a.yaml", &recipe, None, "web01") {
            Err(er) => assert!(
                er.message.contains("is not a declared probe"),
                "{when}: {}",
                er.message
            ),
            Ok(_) => panic!("{when}: an undeclared probe loaded"),
        }
        // request_err_in: refused, nothing stored, no host contacted.
        let e = env_with(true, "", &recipe);
        let m = request_err_in(&e, "app.yaml", None);
        assert!(m.contains("is not a declared probe"), "{when}: {m}");
    }
}

/// Structured references, `??` and functions are interpolations, so the
/// literal requirements of S-1 (mode), S-3 (groups), S-4 (sysctl name) and
/// F-1 (`validate.program`) still refuse them, whatever the variables file
/// says.
#[test]
fn e0_new_syntax_keeps_the_literal_requirements() {
    let tp = wide_policy(&env());
    // S-3: a privileged group from a map variable.
    let user = "version: 1\nvars:\n  g:\n    value: { admin: users }\nresources:\n  - id: u\n    type: user\n    with:\n      name: appuser\n      groups: [\"{{ vars.g[\\\"admin\\\"] ?? \\\"users\\\" }}\"]\n";
    let vars = "version: 1\nvars:\n  g: { admin: wheel }\n";
    let m = super::plan::load_for_host("a.yaml", user, Some(("v.yaml", vars)), "web01")
        .unwrap_or_else(|er| panic!("S-3 recipe must load: {}", er.message));
    let r = super::policy::refusals(&m, "web01", &tp);
    assert_eq!(
        r,
        vec!["u: group and groups must be literal names through the tunnel".to_string()]
    );
    // S-4: a kernel parameter name from a map variable.
    let sys = "version: 1\nvars:\n  k:\n    value: { name: vm.swappiness }\nresources:\n  - id: k\n    type: sysctl\n    with: { name: \"{{ lower(vars.k.name) }}\", value: \"1\", persist: false }\n";
    let m = super::plan::load_for_host(
        "a.yaml",
        sys,
        Some((
            "v.yaml",
            "version: 1\nvars:\n  k: { name: kernel.core_pattern }\n",
        )),
        "web01",
    )
    .unwrap_or_else(|er| panic!("S-4 recipe must load: {}", er.message));
    let r = super::policy::refusals(&m, "web01", &tp);
    assert_eq!(
        r,
        vec!["k: the kernel parameter name must be a literal through the tunnel".to_string()]
    );
    // S-1: a setuid mode from a map variable is refused before contact.
    let mode = "version: 1\nvars:\n  m:\n    value: { tool: \"0644\" }\nresources:\n  - id: tool\n    type: file\n    with:\n      path: /etc/app/tool\n      content: x\n      mode: \"{{ vars.m.tool }}\"\n";
    let e = env_with(true, "", mode);
    e.publish_recipe(
        "m.vars.yaml",
        "version: 1\nvars:\n  m: { tool: \"4755\" }\n",
    );
    let m = request_err_in(&e, "app.yaml", Some("m.vars.yaml"));
    assert_eq!(
        m,
        "the operate policy refused the request: tool: mode must be a literal four-digit octal string through the tunnel"
    );
    // v1.20.0 S2: such a mode loads now, and the value it has does not
    // matter: the tunnel takes no mode that is not written out, from a
    // variable or from a loop item.
    for (with_mode, tail) in [
        ("\"{{ vars.m.tool }}\"", ""),
        ("\"{{ item }}\"", "    loop: [\"0644\"]\n"),
    ] {
        let mode = format!("version: 1\nvars:\n  m:\n    value: {{ tool: \"0644\" }}\nresources:\n  - id: tool\n    type: file\n    with:\n      path: /etc/app/tool\n      content: x\n      mode: {with_mode}\n{tail}");
        let e = env_with(true, "", &mode);
        let m = request_err_in(&e, "app.yaml", None);
        assert!(
            m.starts_with("the operate policy refused the request: tool")
                && m.ends_with(
                    ": mode must be a literal four-digit octal string through the tunnel"
                ),
            "{m}"
        );
    }
    // F-1: validate.program from a list variable.
    let prog = "version: 1\nvars:\n  p:\n    value: [/usr/bin/true]\nresources:\n  - id: a\n    type: file\n    with:\n      path: /etc/app/a.conf\n      content: x\n      validate:\n        program: \"{{ vars.p[0] }}\"\n";
    let e = env_with(true, "", prog);
    let m = request_err_in(&e, "app.yaml", None);
    assert!(
        m.starts_with("the operate policy refused the request: a: validate runs a program"),
        "{}",
        m
    );
}

/// v1.18.0 V1 (from the independent audit AUDIT-V1): the formats before
/// environments are refused explicitly: a request of schema
/// `sinter-operate-request/1`, an approval body of schema `sinter-approval/2`,
/// a body without `environment`, an old request JSON without the environment
/// fields, and a body whose per-host `resolved_vars_digest` differs.
#[test]
fn v1_old_formats_are_refused() {
    let e = v1_env("version: 1\n", "version: 1\nvars:\n  greeting: p\n");
    let req = v1_valid(&e);
    let mut old = req.clone();
    old.schema = "sinter-operate-request/1".into();
    // v1.18.0 AB1: every request schema before `/3` is refused explicitly.
    assert!(old.check().unwrap_err().message.contains("older Sinter"));
    let ctx = e.approver(super::now());
    let now = super::now();
    let body = approve::body(
        &req,
        &ctx.exec,
        &ctx.policy.policy.operate.runner_user,
        &ctx.policy.digest,
        &super::fsx::random_hex(16).unwrap(),
        now,
        now + 300,
    )
    .unwrap();
    approve::body_matches_request(&body, &req).unwrap();
    let mut b2 = body.clone();
    b2["schema"] = json!("sinter-approval/2");
    assert!(approve::body_matches_request(&b2, &req).is_err());
    // v1.18.0 AB1: `/3` (before the per-resource binding) is refused
    // explicitly, and so is the request schema `/2`.
    b2["schema"] = json!("sinter-approval/3");
    let m = approve::body_matches_request(&b2, &req)
        .unwrap_err()
        .message;
    assert!(m.contains("older Sinter"), "{m}");
    let mut old2 = req.clone();
    old2.schema = "sinter-operate-request/2".into();
    assert!(old2.check().unwrap_err().message.contains("older Sinter"));
    let mut b3 = body.clone();
    b3.as_object_mut().unwrap().remove("environment");
    assert!(approve::body_matches_request(&b3, &req).is_err());
    // An old request JSON (no environment fields) does not even deserialize.
    let mut j = req.to_json();
    j.as_object_mut().unwrap().remove("environment");
    j.as_object_mut().unwrap().remove("environment_files");
    j["schema"] = json!("sinter-operate-request/1");
    assert!(serde_json::from_value::<Request>(j).is_err());
    // (A signed snapshot with the environment swapped is refused by the runner in
    // `v1_runner_refuses_signed_snapshots_before_contact`.) A body whose per-host
    // resolved_vars_digest differs from the request:
    let mut b4 = body.clone();
    b4["plan"][0]["resolved_vars_digest"] = json!("0".repeat(64));
    assert!(approve::body_matches_request(&b4, &req).is_err());
}

/// P0 and HIGHPATH-ROOT leave the terminal unchanged: recipes the tunnel
/// now refuses (a privileged group, a dangerous kernel parameter) or classes
/// high (the root of a high-risk tree) are still planned and applied by the
/// CLI path (`sinter plan` / `sinter apply`: the ordinary loader and the
/// engine), as before v1.17.1. (F-1, A-1, S-1 and S-5 have their own R7
/// tests above.)
#[test]
fn cli_still_plans_and_applies_what_the_tunnel_refuses_or_classes_high() {
    let e = env();
    let mut tp = wide_policy(&e);
    tp.paths.push("/etc/systemd".into());
    let dir = e.base.join("cli");
    std::fs::create_dir(&dir).unwrap();
    // (name, recipe, refused by the tunnel, fake target)
    type Case = (&'static str, String, bool, fn() -> FakeTarget);
    let cases: [Case; 3] = [
        (
            "group",
            user_recipe("      groups: [wheel]\n"),
            true,
            || fake_target().with_group("wheel", 10),
        ),
        (
            "sysctl",
            "version: 1\nresources:\n  - id: k\n    type: sysctl\n    with: { name: kernel.core_pattern, value: core, persist: false }\n".to_string(),
            true,
            || fake_target().with_sysctl(&[("kernel.core_pattern", "core.%p")]),
        ),
        (
            "root",
            "version: 1\nresources:\n  - id: r\n    type: directory\n    with:\n      path: /etc/systemd\n      mode: \"0755\"\n".to_string(),
            false,
            fake_target,
        ),
    ];
    for (name, text, refused, target) in cases {
        let m = super::plan::load_for_host("a.yaml", &text, None, "web01").unwrap();
        let r = super::policy::refusals(&m, "web01", &tp);
        if refused {
            assert!(!r.is_empty(), "{}: the tunnel must refuse it", name);
        } else {
            assert!(r.is_empty(), "{}: {:?}", name, r);
            assert_eq!(super::policy::class_of(&m.resources[0]), "high", "{}", name);
        }
        for mode in [Mode::Plan, Mode::Apply] {
            let model = cli_model(&dir, &format!("{}.yaml", name), &text);
            let rep = crate::engine::Engine::new(
                model,
                RunOptions {
                    mode,
                    sudo: true,
                    target: TargetSpec { ssh: None },
                    verbose: false,
                    fault: None,
                    fake_target: Some(target()),
                },
            )
            .unwrap()
            .run()
            .unwrap();
            assert_eq!(
                rep.status,
                crate::engine::AggregateStatus::Success,
                "{} {:?}: {:?}",
                name,
                mode,
                rep.resources[0].reason
            );
        }
    }
}

// ---------------------------------------------------------------------------
// v1.18.0 F1 + F4 (design §11.7): a volatile fact is refused for good at
// every tunnel point (the request tool, the approver, the co-sign step and
// the runner) before any contact (`refused_volatile_fact`). Until v1.18.0
// AB1 a fact F1 adds was refused there too (`refused_until_snapshot_reuse`);
// AB1 (request `/3`, approval body `/4`) binds each resource's inputs digest
// and checks it before each change, so that interim refusal is lifted and
// the tunnel follows the local rules. The facts of v0.1 stay.
// ---------------------------------------------------------------------------

/// `when` reads a fact F1 adds.
const F1_WHEN_RECIPE: &str = "version: 1\nresources:\n  - id: app-conf\n    type: file\n    when: facts.memory.total_bytes > 0\n    with:\n      path: /etc/app/app.conf\n      content: \"x\\n\"\n";
/// A volatile fact bound in the content.
const F1_VOLATILE_RECIPE: &str = "version: 1\nresources:\n  - id: app-conf\n    type: file\n    with:\n      path: /etc/app/app.conf\n      content: \"up={{ facts.uptime_seconds }}\\n\"\n";
/// A fact F1 adds, which the scripted target answers (lifted by AB1).
const F1_OSID_RECIPE: &str = "version: 1\nresources:\n  - id: app-conf\n    type: file\n    when: facts.os.id != \"\"\n    with:\n      path: /etc/app/app.conf\n      content: \"{{ facts.os.id }}\\n\"\n";
/// Only the facts of v0.1.
const F1_LEGACY_RECIPE: &str = "version: 1\nresources:\n  - id: app-conf\n    type: file\n    when: facts.os.family == \"redhat\" && facts.os.version_major >= 9\n    with:\n      path: /etc/app/app.conf\n      content: \"{{ facts.hostname }}\\n\"\n";

/// v1.18.0 F3 (Owner instruction 2026-12-06 #2 §4.3 option B): a recipe
/// that declares a probe (declaring one is enough to be refused; the
/// forged request of the approver test can then be planned without it).
const F3_PROBE_RECIPE: &str = "version: 1\nprobes:\n  d:\n    type: directory\n    path: /var/lib/app\nresources:\n  - id: app-conf\n    type: file\n    with:\n      path: /etc/app/app.conf\n      content: \"x\\n\"\n";
/// A probe that reads the content (refused by the manifest boundary).
const F3_PROBE_READ_RECIPE: &str = "version: 1\nprobes:\n  c:\n    type: file\n    path: /etc/app/token\n    read:\n      max_bytes: 64\nresources:\n  - id: app-conf\n    type: file\n    with:\n      path: /etc/app/app.conf\n      content: \"x\\n\"\n";
/// Probes read in a `when` (the request tool refuses it the same way).
const F3_PROBE_WHEN_RECIPE: &str = "version: 1\nprobes:\n  d:\n    type: directory\n    path: /var/lib/app\nresources:\n  - id: app-conf\n    type: file\n    when: probes.d.kind == \"absent\"\n    with:\n      path: /etc/app/app.conf\n      content: \"x\\n\"\n";

fn f1f4_cases() -> [(&'static str, &'static str); 3] {
    [
        (
            F1_VOLATILE_RECIPE,
            "refused_volatile_fact: app-conf: facts.uptime_seconds",
        ),
        // v1.18.0 F3: probes are refused at every tunnel point (B).
        (
            F3_PROBE_RECIPE,
            "refused_until_approved_plan_binding: probes: this recipe declares probes (d)",
        ),
        (
            F3_PROBE_READ_RECIPE,
            "read and digest are not available over MCP or the Tunnel",
        ),
    ]
}

#[test]
fn f1f4_request_tool_refuses_new_facts_before_contact() {
    for (recipe, want) in f1f4_cases() {
        let e = env_with(true, "", recipe);
        let (st, contacts) = e.mcp_counting();
        let v = e.call(
            &st,
            "sinter_request_apply",
            json!({"recipe": "app.yaml", "targets": ["web01"]}),
        );
        assert_eq!(v["_is_error"], true, "{}", v);
        let m = v["error"]["message"].as_str().unwrap_or_default();
        assert!(m.contains(want), "{}", m);
        assert_eq!(e.requests_stored(), 0, "no request stored");
        assert_eq!(*contacts.lock().unwrap(), 0, "no host contacted");
    }
    // Control: the facts of v0.1 are accepted, and (v1.18.0 AB1) the facts
    // F1 adds: no `refused_until_snapshot_reuse` any more. A fact the
    // target does not answer leaves the plan unknown, which the tunnel
    // refuses as before (never a code that names the fact as unbound).
    for recipe in [F1_LEGACY_RECIPE, F1_OSID_RECIPE] {
        let e = env_with(true, "", recipe);
        let (st, _) = e.mcp_counting();
        let v = e.call(
            &st,
            "sinter_request_apply",
            json!({"recipe": "app.yaml", "targets": ["web01"]}),
        );
        assert_eq!(v["_is_error"], false, "{}", v);
        assert_eq!(e.requests_stored(), 1);
    }
    let e = env_with(true, "", F1_WHEN_RECIPE);
    let (st, _) = e.mcp_counting();
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": ["web01"]}),
    );
    let m = v["error"]["message"].as_str().unwrap_or_default();
    assert!(!m.contains("refused_until_snapshot_reuse"), "{}", m);
}

/// v1.18.0 F3: probes read in a `when` are refused by the request tool
/// before any contact, and a plan with an approval binding refuses them in
/// the engine as well (defence in depth).
#[test]
fn f3_probes_in_when_are_refused_by_the_request_tool_and_the_engine() {
    let e = env_with(true, "", F3_PROBE_WHEN_RECIPE);
    let (st, contacts) = e.mcp_counting();
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": ["web01"]}),
    );
    assert_eq!(v["_is_error"], true, "{}", v);
    let m = v["error"]["message"].as_str().unwrap_or_default();
    assert!(
        m.contains("refused_until_approved_plan_binding: probes"),
        "{}",
        m
    );
    assert_eq!(e.requests_stored(), 0);
    assert_eq!(*contacts.lock().unwrap(), 0);
    let model =
        super::plan::load_for_host("app.yaml", F3_PROBE_WHEN_RECIPE, None, "web01").unwrap();
    let opts = || RunOptions {
        mode: Mode::Plan,
        sudo: false,
        target: TargetSpec { ssh: None },
        verbose: false,
        fault: None,
        fake_target: Some(e.read_fake.lock().unwrap().clone()),
    };
    let er = crate::engine::Engine::new(model.clone(), opts())
        .unwrap()
        .with_approval_binding(crate::approved_plan::Binding::Unkeyed)
        .run()
        .err()
        .expect("a bound plan with probes ran");
    assert!(
        er.message.contains("refused_until_approved_plan_binding"),
        "{}",
        er.message
    );
    let er = crate::engine::Engine::new_approval_replan(model, opts())
        .err()
        .expect("an approval re-plan with probes connected");
    assert!(
        er.message.contains("refused_until_approved_plan_binding"),
        "{}",
        er.message
    );
    assert!(
        er.message.contains("nothing was contacted"),
        "{}",
        er.message
    );
}

#[test]
fn f1f4_approver_cosign_and_runner_refuse_new_facts_before_contact() {
    // v1.18.0 F3: a probe with `read` never loads through the operate
    // loader (the approver and the runner load with it), so no request of
    // it can even be forged.
    let Err(er) = super::plan::load_for_host("app.yaml", F3_PROBE_READ_RECIPE, None, "web01")
    else {
        panic!("a probe with read loaded through the operate loader")
    };
    let m = er.message;
    assert!(m.contains("read and digest are not available"), "{}", m);
    for (recipe, want) in f1f4_cases()
        .into_iter()
        .filter(|(r, _)| *r != F3_PROBE_READ_RECIPE)
    {
        let e = env_with(true, "", recipe);
        // A request stored without the request tool's check.
        let req = e.forge_request("app.yaml", None, None);
        e.store_request(&req);
        let ctx = e.approver(super::now());
        let m = match approve::prepare(&ctx, &req.request_id, None) {
            Ok(_) => panic!("prepare accepted {}", recipe),
            Err(er) => er.message,
        };
        assert!(m.contains(want), "prepare: {}", m);
        assert!(std::fs::read_dir(e.file("approvals"))
            .unwrap()
            .next()
            .is_none());
        // A validly signed approval of it: co-sign and the runner refuse.
        let d = e.signed_snapshot(&req);
        let m = approve::cosign(&ctx, &d, &e.key2, |_, _| Ok(true))
            .err()
            .map(|er| er.message)
            .unwrap_or_default();
        assert!(m.contains(want), "cosign: {}", m);
        let replanned = Arc::new(Mutex::new(false));
        let flag = replanned.clone();
        let r = e.hooked_runner(Mode::Plan, Box::new(move || *flag.lock().unwrap() = true));
        let out = r.process_once().unwrap();
        assert_eq!(outcome_state(&out, &d), "refused", "{:?}", out);
        assert!(!*replanned.lock().unwrap(), "no re-plan (no contact)");
        assert_eq!(e.applies(), 0, "nothing applied");
        let why = reason_of(&e, &d);
        assert!(why.contains(want), "{}", why);
    }
}

// ---------------------------------------------------------------------------
// v1.18.0 W1 (design §12.4, §11.7; Owner instruction 2026-12-06 #4 §3.5):
// a recipe that reads `resources.<id>.*` or lists an `allow_skipped`
// dependency is refused at every tunnel point before any contact
// (`refused_until_approved_plan_binding`), and a plan with an error (OD-W2)
// is refused by the request tool, the approver and the runner.
// ---------------------------------------------------------------------------

const W1_CHANGED_RECIPE: &str = "version: 1\nresources:\n  - id: base\n    type: file\n    with:\n      path: /etc/app/base.conf\n      content: \"x\\n\"\n  - id: app-conf\n    type: file\n    depends_on: [base]\n    when: resources.base.changed\n    with:\n      path: /etc/app/app.conf\n      content: \"x\\n\"\n";
const W1_ALLOW_RECIPE: &str = "version: 1\nresources:\n  - id: base\n    type: file\n    when: facts.os.family == \"debian\"\n    with:\n      path: /etc/app/base.conf\n      content: \"x\\n\"\n  - id: app-conf\n    type: file\n    depends_on: [{ id: base, allow_skipped: true }]\n    with:\n      path: /etc/app/app.conf\n      content: \"x\\n\"\n";
/// A resource result in a `with` value.
const W1_MODE_RECIPE: &str = "version: 1\nresources:\n  - id: base\n    type: file\n    with:\n      path: /etc/app/base.conf\n      content: \"x\\n\"\n  - id: app-conf\n    type: file\n    depends_on: [base]\n    with:\n      path: /etc/app/app.conf\n      content: \"{{ resources.base.status }}\\n\"\n";
/// A `when` that fails at run time (OD-W2).
const W1_PLAN_ERROR_RECIPE: &str = "version: 1\nvars:\n  l:\n    value: [1]\nresources:\n  - id: app-conf\n    type: file\n    when: vars.l[3] == 1\n    with:\n      path: /etc/app/app.conf\n      content: \"x\\n\"\n  - id: other\n    type: file\n    with:\n      path: /etc/app/other.conf\n      content: \"x\\n\"\n";

fn w1_cases() -> [(&'static str, &'static str); 3] {
    [
        (
            W1_CHANGED_RECIPE,
            "refused_until_approved_plan_binding: app-conf: it reads resources.{base}.*",
        ),
        (
            W1_ALLOW_RECIPE,
            "refused_until_approved_plan_binding: app-conf: depends_on lists base with allow_skipped",
        ),
        (
            W1_MODE_RECIPE,
            "refused_until_approved_plan_binding: app-conf: it reads resources.{base}.*",
        ),
    ]
}

#[test]
fn w1_request_tool_refuses_resource_results_and_plan_errors() {
    for (recipe, want) in w1_cases() {
        let e = env_with(true, "", recipe);
        let (st, contacts) = e.mcp_counting();
        let v = e.call(
            &st,
            "sinter_request_apply",
            json!({"recipe": "app.yaml", "targets": ["web01"]}),
        );
        assert_eq!(v["_is_error"], true, "{}", v);
        let m = v["error"]["message"].as_str().unwrap_or_default();
        assert!(m.contains(want), "{}", m);
        assert_eq!(e.requests_stored(), 0, "no request stored");
        assert_eq!(*contacts.lock().unwrap(), 0, "no host contacted");
    }
    // S-1: a resource result where a literal is required (`mode`) is
    // refused by the literal rule before anything else.
    let e = env_with(
        true,
        "",
        &W1_MODE_RECIPE.replace(
            "      content: \"{{ resources.base.status }}\\n\"\n",
            "      content: x\n      mode: \"{{ resources.base.changed }}\"\n",
        ),
    );
    let m = request_err_in(&e, "app.yaml", None);
    assert!(
        m.contains("mode may not be built from facts or command results"),
        "{m}"
    );
    // OD-W2: the plan records the error and returns; the request tool
    // refuses it (the plan has to run to find it), and stores nothing.
    let e = env_with(true, "", W1_PLAN_ERROR_RECIPE);
    let (st, _) = e.mcp_counting();
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": ["web01"]}),
    );
    assert_eq!(v["_is_error"], true, "{}", v);
    let m = v["error"]["message"].as_str().unwrap_or_default();
    assert!(
        m.contains("app-conf: its plan failed") || m.contains("the read-only plan did not succeed"),
        "{}",
        m
    );
    assert_eq!(e.requests_stored(), 0, "no request stored");
    // The same recipe without the error is requested as before.
    let e = env_with(
        true,
        "",
        &W1_PLAN_ERROR_RECIPE.replace("vars.l[3]", "vars.l[0]"),
    );
    let (st, _) = e.mcp_counting();
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": ["web01"]}),
    );
    assert_eq!(v["_is_error"], false, "{}", v);
    assert_eq!(e.requests_stored(), 1);
}

#[test]
fn w1_approver_cosign_and_runner_refuse_resource_results_before_contact() {
    for (recipe, want) in w1_cases() {
        let (e, req) = if recipe == W1_MODE_RECIPE {
            // A resource result in a `with` value cannot be forged into a
            // bound plan (the engine has no resource results on an approval
            // path): plan a stand-in with a literal value, then put the W1
            // recipe text into the request, as a request writer that skips
            // every check could (audit W1 L-4).
            let stand_in = W1_MODE_RECIPE.replace("{{ resources.base.status }}", "x");
            assert_ne!(stand_in, W1_MODE_RECIPE);
            let e = env_with(true, "", &stand_in);
            let mut req = e.forge_request("app.yaml", None, None);
            req.recipe = TextFile {
                name: req.recipe.name.clone(),
                sha256: super::sha256_hex(W1_MODE_RECIPE.as_bytes()),
                text: W1_MODE_RECIPE.to_string(),
            };
            e.publish_recipe("app.yaml", W1_MODE_RECIPE);
            (e, req)
        } else {
            let e = env_with(true, "", recipe);
            let req = e.forge_request("app.yaml", None, None);
            (e, req)
        };
        e.store_request(&req);
        let ctx = e.approver(super::now());
        let m = match approve::prepare(&ctx, &req.request_id, None) {
            Ok(_) => panic!("prepare accepted {}", recipe),
            Err(er) => er.message,
        };
        assert!(m.contains(want), "prepare: {}", m);
        assert!(std::fs::read_dir(e.file("approvals"))
            .unwrap()
            .next()
            .is_none());
        let d = e.signed_snapshot(&req);
        let m = approve::cosign(&ctx, &d, &e.key2, |_, _| Ok(true))
            .err()
            .map(|er| er.message)
            .unwrap_or_default();
        assert!(m.contains(want), "cosign: {}", m);
        let replanned = Arc::new(Mutex::new(false));
        let flag = replanned.clone();
        let r = e.hooked_runner(Mode::Plan, Box::new(move || *flag.lock().unwrap() = true));
        let out = r.process_once().unwrap();
        assert_eq!(outcome_state(&out, &d), "refused", "{:?}", out);
        assert!(!*replanned.lock().unwrap(), "no re-plan (no contact)");
        assert_eq!(e.applies(), 0, "nothing applied");
        let why = reason_of(&e, &d);
        assert!(why.contains(want), "{}", why);
    }
}

// ---------------------------------------------------------------------------
// v1.18.0 R1 (design §13.7; Owner instruction 2026-12-06 #4 §3.5, old
// OD-R2 revoked): a recipe that reads `registers.<name>.*` of any producer
// type is refused at every tunnel point before any contact; the approver,
// co-sign and runner detect it from the recipe in the request.
// ---------------------------------------------------------------------------

const R1_WHEN_RECIPE: &str = "version: 1\nresources:\n  - id: base\n    type: file\n    with:\n      path: /etc/app/base.conf\n      content: \"x\\n\"\n      register: rb\n  - id: app-conf\n    type: file\n    depends_on: [base]\n    when: registers.rb.observed.kind == \"file\"\n    with:\n      path: /etc/app/app.conf\n      content: \"x\\n\"\n";
/// A register in a `with` value.
const R1_WITH_RECIPE: &str = "version: 1\nresources:\n  - id: base\n    type: file\n    with:\n      path: /etc/app/base.conf\n      content: \"x\\n\"\n      register: rb\n  - id: app-conf\n    type: file\n    depends_on: [base]\n    with:\n      path: /etc/app/app.conf\n      content: \"{{ registers.rb.status }}\\n\"\n";
const R1_WANT: &str = "refused_until_approved_plan_binding: app-conf: it reads registers.{rb}.*";

#[test]
fn r1_request_tool_refuses_registers_before_contact() {
    for recipe in [R1_WHEN_RECIPE, R1_WITH_RECIPE] {
        let e = env_with(true, "", recipe);
        let (st, contacts) = e.mcp_counting();
        let v = e.call(
            &st,
            "sinter_request_apply",
            json!({"recipe": "app.yaml", "targets": ["web01"]}),
        );
        assert_eq!(v["_is_error"], true, "{}", v);
        let m = v["error"]["message"].as_str().unwrap_or_default();
        assert!(m.contains(R1_WANT), "{}", m);
        assert_eq!(e.requests_stored(), 0, "no request stored");
        assert_eq!(*contacts.lock().unwrap(), 0, "no host contacted");
    }
    // A producer nobody reads is requested as before.
    let e = env_with(
        true,
        "",
        &R1_WHEN_RECIPE.replace("    when: registers.rb.observed.kind == \"file\"\n", ""),
    );
    let (st, _) = e.mcp_counting();
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": ["web01"]}),
    );
    assert_eq!(v["_is_error"], false, "{}", v);
    assert_eq!(e.requests_stored(), 1);
}

#[test]
fn r1_approver_cosign_and_runner_refuse_registers_before_contact() {
    for recipe in [R1_WHEN_RECIPE, R1_WITH_RECIPE] {
        // Plan a stand-in without the register read, then put the recipe
        // text into the request, as a writer that skips every check could.
        let stand_in = recipe
            .replace("    when: registers.rb.observed.kind == \"file\"\n", "")
            .replace("{{ registers.rb.status }}", "x");
        assert_ne!(stand_in, recipe);
        let e = env_with(true, "", &stand_in);
        let mut req = e.forge_request("app.yaml", None, None);
        req.recipe = TextFile {
            name: req.recipe.name.clone(),
            sha256: super::sha256_hex(recipe.as_bytes()),
            text: recipe.to_string(),
        };
        e.publish_recipe("app.yaml", recipe);
        e.store_request(&req);
        let ctx = e.approver(super::now());
        let m = match approve::prepare(&ctx, &req.request_id, None) {
            Ok(_) => panic!("prepare accepted {}", recipe),
            Err(er) => er.message,
        };
        assert!(m.contains(R1_WANT), "prepare: {}", m);
        assert!(std::fs::read_dir(e.file("approvals"))
            .unwrap()
            .next()
            .is_none());
        let d = e.signed_snapshot(&req);
        let m = approve::cosign(&ctx, &d, &e.key2, |_, _| Ok(true))
            .err()
            .map(|er| er.message)
            .unwrap_or_default();
        assert!(m.contains(R1_WANT), "cosign: {}", m);
        let replanned = Arc::new(Mutex::new(false));
        let flag = replanned.clone();
        let r = e.hooked_runner(Mode::Apply, Box::new(move || *flag.lock().unwrap() = true));
        let out = r.process_once().unwrap();
        assert_eq!(outcome_state(&out, &d), "refused", "{:?}", out);
        assert!(!*replanned.lock().unwrap(), "no re-plan (no contact)");
        assert_eq!(e.applies(), 0, "nothing applied");
        let why = reason_of(&e, &d);
        assert!(why.contains(R1_WANT), "{}", why);
    }
}

/// OD-W2 × the approver and the runner: a request whose plan holds an
/// error (stored without the request tool's check) is not approved; a
/// validly signed approval of it is refused by the runner's re-plan before
/// anything is applied.
#[test]
fn w1_approver_and_runner_refuse_a_plan_with_an_error() {
    let e = env_with(true, "", W1_PLAN_ERROR_RECIPE);
    let req = e.forge_request("app.yaml", None, None);
    e.store_request(&req);
    let ctx = e.approver(super::now());
    let m = match approve::prepare(&ctx, &req.request_id, None) {
        Ok(_) => panic!("prepare accepted a plan with an error"),
        Err(er) => er.message,
    };
    assert!(m.contains("app-conf: plan_failed"), "prepare: {}", m);
    let d = e.signed_snapshot(&req);
    let r = e.hooked_runner(Mode::Apply, Box::new(|| ()));
    let out = r.process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "refused", "{:?}", out);
    assert_eq!(e.applies(), 0, "nothing applied");
    let why = reason_of(&e, &d);
    assert!(
        why.contains("its plan failed")
            || why.contains("plan_failed")
            || why.contains("did not succeed"),
        "{}",
        why
    );
}

/// The same recipe gives the same refusal (code, resource, fact) at each
/// point; the facts are listed per resource in a fixed order.
#[test]
fn f1f4_refusals_name_each_resource_and_fact_once() {
    let recipe = "version: 1\nresources:\n  - id: a\n    type: file\n    when: facts.cpu.count > 1 && facts.cpu.count < 64\n    with:\n      path: /etc/app/a\n      content: \"{{ facts.swap.free_bytes }} {{ facts.os.id }}\\n\"\n  - id: b\n    type: file\n    when: facts.uptime_seconds > 60\n    with:\n      path: /etc/app/b\n      content: x\n";
    let model = super::plan::load_for_host("app.yaml", recipe, None, "web01").unwrap();
    let got = crate::facts::approval_path_refusals(&model, crate::facts::ApprovalPath::Tunnel);
    let codes: Vec<String> = got
        .iter()
        .map(|m| {
            m.split(" changes")
                .next()
                .unwrap()
                .split(" is ")
                .next()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(
        codes,
        vec![
            // v1.18.0 AB1: new facts are accepted through the tunnel; a
            // volatile fact is refused for good, in `when` too (the
            // approval binds the value each resource reads).
            "refused_volatile_fact: a: facts.swap.free_bytes".to_string(),
            "refused_volatile_fact: b: facts.uptime_seconds".to_string(),
        ],
        "{:?}",
        got
    );
}

/// The runner's apply holds the lock on the host (docs/design/v1.24.0/
/// apply-lock.md): one that is busy, or has an unfinished run, or gives no
/// lock, fails there before any change. The next request finds it free.
#[test]
fn the_runner_applies_under_the_lock_of_the_host() {
    for (name, want) in [
        ("busy", "host_lock_busy"),
        ("cut", "host_lock_unfinished"),
        ("no flock", "host_lock_unavailable"),
    ] {
        let e = env();
        let d = e.sign(&e.request(), &e.key).unwrap();
        let lock = e.write_fake.lock().unwrap().host_lock.clone();
        match name {
            "busy" => lock.state().holder = Some("run-x".into()),
            "cut" => lock.state().record = Some("run-x".into()),
            _ => lock.state().answer = Some("REFUSED missing-flock".into()),
        }
        let out = e.runner().process_once().unwrap();
        assert_eq!(outcome_state(&out, &d), "failed", "{name}: {out:?}");
        let t = e.result(&d).expect("a result").to_string();
        assert!(t.contains(want) && t.contains("nothing was changed"), "{t}");
        assert!(!t.contains("\"resources\""), "{name}: {t}");
        assert_eq!(lock.state().taken, 0);
    }
    let e = env();
    let d = e.sign(&e.request(), &e.key).unwrap();
    let lock = e.write_fake.lock().unwrap().host_lock.clone();
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "succeeded", "{out:?}");
    // The re-plan took none; the apply took one and released it.
    let s = lock.state();
    assert_eq!(
        (s.taken, s.holder.as_ref(), s.record.as_ref()),
        (1, None, None)
    );
}

/// v1.18.0 SR1 (design §11.8, S2-5, S2-6): the runner's apply reuses the
/// preflight re-plan's snapshot. A target that rebooted (another boot.id) or
/// whose hostname differs between the re-plan and the apply fails before any
/// change, the run is `failed` (not `succeeded`) and no resource ran; a
/// re-plan that cannot read boot.id is a `mismatch` before any apply.
#[test]
fn sr1_runner_apply_stops_on_another_boot_or_hostname_before_any_change() {
    use crate::executor::{Completion, Output};
    use crate::facts::FactQuery;
    let boot = |id: &str| Output {
        completion: Completion::Exited(0),
        stdout: format!("{}\n", id).into_bytes(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    };
    let reboot = boot("11111111-2222-4333-8444-555555555555");
    for (name, want) in [
        ("boot", "snapshot_host_changed: the target rebooted"),
        (
            "hostname",
            "snapshot_host_changed: the target's hostname differs",
        ),
        ("unreadable", "snapshot_host_unproven"),
    ] {
        let e = env();
        let id = e.request();
        let d = e.sign(&id, &e.key).unwrap();
        let fake = e.write_fake.clone();
        let reboot = reboot.clone();
        let r = e.hooked_runner(
            Mode::Apply,
            Box::new(move || {
                let mut f = fake.lock().unwrap();
                *f = match name {
                    "boot" => f.clone().with_fact_answers([(FactQuery::BootId, reboot)]),
                    "hostname" => {
                        let mut t = f.clone();
                        t.hostname = "elsewhere.test".to_string();
                        t
                    }
                    _ => f.clone().without_boot_id(),
                };
            }),
        );
        let out = r.process_once().unwrap();
        assert_eq!(outcome_state(&out, &d), "failed", "{name}: {:?}", out);
        let res = e.result(&d).expect("a result");
        let t = res.to_string();
        assert!(t.contains(want), "{name}: {t}");
        assert!(t.contains("nothing was changed"), "{name}: {t}");
        assert!(!t.contains(MARKER), "{name}: content leaked");
        // The apply engine refused before it ran: no resource result.
        assert!(!t.contains("\"resources\""), "{name}: {t}");
        assert_eq!(e.applies(), 1, "{name}");
        // The approval is spent: another pass does not run it again.
        assert!(r.process_once().unwrap().is_empty(), "{name}");
    }
    // The preflight re-plan itself cannot read boot.id: mismatch, no apply.
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    {
        let mut f = e.write_fake.lock().unwrap();
        *f = f.clone().without_boot_id();
    }
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "mismatch", "{:?}", out);
    assert_eq!(e.applies(), 0);
    assert!(e.state(&d).to_string().contains("snapshot_host_unproven"));
}

// ---------------------------------------------------------------------------
// v1.18.0 AB1 through the tunnel (request `/3`, approval body `/4`): the
// request tool, the approver and the runner bind the same per-resource
// applied content; the runner checks it before each resource.
// ---------------------------------------------------------------------------

/// The request binds, per record, the applied and inputs digests inside the
/// change digest; the request and body schemas say so.
#[test]
fn ab1_tunnel_records_bind_the_applied_content() {
    let e = env();
    let id = e.request();
    let ctx = e.approver(super::now());
    let p = approve::prepare(&ctx, &id, None).unwrap();
    assert_eq!(p.request.schema, "sinter-operate-request/3");
    assert_eq!(p.body["schema"], "sinter-approval/4");
    for r in &p.request.hosts[0].resources {
        let a = r.observed["applied_digest"].as_str().unwrap();
        assert!(super::is_hex(a, 64), "{}", r.id);
        assert!(super::is_hex(
            r.observed["inputs_digest"].as_str().unwrap(),
            64
        ));
        // The change digest covers them.
        let mut shown = json!({
            "id": r.id, "type": r.type_, "class": r.class,
            "desired": r.desired, "observed": r.observed, "steps": r.steps,
        });
        assert_eq!(super::plan::change_digest(&shown), r.change_digest);
        shown["observed"]["applied_digest"] = json!("0".repeat(64));
        assert_ne!(super::plan::change_digest(&shown), r.change_digest);
    }
}

/// The approver refuses a request whose resource ran in the plan without a
/// determined applied content (the runner would never run it) and a
/// malformed binding, before anything is signed.
#[test]
fn ab1_tunnel_the_approver_refuses_an_undetermined_or_malformed_binding() {
    for (name, value, want) in [
        (
            "null",
            J::Null,
            "approval_unusable: app-conf: undeterminable",
        ),
        (
            "upper",
            json!("A".repeat(64)),
            "the per-resource binding is malformed (applied_digest)",
        ),
    ] {
        let e = env();
        let mut req = e.forge_request("app.yaml", None, None);
        let r = &mut req.hosts[0].resources[0];
        r.observed["applied_digest"] = value;
        let shown = json!({
            "id": r.id, "type": r.type_, "class": r.class,
            "desired": r.desired, "observed": r.observed, "steps": r.steps,
        });
        r.change_digest = super::plan::change_digest(&shown);
        e.store_request(&req);
        let ctx = e.approver(super::now());
        let m = match approve::prepare(&ctx, &req.request_id, None) {
            Ok(_) => panic!("{name}: prepared"),
            Err(er) => er.message,
        };
        assert!(m.contains(want), "{name}: {m}");
        assert!(std::fs::read_dir(e.file("approvals"))
            .unwrap()
            .next()
            .is_none());
    }
}

/// Owner §6.4 through the tunnel (several resources, a mismatch in the
/// middle, an external change between the runner's re-plan and its
/// apply): `app-extra` was approved without a change; the host changes it
/// before the apply. `app-conf` is applied, `app-extra` is refused before
/// any change of it; the run is `failed`, the result and the ledger name
/// what was changed and what was not run, without any content.
#[test]
fn ab1_tunnel_runner_refuses_mid_run_and_keeps_completed_and_unrun_apart() {
    let e = env();
    for f in [&e.read_fake, &e.write_fake] {
        let mut t = f.lock().unwrap();
        *t = t.clone().with_fs_file("/etc/app/extra.conf", "x=1\n");
    }
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let fake = e.write_fake.clone();
    let r = e.hooked_runner(
        Mode::Apply,
        Box::new(move || {
            let mut f = fake.lock().unwrap();
            *f = f
                .clone()
                .with_fs_file("/etc/app/extra.conf", "x=changed-elsewhere\n");
        }),
    );
    let out = r.process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "failed", "{:?}", out);
    // O-1: both resources were announced and are terminal (one applied,
    // one refused before its change): the stage count, not a success count.
    assert_eq!(
        e.state(&d)["current"],
        json!({"host": "web01", "done": 2, "total": 2, "resource": null})
    );
    let res = e.result(&d).expect("a result");
    let m = &res["hosts"][0]["report"]["approved_plan_mismatch"];
    assert_eq!(m["resource"], "app-extra", "{res}");
    assert_eq!(m["category"], "no_change_approved", "{res}");
    assert_eq!(m["changed"], json!(["app-conf"]), "{res}");
    assert_eq!(m["not_run"], json!(["app-extra"]), "{res}");
    let t = res.to_string();
    assert!(
        !t.contains("changed-elsewhere") && !t.contains(MARKER),
        "{t}"
    );
    assert!(e.ledger_text().contains("\"approved_plan_mismatch\""));
    assert_eq!(e.ledger_count("mismatch"), 1);
    // The approval is spent.
    assert!(r.process_once().unwrap().is_empty());
}

/// L3S1-L2: the tunnel's resolved-variables digest (`/2`) carries the type
/// of every nested value; the display digest (`/1`) does not and is
/// unchanged.
#[test]
fn ab1_tunnel_resolved_vars_digest_is_typed_at_every_depth() {
    let d = |v: &str| {
        let r = format!("version: 1\nvars:\n  x:\n    value: {v}\nresources:\n  - id: a\n    type: file\n    with: {{ path: /etc/app/a, content: y }}\n");
        let m = super::plan::load_for_host("app.yaml", &r, None, "web01").unwrap();
        (
            super::plan::resolved_vars_digest(None, "app.yaml", "web01", &m).unwrap(),
            crate::varsresolve::resolved_vars_digest(
                None,
                "app.yaml",
                "web01",
                &m,
                crate::varsresolve::SensitiveValues::Omitted,
            ),
        )
    };
    let (typed_float, display_float) = d("[1.5]");
    let (typed_str, display_str) = d("[\"1.5\"]");
    assert_eq!(display_float, display_str, "/1 keeps its known collision");
    assert_ne!(typed_float, typed_str, "/2 tells them apart");
    let (a, _) = d("{ k: 1 }");
    let (b, _) = d("{ k: \"1\" }");
    assert_ne!(a, b);
}

/// A recipe whose condition reads `facts.cpu.count`, true for any count the
/// tests use: only the inputs digest tells two counts apart.
const AB1_CPU_RECIPE: &str = "version: 1\nresources:\n  - id: app-conf\n    type: file\n    when: facts.cpu.count >= 1\n    with:\n      path: /etc/app/app.conf\n      content: \"x\\n\"\n";

fn cpu_answer(n: &str) -> (crate::facts::FactQuery, crate::executor::Output) {
    (
        crate::facts::FactQuery::CpuCount,
        crate::executor::Output {
            completion: crate::executor::Completion::Exited(0),
            stdout: format!("{n}\n").into_bytes(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        },
    )
}

/// AB1-M2 (b) (independent audit AUDIT-AB1-STAGE2, mutant MZ): through the
/// tunnel, the facts a resource reads are bound by its inputs digest, even
/// where the condition and the applied content stay the same. A fact that
/// changed between the request and the runner's re-plan is a mismatch and
/// nothing is applied; the same fact runs (the control).
#[test]
fn ab1_m2_tunnel_facts_a_resource_reads_are_bound() {
    for (name, at_request, at_run, want) in [
        ("same", "2", "2", "succeeded"),
        ("changed", "2", "4", "mismatch"),
    ] {
        let e = env_with(true, "", AB1_CPU_RECIPE);
        {
            let mut f = e.read_fake.lock().unwrap();
            *f = f.clone().with_fact_answers([cpu_answer(at_request)]);
        }
        {
            let mut f = e.write_fake.lock().unwrap();
            *f = f.clone().with_fact_answers([cpu_answer(at_run)]);
        }
        let id = e.request();
        let d = e.sign(&id, &e.key).unwrap();
        let out = e.runner().process_once().unwrap();
        assert_eq!(outcome_state(&out, &d), want, "{name}: {:?}", out);
        if want == "mismatch" {
            assert_eq!(e.applies(), 0, "{name}: no apply engine was started");
            assert_eq!(e.state(&d)["mismatch"]["resources"], json!(["app-conf"]));
        }
    }
}

/// AB1-M2 (c): the tunnel's typed resolved-variables digest
/// (`sinter-resolved-vars/2`) changes with a variable's schema (the value
/// unchanged) and when an optional variable goes from Absent to a value.
#[test]
fn ab1_m2_tunnel_resolved_vars_digest_binds_schema_and_absent() {
    let recipe = |port_max: &str| {
        format!(
            "version: 1\nvars:\n  port: {{ type: int, min: 1, max: {port_max}, value: 8080 }}\n  sub: {{ type: string, format: name, optional: true }}\nresources:\n  - id: a\n    type: file\n    with: {{ path: /etc/app/a, content: \"{{{{ vars.sub ?? 'none' }}}}:{{{{ vars.port }}}}\" }}\n"
        )
    };
    let d = |text: &str, vars: Option<(&str, &str)>| {
        let m = super::plan::load_for_host("app.yaml", text, vars, "web01")
            .unwrap_or_else(|e| panic!("{}", e.message));
        super::plan::resolved_vars_digest(None, "app.yaml", "web01", &m).unwrap()
    };
    let base = d(&recipe("65535"), None);
    assert_eq!(base, d(&recipe("65535"), None), "deterministic");
    assert_ne!(base, d(&recipe("65534"), None), "the schema narrowed");
    assert_ne!(
        base,
        d(
            &recipe("65535"),
            Some(("app.vars.yaml", "version: 1\nvars:\n  sub: web\n"))
        ),
        "an Absent optional variable given a value"
    );
}

// ---------------------------------------------------------------------------
// v1.18.0 R0 (Owner decision OD-2 plan A): the public run result that
// `sinter_get_run` reads never shows the value of `boot.id`; the full
// (Owner-only) result, the approval binding and SR1 are unchanged.
// ---------------------------------------------------------------------------

/// A recipe whose condition reads `boot.id` (no diff carries the value).
const BOOT_RECIPE: &str = "version: 1\nresources:\n  - id: app-conf\n    type: file\n    when: facts.boot.id != \"\"\n    with:\n      path: /etc/app/app.conf\n      content: \"greeting=r0-boot\\n\"\n";

fn boot_records(result: &J) -> Vec<J> {
    result["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|h| {
            h["report"]["fact_records"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .filter(|r| r["name"] == "boot.id")
        .collect()
}

#[test]
fn r0_get_run_withholds_a_referenced_boot_id_and_the_full_result_keeps_it() {
    let e = env_with(true, "", BOOT_RECIPE);
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let out = e.runner().process_once().unwrap();
    // The approval bound the facts the resource reads; the runner's check
    // of them passed: the masking changes no digest.
    assert_eq!(outcome_state(&out, &d), "succeeded", "{:?}", out);
    let st = e.mcp();
    let run = e.call(&st, "sinter_get_run", json!({"run_id": &d[..32]}));
    let raw = run["_raw"].as_str().unwrap();
    assert!(!raw.contains(crate::executor::FAKE_BOOT_ID), "{raw}");
    let recs = boot_records(&run["result"]);
    assert_eq!(recs.len(), 1, "{raw}");
    assert_eq!(recs[0]["status"], "ok");
    assert_eq!(recs[0]["value_withheld"], true);
    assert!(recs[0].get("value").is_none());
    // The stored public file itself has no value either.
    let t =
        std::fs::read_to_string(e.file(&format!("runs/{}/public/result.json", &d[..32]))).unwrap();
    assert!(!t.contains(crate::executor::FAKE_BOOT_ID));
    // The full result (Owner only, never read through MCP) keeps it.
    let full =
        std::fs::read_to_string(e.file(&format!("runs/{}/full/result.json", &d[..32]))).unwrap();
    assert!(full.contains(crate::executor::FAKE_BOOT_ID));
}

#[test]
fn r0_get_run_masks_a_result_stored_with_the_value() {
    let e = env_with(true, "", BOOT_RECIPE);
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    assert_eq!(
        outcome_state(&e.runner().process_once().unwrap(), &d),
        "succeeded"
    );
    // A result as an earlier build stored it: the value in the record.
    let p = e.file(&format!("runs/{}/public/result.json", &d[..32]));
    let mut v: J = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    for h in v["hosts"].as_array_mut().unwrap() {
        for r in h["report"]["fact_records"].as_array_mut().unwrap() {
            if r["name"] == "boot.id" {
                r.as_object_mut().unwrap().remove("value_withheld");
                r["value"] = json!(crate::executor::FAKE_BOOT_ID);
            }
        }
    }
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    let st = e.mcp();
    let run = e.call(&st, "sinter_get_run", json!({"run_id": &d[..32]}));
    let raw = run["_raw"].as_str().unwrap();
    assert!(!raw.contains(crate::executor::FAKE_BOOT_ID), "{raw}");
    let recs = boot_records(&run["result"]);
    assert_eq!(recs[0]["value_withheld"], true, "{raw}");
}

#[test]
fn r0_the_boot_id_the_runner_reads_only_for_sr1_is_never_listed() {
    // RECIPE does not reference boot.id: the preflight re-plan reads it to
    // prove the host (SR1) and the apply checks it, but no result lists it.
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    assert_eq!(
        outcome_state(&e.runner().process_once().unwrap(), &d),
        "succeeded"
    );
    let st = e.mcp();
    let run = e.call(&st, "sinter_get_run", json!({"run_id": &d[..32]}));
    let raw = run["_raw"].as_str().unwrap();
    assert!(boot_records(&run["result"]).is_empty(), "{raw}");
    assert!(!raw.contains("\"boot.id\""), "{raw}");
    assert!(!raw.contains(crate::executor::FAKE_BOOT_ID), "{raw}");
    let full =
        std::fs::read_to_string(e.file(&format!("runs/{}/full/result.json", &d[..32]))).unwrap();
    assert!(!full.contains(crate::executor::FAKE_BOOT_ID), "{full}");
}

#[test]
fn r0_a_referenced_boot_id_still_binds_the_host_and_the_boot() {
    use crate::executor::{Completion, Output};
    use crate::facts::FactQuery;
    let reboot = Output {
        completion: Completion::Exited(0),
        stdout: b"11111111-2222-4333-8444-555555555555\n".to_vec(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    };
    for (name, want) in [
        ("boot", "snapshot_host_changed: the target rebooted"),
        (
            "hostname",
            "snapshot_host_changed: the target's hostname differs",
        ),
    ] {
        let e = env_with(true, "", BOOT_RECIPE);
        let id = e.request();
        let d = e.sign(&id, &e.key).unwrap();
        let fake = e.write_fake.clone();
        let reboot = reboot.clone();
        let r = e.hooked_runner(
            Mode::Apply,
            Box::new(move || {
                let mut f = fake.lock().unwrap();
                *f = match name {
                    "boot" => f.clone().with_fact_answers([(FactQuery::BootId, reboot)]),
                    _ => {
                        let mut t = f.clone();
                        t.hostname = "elsewhere.test".to_string();
                        t
                    }
                };
            }),
        );
        let out = r.process_once().unwrap();
        assert_eq!(outcome_state(&out, &d), "failed", "{name}: {:?}", out);
        let t = e.result(&d).expect("a result").to_string();
        assert!(t.contains(want), "{name}: {t}");
        assert!(t.contains("nothing was changed"), "{name}: {t}");
        assert!(!t.contains("11111111-2222"), "{name}: {t}");
    }
}

/// v1.18.0 MIG-E3/E4: the restore-only fields are classified explicitly in
/// the tunnel policy, never passed as unknown keys. `on_conflict` is
/// accepted only as the literal `replace`/`refuse`; `password_locked`,
/// `password_aging` and `source_host` are always refused (and a restore
/// recipe's secret references are refused by the existing rule anyway).
#[test]
fn mig_restore_fields_are_classified_by_the_tunnel_policy() {
    let e = env();
    let dir = e.base.join("cli-mig");
    std::fs::create_dir(&dir).unwrap();
    let ctx = e.approver(super::now());
    let tp = ctx.policy.policy.target("web01").unwrap();
    // A literal on_conflict on an allowed file is not refused for it.
    let model = cli_model(
        &dir,
        "a.yaml",
        "version: 1\nresources:\n  - id: app-conf\n    type: file\n    with:\n      path: /etc/app/app.conf\n      content: \"x\\n\"\n      on_conflict: refuse\n",
    );
    let r = super::policy::refusals(&model, "web01", tp);
    assert!(!r.iter().any(|x| x.contains("on_conflict")), "{:?}", r);
    // The user fence fields are refused.
    std::fs::create_dir(dir.join("secrets")).unwrap();
    let id = crate::secrets::generate_identity();
    let ct = crate::secrets::encrypt_to_recipients(b"synthetic", &[id.recipient]).unwrap();
    std::fs::write(dir.join("secrets/pw.age"), ct).unwrap();
    let model = cli_model(
        &dir,
        "u.yaml",
        "version: 1\nresources:\n  - id: u\n    type: user\n    with:\n      name: app\n      password_hash: { secret: secrets/pw.age }\n      password_locked: true\n      password_aging: { last_change: 1, min_days: 0, max_days: 9, warn_days: 7, inactive_days: null, expire_date: null }\n",
    );
    let r = super::policy::refusals(&model, "web01", tp);
    for k in ["password_locked", "password_aging"] {
        assert!(
            r.iter().any(|x| x.starts_with("u: ") && x.contains(k)),
            "{} {:?}",
            k,
            r
        );
    }
    // source_host is refused.
    let model = cli_model(
        &dir,
        "h.yaml",
        &format!(
            "version: 1\nresources:\n  - id: hk\n    type: file\n    with:\n      path: /etc/app/k\n      content: {{ secret: secrets/pw.age }}\n      source_host: {{ ssh_host_key_sha256: \"{}\", machine_id: secrets/pw.age }}\n",
            crate::collect_format::ssh_fingerprint_from_hex(&"ab".repeat(32)).unwrap()
        ),
    );
    let r = super::policy::refusals(&model, "web01", tp);
    assert!(
        r.iter()
            .any(|x| x.starts_with("hk: ") && x.contains("source_host")),
        "{:?}",
        r
    );
}

/// v1.25.0: a caller of the tunnel must not choose which server a host contacts.
#[test]
fn a_download_is_refused_through_the_tunnel() {
    let e = env();
    let dir = e.base.join("cli-url");
    std::fs::create_dir(&dir).unwrap();
    let ctx = e.approver(super::now());
    let tp = ctx.policy.policy.target("web01").unwrap();
    let model = cli_model(
        &dir,
        "d.yaml",
        &format!(
            "version: 1\nresources:\n  - id: d\n    type: file\n    with:\n      path: /etc/app/app.conf\n      url: https://dl.example.com/x\n      sha256: \"{}\"\n",
            "ab".repeat(32)
        ),
    );
    let r = super::policy::refusals(&model, "web01", tp);
    assert!(
        r.iter().any(|x| x.starts_with("d: url is refused")),
        "{:?}",
        r
    );
    let model = cli_model(
        &dir,
        "u.yaml",
        &format!(
            "version: 1\nresources:\n  - id: u\n    type: directory\n    with:\n      path: /opt/app-1\n      archive: /opt/a.tar\n      sha256: \"{}\"\n",
            "ab".repeat(32)
        ),
    );
    let r = super::policy::refusals(&model, "web01", tp);
    assert!(
        r.iter().any(|x| x.starts_with("u: archive is refused")),
        "{:?}",
        r
    );
}

// ---------------------------------------------------------------------------
// B-D1 (Owner #83): a signed cancellation of an approval that is not running
// is never lost to a storage failure, a crash or a replay. Once it is
// accepted, the approval is never claimed; while it is not finished, no
// approval is claimed (fail closed); finishing it is retried until done.
// ---------------------------------------------------------------------------

fn run_state(e: &Env, d: &str) -> Option<J> {
    let store = e.open();
    let runs = store.dir(layout::RUNS).unwrap();
    super::runs::read_public(&runs, &e.acc, &d[..32])
        .ok()
        .map(|x| x.0)
}

/// The approval cannot be spent (ENOSPC/EACCES before the `cancelled` used
/// marker exists): nothing is claimed in that pass, and the next pass
/// finishes the cancellation instead of claiming the approval.
#[test]
fn bd1_cancel_spend_failure_never_lets_the_approval_run() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    put_cancel(&e.file("approvals"), &valid_cancel(&d, &e.key2));
    let mut r = e.runner();
    r.faults.cancel_spend_fail = true;
    let _ = r.process_once();
    assert_eq!(
        e.applies(),
        0,
        "a cancellation that failed to be recorded must not let the approval run"
    );
    assert_eq!(e.ledger_count("claimed"), 0);
    // The failure is gone: the next pass finishes the cancellation.
    r.faults.cancel_spend_fail = false;
    let _ = r.process_once();
    let _ = r.process_once();
    assert_eq!(e.applies(), 0, "the cancelled approval must never run");
    assert_eq!(e.ledger_count("claimed"), 0);
    let st = run_state(&e, &d).expect("the cancellation is recorded");
    assert_eq!(st["state"], "cancelled");
    assert_eq!(st["claimed"], false);
    assert!(e.ledger_count("cancelled") >= 1);
}

/// The approval was spent but its run record could not be written: the
/// approval never runs, and the record is completed by a later pass.
#[test]
fn bd1_cancel_record_failure_is_completed_later() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    put_cancel(&e.file("approvals"), &valid_cancel(&d, &e.key2));
    let mut r = e.runner();
    r.faults.cancel_record_fail = true;
    let _ = r.process_once();
    assert_eq!(e.applies(), 0);
    r.faults.cancel_record_fail = false;
    let _ = r.process_once();
    assert_eq!(e.applies(), 0);
    let st = run_state(&e, &d).expect("the cancellation record is completed");
    assert_eq!(st["state"], "cancelled");
    assert!(
        e.ledger_count("cancelled") >= 1,
        "the ledger records the cancellation"
    );
}

/// The ledger could not be written: the cancellation stays effective and its
/// ledger event is written by a later pass.
#[test]
fn bd1_cancel_ledger_failure_is_completed_later() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    put_cancel(&e.file("approvals"), &valid_cancel(&d, &e.key2));
    let mut r = e.runner();
    r.faults.cancel_ledger_fail = true;
    let _ = r.process_once();
    assert_eq!(e.applies(), 0);
    r.faults.cancel_ledger_fail = false;
    let _ = r.process_once();
    assert_eq!(e.applies(), 0);
    assert_eq!(run_state(&e, &d).expect("recorded")["state"], "cancelled");
    assert!(
        e.ledger_count("cancelled") >= 1,
        "the ledger event is not lost"
    );
}

/// The single-use marker of the cancellation could not be created after the
/// approval was spent: a later pass finishes it once; replays change nothing.
#[test]
fn bd1_cancel_nonce_marker_failure_and_replays_are_idempotent() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    put_cancel(&e.file("approvals"), &valid_cancel(&d, &e.key2));
    let mut r = e.runner();
    r.faults.cancel_nonce_fail = true;
    let _ = r.process_once();
    assert_eq!(e.applies(), 0);
    r.faults.cancel_nonce_fail = false;
    let _ = r.process_once();
    let n = e.ledger_count("cancelled");
    assert!(n >= 1);
    // Done: further passes (the same cancellation files are still there)
    // add nothing and never claim.
    let _ = r.process_once();
    let _ = r.process_once();
    assert_eq!(
        e.ledger_count("cancelled"),
        n,
        "a finished cancellation is not processed again"
    );
    assert_eq!(e.applies(), 0);
    assert_eq!(e.ledger_count("claimed"), 0);
    assert_eq!(run_state(&e, &d).expect("recorded")["state"], "cancelled");
}

/// The runner "dies" after spending the approval for a cancellation, before
/// the run record: after a restart the startup sweep does not call it
/// claimed_no_run, the cancellation is finished, and nothing runs.
#[test]
fn bd1_restart_after_cancel_spend_finishes_the_cancellation() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    put_cancel(&e.file("approvals"), &valid_cancel(&d, &e.key2));
    let mut r = e.runner();
    r.faults.cancel_record_fail = true;
    let _ = r.process_once();
    drop(r);
    let r2 = e.runner();
    let swept = r2.sweep().unwrap();
    assert!(
        swept.iter().all(|(_, s)| s != "claimed_no_run"),
        "a cancellation is not a claim: {swept:?}"
    );
    let _ = r2.process_once();
    assert_eq!(e.applies(), 0);
    assert_eq!(e.ledger_count("claimed"), 0);
    let st = run_state(&e, &d).expect("recorded");
    assert_eq!(st["state"], "cancelled");
    assert_eq!(st["claimed"], false);
}

/// #84: the runner dies while spending the approval for a cancellation,
/// after the `cancelled` marker's temporary file is written and before the
/// marker is published. No used marker exists, so after a restart the sweep
/// reports nothing, the cancellation is finished as `cancelled` (never
/// "ignored" as if a claim had won), and the approval never runs.
#[test]
fn bd1_crash_while_spending_leaves_no_partial_marker() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    put_cancel(&e.file("approvals"), &valid_cancel(&d, &e.key2));
    let mut r = e.runner();
    r.faults.cancel_spend_crash = true;
    let _ = r.process_once();
    assert_eq!(e.applies(), 0);
    assert!(
        !e.file(&format!("used/{}", d)).exists(),
        "no used marker may exist before it is complete"
    );
    drop(r);
    let r2 = e.runner();
    let swept = r2.sweep().unwrap();
    assert!(swept.is_empty(), "nothing was claimed: {swept:?}");
    let _ = r2.process_once();
    let _ = r2.process_once();
    assert_eq!(e.applies(), 0, "the cancelled approval must never run");
    assert_eq!(e.ledger_count("claimed"), 0);
    assert_eq!(e.ledger_count("cancel_ignored"), 0);
    let st = run_state(&e, &d).expect("recorded");
    assert_eq!(st["state"], "cancelled");
    assert_eq!(st["claimed"], false);
    assert_eq!(
        std::fs::read(e.file(&format!("used/{}", d))).unwrap(),
        b"cancelled"
    );
}

/// #85 §5: the claim and the cancellation of one approval compete for the
/// same `used/<digest>` entry (claim: O_EXCL create; cancellation: exclusive
/// link of a complete file). When the claim won, a later cancellation never
/// replaces its marker, never records the run as cancelled and changes
/// nothing; replays of it stay ignored.
#[test]
fn bd1_cancellation_after_the_claim_never_replaces_the_claim_marker() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    let r = e.runner();
    let _ = r.process_once();
    assert_eq!(e.applies(), 1);
    assert_eq!(e.ledger_count("claimed"), 1);
    let marker = e.file(&format!("used/{}", d));
    let claimed = std::fs::read(&marker).unwrap();
    assert_ne!(claimed, b"cancelled");
    put_cancel(&e.file("approvals"), &valid_cancel(&d, &e.key2));
    let _ = r.process_once();
    let _ = r.process_once();
    assert_eq!(
        std::fs::read(&marker).unwrap(),
        claimed,
        "claim marker kept"
    );
    assert!(e.ledger_count("cancel_ignored") >= 1);
    assert_eq!(e.ledger_count("cancelled"), 0);
    assert_eq!(e.applies(), 1, "nothing ran again");
    assert_ne!(run_state(&e, &d).expect("recorded")["state"], "cancelled");
    let leftovers: Vec<_> = std::fs::read_dir(e.file("used"))
        .unwrap()
        .filter_map(|x| x.ok())
        .map(|x| x.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "no temporary file left: {leftovers:?}"
    );
}

/// #84: a real file-system error, no injected fault: the used directory is
/// made immutable (`chflags uchg`; its mode is unchanged, so the store's
/// layout check still accepts it) and the kernel refuses every new entry
/// (EPERM) while a cancellation spends the approval. Nothing is claimed while
/// it lasts; once the flag is cleared the cancellation is finished and the
/// approval never runs. macOS only (Linux needs root for `chattr +i`).
#[cfg(target_os = "macos")]
#[test]
fn bd1_real_fs_error_while_spending_never_lets_the_approval_run() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    put_cancel(&e.file("approvals"), &valid_cancel(&d, &e.key2));
    let used = e.file("used");
    let flag = |f: &str| {
        let ok = std::process::Command::new("/usr/bin/chflags")
            .arg(f)
            .arg(&used)
            .status()
            .unwrap()
            .success();
        assert!(ok, "chflags {f}");
    };
    let r = e.runner();
    flag("uchg");
    let probe = std::fs::write(used.join("probe"), b"x");
    let _ = r.process_once();
    let _ = r.process_once();
    flag("nouchg");
    assert!(probe.is_err(), "the immutable flag must refuse new entries");
    assert_eq!(
        e.applies(),
        0,
        "nothing may run while the cancellation is pending"
    );
    assert_eq!(e.ledger_count("claimed"), 0);
    assert!(!e.file(&format!("used/{}", d)).exists());
    let _ = r.process_once();
    let _ = r.process_once();
    assert_eq!(e.applies(), 0, "the cancelled approval must never run");
    assert_eq!(e.ledger_count("claimed"), 0);
    let st = run_state(&e, &d).expect("recorded");
    assert_eq!(st["state"], "cancelled");
    assert_eq!(st["claimed"], false);
}

/// #84 A1: the refusal marker is durable but the run record could not be
/// written: the approval never runs, and a later pass completes the record
/// so that the approval is shown as refused (not approved or queued).
#[test]
fn a1_refusal_record_failure_is_completed_later() {
    let e = env();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    // A snapshot that no longer matches its digest is refused.
    std::fs::write(e.file(&format!("approvals/{}.json", d)), b"{}").unwrap();
    let mut r = e.runner();
    r.faults.refusal_record_fail = true;
    let _ = r.process_once();
    assert_eq!(e.applies(), 0);
    assert!(run_state(&e, &d).is_none(), "the record failed");
    r.faults.refusal_record_fail = false;
    let _ = r.process_once();
    assert_eq!(e.applies(), 0, "a refused approval never runs");
    assert_eq!(e.ledger_count("claimed"), 0);
    let st = run_state(&e, &d).expect("the refusal record is completed");
    assert_eq!(st["state"], "refused");
    assert!(e.ledger_count("refused") >= 1);
}

/// #84 A3, before publication: a real ledger fault (the approver ledger ends
/// with a partial line, which every append refuses) stops the signing
/// before anything is published, with a plain error.
#[test]
fn a3_ledger_fault_before_publication_publishes_nothing() {
    let e = env();
    let id = e.request();
    drop(e.approver(super::now())); // creates approver-state/
    let ledger = e.base.join("approver-state/approver-ledger.jsonl");
    let mut t = std::fs::read(&ledger).unwrap_or_default();
    t.extend_from_slice(b"{\"partial");
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&ledger)
            .unwrap();
        std::io::Write::write_all(&mut f, &t).unwrap();
    }
    let er = e.sign(&id, &e.key).expect_err("the ledger append fails");
    assert!(!er.message.contains("WAS PUBLISHED"), "{}", er.message);
    assert_eq!(published_approvals(&e).len(), 0);
    let _ = e.runner().process_once();
    assert_eq!(e.applies(), 0);
}

/// #84 A3, after publication (injected fault: the `approved` append fails
/// once the snapshot and signature are published): the approver is told
/// that the approval WAS published and will run unless cancelled, never a
/// plain failure, and the runner does run it.
#[test]
fn a3_published_approval_with_ledger_failure_is_reported_as_published() {
    let e = env();
    let id = e.request();
    super::approve::FAIL_APPROVED_APPEND.with(|f| f.set(true));
    let r = e.sign(&id, &e.key);
    super::approve::FAIL_APPROVED_APPEND.with(|f| f.set(false));
    let er = r.expect_err("the ledger append fails");
    assert!(er.message.contains("WAS PUBLISHED"), "{}", er.message);
    assert!(
        er.message.contains("unless it is cancelled"),
        "{}",
        er.message
    );
    let published = published_approvals(&e);
    assert_eq!(published.len(), 1, "{published:?}");
    assert!(er.message.contains(&published[0]), "{}", er.message);
    // An approver who retries anyway (whatever signing again answers) never
    // makes the request run twice: one run per request (§11 M-3).
    let _ = e.sign(&id, &e.key);
    let r = e.runner();
    let _ = r.process_once();
    let _ = r.process_once();
    assert_eq!(
        e.applies(),
        1,
        "the published approval runs once, as the message says"
    );
}

fn published_approvals(e: &Env) -> Vec<String> {
    std::fs::read_dir(e.file("approvals"))
        .unwrap()
        .filter_map(|x| x.ok())
        .map(|x| x.file_name().to_string_lossy().into_owned())
        .filter(|n| n.len() == 69 && n.ends_with(".json"))
        .map(|n| n[..64].to_string())
        .collect()
}

/// B-D2 (Owner #83): a run record that cannot be read is shown as unknown,
/// never as "queued" (MCP) or "approved" (approver list), and is listed.
#[test]
fn bd2_unreadable_run_record_is_unknown_not_queued_or_approved() {
    let e = env();
    let st = e.mcp();
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    // Before any run: queued (MCP) / approved (approver).
    let g = e.call(&st, "sinter_get_request", json!({"request_id": id}));
    assert!(g["status"].as_str().unwrap().starts_with("queued"), "{g}");
    let listed = |e: &Env| -> String {
        let l = super::approve::list(&e.approver(super::now())).unwrap();
        l.iter()
            .find(|x| x["request_id"] == id.as_str())
            .map(|x| x["state"].as_str().unwrap_or("").to_string())
            .unwrap_or_default()
    };
    assert_eq!(listed(&e), "approved");
    let out = e.runner().process_once().unwrap();
    assert_eq!(outcome_state(&out, &d), "succeeded");
    // The run's public state becomes unreadable (corrupt).
    let sp = e.file(&format!("runs/{}/public/state.json", &d[..32]));
    std::fs::write(&sp, b"{ not json").unwrap();
    let g = e.call(&st, "sinter_get_request", json!({"request_id": id}));
    let s = g["status"].as_str().unwrap();
    assert!(
        s.starts_with("unknown"),
        "MCP status must be unknown, got {s}"
    );
    assert!(!s.starts_with("queued"));
    assert!(
        listed(&e).starts_with("unknown"),
        "approver list: {}",
        listed(&e)
    );
    let runs = e.call(&st, "sinter_list_runs", json!({}));
    assert!(
        runs["runs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["run_id"] == d[..32]
                && r["state"].as_str().unwrap_or("").starts_with("unknown")),
        "{runs}"
    );
    // A request whose re-approval depends on the unreadable run is refused
    // (fail closed), not approved again.
    assert!(e.sign(&id, &e.key).is_err());
}

#[test]
fn c1_operate_discover_and_tools_list_are_stale_and_private() {
    let e = env();
    let st = e.mcp();
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": crate::mcp::modern::MODERN_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "0"}
    });
    let modern = |id: i64, m: &str| json!({"jsonrpc":"2.0","id":id,"method":m,"params":{"_meta": meta.clone()}});
    for m in ["server/discover", "tools/list"] {
        let f = crate::mcp::process_frame(modern(1, m), &st);
        let r = &f.last().unwrap()["result"];
        assert_eq!(r["ttlMs"], 0, "{m}: {r}");
        assert_eq!(r["cacheScope"], "private", "{m}: {r}");
    }
    // The tool definitions themselves are the same in both eras: only the
    // modern envelope carries cache fields.
    let modern_tools =
        crate::mcp::process_frame(modern(2, "tools/list"), &st)[0]["result"]["tools"].clone();
    let legacy_tools =
        crate::mcp::process_frame(json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}), &st)[0]
            ["result"]["tools"]
            .clone();
    assert_eq!(modern_tools, legacy_tools);
    assert_eq!(
        modern_tools.as_array().unwrap().len(),
        8 + tools::NAMES.len()
    );
    let writes: Vec<&str> = modern_tools
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["annotations"]["readOnlyHint"] == false)
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        writes,
        [
            "sinter_request_apply",
            "sinter_withdraw_request",
            "sinter_request_cancel"
        ]
    );
}

// ---------------------------------------------------------------------------
// v1.22.0 track g: small safety fixes (V1171-L3 / §47 HANDLER-UNIT-ALLOW,
// §59.2 command class, V117-L13 host lock spelling)
// ---------------------------------------------------------------------------

/// The policy of `web01` with `extra` appended to its table (for example
/// `services = [...]`).
fn g_target_policy(extra: &str) -> super::policy::TargetPolicy {
    let d = tempfile::tempdir().unwrap();
    let text = policy_text(d.path(), true, extra);
    Policy::parse(text.as_bytes())
        .unwrap()
        .policy
        .target("web01")
        .unwrap()
        .clone()
}

/// A recipe with one allowed `file` that notifies a `service` handler of
/// unit `unit`.
fn g_handler_recipe(unit: &str) -> String {
    format!(
        "version: 1\nresources:\n  - id: app-conf\n    type: file\n    with:\n      path: /etc/app/app.conf\n      content: \"x=1\\n\"\n    notify: [h]\nhandlers:\n  - id: h\n    service: {}\n    action: restart\n",
        unit
    )
}

/// HANDLER-UNIT-ALLOW (V1171-L3): a `service` handler whose unit is not in
/// the target's `services` allow-list is refused through the tunnel, like a
/// `service` resource of that unit. Before v1.22.0 only command, plugin and
/// sensitive handlers were refused, so a recipe could restart any unit.
#[test]
fn g1_service_handler_unit_outside_the_allow_list_is_refused() {
    let m = super::plan::load_for_host("a.yaml", &g_handler_recipe("sshd"), None, "web01").unwrap();
    // No services allowed at all.
    let r = super::policy::refusals(&m, "web01", &g_target_policy(""));
    assert!(
        r.iter()
            .any(|x| x == "handler h: service sshd is not in the allow-list of target web01"),
        "{:?}",
        r
    );
    // Another unit allowed: still refused.
    let r = super::policy::refusals(
        &m,
        "web01",
        &g_target_policy("services = [\"app.service\", \"app\"]\n"),
    );
    assert!(
        r.iter().any(|x| x.contains("handler h: service sshd")),
        "{:?}",
        r
    );
}

/// The same handler with its unit in the allow-list is accepted (the
/// existing handler rules still apply: nothing else is refused here).
#[test]
fn g1_service_handler_unit_in_the_allow_list_is_accepted() {
    let m = super::plan::load_for_host("a.yaml", &g_handler_recipe("app"), None, "web01").unwrap();
    let r = super::policy::refusals(&m, "web01", &g_target_policy("services = [\"app\"]\n"));
    assert!(r.is_empty(), "{:?}", r);
    // Exact match only: `app.service` does not allow `app`, and a prefix
    // or a different case is not a match.
    for allowed in ["app.service", "ap", "App", "app*"] {
        let r = super::policy::refusals(
            &m,
            "web01",
            &g_target_policy(&format!("services = [\"{}\"]\n", allowed)),
        );
        assert!(
            r.iter()
                .any(|x| x.contains("handler h: service app is not in the allow-list")),
            "{} {:?}",
            allowed,
            r
        );
    }
}

/// End to end: the request tool refuses such a recipe before any approval
/// can exist (the approver and the runner share `refusals`).
#[test]
fn g1_request_with_an_unlisted_handler_unit_is_refused() {
    let e = env_with(true, "", &g_handler_recipe("sshd"));
    let st = e.mcp();
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": ["web01"]}),
    );
    assert_eq!(v["_is_error"], true, "{}", v);
    let text = v["_raw"].as_str().unwrap();
    assert!(
        text.contains("handler h: service sshd is not in the allow-list"),
        "{}",
        text
    );
    assert!(std::fs::read_dir(e.file("requests"))
        .map(|mut d| d.next().is_none())
        .unwrap_or(true));
}

/// §59.2 / v1.21.0 N-2: a `command` resource is `high`. It stays refused
/// through the tunnel first and independent of its class.
#[test]
fn g5_command_resource_is_high_and_still_refused() {
    let text = "version: 1\nresources:\n  - id: c\n    type: command\n    with:\n      program: /bin/true\n";
    let m = super::plan::load_for_host("a.yaml", text, None, "web01").unwrap();
    assert_eq!(super::policy::class_of(&m.resources[0]), "high");
    let tp = g_target_policy("");
    let r = super::policy::refusals(&m, "web01", &tp);
    assert!(
        r.iter()
            .any(|x| x.contains("command resources are never run through the tunnel")),
        "{:?}",
        r
    );
}

/// V117-L13: the lock key is the pinned host key only. The SSH user, the
/// target name and the store do not change it, so two names of one host
/// with the same pin share one lock.
#[test]
fn g4_lock_key_ignores_user_target_name_and_store() {
    let mk = |user: &str, target: &str| {
        Executor::parse(
            format!(
                "runner_id = \"0123456789abcdef0123456789abcdef\"\nwrite_key = \"/k\"\nwrite_key_sha256 = \"{}\"\nknown_hosts = \"/kh\"\n[targets.{}]\nhost = \"db.example\"\nssh_user = \"{}\"\nhost_key_sha256 = \"{}\"\n",
                "b".repeat(64),
                target,
                user,
                HOST_KEY
            )
            .as_bytes(),
        )
        .unwrap()
    };
    let a = mk("w1", "db");
    let b = mk("w2", "db-alias");
    let body_a = json!({"targets":[{"name":"db","host_key_sha256":HOST_KEY}]});
    let body_b = json!({"targets":[{"name":"db-alias","host_key_sha256":HOST_KEY}]});
    assert_eq!(
        super::hostlock::keys_for(&body_a, &a),
        super::hostlock::keys_for(&body_b, &b)
    );
    assert_eq!(
        super::hostlock::keys_for(&body_a, &a),
        vec![HOST_KEY.to_string()]
    );
}

/// V117-L13: spellings of one host name that name the same DNS name (case,
/// one trailing dot of an absolute name) are compared as one name, so two
/// different pins for them are a conflict (refused) instead of two
/// unrelated lock keys.
#[test]
fn g4_pin_conflicts_see_through_trailing_dot_and_case() {
    let a = "a".repeat(64);
    let c = "c".repeat(64);
    let pin = |target: &str, host: &str, sha: &str| super::hostlock::Pin {
        store: "s".into(),
        target: target.into(),
        host: host.into(),
        port: 22,
        host_key_sha256: sha.into(),
    };
    let mk = |host: &str, sha: &str, t: &str| {
        Executor::parse(
            format!(
                "runner_id = \"0123456789abcdef0123456789abcdef\"\nwrite_key = \"/k\"\nwrite_key_sha256 = \"{}\"\nknown_hosts = \"/kh\"\n[targets.{}]\nhost = \"{}\"\nssh_user = \"w\"\nhost_key_sha256 = \"{}\"\n",
                "b".repeat(64),
                t,
                host,
                sha
            )
            .as_bytes(),
        )
        .unwrap()
    };
    let mut pins = super::hostlock::pins_of("s1", &mk("db.example", &a, "x"));
    pins.extend(super::hostlock::pins_of("s2", &mk("DB.Example.", &c, "y")));
    assert_eq!(
        super::hostlock::pin_conflict_pairs(&pins),
        vec![(0, 1)],
        "{:?}",
        pins
    );
    // The same key under both spellings is no conflict.
    let mut pins = super::hostlock::pins_of("s1", &mk("db.example", &a, "x"));
    pins.extend(super::hostlock::pins_of("s2", &mk("db.example.", &a, "y")));
    assert!(super::hostlock::pin_conflict_pairs(&pins).is_empty());
    // Different hosts and different ports stay apart (a port can lead to
    // another machine).
    let pins = vec![pin("x", "db.example", &a), pin("y", "db2.example", &c)];
    assert!(super::hostlock::pin_conflict_pairs(&pins).is_empty());
}

/// V117-L13: an executor target host that can never be a connection name
/// (`user@host`, whitespace, a leading `-`) is refused when executor.toml
/// is read, with the same rule as an inventory address, instead of being a
/// separate pin spelling that fails only at connection time.
#[test]
fn g4_executor_host_with_user_or_whitespace_is_refused() {
    for host in [
        "w@db.example",
        "db .example",
        "-oProxyCommand=x",
        "db.example\\t",
    ] {
        let t = format!(
            "runner_id = \"0123456789abcdef0123456789abcdef\"\nwrite_key = \"/k\"\nwrite_key_sha256 = \"{}\"\nknown_hosts = \"/kh\"\n[targets.t]\nhost = \"{}\"\nssh_user = \"w\"\nhost_key_sha256 = \"{}\"\n",
            "b".repeat(64),
            host,
            HOST_KEY
        );
        let e = Executor::parse(t.as_bytes()).unwrap_err().message;
        assert!(
            e.contains("target t") && e.contains("host"),
            "{host:?}: {e}"
        );
    }
    // A plain name and an IPv4 literal still parse.
    for host in ["db.example", "192.0.2.10", "db.example."] {
        let t = format!(
            "runner_id = \"0123456789abcdef0123456789abcdef\"\nwrite_key = \"/k\"\nwrite_key_sha256 = \"{}\"\nknown_hosts = \"/kh\"\n[targets.t]\nhost = \"{}\"\nssh_user = \"w\"\nhost_key_sha256 = \"{}\"\n",
            "b".repeat(64),
            host,
            HOST_KEY
        );
        assert!(Executor::parse(t.as_bytes()).is_ok(), "{host}");
    }
}

// ---------------------------------------------------------------------------
// v1.21.1 R1 (Owner instruction, item 5): a refusal for sensitivity names the
// attribute paths that cause it, never a value, a secret reference or a
// variable name; the refusal itself and its exit are unchanged.
// ---------------------------------------------------------------------------

const R1_CANARY: &str = "r1-synthetic-canary-value";

fn r1_refusal(r: &[String], id: &str) -> String {
    let hits: Vec<&String> = r
        .iter()
        .filter(|x| x.starts_with(&format!("{id}: ")) && x.contains("sensitive resources"))
        .collect();
    assert_eq!(hits.len(), 1, "{:?}", r);
    hits[0].clone()
}

fn r1_no_secret(m: &str) {
    for s in [R1_CANARY, "secrets/pw.age", "db_pw", "tok_x", "vars."] {
        assert!(!m.contains(s), "{s} shown: {m}");
    }
}

#[test]
fn r1_sensitive_refusal_names_the_attribute_paths_only() {
    let e = env();
    let dir = e.base.join("cli-r1-causes");
    std::fs::create_dir(&dir).unwrap();
    std::fs::create_dir(dir.join("secrets")).unwrap();
    let id = crate::secrets::generate_identity();
    let ct = crate::secrets::encrypt_to_recipients(b"synthetic", &[id.recipient]).unwrap();
    std::fs::write(dir.join("secrets/pw.age"), ct).unwrap();
    let ctx = e.approver(super::now());
    let tp = ctx.policy.policy.target("web01").unwrap();
    let head = format!(
        "version: 1\nvars:\n  db_pw: {{ value: {R1_CANARY}, sensitive: true }}\n  tok_x: {{ value: {R1_CANARY}2, sensitive: true }}\n  plain: {{ value: ok }}\nresources:\n"
    );
    // single: a secret reference in content
    let m = cli_model(&dir, "a.yaml", &format!("{head}  - id: a\n    type: file\n    with:\n      path: /etc/app/a.conf\n      content: {{ secret: secrets/pw.age }}\n"));
    let s = r1_refusal(&super::policy::refusals(&m, "web01", tp), "a");
    assert!(
        s.contains("(caused by: content is a secret reference)"),
        "{s}"
    );
    r1_no_secret(&s);
    // single: sensitive: true
    let m = cli_model(&dir, "b.yaml", &format!("{head}  - id: b\n    type: file\n    sensitive: true\n    with: {{ path: /etc/app/b.conf, content: x }}\n"));
    let s = r1_refusal(&super::policy::refusals(&m, "web01", tp), "b");
    assert!(
        s.contains("(caused by: sensitive: true is declared)"),
        "{s}"
    );
    // multiple and nested: env entries and a list item, but not the plain one
    let m = cli_model(&dir, "c.yaml", &format!("{head}  - id: c\n    type: package\n    with:\n      name: app\n      state: present\n      env:\n        DB_PASSWORD: \"{{{{ vars.db_pw }}}}\"\n        PLAIN: \"{{{{ vars.plain }}}}\"\n        TOKEN: \"x-{{{{ vars.tok_x }}}}\"\n"));
    let s = r1_refusal(&super::policy::refusals(&m, "web01", tp), "c");
    assert!(
        s.contains("env.DB_PASSWORD reads a sensitive variable"),
        "{s}"
    );
    assert!(s.contains("env.TOKEN reads a sensitive variable"), "{s}");
    assert!(!s.contains("PLAIN"), "{s}");
    r1_no_secret(&s);
    // when
    let m = cli_model(&dir, "w.yaml", &format!("{head}  - id: w\n    type: file\n    when: \"vars.db_pw == 'x'\"\n    with: {{ path: /etc/app/w.conf, content: x }}\n"));
    let s = r1_refusal(&super::policy::refusals(&m, "web01", tp), "w");
    assert!(s.contains("when reads a sensitive variable"), "{s}");
    r1_no_secret(&s);
}

/// The MCP request tool carries the same text as the policy (one source),
/// with the refusal and no request stored as before.
#[test]
fn r1_sensitive_refusal_reaches_mcp_unchanged_and_without_values() {
    let recipe = format!(
        "version: 1\nvars:\n  db_pw: {{ value: {R1_CANARY}, sensitive: true }}\nresources:\n  - id: app-conf\n    type: file\n    with:\n      path: /etc/app/app.conf\n      content: \"pw={{{{ vars.db_pw }}}}\\n\"\n"
    );
    let e = env_with(true, "", &recipe);
    let (st, contacts) = e.mcp_counting();
    let v = e.call(
        &st,
        "sinter_request_apply",
        json!({"recipe": "app.yaml", "targets": ["web01"]}),
    );
    assert_eq!(v["_is_error"], true, "{}", v);
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("app-conf: sensitive resources and secret references are refused"),
        "{msg}"
    );
    assert!(
        msg.contains("(caused by: content reads a sensitive variable)"),
        "{msg}"
    );
    r1_no_secret(&v.to_string());
    assert_eq!(e.requests_stored(), 0, "no request stored");
    assert_eq!(*contacts.lock().unwrap(), 0, "no host contacted");
}

// ---------------------------------------------------------------------------
// v1.22.0: selinux_boolean is refused through the tunnel before its own
// review, whatever the target's allow-list says, and its class is high.
// ---------------------------------------------------------------------------

const SEBOOL_RECIPE: &str = "version: 1\nresources:\n  - id: b\n    type: selinux_boolean\n    with:\n      name: httpd_can_network_connect\n      value: true\n";

#[test]
fn selinux_boolean_is_refused_through_the_tunnel_even_when_allowed() {
    let e = env_with(true, "", SEBOOL_RECIPE);
    let mut ctx = e.approver(super::now());
    let tp = ctx.policy.policy.targets.get_mut("web01").unwrap();
    tp.resource_types = ["file", "directory", "selinux_boolean"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    tp.paths = vec!["/**".into()];
    let tp = tp.clone();
    // The tunnel's loader refuses the type first (the MCP manifest
    // boundary) ...
    let e = super::plan::load_for_host("a.yaml", SEBOOL_RECIPE, None, "web01").unwrap_err();
    assert!(e.message.contains("selinux_boolean"), "{}", e.message);
    // ... and the policy refuses it on its own (defence in depth), whatever
    // the allow-list says.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.yaml");
    std::fs::write(&path, SEBOOL_RECIPE).unwrap();
    let m = crate::model::load_model(&path).unwrap();
    let r = super::policy::refusals(&m, "web01", &tp);
    assert_eq!(r.len(), 1, "{:?}", r);
    assert!(
        r[0].contains("selinux_boolean is refused through the tunnel"),
        "{:?}",
        r
    );
    assert_eq!(super::policy::class_of(&m.resources[0]), "high");
    // Not allowed by the target either: still refused, naming the type.
    let mut narrow = tp.clone();
    narrow.resource_types = vec!["file".to_string()];
    let r = super::policy::refusals(&m, "web01", &narrow);
    assert!(r.iter().any(|x| x.contains("selinux_boolean")), "{:?}", r);
}

// ---------------------------------------------------------------------------
// v1.22.0 P2A-04 / P2A-05: `service.masked`, `user.comment` and the user lock
// and aging without `password_hash` through the tunnel
// ---------------------------------------------------------------------------

/// The target policy of `e` widened to `service` (`app.service` only) and
/// `user`, so only the rules under test decide.
fn p2a_policy(e: &Env) -> super::policy::TargetPolicy {
    let mut tp = e
        .approver(super::now())
        .policy
        .policy
        .target("web01")
        .unwrap()
        .clone();
    tp.resource_types = vec![
        "file".into(),
        "directory".into(),
        "service".into(),
        "user".into(),
    ];
    tp.services = vec!["app.service".into()];
    tp
}

/// P2A-05: a declared `masked` (either value) classes the service high and
/// keeps it under the `services` allow-list (exact match); without it the
/// class and refusals are what they were.
#[test]
fn p2a05_masked_service_is_high_and_held_to_the_service_allow_list() {
    let e = env();
    let dir = e.base.join("cli-p2a05");
    std::fs::create_dir(&dir).unwrap();
    let tp = p2a_policy(&e);
    for (file, with, class) in [
        ("a.yaml", "name: app.service, state: stopped", "low"),
        ("b.yaml", "name: app.service, masked: true", "high"),
        (
            "c.yaml",
            "name: app.service, masked: true, state: stopped, enabled: false",
            "high",
        ),
        ("d.yaml", "name: app.service, masked: false", "high"),
    ] {
        let model = cli_model(
            &dir,
            file,
            &format!(
                "version: 1\nresources:\n  - id: s\n    type: service\n    with: {{ {} }}\n",
                with
            ),
        );
        assert_eq!(
            super::policy::class_of(&model.resources[0]),
            class,
            "{file}"
        );
        let r = super::policy::refusals(&model, "web01", &tp);
        assert!(r.is_empty(), "{file}: {:?}", r);
    }
    // Another unit is refused by the allow-list, masked or not.
    for with in [
        "name: other.service, masked: true",
        "name: other.service, masked: false",
    ] {
        let model = cli_model(
            &dir,
            "e.yaml",
            &format!(
                "version: 1\nresources:\n  - id: s\n    type: service\n    with: {{ {} }}\n",
                with
            ),
        );
        let r = super::policy::refusals(&model, "web01", &tp);
        assert!(
            r.iter()
                .any(|x| x.contains("service is not in the allow-list of target web01")),
            "{with}: {:?}",
            r
        );
    }
    // Masking an SSH unit never reaches the tunnel: a load error.
    let p = dir.join("f.yaml");
    std::fs::write(
        &p,
        "version: 1\nresources:\n  - id: s\n    type: service\n    with: { name: sshd, masked: true }\n",
    )
    .unwrap();
    let err = crate::model::load_model(&p).unwrap_err().message;
    assert!(err.contains("masking the SSH unit"), "{err}");
}

/// P2A-04: `comment` is benign: allowed wherever the `user` is (class
/// unchanged: `user` is high as a type), and it does not lift any user rule.
/// The lock and aging stay refused through the tunnel also without
/// `password_hash` (never weakened).
#[test]
fn p2a04_comment_is_allowed_and_lock_aging_stay_refused() {
    let e = env();
    let dir = e.base.join("cli-p2a04");
    std::fs::create_dir(&dir).unwrap();
    let tp = p2a_policy(&e);
    let model = cli_model(
        &dir,
        "a.yaml",
        "version: 1\nresources:\n  - id: u\n    type: user\n    with: { name: app, comment: \"App service, ops\" }\n",
    );
    assert_eq!(super::policy::class_of(&model.resources[0]), "high");
    let r = super::policy::refusals(&model, "web01", &tp);
    assert!(r.is_empty(), "{:?}", r);
    // A comment does not make a privileged group or shell acceptable.
    let model = cli_model(
        &dir,
        "b.yaml",
        "version: 1\nresources:\n  - id: u\n    type: user\n    with: { name: app, comment: ok, groups: [wheel] }\n",
    );
    let r = super::policy::refusals(&model, "web01", &tp);
    assert!(
        r.iter().any(|x| x.contains("privileged group wheel")),
        "{:?}",
        r
    );
    for with in [
        "password_locked: true",
        "password_aging: { max_days: 90 }",
        "password_locked: false, password_aging: { expire_date: 20500 }",
        "expires: never",
    ] {
        let model = cli_model(
            &dir,
            "c.yaml",
            &format!(
                "version: 1\nresources:\n  - id: u\n    type: user\n    with: {{ name: app, {} }}\n",
                with
            ),
        );
        let r = super::policy::refusals(&model, "web01", &tp);
        for k in ["password_locked", "password_aging", "expires"] {
            if with.contains(k) {
                assert!(
                    r.iter().any(|x| x.starts_with("u: ")
                        && x.contains(k)
                        && x.contains("refused through the tunnel")),
                    "{with}: {k}: {:?}",
                    r
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// v1.25.0: what the tunnel side may cause, learn or widen
// ---------------------------------------------------------------------------

#[test]
fn a_tool_call_without_an_id_records_nothing() {
    let e = env();
    let st = e.mcp();
    let note = json!({"jsonrpc": "2.0", "method": "tools/call", "params": {
        "name": "sinter_request_apply",
        "arguments": {"recipe": "app.yaml", "targets": ["web01"]}}});
    for frame in [note.clone(), json!([note])] {
        assert!(crate::mcp::process_frame(frame, &st).is_empty());
    }
    let n = std::fs::read_dir(e.file("requests")).unwrap().count();
    assert_eq!(n, 0, "a message nobody gets an answer to made a request");
    // The same call with an id is recorded.
    e.request();
}

#[test]
fn errors_of_the_operate_tools_name_no_directory_of_the_controller() {
    use std::os::unix::fs::PermissionsExt;
    let e = env();
    let st = e.mcp();
    let base = e.base.display().to_string();
    let id = "0".repeat(32);
    let clean = |v: &J| {
        assert_eq!(v["_is_error"], true, "{v}");
        let raw = v["_raw"].as_str().unwrap();
        assert!(!raw.contains(&base), "{raw}");
    };
    // A published file with a wrong mode, and one that is a link.
    let p = e.file("../recipes/app.yaml");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", e.file("../recipes/link.yaml")).unwrap();
    for name in ["app.yaml", "link.yaml", "absent.yaml"] {
        clean(&e.call(&st, "sinter_get_recipe", json!({"name": name})));
        clean(&e.call(
            &st,
            "sinter_request_apply",
            json!({"recipe": name, "targets": ["web01"]}),
        ));
    }
    // Records that do not exist, and a store that lost its directories.
    let calls = [
        ("sinter_get_request", json!({"request_id": id})),
        ("sinter_get_run", json!({"run_id": id})),
        ("sinter_withdraw_request", json!({"request_id": id})),
    ];
    for (tool, args) in &calls {
        clean(&e.call(&st, tool, args.clone()));
    }
    for d in ["requests", "runs"] {
        std::fs::rename(e.file(d), e.file(&format!("{d}.gone"))).unwrap();
    }
    for (tool, args) in &calls {
        clean(&e.call(&st, tool, args.clone()));
    }
    clean(&e.call(&st, "sinter_list_requests", json!({})));
    clean(&e.call(&st, "sinter_list_runs", json!({})));
}

#[test]
fn a_recipe_with_sensitive_values_is_not_returned() {
    let e = env();
    let st = e.mcp();
    let put = |name: &str, text: &str| {
        std::fs::write(e.file(&format!("../recipes/{name}")), text).unwrap();
    };
    put(
        "var.yaml",
        "version: 1\nvars:\n  token: { value: synthetic-marker-7, sensitive: true }\nresources: []\n",
    );
    put(
        "res.toml",
        "version = 1\n[[resources]]\nid = \"f\"\ntype = \"file\"\nsensitive = true\n[resources.with]\npath = \"/etc/app/s\"\ncontent = \"synthetic-marker-7\"\n",
    );
    put("broken.yaml", "vars: [synthetic-marker-7\n");
    for name in ["var.yaml", "res.toml", "broken.yaml"] {
        let v = e.call(&st, "sinter_get_recipe", json!({"name": name}));
        assert_eq!(v["_is_error"], true, "{name}");
        assert!(!v["_raw"].as_str().unwrap().contains("synthetic-marker"));
    }
    // An ordinary recipe, and one that says `sensitive: false`, are.
    put(
        "open.yaml",
        "version: 1\nvars:\n  a: { value: x, sensitive: false }\nresources: []\n",
    );
    for name in ["app.yaml", "open.yaml"] {
        let v = e.call(&st, "sinter_get_recipe", json!({"name": name}));
        assert_eq!(v["_is_error"], false, "{name}: {v}");
    }
    // The documented limit: a plain secret nobody marked cannot be recognised.
    put(
        "plain.yaml",
        "version: 1\nvars:\n  password: { value: synthetic-marker-7 }\nresources: []\n",
    );
    let v = e.call(&st, "sinter_get_recipe", json!({"name": "plain.yaml"}));
    assert!(v["_raw"].as_str().unwrap().contains("synthetic-marker-7"));
}

#[test]
fn cancel_wishes_for_unknown_runs_are_limited() {
    let e = env();
    let st = e.mcp();
    let wish = |n: usize| {
        e.call(
            &st,
            "sinter_request_cancel",
            json!({"run_id": format!("{n:032x}")}),
        )
    };
    for n in 0..100 {
        assert_eq!(wish(n)["_is_error"], false, "{n}");
    }
    assert_eq!(wish(100)["_is_error"], true);
    assert_eq!(std::fs::read_dir(e.file("requests")).unwrap().count(), 100);
    // A repeated wish and a wish for a real run still work.
    assert_eq!(wish(7)["_is_error"], false);
    let id = e.request();
    let d = e.sign(&id, &e.key).unwrap();
    e.runner().process_once().unwrap();
    let v = e.call(&st, "sinter_request_cancel", json!({"run_id": &d[..32]}));
    assert_eq!(v["_is_error"], false, "{v}");
}

#[test]
fn the_policy_and_the_request_tool_take_no_approval_mode() {
    for key in ["mode = \"auto\"", "approval_mode = \"auto\""] {
        let text = policy_text(Path::new("/srv/recipes"), true, "");
        assert!(super::policy::Policy::parse(text.as_bytes()).is_ok());
        for section in ["[approval]\n", "[operate]\n", "[targets.web01]\n"] {
            let bad = text.replacen(section, &format!("{section}{key}\n"), 1);
            assert_ne!(bad, text);
            assert!(
                super::policy::Policy::parse(bad.as_bytes()).is_err(),
                "{section}{key}"
            );
        }
    }
    let e = env();
    let st = e.mcp();
    for (k, v) in [
        ("mode", json!("auto")),
        ("approval", json!({"mode": "auto"})),
        ("approve", json!(true)),
    ] {
        let mut args = json!({"recipe": "app.yaml", "targets": ["web01"]});
        args[k] = v;
        let r = e.call(&st, "sinter_request_apply", args);
        assert_eq!(r["_is_error"], true, "{k}: {r}");
    }
    assert_eq!(std::fs::read_dir(e.file("requests")).unwrap().count(), 0);
}

/// `approval.mode: auto` everywhere a local `sinter apply` would find it (the
/// working directory, the user settings, the environment) approves nothing on
/// the tunnel's path. The body runs in a child process of this test, because
/// the working directory and the environment belong to a whole process.
#[test]
fn auto_mode_approves_nothing_on_the_tunnel_path() {
    const CHILD: &str = "SINTER_TEST_AUTO_MODE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("config/sinter");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(cfg.join("config.toml"), "[approval]\nmode = \"auto\"\n").unwrap();
        std::fs::write(
            d.path().join("sinter.yaml"),
            "version: 1\napproval:\n  mode: auto\n",
        )
        .unwrap();
        let o = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "operate::tests::auto_mode_approves_nothing_on_the_tunnel_path",
                "--nocapture",
            ])
            .current_dir(d.path())
            .env(CHILD, "1")
            .env("XDG_CONFIG_HOME", d.path().join("config"))
            .env("SINTER_MODE", "auto")
            .env("SINTER_APPROVAL_MODE", "auto")
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(
            o.status.success(),
            "{out}{}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(out.contains("1 passed"), "the child ran no test: {out}");
        return;
    }
    // The setting is really in force here for the local command.
    use crate::approval_mode as local;
    let mode = local::effective(None, None, false).unwrap().mode;
    assert_eq!(mode, local::Mode::Auto);
    let e = env();
    // A request alone never runs.
    let id = e.request();
    assert!(e.runner().process_once().unwrap().is_empty());
    // The approver is asked, and "no" signs nothing.
    let ctx = e.approver(super::now());
    let p = approve::prepare(&ctx, &id, None).unwrap();
    let mut asked = 0;
    let r = approve::sign(&ctx, &p, &e.key, |_, _| {
        asked += 1;
        Ok(false)
    });
    assert!(r.is_err());
    assert_eq!(asked, 1);
    assert_eq!(std::fs::read_dir(e.file("approvals")).unwrap().count(), 0);
    // An approval without a signature is refused.
    let d = publish_raw(&e, &id, None, |_| {});
    expect_refused(&e, &d, "refused", "no signature");
}

/// Only `sinter serve` depends on an outside service (the tunnel's own). The
/// MCP server and Tunnel Apply name none, so neither needs one.
#[test]
fn the_mcp_server_and_tunnel_apply_name_no_outside_service() {
    fn walk(p: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(p).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
            } else {
                out.push(p);
            }
        }
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&src, &mut files);
    let mut seen = 0;
    for f in files {
        let rel = f.strip_prefix(&src).unwrap().display().to_string();
        if !(rel.starts_with("mcp") || rel.starts_with("operate/")) || rel.contains("tests") {
            continue;
        }
        seen += 1;
        let text = std::fs::read_to_string(&f).unwrap().to_lowercase();
        // Product code only: a file's own test module, always its last item, may
        // hold an example address (the test that a download is refused does).
        let text = match text.split_once("\n#[cfg(test)]\nmod tests {") {
            Some((product, tests)) => {
                assert!(tests.trim_end().ends_with("\n}") && tests.matches("\n}\n").count() <= 1);
                product
            }
            None => text.as_str(),
        };
        for word in [
            "https://",
            "http://",
            "openai.com",
            "tunnel-client",
            "cloudflare",
        ] {
            assert!(!text.contains(word), "{rel}: {word}");
        }
    }
    assert!(seen > 10, "{seen}");
}
