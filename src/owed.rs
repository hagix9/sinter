//! Handlers that are owed: a resource was changed, and the handler it
//! notifies has not run (docs/design/v1.24.0/handler-reconvergence.md,
//! DESIGN §74). An apply under the lock of the host records on the host what
//! it is about to change and removes the entry when the handler succeeded. A
//! later apply finds what is left and makes up for it.
//!
//! An entry decides only *that* a handler is owed. What runs is the handler
//! of the present recipe, and without an entry nothing runs. It holds digests
//! and fixed words: no path, unit, argument or content.
//!
//! The script is the constant [`SCRIPT`] under the limited exception of
//! DESIGN §20: never built at run time, every value an argument, its SHA-256
//! pinned by a test.

use crate::engine::{Engine, Mode};
use crate::error::{Result, SinterError};
use crate::executor::{Completion, ExecRequest, Output};
use crate::ir::HandlerKind;
use crate::model::{FrozenHandler, FrozenResource};
use crate::result::{
    Change, Disposition, Execution, HandlerOutcomeState, HandlerResult, ResourceResult,
    Verification,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// The shell that runs the script.
pub const PROGRAM: &str = "/bin/sh";
/// The script text (a constant of the binary).
pub const SCRIPT: &str = concat!(include_str!("ondisk.sh"), include_str!("owed.sh"));
/// SHA-256 of [`SCRIPT`], pinned by a test: the script is reviewed as a whole.
pub const SCRIPT_SHA256: &str = "4120e0228228a06670178256c89851e4165716380a7ac76694ec04e0394e2335";
/// Where root's entries are.
pub const ROOT_DIR: &str = "/var/lib/sinter/owed";
/// `error.code`: what is owed on the host cannot be read or recorded.
pub const UNKNOWN: &str = "handlers_owed_unknown";

/// The type of the audit finding.
pub const CHECK: &str = "owed_handler";
/// Observed where the host can keep no record for this account.
const NO_RECORD: &str = "no record";

/// Whether an audit finding (its type and what was observed) says that a
/// handler is owed, or may be: such an audit never ends with exit 0.
pub(crate) fn is_open(kind: &str, observed: &str) -> bool {
    kind == CHECK && observed != NO_RECORD
}

/// The command of one operation of the script.
pub(crate) fn request(home: &str, op: &[&str]) -> ExecRequest {
    let account = format!("{}/.sinter-owed/host", home.trim_end_matches('/'));
    let mut req = ExecRequest::new(PROGRAM).args(
        [
            "-c",
            SCRIPT,
            "sh",
            "/usr/sbin:/usr/bin:/sbin:/bin",
            "/proc",
            "/etc/machine-id",
            ROOT_DIR,
            &account,
        ]
        .iter()
        .chain(op)
        .copied(),
    );
    req.env = crate::resources::baseline_env(home.to_string());
    req
}

/// The arguments as the command log records them (see `fsbackup`).
pub fn loggable_arg(arg: &str) -> Option<String> {
    (arg == SCRIPT).then(|| format!("[owed.sh sha256:{SCRIPT_SHA256}]"))
}

/// One entry on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub run: String,
    pub boot: String,
    /// `owed`: the change was made and verified. Otherwise `intent`: it may
    /// have been made.
    pub made: bool,
    pub kind: String,
    pub action: String,
    pub definition: String,
    /// The service's `InvocationID` right after the change.
    pub invocation: Option<String>,
    /// The resources (digests) it stands for, of which at least one may have
    /// been changed. Empty: the one that its key names.
    pub covers: Vec<String>,
}

const PREFIX: &str = "SINTER-OWED ";

fn hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn word(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn is_key(s: &str) -> bool {
    s.split_once('-')
        .is_some_and(|(a, b)| hex(a, 32) && hex(b, 32))
}

/// Read the answer to `list`: the boot id and every entry. `None`: not a
/// complete answer of the script.
pub fn parse_list(text: &str) -> Option<(String, BTreeMap<String, Entry>)> {
    let mut lines = text.strip_suffix('\n')?.split('\n');
    let boot = lines.next()?.strip_prefix(PREFIX)?.strip_prefix("BOOT ")?;
    let mut entries = BTreeMap::new();
    let mut end = None;
    for l in lines {
        if end.is_some() {
            return None;
        }
        let f: Vec<&str> = l.strip_prefix(PREFIX)?.split(' ').collect();
        match f[..] {
            ["ENTRY", key, run, at, state, kind, action, definition, invocation, ref covers @ ..] =>
            {
                let ok = is_key(key)
                    && word(run)
                    && word(at)
                    && matches!(state, "intent" | "owed")
                    && word(kind)
                    && word(action)
                    && hex(definition, 64)
                    && (invocation == "-" || hex(invocation, 32))
                    && covers.iter().all(|c| hex(c, 32));
                let e = Entry {
                    run: run.into(),
                    boot: at.into(),
                    made: state == "owed",
                    kind: kind.into(),
                    action: action.into(),
                    definition: definition.into(),
                    invocation: (invocation != "-").then(|| invocation.into()),
                    covers: covers.iter().map(|c| c.to_string()).collect(),
                };
                if !ok || entries.insert(key.to_string(), e).is_some() {
                    return None;
                }
            }
            ["OK", n] => end = Some(n.parse::<usize>().ok()?),
            _ => return None,
        }
    }
    (word(boot) && end == Some(entries.len())).then(|| (boot.to_string(), entries))
}

/// Why an operation did not succeed: one word of the script, else a fixed
/// text. Never the raw output.
pub(crate) fn failure(out: &Output) -> Option<String> {
    if out.completion == Completion::Exited(0) && !out.stdout_truncated {
        return None;
    }
    let err = String::from_utf8_lossy(&out.stderr);
    Some(
        match (
            &out.completion,
            err.trim_end().rsplit_once("REJECT: ").map(|(_, w)| w),
        ) {
            (Completion::Exited(3), Some(w)) if word(w) => w.to_string(),
            // It succeeded, but not all of its answer could be taken.
            (Completion::Exited(0), _) => format!(
                "its answer is longer than the {} KiB that are read",
                crate::executor::MAX_CAPTURE / 1024
            ),
            (Completion::Exited(n), _) => format!("exit status {n}"),
            _ => "the command did not end normally".to_string(),
        },
    )
}

/// What became of an entry in this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// Plan: apply will run the handler.
    Due,
    /// The handler ran and succeeded; the entry is gone.
    MadeUp,
    /// The service has started since the change; the entry is gone (plan:
    /// apply will remove it).
    NotNeeded,
    /// Still owed.
    Kept,
}

impl Fate {
    pub fn label(self) -> &'static str {
        match self {
            Fate::Due => "due",
            Fate::MadeUp => "made_up_for",
            Fate::NotNeeded => "not_needed",
            Fate::Kept => "kept",
        }
    }
}

/// One owed handler in the report. `None` ids: this recipe has no such
/// resource or handler, and the entry holds no name. A handler without a
/// resource: the entry stands for all resources that notify it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Which entry on the host it is about. Not reported.
    pub(crate) key: String,
    pub resource: Option<String>,
    pub handler: Option<String>,
    /// The run that made the change.
    pub run: String,
    pub fate: Fate,
    pub why: String,
}

/// What a run found out about owed handlers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Why it could not be read what is owed on the host.
    pub unknown: Option<String>,
    /// Why this run neither read nor recorded anything.
    pub not_recorded: Option<String>,
    pub entries: Vec<Item>,
}

impl Report {
    pub fn notable(&self) -> bool {
        *self != Report::default()
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "state": match (&self.unknown, &self.not_recorded) {
                (Some(_), _) => "unknown",
                (_, Some(_)) => "not_recorded",
                _ => "known",
            },
            "reason": self.unknown.as_ref().or(self.not_recorded.as_ref()),
            "entries": self.entries.iter().map(|i| serde_json::json!({
                "resource": i.resource,
                "handler": i.handler,
                "run": i.run,
                "result": i.fate.label(),
                "reason": i.why,
            })).collect::<Vec<_>>(),
        })
    }

    /// Whether the next apply makes up for this handler, as far as it finds
    /// the resource as declared then.
    pub fn is_owed(&self, handler: &str) -> bool {
        self.entries
            .iter()
            .any(|i| i.fate == Fate::Kept && i.handler.as_deref() == Some(handler))
    }

    /// The lines of the text report, without the handlers it names as pending
    /// (`pending`) and still owes.
    pub fn lines(&self, pending: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(w) = &self.unknown {
            out.push(format!(
                "not known: the record on the host cannot be read ({w})"
            ));
        }
        if let Some(w) = &self.not_recorded {
            out.push(format!("not recorded and not looked for: {w}"));
        }
        let named = |i: &&Item| {
            i.fate == Fate::Kept && i.handler.as_ref().is_some_and(|h| pending.contains(h))
        };
        for i in self.entries.iter().filter(|i| !named(i)) {
            let what = match (&i.handler, &i.resource) {
                (Some(h), Some(r)) => format!("{h} (for {r})"),
                (Some(h), None) => format!("{h} (for resources that notify it)"),
                (None, Some(r)) => format!("a handler of {r}"),
                _ => "a handler of another recipe".to_string(),
            };
            let result = match i.fate {
                Fate::Due => "apply will run it",
                Fate::MadeUp => "made up for",
                Fate::NotNeeded => "not needed any more",
                Fate::Kept => "still owed",
            };
            out.push(format!("{what}, since run {}: {result}; {}", i.run, i.why));
        }
        out
    }
}

/// An entry to write: its key, the resources it stands for, the handler.
struct Pair {
    key: String,
    covers: Vec<String>,
    handler: FrozenHandler,
}

/// The state of one run.
#[derive(Debug, Clone, Default)]
pub(crate) struct Ledger {
    /// The run id in new entries; empty when nothing is written.
    run: String,
    unknown: Option<String>,
    not_recorded: Option<String>,
    /// `--allow-no-host-lock`: go on where the host has no identity to keep
    /// an ordinary account's entries under.
    may_go_without: bool,
    boot: String,
    /// What is on the host, as far as this run knows.
    entries: BTreeMap<String, Entry>,
    /// Entries found at the start.
    found: BTreeMap<String, Entry>,
    /// Entries whose resource is as declared, in resource order.
    candidates: Vec<String>,
    /// Entries this run's changes made.
    changed: BTreeSet<String>,
    /// key -> (resource id, handler id) of what this recipe notifies. No
    /// resource: an entry for every resource that notifies the handler.
    pairs: BTreeMap<String, (Option<String>, String)>,
    /// Handlers that several resources of this recipe notify, with these.
    shared: BTreeMap<String, Vec<String>>,
    /// Entries to be written before the first change of the present resource.
    ahead: Vec<String>,
    /// Entries that are on the host as `intent` of this run. They cover every
    /// further change of the run.
    open: BTreeSet<String>,
    /// Those of `open` with a change whose end is not known to be good. It may
    /// still be going on, so they stay `intent`: no start cancels them.
    unsure: BTreeSet<String>,
    items: Vec<Item>,
    /// Why an entry that is left is still there.
    kept: BTreeMap<String, String>,
    /// Entries that are left although nothing is owed for them any more: only
    /// their removal failed.
    settled: BTreeSet<String>,
}

impl Ledger {
    pub(crate) fn writing(run: &str, may_go_without: bool) -> Self {
        Ledger {
            run: run.to_string(),
            may_go_without,
            ..Default::default()
        }
    }

    pub(crate) fn not_recorded(why: &str) -> Self {
        Ledger {
            not_recorded: Some(why.to_string()),
            ..Default::default()
        }
    }

    /// Whether this run records and removes entries.
    fn writes(&self) -> bool {
        !self.run.is_empty() && self.unknown.is_none() && self.not_recorded.is_none()
    }
}

fn digest(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p.as_bytes());
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether handlers of this kind are recorded. A `plugin` handler has its own
/// way back (it restores what its reload did not load, DESIGN §38.19).
fn recorded(h: &FrozenHandler) -> bool {
    h.kind != HandlerKind::Plugin
}

/// The digest that tells whether a handler still does what it did. Of a
/// sensitive one only its type and action count: a digest of a short secret
/// could be guessed.
fn definition(h: &FrozenHandler) -> String {
    let mut parts = vec!["handler-1", h.kind.label(), h.action_label()];
    if h.sensitive {
        parts.push("sensitive");
    } else {
        parts.push(&h.service);
        if let Some(c) = &h.command {
            parts.push(&c.program);
            parts.extend(c.args.iter().map(String::as_str));
        }
    }
    digest(&parts)
}

/// What a resource is, independent of its id. A sensitive one is its id: its
/// name could be sensitive.
fn identity(r: &FrozenResource) -> [&str; 3] {
    let name = if r.sensitive || r.derived_sensitive {
        None
    } else {
        r.path
            .as_deref()
            .or(r.package_name.as_deref())
            .or(r.service_name.as_deref())
            .or(r.account_name.as_deref())
    };
    match name {
        Some(n) => [&r.type_, "name", n],
        None => [&r.type_, "id", &r.id],
    }
}

fn key_of(res: &str, handler: &str) -> String {
    format!("{}-{}", res, &digest(&["owed-handler-1", handler])[..32])
}

/// How many resources one entry stands for at most: they are arguments of one
/// command.
const COVERS: usize = 1000;

/// The key beside an entry of the same handler with another definition, which
/// must not be overwritten: only a person can settle that one.
fn key_beside(res: &str, handler: &str, definition: &str) -> String {
    format!(
        "{}-{}",
        res,
        &digest(&["owed-handler-2", handler, definition])[..32]
    )
}

const REDEFINED: &str = "the handler has another definition now, so Sinter does not decide; do what the earlier one did by hand, then remove the entry";

impl Engine {
    /// Let a plan or an audit read what is owed on the host. Not for MCP and
    /// the tunnel: their observations run no shell (DESIGN §74.7), so they do
    /// not know of it.
    pub fn with_owed_handlers(mut self) -> Self {
        if self.opts.mode == Mode::Plan {
            self.owed.get_or_insert_with(Ledger::default);
        }
        self
    }

    /// The part of a key that stands for the resource. Two resources of the
    /// recipe that are the same object are told apart by their ids.
    fn owed_resource(&self, r: &FrozenResource) -> String {
        let me = identity(r);
        let shared = self
            .model
            .resources
            .iter()
            .any(|o| o.id != r.id && identity(o) == me);
        let id = if shared { r.id.as_str() } else { "" };
        digest(&["owed-resource-1", me[0], me[1], me[2], id])[..32].to_string()
    }

    /// The recorded handlers `r` notifies.
    fn owed_handlers(&self, r: &FrozenResource) -> Vec<FrozenHandler> {
        let mut out: Vec<FrozenHandler> = Vec::new();
        for id in &r.notify {
            let Some(h) = self.model.handler_index.get(id) else {
                continue;
            };
            let h = &self.model.handlers[*h];
            if recorded(h) && !out.iter().any(|o| o.id == h.id) {
                out.push(h.clone());
            }
        }
        out
    }

    /// The key of the entry of `h` for the resource part `res`.
    fn owed_key(&self, res: &str, h: &FrozenHandler) -> String {
        let key = key_of(res, &h.id);
        let def = definition(h);
        let other = |l: &Ledger| l.found.get(&key).is_some_and(|e| e.definition != def);
        if self.owed.as_ref().is_some_and(other) {
            return key_beside(res, &h.id, &def);
        }
        key
    }

    /// The entries this run writes for a change of `r`. A handler that several
    /// resources notify has one entry for all of them: what is owed is one run
    /// of it after the last change.
    fn owed_pairs(&self, r: &FrozenResource) -> Vec<Pair> {
        let res = self.owed_resource(r);
        let shared = |h: &str| self.owed.as_ref().and_then(|l| l.shared.get(h));
        self.owed_handlers(r)
            .into_iter()
            .map(|handler| {
                let all = shared(&handler.id).and_then(|all| {
                    let at = all.iter().position(|o| *o == res)?;
                    all.chunks(COVERS).nth(at / COVERS)
                });
                let covers = all.map(<[String]>::to_vec).unwrap_or_default();
                let part = if covers.is_empty() {
                    res.clone()
                } else {
                    let parts: Vec<&str> = ["owed-resources-1"]
                        .into_iter()
                        .chain(covers.iter().map(String::as_str))
                        .collect();
                    digest(&parts)[..32].to_string()
                };
                Pair {
                    key: self.owed_key(&part, &handler),
                    covers,
                    handler,
                }
            })
            .collect()
    }

    /// Read what is owed. An apply that would have to record something and
    /// cannot read the record stops here, before its first change.
    pub(crate) fn owed_start(&mut self) -> Result<()> {
        let Some(l) = &self.owed else { return Ok(()) };
        if l.not_recorded.is_some() {
            return Ok(());
        }
        self.fs.set_stats_scope("handler");
        let answer = match self.fs.owed_list() {
            Err(e) => Err(crate::diff::sanitize_line(&e.message)),
            Ok(out) => match failure(&out) {
                Some(why) => Err(why),
                None => std::str::from_utf8(&out.stdout)
                    .ok()
                    .and_then(parse_list)
                    .ok_or_else(|| "its answer is not understood".to_string()),
            },
        };
        let needed = self.opts.mode == Mode::Apply
            && self
                .model
                .resources
                .iter()
                .any(|r| !self.owed_handlers(r).is_empty());
        let l = self.owed.as_mut().expect("checked above");
        match answer {
            Ok((boot, entries)) => {
                l.boot = boot;
                l.found = entries.clone();
                l.entries = entries;
            }
            Err(why) if needed && why == "no-machine-id" && l.may_go_without => {
                l.not_recorded = Some("the host has no machine id to keep a record under (--allow-no-host-lock), so a handler this run loses is not made up for later".to_string());
            }
            Err(why) if needed => {
                let more = if why == "no-machine-id" {
                    ". Give the host a machine id (systemd-machine-id-setup), or accept that for one run with --allow-no-host-lock"
                } else {
                    ""
                };
                let mut e = SinterError::connect(format!(
                    "{UNKNOWN}: the record of handlers that are owed cannot be read on the host ({why}), so a handler that is lost could not be made up for; nothing was changed{more}"
                ));
                e.code = Some(UNKNOWN);
                return Err(e);
            }
            Err(why) => l.unknown = Some(why),
        }
        let mut shared: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for r in &self.model.resources {
            let res = self.owed_resource(r);
            for h in self.owed_handlers(r) {
                shared.entry(h.id).or_default().push(res.clone());
            }
        }
        shared.retain(|_, all| all.len() > 1);
        self.owed.as_mut().expect("checked above").shared = shared;
        let mut pairs = BTreeMap::new();
        for r in &self.model.resources {
            for p in self.owed_pairs(r) {
                let one = p.covers.is_empty().then(|| r.id.clone());
                pairs.insert(p.key, (one, p.handler.id.clone()));
                for (key, one) in self.owed_found(r, &p.handler) {
                    pairs.insert(key, (one, p.handler.id.clone()));
                }
            }
        }
        self.owed.as_mut().expect("checked above").pairs = pairs;
        Ok(())
    }

    /// The entries of earlier runs for `h` that `r` is meant by, each with the
    /// id of `r` when it is the only one.
    fn owed_found(&self, r: &FrozenResource, h: &FrozenHandler) -> Vec<(String, Option<String>)> {
        let Some(l) = self.owed.as_ref() else {
            return Vec::new();
        };
        let res = self.owed_resource(r);
        let ends = [key_of("", &h.id), key_beside("", &h.id, &definition(h))];
        l.found
            .iter()
            .filter(|(key, _)| ends.iter().any(|e| key.ends_with(e.as_str())))
            .filter_map(|(key, e)| {
                if key.starts_with(&res) {
                    Some((key.clone(), Some(r.id.clone())))
                } else {
                    e.covers.contains(&res).then(|| (key.clone(), None))
                }
            })
            .collect()
    }

    /// Before `r` is handed to its apply code: what must be on the host
    /// before its first change. An entry of this run that is there already
    /// covers this change too: it is `intent`, which nothing but another boot
    /// cancels, and it goes only when the handler has run after all changes.
    pub(crate) fn owed_before(&mut self, r: &FrozenResource) {
        self.fs.set_owed_intent(Vec::new());
        if self.opts.mode != Mode::Apply || !self.owed.as_ref().is_some_and(Ledger::writes) {
            return;
        }
        let mut pairs = self.owed_pairs(r);
        let l = self.owed.as_mut().expect("checked above");
        pairs.retain(|p| !l.open.contains(&p.key));
        l.ahead = pairs.iter().map(|p| p.key.clone()).collect();
        let puts = pairs
            .iter()
            .map(|p| put(&p.key, &l.run, "intent", &p.handler, "-", &p.covers))
            .collect();
        self.fs.set_owed_intent(puts);
    }

    /// After `r`: record that it was changed, find that a handler is owed for
    /// it since an earlier run, or take back an entry nothing came of. `rest`:
    /// the resources that come after it (indexes).
    pub(crate) fn owed_after(
        &mut self,
        r: &FrozenResource,
        rr: &ResourceResult,
        queued: bool,
        rest: &[usize],
    ) {
        let (wrote, untouched) = self.fs.take_owed_intent();
        let Some(l) = self.owed.as_mut() else { return };
        let ahead = std::mem::take(&mut l.ahead);
        let as_declared = rr.change == Change::None
            && rr.execution == Execution::Succeeded
            && rr.disposition == Disposition::Normal
            && !rr.unknown
            && !matches!(
                rr.verification,
                Verification::Failed | Verification::Unknown
            );
        let apply = self.opts.mode == Mode::Apply;
        for Pair {
            key,
            covers,
            handler: h,
        } in self.owed_pairs(r)
        {
            let def = definition(&h);
            for (found, _) in self.owed_found(r, &h) {
                let l = self.owed.as_mut().expect("checked above");
                if l.found[&found].definition != def {
                    l.kept.insert(found, REDEFINED.to_string());
                } else if (as_declared || (apply && queued && found != key))
                    && !l.candidates.contains(&found)
                {
                    l.candidates.push(found);
                }
            }
            let l = self.owed.as_mut().expect("checked above");
            let wrote = wrote && ahead.contains(&key);
            if wrote {
                let e = Entry {
                    run: l.run.clone(),
                    boot: l.boot.clone(),
                    made: false,
                    kind: h.kind.label().into(),
                    action: h.action_label().into(),
                    definition: def,
                    invocation: None,
                    covers,
                };
                l.entries.insert(key.clone(), e);
                l.open.insert(key.clone());
            }
            if queued && l.writes() {
                l.changed.insert(key);
            } else if wrote && !l.found.contains_key(&key) && (as_declared || untouched) {
                l.open.remove(&key);
                if let Err(why) = self.owed_drop(&key) {
                    let l = self.owed.as_mut().expect("checked above");
                    l.kept.insert(
                        key,
                        format!("nothing was changed for it, but the entry could not be removed ({why})"),
                    );
                }
            } else if !as_declared && rr.execution != Execution::NotRun {
                l.unsure.insert(key);
            }
        }
        self.owed_made(rest);
    }

    /// Say in the entries of this run's changes that these were made, once no
    /// resource in `rest` notifies the handler any more. Not earlier: the
    /// `InvocationID` noted with it could cancel the handler of a later change.
    pub(crate) fn owed_made(&mut self, rest: &[usize]) {
        let Some(l) = self.owed.as_ref() else { return };
        let mut units: BTreeMap<String, Option<String>> = BTreeMap::new();
        let made = l.open.intersection(&l.changed);
        for key in made
            .filter(|k| !l.unsure.contains(*k))
            .cloned()
            .collect::<Vec<_>>()
        {
            let l = self.owed.as_mut().expect("checked above");
            let Some((_, hid)) = l.pairs.get(&key) else {
                continue;
            };
            let notifies = |i: &usize| self.model.resources[*i].notify.contains(hid);
            if rest.iter().any(notifies) {
                continue;
            }
            let h = self.model.handlers[self.model.handler_index[hid]].clone();
            let run = l.run.clone();
            let covers = l.entries.get(&key).map(|e| e.covers.clone());
            l.open.remove(&key);
            let seen = if h.kind == HandlerKind::Service {
                units
                    .entry(h.service.clone())
                    .or_insert_with(|| self.fs.owed_unit(&h.service).1)
                    .clone()
            } else {
                None
            };
            let seen_or = seen.as_deref().unwrap_or("-");
            let covers = covers.unwrap_or_default();
            let args = put(&key, &run, "owed", &h, seen_or, &covers);
            let failed = self.fs.owed_write(&args).err();
            let l = self.owed.as_mut().expect("checked above");
            match failed {
                // The entry written before the change still stands.
                Some(e) => {
                    l.kept.insert(key, crate::diff::sanitize_line(&e.message));
                }
                None => {
                    if let Some(e) = l.entries.get_mut(&key) {
                        e.made = true;
                        e.invocation = seen;
                    }
                }
            }
        }
    }

    /// Remove an entry from the host.
    fn owed_drop(&mut self, key: &str) -> std::result::Result<(), String> {
        self.fs
            .owed_write(&["drop".to_string(), key.to_string()])
            .map_err(|e| crate::diff::sanitize_line(&e.message))?;
        if let Some(l) = self.owed.as_mut() {
            l.entries.remove(key);
        }
        Ok(())
    }

    /// Whether the service has started since the change of `e`, with the
    /// evidence. Only a running service counts, and only what systemd itself
    /// says: a clock is never asked.
    fn owed_not_needed(&mut self, e: &Entry, h: &FrozenHandler) -> Option<&'static str> {
        if h.kind != HandlerKind::Service {
            return None;
        }
        let boot = self.owed.as_ref()?.boot.clone();
        let (active, invocation) = self.fs.owed_unit(&h.service);
        if !active {
            return None;
        }
        if e.boot != boot {
            return Some("the host was restarted after the change, and the service is running");
        }
        match (&e.invocation, invocation) {
            (Some(then), Some(now)) if e.made && *then != now => {
                Some("the service was started again after the change")
            }
            _ => None,
        }
    }

    /// Which owed handlers run now: `(handler id, its resource is sensitive)`.
    /// `stopped`: the run stopped before its handlers, so none does.
    pub(crate) fn owed_due(
        &mut self,
        stopped: bool,
        notified: &BTreeMap<String, bool>,
        notifiers: &BTreeMap<String, Vec<String>>,
    ) -> Vec<(String, bool)> {
        let Some(l) = self.owed.as_mut() else {
            return Vec::new();
        };
        let candidates = std::mem::take(&mut l.candidates);
        let mut out = Vec::new();
        for key in candidates {
            let l = self.owed.as_ref().expect("checked above");
            let (Some(e), Some((res, hid))) =
                (l.found.get(&key).cloned(), l.pairs.get(&key).cloned())
            else {
                continue;
            };
            let h = self.model.handlers[self.model.handler_index[&hid]].clone();
            let sensitive = self.model.resources.iter().any(|r| {
                res.as_ref()
                    .map_or_else(|| r.notify.contains(&hid), |id| r.id == *id)
                    && (r.sensitive || r.derived_sensitive)
            });
            let approved = self.approved.as_ref().is_none_or(|a| {
                let by = notifiers.get(&hid).map(Vec::as_slice).unwrap_or(&[]);
                a.allows_handler(&hid, by)
            });
            let keep = if stopped {
                out.push((hid.clone(), sensitive));
                Some("the run stopped before the handlers")
            } else if !approved && !notified.contains_key(&hid) {
                Some("it is not in the approved plan; plan and approve again")
            } else {
                None
            };
            if let Some(why) = keep {
                self.owed_keep(key, why.to_string());
                continue;
            }
            let evidence = if notified.contains_key(&hid) {
                None
            } else {
                self.owed_not_needed(&e, &h)
            };
            let apply = self.opts.mode == Mode::Apply;
            let (fate, why) = match evidence {
                Some(why) => {
                    if apply {
                        if let Err(e) = self.owed_drop(&key) {
                            self.owed_settled(&key);
                            self.owed_keep(
                                key,
                                format!("{why}, but the entry could not be removed ({e})"),
                            );
                            continue;
                        }
                    }
                    (Fate::NotNeeded, why)
                }
                None => {
                    out.push((hid.clone(), sensitive));
                    if apply {
                        // Settled when the handler has run.
                        self.owed
                            .as_mut()
                            .expect("checked above")
                            .changed
                            .insert(key);
                        continue;
                    }
                    (Fate::Due, "the resource was changed, and no run of the handler since then is on record")
                }
            };
            self.owed.as_mut().expect("checked above").items.push(Item {
                key,
                resource: res,
                handler: Some(hid),
                run: e.run,
                fate,
                why: why.to_string(),
            });
        }
        out
    }

    fn owed_keep(&mut self, key: String, why: String) {
        if let Some(l) = self.owed.as_mut() {
            l.kept.insert(key, why);
        }
    }

    fn owed_settled(&mut self, key: &str) {
        if let Some(l) = self.owed.as_mut() {
            l.settled.insert(key.to_string());
        }
    }

    /// Whether a handler this recipe notifies is still owed for a change of an
    /// earlier run. Such an apply is not a success (DESIGN §74.5): with exit 0
    /// it would look like one whose configuration is in effect. An entry of
    /// this run's own change belongs to a handler or a resource that failed.
    pub(crate) fn owed_left(&self) -> bool {
        self.owed.as_ref().is_some_and(|l| {
            l.entries.keys().any(|k| {
                l.found.contains_key(k) && l.pairs.contains_key(k) && !l.settled.contains(k)
            })
        })
    }

    /// A handler ended: with success nothing is owed any more for the
    /// resources it ran for.
    pub(crate) fn owed_handler_ran(&mut self, hr: &HandlerResult) {
        let Some(l) = self.owed.as_ref() else { return };
        let keys: Vec<String> = l
            .changed
            .iter()
            .filter(|k| l.pairs.get(*k).is_some_and(|(_, h)| *h == hr.id))
            .filter(|k| l.entries.contains_key(*k))
            .cloned()
            .collect();
        for key in keys {
            if hr.state != HandlerOutcomeState::Succeeded {
                self.owed_keep(key, "the handler did not succeed".to_string());
                continue;
            }
            match self.owed_drop(&key) {
                Err(why) => {
                    self.owed_settled(&key);
                    self.owed_keep(
                        key,
                        format!("the handler succeeded, but the entry could not be removed ({why}): the next apply may run it again"),
                    );
                }
                Ok(()) => {
                    let l = self.owed.as_mut().expect("checked above");
                    // A handler of this run's own change is no news.
                    if let (Some(e), Some((r, h))) = (l.found.get(&key), l.pairs.get(&key)) {
                        l.items.push(Item {
                            key: key.clone(),
                            resource: r.clone(),
                            handler: Some(h.clone()),
                            run: e.run.clone(),
                            fate: Fate::MadeUp,
                            why: "the handler ran in this run and succeeded".to_string(),
                        });
                    }
                }
            }
        }
    }

    /// The report: what was settled and everything that is still owed.
    pub(crate) fn owed_report(&mut self) -> Option<Report> {
        let mut l = self.owed.take()?;
        let known: BTreeMap<String, String> = self
            .model
            .resources
            .iter()
            .map(|r| (self.owed_resource(r), r.id.clone()))
            .collect();
        let mut items = std::mem::take(&mut l.items);
        for (key, e) in &l.entries {
            let pair = l.pairs.get(key);
            // By its key: a handler can have several entries, and one that is
            // settled says nothing about another.
            if !l.kept.contains_key(key) && items.iter().any(|i| i.key == *key) {
                continue;
            }
            let mut resource = key.split('-').next().and_then(|r| known.get(r)).cloned();
            if pair.is_none() {
                // Of several resources the first that this recipe has.
                resource = resource.or_else(|| e.covers.iter().find_map(|c| known.get(c)).cloned());
            }
            let why = match (l.kept.get(key), pair, &resource) {
                (Some(w), ..) => w.clone(),
                (None, Some(_), _) if l.changed.contains(key) => "the handler did not run".into(),
                (None, Some(_), _) if self.opts.mode == Mode::Plan => {
                    "apply changes the resource, or it is not known to be as declared".into()
                }
                (None, Some(_), _) => {
                    "the resource was skipped, failed, or its state is not known".into()
                }
                (None, None, Some(_)) => {
                    "the recipe does not notify that handler (any more): do what it did by hand, then remove the entry".into()
                }
                (None, None, None) => "this recipe cannot make up for it".into(),
            };
            items.push(Item {
                key: key.clone(),
                resource,
                handler: pair.map(|p| p.1.clone()),
                run: e.run.clone(),
                fate: Fate::Kept,
                why,
            });
        }
        Some(Report {
            unknown: l.unknown,
            not_recorded: l.not_recorded,
            entries: items,
        })
    }

    /// The findings of an audit (DESIGN §72.4): a handler that is owed is not
    /// confirmed, and so is a record that cannot be read.
    pub(crate) fn owed_findings(&mut self) -> Vec<crate::checks::CheckResult> {
        use crate::checks::{CheckResult, CheckStatus};
        if self.owed.is_none() {
            return Vec::new();
        }
        let finding = |name: &str, observed: &str, reason: String| CheckResult {
            name: name.to_string(),
            kind: CHECK,
            declared: false,
            status: CheckStatus::NotConfirmed,
            subject: name.to_string(),
            expected: "no handler is owed".into(),
            observed: observed.to_string(),
            reason: Some(reason),
            extra: Vec::new(),
        };
        // Never an error in a read-only run.
        let _ = self.owed_start();
        let l = self.owed.clone().unwrap_or_default();
        if let Some(why) = &l.unknown {
            // An account without a machine id has no record that could hold one.
            let observed = if why == "no-machine-id" {
                NO_RECORD
            } else {
                "not known"
            };
            return vec![finding(
                "handlers",
                observed,
                format!("the record of handlers that are owed cannot be read ({why})"),
            )];
        }
        let mut out = Vec::new();
        let mut others = 0;
        for (key, e) in &l.found {
            let Some((res, hid)) = l.pairs.get(key) else {
                others += 1;
                continue;
            };
            let h = self.model.handlers[self.model.handler_index[hid]].clone();
            let same = e.definition == definition(&h);
            if same && self.owed_not_needed(e, &h).is_some() {
                continue;
            }
            let way = if same {
                "apply makes up for it when the resource is as declared"
            } else {
                REDEFINED
            };
            out.push(finding(
                &crate::diff::sanitize_line(hid),
                "owed",
                format!(
                    "{} was changed by run {}, and no run of the handler since then is on record; {way}",
                    res.as_ref().map_or_else(
                        || "a resource that notifies it".to_string(),
                        |r| crate::diff::sanitize_line(r)
                    ),
                    e.run
                ),
            ));
        }
        if others > 0 {
            out.push(finding(
                "handlers",
                "owed",
                format!("{others} handler(s) that this recipe does not have, or does not notify for that resource, are owed on the host"),
            ));
        }
        out
    }
}

/// The arguments of `put`.
fn put(
    key: &str,
    run: &str,
    state: &str,
    h: &FrozenHandler,
    invocation: &str,
    covers: &[String],
) -> Vec<String> {
    let d = definition(h);
    [
        "put",
        key,
        run,
        state,
        h.kind.label(),
        h.action_label(),
        &d,
        invocation,
    ]
    .iter()
    .map(|s| s.to_string())
    .chain(covers.iter().cloned())
    .collect()
}

/// `ActiveState` and `InvocationID` of `systemctl show`: whether the service
/// is running, and which start of it this is. What is not understood is "not
/// running" and "not known", which never cancels a handler.
pub(crate) fn parse_unit(text: &str) -> (bool, Option<String>) {
    let value = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("");
    let id = value("InvocationID=");
    (
        value("ActiveState=") == "active",
        (hex(id, 32) && id.bytes().any(|b| b != b'0')).then(|| id.to_string()),
    )
}

/// A model of the script on a scripted target, shared by every clone.
#[derive(Debug, Clone, Default)]
pub struct FakeOwed(pub std::sync::Arc<std::sync::Mutex<FakeOwedState>>);

#[derive(Debug, Default)]
pub struct FakeOwedState {
    /// key -> run, boot, state, kind, action, definition, invocation, resources
    pub entries: BTreeMap<String, Vec<String>>,
    /// How often the host was restarted.
    pub boots: u32,
    /// How often each unit was started.
    pub starts: BTreeMap<String, u32>,
    /// Refuse an operation (`list`, `put`, `drop`) with this word.
    pub refuse: BTreeMap<String, String>,
    /// Every operation, in order.
    pub ops: Vec<String>,
}

impl FakeOwed {
    pub fn state(&self) -> std::sync::MutexGuard<'_, FakeOwedState> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Answer `args` (what follows the script text and `sh`).
    pub(crate) fn answer(&self, args: &[String]) -> std::result::Result<String, String> {
        let mut s = self.state();
        let boot = format!("boot-{}", s.boots);
        let op = args.get(5).cloned().unwrap_or_default();
        s.ops.push(op.clone());
        if let Some(w) = s.refuse.get(&op) {
            return Err(w.clone());
        }
        match (op.as_str(), &args[6..]) {
            ("list", []) => {
                let mut out = format!("{PREFIX}BOOT {boot}\n");
                for (k, v) in &s.entries {
                    out.push_str(&format!("{PREFIX}ENTRY {k} {}\n", v.join(" ")));
                }
                out.push_str(&format!("{PREFIX}OK {}\n", s.entries.len()));
                Ok(out)
            }
            ("put", [key, run, rest @ ..]) if is_key(key) && rest.len() >= 5 => {
                let mut v = vec![run.clone(), boot];
                v.extend(rest.iter().cloned());
                s.entries.insert(key.clone(), v);
                Ok(format!("{PREFIX}OK 1\n"))
            }
            ("drop", [key]) if is_key(key) => {
                s.entries.remove(key);
                Ok(format!("{PREFIX}OK 0\n"))
            }
            _ => Err("arguments".to_string()),
        }
    }

    /// The `InvocationID` of a unit's present start.
    pub(crate) fn invocation(&self, unit: &str) -> String {
        let s = self.state();
        let n = s.starts.get(unit).copied().unwrap_or(0) + 1000 * s.boots;
        digest(&["fake-invocation", unit, &n.to_string()])[..32].to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script_is_the_reviewed_one() {
        let got: String = Sha256::digest(SCRIPT.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(got, SCRIPT_SHA256);
        assert!(loggable_arg(SCRIPT).unwrap().contains(SCRIPT_SHA256));
        assert!(loggable_arg("x").is_none());
    }

    #[test]
    fn only_a_complete_answer_is_read() {
        let key = format!("{}-{}", "a".repeat(32), "0".repeat(32));
        let entry = format!(
            "SINTER-OWED ENTRY {key} run-a b1 owed service restart {} {}\n",
            "1".repeat(64),
            "2".repeat(32)
        );
        let whole = format!("SINTER-OWED BOOT b1\n{entry}SINTER-OWED OK 1\n");
        let (boot, e) = parse_list(&whole).unwrap();
        assert_eq!((boot.as_str(), e.len()), ("b1", 1));
        assert!(e[&key].made && e[&key].invocation.is_some());
        assert!(parse_list("SINTER-OWED BOOT b1\nSINTER-OWED OK 0\n").is_some());
        for bad in [
            String::new(),
            "SINTER-OWED OK 0\n".into(),
            "SINTER-OWED BOOT b1\n".into(),
            format!("SINTER-OWED BOOT b1\n{entry}"),
            format!("SINTER-OWED BOOT b1\n{entry}SINTER-OWED OK 2\n"),
            format!("SINTER-OWED BOOT b1\n{entry}{entry}SINTER-OWED OK 2\n"),
            whole.replace("SINTER-OWED OK 1\n", "SINTER-OWED OK 1"),
            whole.replace(" owed ", " done "),
            whole.replace(&key, "../x"),
            format!("{whole}more\n"),
        ] {
            assert!(parse_list(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_unit_that_is_not_understood_proves_nothing() {
        let id = "ab".repeat(16);
        assert_eq!(
            parse_unit(&format!("ActiveState=active\nInvocationID={id}\n")),
            (true, Some(id))
        );
        for t in [
            "",
            "ActiveState=active\nInvocationID=\n",
            "InvocationID=xyz\n",
        ] {
            assert_eq!(parse_unit(t).1, None);
        }
        let zero = format!("InvocationID={}\n", "0".repeat(32));
        assert_eq!(parse_unit(&zero), (false, None));
    }
}
