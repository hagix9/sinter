//! The run store (ADR 0005 §4.3, §4.4, §6, §11 C-6, M-6).
//!
//! `runs/<run-id>/public/` (sinter-runner, group sinter-runview, 0750/0640)
//! holds `state.json` (replaced atomically: temporary file, fsync, rename,
//! fsync of the directory), `events.jsonl` (one fsynced line per event) and
//! the redacted `result.json`. `runs/<run-id>/full/` (0700/0600, runner
//! only) holds the unredacted result. The run id is the first 32 hex digits
//! of the approval digest. Readers (`sinter mcp --profile operate`, `sinter
//! runs`) check owner, group and mode of every entry they read.

use std::io::Write;

use serde_json::{json, Value as J};

use super::err;
use super::fsx::{Dir, Kind};
use super::layout;
use crate::error::Result;

/// Terminal states: nothing more happens to such a run.
pub const FINAL: &[&str] = &[
    "succeeded",
    "failed",
    "indeterminate",
    "cancelled_partial",
    "cancelled",
    "mismatch",
    "refused",
    "expired",
    "claimed_no_run",
];

pub fn is_final(state: &str) -> bool {
    FINAL.contains(&state)
}

/// Run id of an approval digest.
pub fn run_id_of(digest: &str) -> String {
    digest[..32].to_string()
}

/// Writer side (runner only).
pub struct RunWriter {
    pub run_id: String,
    public: Dir,
    full: Dir,
    gid: u32,
    state: std::sync::Mutex<J>,
}

impl RunWriter {
    /// Create `runs/<id>/{public,full}` and the first `state.json`.
    pub fn create(
        runs: &Dir,
        run_id: &str,
        runview_gid: u32,
        runner_gid: u32,
        state: J,
    ) -> Result<RunWriter> {
        if !super::is_hex(run_id, 32) {
            return Err(err("invalid run id"));
        }
        let d = runs.mkdir(run_id, 0o750, Some(runview_gid))?;
        let public = d.mkdir("public", 0o750, Some(runview_gid))?;
        let full = d.mkdir("full", 0o700, Some(runner_gid))?;
        let mut state = state;
        state["run_id"] = json!(run_id);
        let w = RunWriter {
            run_id: run_id.to_string(),
            public,
            full,
            gid: runview_gid,
            state: std::sync::Mutex::new(state),
        };
        w.set(json!({}))?;
        Ok(w)
    }

    /// Reopen an existing run (startup sweep).
    pub fn open(runs: &Dir, run_id: &str, runview_gid: u32) -> Result<RunWriter> {
        let d = runs.open_dir(run_id)?;
        let public = d.open_dir("public")?;
        let full = d.open_dir("full")?;
        let (b, _) = public.read("state.json", 1024 * 1024)?;
        let state: J = serde_json::from_slice(&b).map_err(|_| err("state.json is not JSON"))?;
        Ok(RunWriter {
            run_id: run_id.to_string(),
            public,
            full,
            gid: runview_gid,
            state: std::sync::Mutex::new(state),
        })
    }

    /// A copy of the current state.
    pub fn state(&self) -> J {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Set fields of the state and persist it (atomic replace).
    pub fn set(&self, fields: J) -> Result<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let (Some(s), J::Object(m)) = (st.as_object_mut(), fields) {
            for (k, v) in m {
                s.insert(k, v);
            }
        }
        st["updated_at"] = json!(super::now());
        let text = serde_json::to_string_pretty(&*st).unwrap() + "\n";
        self.public
            .replace("state.json", text.as_bytes(), 0o640, Some(self.gid))
    }

    /// Append one fsynced progress event.
    pub fn event(&self, mut ev: J) -> Result<()> {
        ev["time"] = json!(super::now());
        let (mut f, _) = self
            .public
            .open_append("events.jsonl", 0o640, Some(self.gid))?;
        let mut line = super::canonical(&ev).into_bytes();
        line.push(b'\n');
        f.write_all(&line)
            .and_then(|_| f.sync_all())
            .map_err(|e| err(format!("cannot record a progress event: {}", e)))
    }

    /// Write the results (public redacted, full unredacted).
    pub fn results(&self, public: &J, full: &J) -> Result<()> {
        let p = serde_json::to_string_pretty(public).unwrap() + "\n";
        self.public
            .replace("result.json", p.as_bytes(), 0o640, Some(self.gid))?;
        let f = serde_json::to_string_pretty(full).unwrap() + "\n";
        self.full.replace("result.json", f.as_bytes(), 0o600, None)
    }
}

/// Reader side: check and read one public file of a run.
fn read_public_file(
    runs: &Dir,
    acc: &super::accounts::Accounts,
    run_id: &str,
    name: &str,
) -> Result<Option<J>> {
    let d = runs.open_dir(run_id)?;
    layout::expect(
        &d.shown,
        &d.self_stat()?,
        Kind::Dir,
        acc.runner_uid,
        acc.runview_gid,
        0o750,
    )?;
    let p = d.open_dir("public")?;
    layout::expect(
        &p.shown,
        &p.self_stat()?,
        Kind::Dir,
        acc.runner_uid,
        acc.runview_gid,
        0o750,
    )?;
    if p.stat(name)?.is_none() {
        return Ok(None);
    }
    let (b, st) = p.read(name, 8 * 1024 * 1024)?;
    layout::expect(
        &format!("{}/{}", p.shown, name),
        &st,
        Kind::File,
        acc.runner_uid,
        acc.runview_gid,
        0o640,
    )?;
    Ok(Some(serde_json::from_slice(&b).map_err(|_| {
        err(format!("{}/{} is not JSON", p.shown, name))
    })?))
}

/// The public state and result of a run.
pub fn read_public(
    runs: &Dir,
    acc: &super::accounts::Accounts,
    run_id: &str,
) -> Result<(J, Option<J>)> {
    if !super::is_hex(run_id, 32) {
        return Err(err("a run id is 32 lowercase hex digits"));
    }
    if runs.stat(run_id)?.is_none() {
        return Err(err(format!("no run {}", run_id)));
    }
    let state = read_public_file(runs, acc, run_id, "state.json")?
        .ok_or_else(|| err(format!("run {} has no state", run_id)))?;
    let result = read_public_file(runs, acc, run_id, "result.json")?;
    Ok((state, result))
}

/// Every run's public state, newest first (by update time). Runs whose
/// state cannot be read are left out; callers that show or decide something
/// from the list use `list_with_unreadable` (B-D2).
pub fn list(runs: &Dir, acc: &super::accounts::Accounts) -> Result<Vec<J>> {
    Ok(list_with_unreadable(runs, acc)?.0)
}

/// Every run's public state, newest first, and the ids of the runs whose
/// state could not be read (they are never shown as an absent run).
pub fn list_with_unreadable(
    runs: &Dir,
    acc: &super::accounts::Accounts,
) -> Result<(Vec<J>, Vec<String>)> {
    let mut out = Vec::new();
    let mut unreadable = Vec::new();
    for n in runs.list()? {
        if !super::is_hex(&n, 32) {
            continue;
        }
        match read_public(runs, acc, &n) {
            Ok((s, _)) => out.push(s),
            Err(_) => unreadable.push(n),
        }
    }
    out.sort_by_key(|s| std::cmp::Reverse(s["updated_at"].as_u64().unwrap_or(0)));
    Ok((out, unreadable))
}
