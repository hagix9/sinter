//! Hash-chained, append-only ledgers (ADR 0005 §6, §11 M-1, M-6, L-6).
//!
//! The runner ledger (`<store>/ledger/runner.jsonl`, sinter-runner,
//! group sinter-runview, 0640) records only what the runner observes, from
//! the approved snapshot onward. The approver ledger
//! (`$XDG_STATE_HOME/sinter/approver-ledger.jsonl`, 0600) records
//! `requested`, `approved`, `withdrawn`, `cancel_wish_seen` and signed
//! cancellations. Each line is canonical JSON with `seq`, `time`, `event`
//! and the SHA-256 of the previous line; writers take an exclusive lock;
//! every append is fsynced and any error is returned (the caller aborts
//! before contact). The chain is tamper-evident only; exporting the head
//! (`sinter runs ledger-head`) off the host is an operational requirement
//! (L-6).

use std::io::Write;
use std::os::fd::AsRawFd;

use serde_json::{json, Value as J};

use super::err;
use super::fsx::Dir;
use crate::error::Result;

pub const MAX_LEDGER: u64 = 256 * 1024 * 1024;

pub struct Ledger {
    dir: Dir,
    name: String,
    mode: u32,
    gid: Option<u32>,
}

impl Ledger {
    pub fn new(dir: Dir, name: &str, mode: u32, gid: Option<u32>) -> Ledger {
        Ledger {
            dir,
            name: name.to_string(),
            mode,
            gid,
        }
    }

    /// The approver ledger under `$XDG_STATE_HOME/sinter` (else
    /// `~/.local/state/sinter`), directory 0700, file 0600.
    pub fn approver() -> Result<Ledger> {
        let base = match std::env::var_os("XDG_STATE_HOME") {
            Some(x) if std::path::Path::new(&x).is_absolute() => std::path::PathBuf::from(x),
            _ => match std::env::var_os("HOME") {
                Some(h) if std::path::Path::new(&h).is_absolute() => {
                    std::path::PathBuf::from(h).join(".local/state")
                }
                _ => {
                    return Err(err(
                        "cannot locate the approver ledger: HOME is not absolute",
                    ))
                }
            },
        };
        let dir = base.join("sinter");
        std::fs::create_dir_all(&base).map_err(|e| err(format!("{}: {}", base.display(), e)))?;
        match std::fs::symlink_metadata(&dir) {
            Ok(m) => {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                if m.file_type().is_symlink() || !m.is_dir() {
                    return Err(err(format!("{}: not a directory", dir.display())));
                }
                if m.uid() != super::euid() || m.permissions().mode() & 0o077 != 0 {
                    return Err(err(format!(
                        "{}: must be owned by this user and private (0700)",
                        dir.display()
                    )));
                }
            }
            Err(_) => {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&dir)
                    .map_err(|e| err(format!("{}: {}", dir.display(), e)))?;
            }
        }
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags_nofollow()
            .open(&dir)
            .map_err(|e| err(format!("{}: {}", dir.display(), e)))?;
        Ok(Ledger::new(
            Dir::from_fd(f.into(), dir.display().to_string()),
            "approver-ledger.jsonl",
            0o600,
            None,
        ))
    }

    /// Append one event; returns the SHA-256 of the written line.
    pub fn append(&self, event: &str, fields: J) -> Result<String> {
        let (mut f, _) = self.dir.open_append(&self.name, self.mode, self.gid)?;
        // SAFETY: flock on a descriptor we own; released when `f` closes.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(err(format!("{}: cannot lock the ledger", self.dir.shown)));
        }
        let (bytes, st) = self.dir.read(&self.name, MAX_LEDGER)?;
        if st.mode != self.mode || st.nlink != 1 || st.uid != super::euid() {
            return Err(err(format!(
                "{}/{}: unexpected owner or mode {:04o}; refusing to append",
                self.dir.shown, self.name, st.mode
            )));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| err("the ledger is not UTF-8"))?;
        if !text.is_empty() && !text.ends_with('\n') {
            return Err(err(
                "the ledger ends with a partial line; refusing to append",
            ));
        }
        let (seq, prev) = match text.lines().last() {
            Some(l) => {
                let v: J = serde_json::from_str(l)
                    .map_err(|_| err("the ledger's last line is not JSON"))?;
                (
                    v["seq"].as_u64().unwrap_or(0) + 1,
                    super::sha256_hex(l.as_bytes()),
                )
            }
            None => (1, String::new()),
        };
        let mut obj = match fields {
            J::Object(m) => m,
            _ => serde_json::Map::new(),
        };
        obj.insert("event".into(), json!(event));
        obj.insert("time".into(), json!(super::now()));
        obj.insert("seq".into(), json!(seq));
        obj.insert("prev_sha256".into(), json!(prev));
        let line = super::canonical(&J::Object(obj));
        let mut buf = line.clone().into_bytes();
        buf.push(b'\n');
        f.write_all(&buf)
            .map_err(|e| err(format!("cannot write the ledger: {}", e)))?;
        f.sync_all()
            .map_err(|e| err(format!("cannot fsync the ledger: {}", e)))?;
        Ok(super::sha256_hex(line.as_bytes()))
    }

    /// Verify the chain: (number of lines, SHA-256 of the last line).
    pub fn verify(&self) -> Result<(usize, String)> {
        let (bytes, _) = match self.dir.stat(&self.name)? {
            None => return Ok((0, String::new())),
            Some(_) => self.dir.read(&self.name, MAX_LEDGER)?,
        };
        verify_text(std::str::from_utf8(&bytes).map_err(|_| err("the ledger is not UTF-8"))?)
    }

    /// Every line as JSON (for listing).
    pub fn lines(&self) -> Result<Vec<J>> {
        if self.dir.stat(&self.name)?.is_none() {
            return Ok(Vec::new());
        }
        let (bytes, _) = self.dir.read(&self.name, MAX_LEDGER)?;
        Ok(String::from_utf8_lossy(&bytes)
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect())
    }
}

/// Verify a ledger text: every line canonical JSON, sequence numbers 1..n,
/// each `prev_sha256` the SHA-256 of the line before.
pub fn verify_text(text: &str) -> Result<(usize, String)> {
    let mut prev = String::new();
    let mut n = 0usize;
    for (i, l) in text.lines().enumerate() {
        let v: J = serde_json::from_str(l)
            .map_err(|_| err(format!("ledger line {} is not JSON", i + 1)))?;
        if super::canonical(&v) != l {
            return Err(err(format!(
                "ledger line {} is not canonical (edited?)",
                i + 1
            )));
        }
        if v["prev_sha256"].as_str() != Some(prev.as_str()) {
            return Err(err(format!("ledger line {} breaks the hash chain", i + 1)));
        }
        if v["seq"].as_u64() != Some(i as u64 + 1) {
            return Err(err(format!(
                "ledger line {} has a wrong sequence number",
                i + 1
            )));
        }
        prev = super::sha256_hex(l.as_bytes());
        n += 1;
    }
    Ok((n, prev))
}

trait NoFollow {
    fn custom_flags_nofollow(&mut self) -> &mut Self;
}

impl NoFollow for std::fs::OpenOptions {
    fn custom_flags_nofollow(&mut self) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        self.custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
    }
}
