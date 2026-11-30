//! Fetch one exact git commit into a quarantine directory, without a working
//! tree, under resource limits and an isolated git configuration
//! (ADR 0004 §3.3, fetch-time controls).
//!
//! - only `https://` URLs; the revision must be a full 40-hex commit SHA;
//! - the system git (`/usr/bin/git`) runs with a cleared environment, an
//!   isolated HOME, no system/global config, no credential helper, no hooks,
//!   no templates, no submodules, no redirects, object checking on;
//! - `git init --bare` + `fetch --depth 1 <url> <sha>`; files are read with
//!   `ls-tree` and `cat-file --batch` only, so no checkout, filter, smudge,
//!   LFS, attribute or hook ever runs;
//! - wall-time, quarantine-size, object-count, per-file and total limits;
//!   symlinks (120000) and gitlinks (160000) are refused.

use super::{err, validate_rel_path, RawFile, SkillError};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Limits applied while fetching (defaults; configurable down only).
#[derive(Debug, Clone, Copy)]
pub struct FetchLimits {
    pub wall: Duration,
    pub quarantine_bytes: u64,
    pub objects: u64,
    pub per_file_bytes: u64,
    pub total_bytes: u64,
    pub files: usize,
}

impl Default for FetchLimits {
    fn default() -> Self {
        FetchLimits {
            wall: Duration::from_secs(120),
            quarantine_bytes: 64 * 1024 * 1024,
            objects: 20_000,
            per_file_bytes: super::MAX_BYTES_PER_FILE,
            total_bytes: 64 * 1024 * 1024,
            files: 10_000,
        }
    }
}

/// Result of a successful fetch.
#[derive(Debug)]
pub struct Fetched {
    pub commit: String,
    pub tree: String,
    /// Files under the requested subpath, paths relative to it. When a
    /// subpath was given, license files of the repository root (LICENSE*,
    /// LICENCE*, NOTICE*, COPYING*) are added as `_source/<name>`.
    pub files: Vec<RawFile>,
}

fn is_root_license(name: &str) -> bool {
    let up = name.to_ascii_uppercase();
    up.starts_with("LICENSE")
        || up.starts_with("LICENCE")
        || up.starts_with("NOTICE")
        || up.starts_with("COPYING")
}

pub const GIT: &str = "/usr/bin/git";

/// Validate a source URL: `https://host/...`, no userinfo, no whitespace or
/// control characters, no transport helper syntax.
pub fn validate_url(url: &str) -> Result<(), SkillError> {
    validate_url_with(url, false)
}

fn validate_url_with(url: &str, allow_file: bool) -> Result<(), SkillError> {
    if url.len() > 2048 || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(err(
            "source URL contains whitespace or control characters, or is too long",
        ));
    }
    if allow_file && url.starts_with("file:///") {
        return Ok(());
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| err("only https:// source URLs are accepted"))?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(err(
            "source URL must name a host and must not contain user information",
        ));
    }
    if rest.split('/').count() < 2 || url.contains("::") || url.contains(['?', '#']) {
        return Err(err(
            "source URL must name a repository path (no query or fragment)",
        ));
    }
    // The URL is stored and served as origin metadata: a token in a path
    // segment must not get there (re-audit L-f). The value is not echoed.
    if let Some(class) = super::screen::credential_class(url) {
        return Err(err(format!(
            "source URL looks like it contains a credential ({class})"
        )));
    }
    Ok(())
}

/// A revision must be a full commit SHA (branch and tag names are refused).
pub fn validate_commit(rev: &str) -> Result<(), SkillError> {
    if rev.len() == 40
        && rev
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(err("revision must be a full 40-character lowercase commit SHA (branch and tag names are refused)"))
    }
}

fn base_command(home: &Path) -> Command {
    let mut c = Command::new(GIT);
    c.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "/usr/bin/false")
        .env("SSH_ASKPASS", "/usr/bin/false")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .env("GIT_PROTOCOL_FROM_USER", "0")
        .args([
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
            "-c",
            "protocol.file.allow=never",
            "-c",
            "credential.helper=",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.symlinks=false",
            "-c",
            "submodule.recurse=false",
            "-c",
            "fetch.recurseSubmodules=false",
            "-c",
            "http.followRedirects=false",
            "-c",
            "transfer.fsckObjects=true",
            "-c",
            "fetch.fsckObjects=true",
            "-c",
            "init.templateDir=",
        ]);
    c.stdin(Stdio::null());
    // Own process group so a timeout can kill git and its helpers together.
    c.process_group(0);
    unsafe {
        c.pre_exec(|| {
            // Best-effort memory bound against delta bombs.
            let lim = libc::rlimit {
                rlim_cur: 2 << 30,
                rlim_max: 2 << 30,
            };
            libc::setrlimit(libc::RLIMIT_DATA, &lim);
            Ok(())
        });
    }
    c
}

fn dir_size(p: &Path) -> u64 {
    let mut total = 0;
    let mut stack = vec![p.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                if let Ok(m) = e.path().symlink_metadata() {
                    if m.is_dir() {
                        stack.push(e.path());
                    } else {
                        total += m.len();
                    }
                }
            }
        }
    }
    total
}

/// Run a git command with the wall-time and quarantine-size limits; returns
/// stdout. stderr is not echoed into errors (it can contain server text).
fn run_limited(
    mut cmd: Command,
    quarantine: &Path,
    limits: &FetchLimits,
    deadline: Instant,
    what: &str,
) -> Result<Vec<u8>, SkillError> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|_| err(format!("cannot run {GIT} ({what})")))?;
    let pgid = child.id() as i32;
    let mut out = child.stdout.take().expect("piped stdout");
    let mut errp = child.stderr.take().expect("piped stderr");
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out.read_to_end(&mut buf);
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut errp).take(64 * 1024).read_to_end(&mut buf);
        buf
    });
    let kill = |reason: &str| -> SkillError {
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
        err(format!("git {what} stopped: {reason}"))
    };
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {}
            Err(_) => return Err(kill("wait failed")),
        }
        if Instant::now() > deadline {
            let e = kill("time limit exceeded");
            let _ = child.wait();
            return Err(e);
        }
        if dir_size(quarantine) > limits.quarantine_bytes {
            let e = kill("quarantine size limit exceeded");
            let _ = child.wait();
            return Err(e);
        }
        std::thread::sleep(Duration::from_millis(250));
    };
    let stdout = reader.join().unwrap_or_default();
    let _ = err_reader.join();
    if !status.success() {
        return Err(err(format!(
            "git {what} failed (exit {})",
            status.code().unwrap_or(-1)
        )));
    }
    Ok(stdout)
}

/// One `ls-tree -r -l -z` entry.
#[derive(Debug, PartialEq, Eq)]
pub struct TreeEntry {
    pub mode: String,
    pub kind: String,
    pub object: String,
    pub size: Option<u64>,
    pub path: String,
}

pub fn parse_ls_tree(out: &[u8]) -> Result<Vec<TreeEntry>, SkillError> {
    let mut v = Vec::new();
    for rec in out.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let rec =
            std::str::from_utf8(rec).map_err(|_| err("git tree contains a non-UTF-8 path"))?;
        let (meta, path) = rec
            .split_once('\t')
            .ok_or_else(|| err("unexpected ls-tree output"))?;
        let mut f = meta.split_whitespace();
        let (mode, kind, object, size) = (f.next(), f.next(), f.next(), f.next());
        let (Some(mode), Some(kind), Some(object), Some(size)) = (mode, kind, object, size) else {
            return Err(err("unexpected ls-tree output"));
        };
        v.push(TreeEntry {
            mode: mode.to_string(),
            kind: kind.to_string(),
            object: object.to_string(),
            size: size.parse().ok(),
            path: path.to_string(),
        });
    }
    Ok(v)
}

/// Fetch `commit` of `url` into `quarantine` (created, must not exist) and
/// return the files under `subpath` ("" = repository root).
pub fn fetch(
    url: &str,
    commit: &str,
    subpath: &str,
    quarantine: &Path,
    limits: &FetchLimits,
) -> Result<Fetched, SkillError> {
    fetch_inner(url, commit, subpath, quarantine, limits, false)
}

#[cfg(test)]
pub(crate) fn fetch_allow_file(
    url: &str,
    commit: &str,
    subpath: &str,
    quarantine: &Path,
    limits: &FetchLimits,
) -> Result<Fetched, SkillError> {
    fetch_inner(url, commit, subpath, quarantine, limits, true)
}

fn fetch_inner(
    url: &str,
    commit: &str,
    subpath: &str,
    quarantine: &Path,
    limits: &FetchLimits,
    allow_file: bool,
) -> Result<Fetched, SkillError> {
    validate_url_with(url, allow_file)?;
    validate_commit(commit)?;
    if !subpath.is_empty() {
        validate_rel_path(subpath)?;
        if let Some(class) = super::screen::credential_class(subpath) {
            return Err(err(format!(
                "source path looks like it contains a credential ({class})"
            )));
        }
    }
    if !Path::new(GIT).is_file() {
        return Err(err(format!("{GIT} not found")));
    }
    let deadline = Instant::now() + limits.wall;
    std::fs::create_dir(quarantine).map_err(|_| err("cannot create quarantine directory"))?;
    let home = quarantine.join("home");
    let repo: PathBuf = quarantine.join("repo.git");
    std::fs::create_dir(&home).map_err(|_| err("cannot create quarantine home"))?;

    let mut c = base_command(&home);
    c.args(["init", "--quiet", "--bare", "--template="])
        .arg(&repo);
    run_limited(c, quarantine, limits, deadline, "init")?;

    let mut c = base_command(&home);
    if allow_file {
        c.args(["-c", "protocol.file.allow=always"]);
    }
    c.arg("-C").arg(&repo).args([
        "fetch",
        "--quiet",
        "--depth=1",
        "--no-tags",
        "--",
        url,
        commit,
    ]);
    run_limited(c, quarantine, limits, deadline, "fetch")?;

    let mut c = base_command(&home);
    c.arg("-C").arg(&repo).args(["count-objects", "-v"]);
    let out = run_limited(c, quarantine, limits, deadline, "count-objects")?;
    let in_pack: u64 = String::from_utf8_lossy(&out)
        .lines()
        .filter_map(|l| {
            l.strip_prefix("in-pack: ")
                .or_else(|| l.strip_prefix("count: "))
        })
        .filter_map(|n| n.trim().parse::<u64>().ok())
        .sum();
    if in_pack > limits.objects {
        return Err(err(format!(
            "repository has more than {} objects",
            limits.objects
        )));
    }

    let mut c = base_command(&home);
    c.arg("-C").arg(&repo).args(["cat-file", "-t", commit]);
    let kind = run_limited(c, quarantine, limits, deadline, "cat-file -t")?;
    if String::from_utf8_lossy(&kind).trim() != "commit" {
        return Err(err("the fetched revision is not a commit"));
    }
    let mut c = base_command(&home);
    c.arg("-C")
        .arg(&repo)
        .args(["rev-parse", &format!("{commit}^{{tree}}")]);
    let tree = String::from_utf8_lossy(&run_limited(c, quarantine, limits, deadline, "rev-parse")?)
        .trim()
        .to_string();

    let mut c = base_command(&home);
    c.arg("-C")
        .arg(&repo)
        .args(["ls-tree", "-r", "-l", "-z", "--full-tree", commit]);
    if !subpath.is_empty() {
        c.args(["--", subpath]);
    }
    let entries = parse_ls_tree(&run_limited(c, quarantine, limits, deadline, "ls-tree")?)?;

    let mut root_license = Vec::new();
    if !subpath.is_empty() {
        let mut c = base_command(&home);
        c.arg("-C")
            .arg(&repo)
            .args(["ls-tree", "-l", "-z", "--full-tree", commit]);
        for e in parse_ls_tree(&run_limited(
            c,
            quarantine,
            limits,
            deadline,
            "ls-tree root",
        )?)? {
            if e.kind == "blob"
                && (e.mode == "100644" || e.mode == "100755")
                && !e.path.contains('/')
                && is_root_license(&e.path)
            {
                root_license.push(e);
            }
        }
    }

    let prefix = if subpath.is_empty() {
        String::new()
    } else {
        format!("{subpath}/")
    };
    let mut wanted = Vec::new();
    let mut total: u64 = 0;
    for e in root_license {
        validate_rel_path(&e.path)?;
        let size = e.size.ok_or_else(|| err("blob without size"))?;
        if size > limits.per_file_bytes {
            return Err(err(format!(
                "root license file {} exceeds {} bytes",
                e.path, limits.per_file_bytes
            )));
        }
        total += size;
        wanted.push((format!("_source/{}", e.path), e.object, size, false));
    }
    for e in entries {
        let rel = e
            .path
            .strip_prefix(&prefix)
            .ok_or_else(|| err("tree entry outside the requested path"))?
            .to_string();
        match (e.mode.as_str(), e.kind.as_str()) {
            ("100644", "blob") | ("100755", "blob") => {}
            ("120000", _) => {
                return Err(err(format!(
                    "symbolic link in source tree: {}",
                    super::screen::printable(&rel)
                )))
            }
            ("160000", _) => {
                return Err(err(format!(
                    "submodule in source tree: {}",
                    super::screen::printable(&rel)
                )))
            }
            _ => {
                return Err(err(format!(
                    "unsupported tree entry mode {} for {}",
                    e.mode,
                    super::screen::printable(&rel)
                )))
            }
        }
        validate_rel_path(&rel)?;
        let size = e.size.ok_or_else(|| err("blob without size"))?;
        if size > limits.per_file_bytes {
            return Err(err(format!(
                "file {rel} exceeds {} bytes",
                limits.per_file_bytes
            )));
        }
        total += size;
        if total > limits.total_bytes {
            return Err(err(format!("source exceeds {} bytes", limits.total_bytes)));
        }
        wanted.push((rel, e.object, size, e.mode == "100755"));
        if wanted.len() > limits.files {
            return Err(err(format!("source has more than {} files", limits.files)));
        }
    }

    // Read the blobs through one `cat-file --batch`.
    let mut c = base_command(&home);
    c.arg("-C").arg(&repo).args(["cat-file", "--batch"]);
    c.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = c
        .spawn()
        .map_err(|_| err("cannot run git cat-file --batch"))?;
    let pgid = child.id() as i32;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let ids: Vec<String> = wanted.iter().map(|w| w.1.clone()).collect();
    let writer = std::thread::spawn(move || {
        for id in ids {
            if writeln!(stdin, "{id}").is_err() {
                break;
            }
        }
    });
    let mut rd = BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut files = Vec::with_capacity(wanted.len());
    for (rel, object, size, exec) in &wanted {
        if Instant::now() > deadline {
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
            let _ = child.wait();
            return Err(err("git cat-file stopped: time limit exceeded"));
        }
        let mut header = String::new();
        rd.read_line(&mut header)
            .map_err(|_| err("cat-file read failed"))?;
        let mut h = header.split_whitespace();
        if h.next() != Some(object.as_str())
            || h.next() != Some("blob")
            || h.next().and_then(|s| s.parse::<u64>().ok()) != Some(*size)
        {
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
            let _ = child.wait();
            return Err(err("unexpected cat-file output"));
        }
        let mut buf = vec![0u8; *size as usize];
        rd.read_exact(&mut buf)
            .map_err(|_| err("cat-file read failed"))?;
        let mut nl = [0u8; 1];
        rd.read_exact(&mut nl)
            .map_err(|_| err("cat-file read failed"))?;
        files.push(RawFile {
            rel: rel.clone(),
            bytes: buf,
            executable: *exec,
        });
    }
    let _ = writer.join();
    let _ = child.wait();
    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(Fetched {
        commit: commit.to_string(),
        tree,
        files,
    })
}
