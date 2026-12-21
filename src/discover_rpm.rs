//! v1.19.0 batch 2 (MIG-03 RPM side, MIG-02 groundwork): which
//! configuration files of the Red Hat family belong to which package, and
//! which of them differ from the package. Part of the opt-in
//! `package-config` profile.
//!
//! **Disabled until measured.** The code runs only when the target's
//! `(ID, major version, architecture)` is in
//! [`super::RPM_FORM_MEASURED`], which is empty: on every OS version today
//! the profile is `unsupported`, says so, and runs no `rpm` command. The
//! read-only property of the forms below is what the Owner-approved
//! measurement (design `discover-batch1.md` §4) has to establish first.
//!
//! Forms (fixed argv, operand after `--`, never a write form):
//!
//! - `rpm -qf --qf '%{NAME}\n' -- <path>`: owner of one `--include-path`;
//! - `rpm -qc -- <package>`: configuration files of one package;
//! - `rpm -V --nodeps --noscripts --nomtime -- <package>`: which files
//!   differ (no dependency check, no verify scriptlet, no mtime).
//!
//! The answers are parsed strictly; anything unexpected makes the package
//! or the path `unconfirmed`, never "unchanged". Secret-like names and
//! files not readable by others get no verdict (as on the Debian side). A
//! changed file becomes a candidate only through the ordinary
//! `--include-path` collection, so every exclusion rule applies. Nothing of
//! a file's content or digest is read by Sinter for this.

use std::collections::BTreeMap;

use super::assoc::{Association, MAX_CONFFILES, MAX_CONFFILE_PACKAGES};
use super::{
    content_decides_name, exit_of, secret_name, sha256, valid_include_path, valid_package_name,
    CollectorRun,
};
use super::{rpm_form_measured, Discovery};
use crate::engine::Engine;
use crate::executor::{Completion, Output};
use crate::targetfs::{DiscoverQuery, ObjKind};

/// The collector of the RPM manual packages the association reads.
const RPM_PACKAGES_COLLECTOR: &str = "packages.dnf-userinstalled";

/// The owner of one path by `rpm -qf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpmOwner {
    Package(String),
    NotOwned,
    Unconfirmed(&'static str),
}

/// A path Sinter sends to `rpm -qf` (no glob character, as on the Debian
/// side; the targetfs form refuses anything else).
pub fn rpm_qf_path_ok(path: &str) -> bool {
    valid_include_path(path) && !path.contains(['*', '?', '[', ']'])
}

/// Parse the answer of `rpm -qf --qf '%{NAME}\n' -- <path>` (pure).
///
/// Exit 0, empty stderr: every non-empty line is a package name; the same
/// name repeated (several architecture instances) counts once, two names
/// are `Unconfirmed`. Exit 1, empty stderr and exactly the reference
/// `file <path> is not owned by any package` line on stdout is `NotOwned`.
/// Anything else (a missing file, an error, other text) is `Unconfirmed`.
pub fn parse_rpm_owner(path: &str, exit: Option<i32>, stdout: &str, stderr: &str) -> RpmOwner {
    if !stderr.is_empty() {
        return RpmOwner::Unconfirmed("rpm -qf wrote a diagnostic");
    }
    match exit {
        Some(0) => {}
        Some(1) if stdout == format!("file {} is not owned by any package\n", path) => {
            return RpmOwner::NotOwned
        }
        _ => return RpmOwner::Unconfirmed("rpm -qf did not answer exactly"),
    }
    if !stdout.ends_with('\n') {
        return RpmOwner::Unconfirmed("unexpected rpm -qf output");
    }
    let mut names: Vec<&str> = Vec::new();
    for line in stdout.lines() {
        if !valid_package_name(line) {
            return RpmOwner::Unconfirmed("unexpected rpm -qf output");
        }
        if !names.contains(&line) {
            names.push(line);
        }
    }
    match names.as_slice() {
        [one] => RpmOwner::Package(one.to_string()),
        [] => RpmOwner::Unconfirmed("rpm -qf named no package"),
        _ => RpmOwner::Unconfirmed("more than one package owns the path"),
    }
}

/// Parse `rpm -qc -- <package>` (pure): one absolute path per line, exact
/// repeats merged; the single reference line `(contains no files)` is an
/// empty list. Any other line makes the whole answer unreadable.
pub fn parse_rpm_config_files(stdout: &str) -> std::result::Result<Vec<String>, &'static str> {
    if stdout.is_empty() {
        return Ok(Vec::new());
    }
    if !stdout.ends_with('\n') {
        return Err("unexpected rpm -qc output");
    }
    if stdout == "(contains no files)\n" {
        return Ok(Vec::new());
    }
    let mut out: Vec<String> = Vec::new();
    for line in stdout.lines() {
        if !valid_include_path(line) {
            return Err("configuration file path Sinter cannot use");
        }
        if !out.iter().any(|p| p == line) {
            out.push(line.to_string());
        }
    }
    out.sort();
    Ok(out)
}

/// What `rpm -V` said about one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpmVerdict {
    /// `missing`.
    Missing,
    /// Differs from the package; the text names the attributes.
    Modified(String),
    /// Reported, but Sinter cannot tell what differs (e.g. `?` for the
    /// digest because the file could not be read).
    Unconfirmed(String),
}

/// The attribute letters of `rpm -V` by position (`T` is never expected:
/// `--nomtime`).
const VERIFY_LETTERS: &[u8; 9] = b"SM5DLUGTP";

fn attr_name(letter: u8) -> &'static str {
    match letter {
        b'S' => "size",
        b'M' => "mode",
        b'5' => "content digest",
        b'D' => "device",
        b'L' => "link target",
        b'U' => "owner",
        b'G' => "group",
        b'P' => "capabilities",
        _ => "attribute",
    }
}

/// The path of one verify line after its attribute column: spaces, an
/// optional one-letter file marker (`c` config, `d` doc, `g` ghost, `l`
/// license, `r` readme, `a` artifact) and a space, then an absolute path.
fn verify_line_path(rest: &str) -> Option<&str> {
    if !rest.starts_with(' ') {
        return None;
    }
    let r = rest.trim_start_matches(' ');
    let r = match r.as_bytes() {
        [m, b' ', ..] if b"cdglra".contains(m) => &r[2..],
        _ => r,
    };
    valid_include_path(r).then_some(r)
}

fn verify_line(line: &str) -> std::result::Result<(String, RpmVerdict), &'static str> {
    if let Some(rest) = line.strip_prefix("missing") {
        let p = verify_line_path(rest).ok_or("unexpected rpm -V line")?;
        return Ok((p.to_string(), RpmVerdict::Missing));
    }
    let b = line.as_bytes();
    if b.len() < 10 || !line.is_char_boundary(9) {
        return Err("unexpected rpm -V line");
    }
    let attrs = &b[..9];
    for (i, c) in attrs.iter().enumerate() {
        if *c != b'.' && *c != b'?' && *c != VERIFY_LETTERS[i] {
            return Err("unexpected rpm -V attribute");
        }
    }
    if attrs[7] == b'T' {
        // --nomtime was not honoured: the form is not behaving as measured.
        return Err("rpm -V reported the modification time despite --nomtime");
    }
    let p = verify_line_path(&line[9..]).ok_or("unexpected rpm -V line")?;
    let changed: Vec<&str> = attrs
        .iter()
        .enumerate()
        .filter(|(i, c)| **c == VERIFY_LETTERS[*i])
        .map(|(_, c)| attr_name(*c))
        .collect();
    let content = attrs[0] == b'S' || attrs[2] == b'5';
    let verdict = if content {
        RpmVerdict::Modified(format!("rpm -V: {} differ", changed.join(", ")))
    } else if attrs[0] == b'?' || attrs[2] == b'?' {
        RpmVerdict::Unconfirmed("rpm -V could not compare the content: not compared".into())
    } else if !changed.is_empty() {
        RpmVerdict::Modified(format!(
            "rpm -V: {} differ (content unchanged)",
            changed.join(", ")
        ))
    } else {
        RpmVerdict::Unconfirmed("rpm -V reported no difference Sinter can read".into())
    };
    Ok((p.to_string(), verdict))
}

/// Parse `rpm -V --nodeps --noscripts --nomtime -- <package>` (pure).
///
/// Exit 0 with empty stdout: nothing differs. Exit 1 with at least one
/// line: the reported files. Stderr must be empty. Every line is
/// `<9 attribute columns> [marker] <path>` or `missing [marker] <path>`;
/// any other line, attribute or exit makes the whole answer unreadable.
/// Exact repeats (several architecture instances) are merged; one path with
/// two different verdicts is an error.
pub fn parse_rpm_verify(
    exit: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> std::result::Result<BTreeMap<String, RpmVerdict>, &'static str> {
    if !stderr.is_empty() {
        return Err("rpm -V wrote a diagnostic");
    }
    match exit {
        Some(0) if stdout.is_empty() => return Ok(BTreeMap::new()),
        Some(1) if !stdout.is_empty() && stdout.ends_with('\n') => {}
        _ => return Err("rpm -V did not answer exactly"),
    }
    let mut out = BTreeMap::new();
    for line in stdout.lines() {
        let (p, v) = verify_line(line)?;
        match out.get(&p) {
            Some(prev) if *prev != v => return Err("one file reported twice differently"),
            _ => {
                out.insert(p, v);
            }
        }
    }
    Ok(out)
}

/// The complete UTF-8 stdout and stderr of a finished command (any exit),
/// or why not.
fn texts(o: &Output) -> std::result::Result<(Option<i32>, String, String), &'static str> {
    if !matches!(o.completion, Completion::Exited(_)) {
        return Err("did not finish");
    }
    if o.stdout_truncated || o.stderr_truncated {
        return Err("output was truncated");
    }
    match (
        String::from_utf8(o.stdout.clone()),
        String::from_utf8(o.stderr.clone()),
    ) {
        (Ok(a), Ok(b)) => Ok((exit_of(o), a, b)),
        _ => Err("output is not UTF-8"),
    }
}

/// The message of the gate: what is off, why, and what to do instead.
pub fn not_enabled_reason(f: &crate::facts::Facts) -> String {
    let major = f.os_version.split('.').next().unwrap_or("");
    format!(
        "RPM association is not enabled yet: its read-only rpm forms are not measured on {} {} {}, \
         so no rpm command was run and nothing was compared with its package. Instead, name each \
         configuration file you changed with --include-path PATH (files profile) and review it",
        f.os_id, major, f.arch
    )
}

type Verified = std::result::Result<BTreeMap<String, RpmVerdict>, String>;

/// Per-run lookups of the RPM association.
#[derive(Default)]
struct RpmCache {
    config_files: BTreeMap<String, std::result::Result<Vec<String>, String>>,
    verified: BTreeMap<String, Verified>,
    /// path → (state, reason) of a compared configuration file.
    states: BTreeMap<String, (&'static str, Option<String>)>,
}

impl Engine {
    /// MIG-03 (RPM family): configuration files of the collected manual
    /// packages and the owner of every `--include-path`. Gated by
    /// `RPM_FORM_MEASURED`; refused (with the reason and the next step) on
    /// every OS version not in it, without running any `rpm` command.
    pub(super) fn collect_rpm_package_config(
        &mut self,
        d: &mut Discovery,
        include_paths: &[String],
    ) {
        if !rpm_form_measured(&self.facts) {
            d.unsupported(
                "profile",
                "package-config",
                &not_enabled_reason(&self.facts),
            );
            d.warnings.push(
                "package-config: no configuration file was compared with its package on this host; \
                 an empty association list does not mean that nothing changed"
                    .into(),
            );
            return;
        }
        let mut cache = RpmCache::default();
        let packages: Vec<String> = d
            .resources
            .iter()
            .filter(|r| r.type_ == "package" && r.collector == RPM_PACKAGES_COLLECTOR)
            .filter_map(|r| match r.with.get("name") {
                Some(crate::value::Value::Str(n)) => Some(n.clone()),
                _ => None,
            })
            .collect();
        if packages.len() > MAX_CONFFILE_PACKAGES {
            d.unsupported(
                "package-config",
                "packages",
                "more than 1024 manual packages: configuration files not listed; name the files \
                 you need with --include-path",
            );
        } else {
            for pkg in &packages {
                self.rpm_package_config(d, &mut cache, pkg);
            }
        }
        for path in include_paths {
            self.rpm_included_owner(d, &mut cache, path);
        }
    }

    fn rpm_query(
        &mut self,
        d: &mut Discovery,
        id: String,
        q: &DiscoverQuery,
        digest: bool,
    ) -> Option<Output> {
        let argv = q.rpm_argv()?;
        let out = self.fs.discover_observe(q).ok();
        let ok_digest = out.as_ref().and_then(|o| {
            (digest && o.completion == Completion::Exited(0) && !o.stdout_truncated)
                .then(|| sha256(&o.stdout))
        });
        d.collectors.push(CollectorRun {
            id,
            argv,
            exit_status: out.as_ref().and_then(exit_of),
            output_sha256: ok_digest,
        });
        out
    }

    fn rpm_config_files_of(
        &mut self,
        d: &mut Discovery,
        cache: &mut RpmCache,
        pkg: &str,
    ) -> std::result::Result<Vec<String>, String> {
        if let Some(c) = cache.config_files.get(pkg) {
            return c.clone();
        }
        let q = DiscoverQuery::RpmConfigFiles(pkg.to_string());
        let r = match self.rpm_query(d, format!("package-config.rpm-qc:{}", pkg), &q, true) {
            None => Err("rpm -qc did not answer".to_string()),
            Some(o) => match texts(&o) {
                Err(e) => Err(format!("rpm -qc {}", e)),
                Ok((Some(0), so, se)) if se.is_empty() => {
                    parse_rpm_config_files(&so).map_err(str::to_string)
                }
                Ok(_) => Err("rpm -qc did not answer exactly".to_string()),
            },
        };
        cache.config_files.insert(pkg.to_string(), r.clone());
        r
    }

    fn rpm_verified(&mut self, d: &mut Discovery, cache: &mut RpmCache, pkg: &str) -> Verified {
        if let Some(v) = cache.verified.get(pkg) {
            return v.clone();
        }
        let q = DiscoverQuery::RpmVerify(pkg.to_string());
        // Paths and attribute letters only, but no digest of the answer:
        // it tells which files changed.
        let r = match self.rpm_query(d, format!("package-config.rpm-verify:{}", pkg), &q, false) {
            None => Err("rpm -V did not answer".to_string()),
            Some(o) => match texts(&o) {
                Err(e) => Err(format!("rpm -V {}", e)),
                Ok((exit, so, se)) => parse_rpm_verify(exit, &so, &se).map_err(str::to_string),
            },
        };
        cache.verified.insert(pkg.to_string(), r.clone());
        r
    }

    fn rpm_package_config(&mut self, d: &mut Discovery, cache: &mut RpmCache, pkg: &str) {
        let list = match self.rpm_config_files_of(d, cache, pkg) {
            Ok(l) => l,
            Err(reason) => {
                d.unsupported(
                    "package-config",
                    pkg,
                    &format!(
                        "configuration files unconfirmed: {}; name the files you need with --include-path",
                        reason
                    ),
                );
                return;
            }
        };
        if list.is_empty() {
            return;
        }
        let verified = self.rpm_verified(d, cache, pkg);
        for path in list {
            let (state, reason) = self.rpm_config_state(cache, &path, &verified);
            let key = if state == "package_modified" {
                self.take_candidate(d, &path)
            } else {
                None
            };
            let reason = match (state, &key) {
                ("package_modified", None) => Some(format!(
                    "{}; not taken in (see unsupported)",
                    reason.as_deref().unwrap_or("changed")
                )),
                _ => reason,
            };
            if state == "unconfirmed" {
                d.unsupported(
                    "conffile",
                    &path,
                    reason.as_deref().unwrap_or("unconfirmed"),
                );
            }
            d.associations.push(Association {
                kind: "package".into(),
                owner: pkg.to_string(),
                path,
                role: "conffile".into(),
                state: state.into(),
                source_key: key,
                reason,
                handler_candidate: None,
            });
        }
    }

    /// The state of one configuration file from the package's verify answer
    /// and a `stat` of the file (no content is read). Cached per path.
    fn rpm_config_state(
        &mut self,
        cache: &mut RpmCache,
        path: &str,
        verified: &Verified,
    ) -> (&'static str, Option<String>) {
        if let Some(s) = cache.states.get(path) {
            return s.clone();
        }
        let s = self.rpm_config_state_once(cache.states.len(), path, verified);
        cache.states.insert(path.to_string(), s.clone());
        s
    }

    fn rpm_config_state_once(
        &mut self,
        compared: usize,
        path: &str,
        verified: &Verified,
    ) -> (&'static str, Option<String>) {
        let un = |s: &str| ("unconfirmed", Some(format!("{}: not compared", s)));
        // v1.21.1 G2-PEM: a `.pem` / `*.pub` name is compared like any file:
        // `rpm -V` compares it on the host and Sinter reads no content here;
        // its content is taken in only through the content rule of
        // `collect_file` (a private key there is not taken in).
        if secret_name(path) && !content_decides_name(path) {
            return un("secret-bearing name");
        }
        if compared >= MAX_CONFFILES {
            return un("more than 4096 configuration files");
        }
        let map = match verified {
            Ok(m) => m,
            Err(r) => return ("unconfirmed", Some(format!("{}: not compared", r))),
        };
        let st = match self.fs.inspect(path) {
            Ok(st) => st,
            Err(_) => return un("could not be inspected"),
        };
        let verdict = map.get(path);
        match (st.kind, verdict) {
            (ObjKind::Absent, Some(RpmVerdict::Missing)) => (
                "package_file_missing",
                Some("absent on the host (not emitted)".into()),
            ),
            (ObjKind::Absent, _) => un("absent, but rpm -V did not report it missing"),
            (_, Some(RpmVerdict::Missing)) => {
                un("present, but rpm -V reported it missing (changed during the run?)")
            }
            (ObjKind::Symlink, _) => un("a symbolic link"),
            (ObjKind::File, _) if st.mode & 0o004 == 0 => un("not readable by others"),
            (ObjKind::File, None) => ("package_default", None),
            (ObjKind::File, Some(RpmVerdict::Modified(r))) => ("package_modified", Some(r.clone())),
            (ObjKind::File, Some(RpmVerdict::Unconfirmed(r))) => ("unconfirmed", Some(r.clone())),
            _ => un("not a regular file"),
        }
    }

    fn rpm_owner(&mut self, d: &mut Discovery, path: &str) -> RpmOwner {
        if !rpm_qf_path_ok(path) {
            return RpmOwner::Unconfirmed("glob character: the path is not sent to rpm -qf");
        }
        let q = DiscoverQuery::RpmOwner(path.to_string());
        match self.rpm_query(d, format!("package-config.rpm-owner:{}", path), &q, false) {
            None => RpmOwner::Unconfirmed("rpm -qf did not answer"),
            Some(o) => match texts(&o) {
                Err(_) => RpmOwner::Unconfirmed("rpm -qf output was truncated or not UTF-8"),
                Ok((exit, so, se)) => parse_rpm_owner(path, exit, &so, &se),
            },
        }
    }

    /// Owner and state of one `--include-path` (taken in, or not, by the
    /// files profile exactly as before).
    fn rpm_included_owner(&mut self, d: &mut Discovery, cache: &mut RpmCache, path: &str) {
        let key = Self::generated_for(d, path);
        let (pkg, state, reason): (String, &str, Option<String>) = match self.rpm_owner(d, path) {
            RpmOwner::NotOwned => (String::new(), "admin_added", None),
            RpmOwner::Unconfirmed(r) => (String::new(), "unconfirmed", Some(r.to_string())),
            RpmOwner::Package(p) => match self.rpm_config_files_of(d, cache, &p) {
                Err(r) => (
                    p,
                    "unconfirmed",
                    Some(format!("configuration files unconfirmed: {}", r)),
                ),
                Ok(list) if !list.iter().any(|c| c == path) => (
                    p,
                    "unconfirmed",
                    Some("owned, but not a configuration file of the package: not compared".into()),
                ),
                Ok(_) => {
                    let verified = self.rpm_verified(d, cache, &p);
                    let (s, r) = self.rpm_config_state(cache, path, &verified);
                    (p, s, r)
                }
            },
        };
        if state == "unconfirmed" {
            d.unsupported(
                "included-path-owner",
                path,
                reason.as_deref().unwrap_or("unconfirmed"),
            );
        }
        d.associations.push(Association {
            kind: "package".into(),
            owner: pkg,
            path: path.to_string(),
            role: "included_path".into(),
            state: state.into(),
            source_key: key,
            reason,
            handler_candidate: None,
        });
    }
}
