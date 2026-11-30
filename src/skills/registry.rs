//! Local registry of external Skills (ADR 0004 §3.3).
//!
//! Layout under the registry root (dirs 0700, snapshot files 0400):
//!
//! ```text
//! registry.toml                    namespaces: source, snapshot, enabled, scope, scripts
//! skills-ledger.jsonl              append-only, hash-chained administrative log
//! snapshots/<ns>/<id>/manifest.json
//! snapshots/<ns>/<id>/files/...    immutable copy of the imported tree
//! quarantine/<random>/             fetches in progress; never served
//! ```
//!
//! Nothing here updates itself or contacts the network except an explicit
//! git import (`git.rs`). A new namespace starts disabled with scope `none`.
//! Every load re-hashes every served file against its manifest and fails
//! closed on any mismatch.

use super::git::{self, FetchLimits};
use super::{
    build_skill, err, group_skills, sha256_hex, valid_namespace, validate_rel_path, RawFile, Scope,
    ScriptsPolicy, Skill, SkillError, BUILTIN_NAMESPACE, MAX_SKILLS_PER_NAMESPACE,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const FORMAT: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Namespace {
    pub name: String,
    /// "git" or "dir".
    pub source_kind: String,
    /// https URL (git) or the original directory path (dir, informational).
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub commit: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tree: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    pub snapshot: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub previous_snapshot: String,
    pub enabled: bool,
    pub scope: String,
    pub scripts: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub license_files: Vec<String>,
    /// Recorded exception when no license was found: "reason|expires".
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub license_exception: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryFile {
    format: u32,
    #[serde(default)]
    namespace: Vec<Namespace>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestFile {
    path: String,
    sha256: String,
    size: u64,
    executable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: u32,
    namespace: String,
    source_kind: String,
    source: String,
    #[serde(default)]
    commit: String,
    #[serde(default)]
    tree: String,
    #[serde(default)]
    path: String,
    files: Vec<ManifestFile>,
}

/// Options for an import.
#[derive(Debug, Clone)]
pub struct ImportOptions {
    pub scripts: ScriptsPolicy,
    /// `Some((reason, expires YYYY-MM-DD))` when importing without a license.
    pub license_exception: Option<(String, String)>,
    pub limits: FetchLimits,
}

impl Default for ImportOptions {
    fn default() -> Self {
        ImportOptions {
            scripts: ScriptsPolicy::Withhold,
            license_exception: None,
            limits: FetchLimits::default(),
        }
    }
}

/// Summary of a candidate update.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Diff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

pub struct Registry {
    root: PathBuf,
}

/// Default registry root: `$XDG_DATA_HOME/sinter/skills` when absolute, else
/// `~/.local/share/sinter/skills`.
pub fn default_root() -> Result<PathBuf, SkillError> {
    if let Some(x) = std::env::var_os("XDG_DATA_HOME") {
        let p = PathBuf::from(x);
        if p.is_absolute() {
            return Ok(p.join("sinter").join("skills"));
        }
    }
    let home = std::env::var_os("HOME").ok_or_else(|| err("HOME is not set"))?;
    Ok(PathBuf::from(home).join(".local/share/sinter/skills"))
}

fn now_utc() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}

fn random_id() -> Result<String, SkillError> {
    let mut b = [0u8; 12];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|_| err("cannot read /dev/urandom"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

fn private_dir(p: &Path) -> Result<(), SkillError> {
    match fs::create_dir(p) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(err(format!("cannot create {}", p.display()))),
    }
    fs::set_permissions(p, fs::Permissions::from_mode(0o700))
        .map_err(|_| err(format!("cannot set mode on {}", p.display())))
}

/// Read a regular file without following a final symlink; refuse links,
/// special files, hard links and oversized files.
pub fn read_regular_nofollow(p: &Path, max: u64) -> Result<(Vec<u8>, bool), SkillError> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)
        .map_err(|_| {
            err(format!(
                "cannot open {} (symbolic links are refused)",
                p.display()
            ))
        })?;
    let m = f.metadata().map_err(|_| err("stat failed"))?;
    if !m.file_type().is_file() {
        return Err(err(format!("{} is not a regular file", p.display())));
    }
    if m.nlink() > 1 {
        return Err(err(format!("{} has more than one hard link", p.display())));
    }
    if m.len() > max {
        return Err(err(format!("{} exceeds {max} bytes", p.display())));
    }
    let mut buf = Vec::with_capacity(m.len() as usize);
    f.take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| err("read failed"))?;
    if buf.len() as u64 != m.len() {
        return Err(err(format!("{} changed while reading", p.display())));
    }
    Ok((buf, m.mode() & 0o111 != 0))
}

/// Walk a local directory (no symlink following anywhere). `.git` is skipped.
pub fn read_tree(src: &Path, limits: &FetchLimits) -> Result<Vec<RawFile>, SkillError> {
    let top = fs::symlink_metadata(src).map_err(|_| err("source directory not found"))?;
    if !top.is_dir() {
        return Err(err(
            "source is not a directory (symbolic links are refused)",
        ));
    }
    let mut out = Vec::new();
    let mut total = 0u64;
    let mut stack = vec![(src.to_path_buf(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)
            .map_err(|_| err(format!("cannot read {}", dir.display())))?
            .flatten()
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e
                .file_name()
                .into_string()
                .map_err(|_| err("non-UTF-8 file name"))?;
            if rel.is_empty() && name == ".git" {
                continue;
            }
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            validate_rel_path(&child_rel)?;
            let m = fs::symlink_metadata(e.path()).map_err(|_| err("stat failed"))?;
            let ft = m.file_type();
            if ft.is_symlink() {
                return Err(err(format!("symbolic link refused: {child_rel}")));
            } else if ft.is_dir() {
                stack.push((e.path(), child_rel));
            } else if ft.is_file() {
                let (bytes, exec) = read_regular_nofollow(&e.path(), limits.per_file_bytes)?;
                total += bytes.len() as u64;
                if total > limits.total_bytes {
                    return Err(err(format!("source exceeds {} bytes", limits.total_bytes)));
                }
                out.push(RawFile {
                    rel: child_rel,
                    bytes,
                    executable: exec,
                });
                if out.len() > limits.files {
                    return Err(err(format!("source has more than {} files", limits.files)));
                }
            } else {
                return Err(err(format!("special file refused: {child_rel}")));
            }
        }
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(out)
}

fn is_license_name(rel: &str) -> bool {
    let name = rel.strip_prefix("_source/").unwrap_or(rel);
    let up = name.to_ascii_uppercase();
    !name.contains('/')
        && (up.starts_with("LICENSE")
            || up.starts_with("LICENCE")
            || up.starts_with("NOTICE")
            || up.starts_with("COPYING"))
}

impl Registry {
    /// Open (and create if missing) a registry root. The root must not be
    /// writable by group or others.
    pub fn open(root: &Path) -> Result<Registry, SkillError> {
        if let Some(parent) = root.parent() {
            fs::create_dir_all(parent)
                .map_err(|_| err(format!("cannot create {}", parent.display())))?;
        }
        private_dir(root)?;
        let m = fs::symlink_metadata(root).map_err(|_| err("stat failed"))?;
        if !m.is_dir() || m.mode() & 0o022 != 0 {
            return Err(err(format!(
                "registry root {} must be a directory not writable by group or others",
                root.display()
            )));
        }
        for d in ["snapshots", "quarantine"] {
            private_dir(&root.join(d))?;
        }
        Ok(Registry {
            root: root.to_path_buf(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn load(&self) -> Result<RegistryFile, SkillError> {
        let p = self.root.join("registry.toml");
        if !p.exists() {
            return Ok(RegistryFile {
                format: FORMAT,
                namespace: Vec::new(),
            });
        }
        let (bytes, _) = read_regular_nofollow(&p, 1024 * 1024)?;
        let text = String::from_utf8(bytes).map_err(|_| err("registry.toml is not UTF-8"))?;
        let r: RegistryFile =
            toml::from_str(&text).map_err(|e| err(format!("registry.toml: {e}")))?;
        if r.format != FORMAT {
            return Err(err("registry.toml: unsupported format"));
        }
        Ok(r)
    }

    fn save(&self, r: &RegistryFile) -> Result<(), SkillError> {
        let text = toml::to_string(r).map_err(|e| err(format!("registry.toml: {e}")))?;
        let tmp = self.root.join(format!(".registry.toml.{}", random_id()?));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|_| err("cannot write registry.toml"))?;
        f.write_all(text.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|_| err("cannot write registry.toml"))?;
        fs::rename(&tmp, self.root.join("registry.toml"))
            .map_err(|_| err("cannot replace registry.toml"))
    }

    fn ledger(&self, event: &str, ns: &str, detail: serde_json::Value) -> Result<(), SkillError> {
        let p = self.root.join("skills-ledger.jsonl");
        let prev = match fs::read_to_string(&p) {
            Ok(s) => s
                .lines()
                .last()
                .map(|l| sha256_hex(l.as_bytes()))
                .unwrap_or_default(),
            Err(_) => String::new(),
        };
        let line = serde_json::to_string(&json!({
            "time": now_utc(), "event": event, "namespace": ns, "detail": detail, "prev": prev,
        }))
        .map_err(|_| err("ledger encode"))?;
        let mut f = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&p)
            .map_err(|_| err("cannot open skills ledger"))?;
        writeln!(f, "{line}")
            .and_then(|_| f.sync_all())
            .map_err(|_| err("cannot write skills ledger"))
    }

    pub fn namespaces(&self) -> Result<Vec<Namespace>, SkillError> {
        Ok(self.load()?.namespace)
    }

    pub fn namespace(&self, name: &str) -> Result<Namespace, SkillError> {
        self.load()?
            .namespace
            .into_iter()
            .find(|n| n.name == name)
            .ok_or_else(|| err(format!("unknown namespace {name:?}")))
    }

    fn check_new_name(&self, ns: &str) -> Result<(), SkillError> {
        if !valid_namespace(ns) {
            return Err(err(format!(
                "invalid namespace {ns:?} (lowercase letters, digits, '-', '.')"
            )));
        }
        if ns == BUILTIN_NAMESPACE || ns.starts_with("sinter.") {
            return Err(err("the sinter namespace is reserved for built-in skills"));
        }
        if self.load()?.namespace.iter().any(|n| n.name == ns) {
            return Err(err(format!("namespace {ns:?} already exists (use update)")));
        }
        Ok(())
    }

    /// Validate a candidate file set (all skills must pass) and return the
    /// license files found.
    fn validate_set(
        &self,
        ns: &str,
        files: &[RawFile],
        opts: &ImportOptions,
    ) -> Result<(Vec<String>, usize), SkillError> {
        let (groups, rest) = group_skills(files.to_vec());
        if groups.is_empty() {
            return Err(err("no SKILL.md found"));
        }
        if groups.len() > MAX_SKILLS_PER_NAMESPACE {
            return Err(err(format!("more than {MAX_SKILLS_PER_NAMESPACE} skills")));
        }
        for f in &rest {
            validate_rel_path(&f.rel)?;
            super::screen::screen_file(&f.rel, &f.bytes)?;
        }
        let license_files: Vec<String> = rest
            .iter()
            .filter(|f| is_license_name(&f.rel))
            .map(|f| f.rel.clone())
            .collect();
        let mut all_have_license = true;
        for (root, fs_) in &groups {
            let skill = build_skill(
                ns,
                root,
                fs_.clone(),
                Scope::None,
                "candidate",
                opts.scripts,
                opts.limits.per_file_bytes,
            )?;
            if skill
                .frontmatter
                .get("license")
                .and_then(|v| v.as_str())
                .is_none()
            {
                all_have_license = false;
            }
        }
        if license_files.is_empty() && !all_have_license && opts.license_exception.is_none() {
            return Err(err("no license file at the source root and not every skill declares a license; refused (an explicit license exception with reason and expiry is required)"));
        }
        Ok((license_files, groups.len()))
    }

    /// Write an immutable snapshot of `files`; returns its id.
    fn write_snapshot(
        &self,
        ns: &str,
        files: &[RawFile],
        m: &Manifest,
    ) -> Result<String, SkillError> {
        let id = random_id()?;
        let nsdir = self.root.join("snapshots").join(ns);
        private_dir(&nsdir)?;
        let quar = self.root.join("quarantine").join(format!("snap-{id}"));
        private_dir(&quar)?;
        let fdir = quar.join("files");
        private_dir(&fdir)?;
        for f in files {
            let target = fdir.join(&f.rel);
            if let Some(parent) = target.parent() {
                let mut cur = fdir.clone();
                for comp in parent
                    .strip_prefix(&fdir)
                    .unwrap_or(Path::new(""))
                    .components()
                {
                    cur = cur.join(comp);
                    private_dir(&cur)?;
                }
            }
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW)
                .mode(0o400)
                .open(&target)
                .map_err(|_| err(format!("cannot write snapshot file {}", f.rel)))?;
            out.write_all(&f.bytes)
                .and_then(|_| out.sync_all())
                .map_err(|_| err("snapshot write failed"))?;
        }
        let mjson = serde_json::to_vec_pretty(m).map_err(|_| err("manifest encode"))?;
        let mut mf = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(quar.join("manifest.json"))
            .map_err(|_| err("cannot write manifest"))?;
        mf.write_all(&mjson)
            .and_then(|_| mf.sync_all())
            .map_err(|_| err("manifest write failed"))?;
        fs::rename(&quar, nsdir.join(&id)).map_err(|_| err("cannot promote snapshot"))?;
        Ok(id)
    }

    fn manifest_for(
        ns: &str,
        kind: &str,
        source: &str,
        commit: &str,
        tree: &str,
        path: &str,
        files: &[RawFile],
    ) -> Manifest {
        Manifest {
            format: FORMAT,
            namespace: ns.to_string(),
            source_kind: kind.to_string(),
            source: source.to_string(),
            commit: commit.to_string(),
            tree: tree.to_string(),
            path: path.to_string(),
            files: files
                .iter()
                .map(|f| ManifestFile {
                    path: f.rel.clone(),
                    sha256: sha256_hex(&f.bytes),
                    size: f.bytes.len() as u64,
                    executable: f.executable,
                })
                .collect(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add(
        &self,
        ns: &str,
        kind: &str,
        source: &str,
        commit: &str,
        tree: &str,
        path: &str,
        files: Vec<RawFile>,
        opts: &ImportOptions,
    ) -> Result<Namespace, SkillError> {
        self.check_new_name(ns)?;
        let (license_files, count) = self.validate_set(ns, &files, opts)?;
        let m = Self::manifest_for(ns, kind, source, commit, tree, path, &files);
        let id = self.write_snapshot(ns, &files, &m)?;
        let entry = Namespace {
            name: ns.to_string(),
            source_kind: kind.to_string(),
            source: source.to_string(),
            commit: commit.to_string(),
            tree: tree.to_string(),
            path: path.to_string(),
            snapshot: id.clone(),
            previous_snapshot: String::new(),
            enabled: false,
            scope: Scope::None.as_str().to_string(),
            scripts: opts.scripts.as_str().to_string(),
            license_files,
            license_exception: opts
                .license_exception
                .as_ref()
                .map(|(r, e)| format!("{r}|{e}"))
                .unwrap_or_default(),
        };
        let mut r = self.load()?;
        r.namespace.push(entry.clone());
        self.save(&r)?;
        self.ledger("add", ns, json!({ "source_kind": kind, "source": source, "commit": commit, "tree": tree, "path": path, "snapshot": id, "skills": count }))?;
        Ok(entry)
    }

    /// Import by copying a local directory into an immutable snapshot.
    pub fn add_dir(
        &self,
        ns: &str,
        src: &Path,
        opts: &ImportOptions,
    ) -> Result<Namespace, SkillError> {
        let files = read_tree(src, &opts.limits)?;
        self.add(
            ns,
            "dir",
            &src.display().to_string(),
            "",
            "",
            "",
            files,
            opts,
        )
    }

    /// Import one exact git commit (fetched into quarantine first).
    pub fn add_git(
        &self,
        ns: &str,
        url: &str,
        commit: &str,
        path: &str,
        opts: &ImportOptions,
    ) -> Result<Namespace, SkillError> {
        self.check_new_name(ns)?;
        let fetched = self.fetch(url, commit, path, opts)?;
        self.add(
            ns,
            "git",
            url,
            &fetched.commit,
            &fetched.tree,
            path,
            fetched.files,
            opts,
        )
    }

    fn fetch(
        &self,
        url: &str,
        commit: &str,
        path: &str,
        opts: &ImportOptions,
    ) -> Result<git::Fetched, SkillError> {
        let free_needed = opts.limits.quarantine_bytes + (1 << 30);
        if let Some(free) = free_bytes(&self.root) {
            if free < free_needed {
                return Err(err("not enough free space for the quarantine"));
            }
        }
        let q = self
            .root
            .join("quarantine")
            .join(format!("git-{}", random_id()?));
        let res = git::fetch(url, commit, path, &q, &opts.limits);
        let _ = fs::remove_dir_all(&q);
        res
    }

    fn load_snapshot_files(
        &self,
        ns: &Namespace,
        snapshot: &str,
    ) -> Result<(Manifest, Vec<RawFile>), SkillError> {
        let dir = self.root.join("snapshots").join(&ns.name).join(snapshot);
        let (mb, _) = read_regular_nofollow(&dir.join("manifest.json"), 16 * 1024 * 1024)?;
        let m: Manifest =
            serde_json::from_slice(&mb).map_err(|_| err("manifest.json is invalid"))?;
        if m.format != FORMAT || m.namespace != ns.name {
            return Err(err("manifest.json does not match the registry entry"));
        }
        let mut files = Vec::with_capacity(m.files.len());
        for mf in &m.files {
            validate_rel_path(&mf.path)?;
            let path = dir.join("files").join(&mf.path);
            let (bytes, _) =
                read_regular_nofollow(&path, super::MAX_BYTES_PER_SKILL).map_err(|_| {
                    err(format!(
                        "namespace {}: file {} does not match its manifest (unreadable)",
                        ns.name, mf.path
                    ))
                })?;
            if bytes.len() as u64 != mf.size || sha256_hex(&bytes) != mf.sha256 {
                return Err(err(format!(
                    "namespace {}: file {} does not match its manifest",
                    ns.name, mf.path
                )));
            }
            files.push(RawFile {
                rel: mf.path.clone(),
                bytes,
                executable: mf.executable,
            });
        }
        Ok((m, files))
    }

    /// Skills of one namespace (current snapshot), re-verified.
    pub fn skills_of(&self, ns: &Namespace) -> Result<Vec<Skill>, SkillError> {
        let (m, files) = self.load_snapshot_files(ns, &ns.snapshot)?;
        let scope = Scope::parse(&ns.scope)?;
        let scripts = ScriptsPolicy::parse(&ns.scripts)?;
        let origin = if m.source_kind == "git" {
            format!(
                "{} @ {}{}",
                m.source,
                m.commit,
                if m.path.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", m.path)
                }
            )
        } else {
            format!("local directory import, snapshot {}", ns.snapshot)
        };
        let (groups, _) = group_skills(files);
        groups
            .into_iter()
            .map(|(root, fs_)| {
                let mut s = build_skill(
                    &ns.name,
                    &root,
                    fs_,
                    scope,
                    &origin,
                    scripts,
                    super::MAX_BYTES_PER_FILE,
                )?;
                if !ns.license_files.is_empty() {
                    s.origin = format!("{} (license: {})", s.origin, ns.license_files.join(", "));
                }
                Ok(s)
            })
            .collect()
    }

    /// Skills of every enabled namespace visible to `audience`.
    pub fn served(&self, audience: Scope) -> Result<Vec<Skill>, SkillError> {
        let mut out = Vec::new();
        for ns in self.load()?.namespace {
            if ns.enabled && Scope::parse(&ns.scope)?.visible_to(audience) {
                out.extend(self.skills_of(&ns)?);
            }
        }
        Ok(out)
    }

    fn modify(
        &self,
        ns: &str,
        f: impl FnOnce(&mut Namespace) -> Result<(), SkillError>,
    ) -> Result<Namespace, SkillError> {
        let mut r = self.load()?;
        let e = r
            .namespace
            .iter_mut()
            .find(|n| n.name == ns)
            .ok_or_else(|| err(format!("unknown namespace {ns:?}")))?;
        f(e)?;
        let out = e.clone();
        self.save(&r)?;
        Ok(out)
    }

    pub fn set_enabled(&self, ns: &str, enabled: bool) -> Result<(), SkillError> {
        if enabled {
            // Refuse to enable something that does not verify.
            let n = self.namespace(ns)?;
            self.skills_of(&n)?;
        }
        self.modify(ns, |n| {
            n.enabled = enabled;
            Ok(())
        })?;
        self.ledger(if enabled { "enable" } else { "disable" }, ns, json!({}))
    }

    pub fn set_scope(&self, ns: &str, scope: Scope) -> Result<(), SkillError> {
        self.modify(ns, |n| {
            n.scope = scope.as_str().to_string();
            Ok(())
        })?;
        self.ledger("scope", ns, json!({ "scope": scope.as_str() }))
    }

    /// Re-hash every snapshot (current and previous) of every namespace.
    pub fn verify(&self) -> Result<Vec<String>, SkillError> {
        let mut report = Vec::new();
        for ns in self.load()?.namespace {
            let skills = self.skills_of(&ns)?;
            report.push(format!(
                "{}: ok ({} skills, snapshot {})",
                ns.name,
                skills.len(),
                ns.snapshot
            ));
            if !ns.previous_snapshot.is_empty() {
                self.load_snapshot_files(&ns, &ns.previous_snapshot)?;
            }
        }
        self.ledger("verify", "*", json!({ "namespaces": report.len() }))?;
        Ok(report)
    }

    /// Fetch a candidate revision into quarantine and diff it against the
    /// current snapshot. Changes nothing.
    pub fn check_update(
        &self,
        ns: &str,
        commit: &str,
        opts: &ImportOptions,
    ) -> Result<Diff, SkillError> {
        let n = self.namespace(ns)?;
        if n.source_kind != "git" {
            return Err(err("check-update applies to git namespaces"));
        }
        let fetched = self.fetch(&n.source, commit, &n.path, opts)?;
        self.validate_set(ns, &fetched.files, opts)?;
        let (_, cur) = self.load_snapshot_files(&n, &n.snapshot)?;
        Ok(diff(&cur, &fetched.files))
    }

    /// Promote a new revision (the caller has shown the diff and obtained the
    /// administrator's confirmation). The previous snapshot is kept.
    pub fn update(&self, ns: &str, commit: &str, opts: &ImportOptions) -> Result<Diff, SkillError> {
        let n = self.namespace(ns)?;
        if n.source_kind != "git" {
            return Err(err(
                "update applies to git namespaces; remove and re-add a directory import",
            ));
        }
        let fetched = self.fetch(&n.source, commit, &n.path, opts)?;
        let (license_files, count) = self.validate_set(ns, &fetched.files, opts)?;
        let (_, cur) = self.load_snapshot_files(&n, &n.snapshot)?;
        let d = diff(&cur, &fetched.files);
        let m = Self::manifest_for(
            ns,
            "git",
            &n.source,
            &fetched.commit,
            &fetched.tree,
            &n.path,
            &fetched.files,
        );
        let id = self.write_snapshot(ns, &fetched.files, &m)?;
        self.modify(ns, |e| {
            e.previous_snapshot = std::mem::take(&mut e.snapshot);
            e.snapshot = id.clone();
            e.commit = fetched.commit.clone();
            e.tree = fetched.tree.clone();
            e.license_files = license_files;
            Ok(())
        })?;
        self.ledger(
            "update",
            ns,
            json!({ "commit": fetched.commit, "tree": fetched.tree, "snapshot": id, "skills": count,
            "added": d.added.len(), "removed": d.removed.len(), "changed": d.changed.len() }),
        )?;
        Ok(d)
    }

    /// Remove a namespace and its snapshots (the ledger keeps the record).
    pub fn remove(&self, ns: &str) -> Result<(), SkillError> {
        let mut r = self.load()?;
        let before = r.namespace.len();
        r.namespace.retain(|n| n.name != ns);
        if r.namespace.len() == before {
            return Err(err(format!("unknown namespace {ns:?}")));
        }
        self.save(&r)?;
        remove_tree(&self.root.join("snapshots").join(ns))?;
        self.ledger("remove", ns, json!({}))
    }

    /// Remove abandoned quarantine directories and unreferenced snapshots.
    pub fn gc(&self) -> Result<usize, SkillError> {
        let mut removed = 0;
        for e in fs::read_dir(self.root.join("quarantine"))
            .map_err(|_| err("cannot read quarantine"))?
            .flatten()
        {
            remove_tree(&e.path())?;
            removed += 1;
        }
        let r = self.load()?;
        let keep: BTreeMap<String, Vec<String>> = r
            .namespace
            .iter()
            .map(|n| {
                (
                    n.name.clone(),
                    vec![n.snapshot.clone(), n.previous_snapshot.clone()],
                )
            })
            .collect();
        for nsd in fs::read_dir(self.root.join("snapshots"))
            .map_err(|_| err("cannot read snapshots"))?
            .flatten()
        {
            let name = nsd.file_name().to_string_lossy().to_string();
            for s in fs::read_dir(nsd.path())
                .map_err(|_| err("cannot read snapshots"))?
                .flatten()
            {
                let id = s.file_name().to_string_lossy().to_string();
                if !keep.get(&name).map(|k| k.contains(&id)).unwrap_or(false) {
                    remove_tree(&s.path())?;
                    removed += 1;
                }
            }
        }
        self.ledger("gc", "*", json!({ "removed": removed }))?;
        Ok(removed)
    }
}

pub fn diff(cur: &[RawFile], new: &[RawFile]) -> Diff {
    let a: BTreeMap<&str, String> = cur
        .iter()
        .map(|f| (f.rel.as_str(), sha256_hex(&f.bytes)))
        .collect();
    let b: BTreeMap<&str, String> = new
        .iter()
        .map(|f| (f.rel.as_str(), sha256_hex(&f.bytes)))
        .collect();
    let mut d = Diff::default();
    for (k, v) in &b {
        match a.get(k) {
            None => d.added.push(k.to_string()),
            Some(o) if o != v => d.changed.push(k.to_string()),
            _ => {}
        }
    }
    for k in a.keys() {
        if !b.contains_key(k) {
            d.removed.push(k.to_string());
        }
    }
    d
}

/// Remove a tree created by the registry (makes read-only files and dirs
/// writable first). Refuses to follow symbolic links.
fn remove_tree(p: &Path) -> Result<(), SkillError> {
    let m = match fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(_) => return Ok(()),
    };
    if m.file_type().is_symlink() || !m.is_dir() {
        return fs::remove_file(p).map_err(|_| err(format!("cannot remove {}", p.display())));
    }
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
    for e in fs::read_dir(p)
        .map_err(|_| err("cannot read directory"))?
        .flatten()
    {
        remove_tree(&e.path())?;
    }
    fs::remove_dir(p).map_err(|_| err(format!("cannot remove {}", p.display())))
}

fn free_bytes(p: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(p.as_os_str().as_bytes()).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    Some(s.f_bavail as u64 * s.f_frsize as u64)
}
