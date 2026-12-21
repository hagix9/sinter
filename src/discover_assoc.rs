//! v1.19.0 batch 1 (MIG-04, MIG-03 Debian side): which configuration
//! belongs to which discovered unit or package. Opt-in profiles
//! `unit-config` and `package-config`; the default `sinter discover` run is
//! unchanged.
//!
//! Every observation is read-only: `systemctl show
//! --property=FragmentPath,DropInPaths -- <unit>` (the existing
//! `systemd_timer` shape), `dpkg-query -S -- <path>`, `dpkg-query -W
//! -f=${Conffiles}\n -- <package>`, and the existing `stat`/`dd` reads of
//! discover. No debsums, no `dpkg --verify`, nothing that writes.
//!
//! Nothing is guessed. An association becomes a candidate resource only
//! when it is certain (a unit's own file or drop-in in the administrator
//! directory; a conffile whose content differs from the digest dpkg
//! recorded). Anything that cannot be decided exactly is `unconfirmed` with a
//! reason, never "unchanged". A candidate file goes through the same
//! collection as an `--include-path` file, so the secret-name, permission,
//! size and content classifications apply unchanged; of a secret-like file
//! nothing but its path and a reason is written. The MD5 of a file is
//! compared in memory and never written anywhere.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value as J};

use super::{
    content_decides_name, exit_of, ok_text, secret_name, sha256, valid_include_path,
    valid_package_name, CollectorRun, Discovery, MAX_FILE,
};
use crate::engine::Engine;
use crate::executor::Completion;
use crate::targetfs::{DiscoverQuery, ObjKind};

/// At most this many drop-ins of one unit are considered.
pub const MAX_UNIT_DROPINS: usize = 64;
/// At most this many packages have their conffiles listed.
pub const MAX_CONFFILE_PACKAGES: usize = 1024;
/// At most this many conffiles are compared in one run.
pub const MAX_CONFFILES: usize = 4096;

/// One association of a configuration path with a unit or a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Association {
    /// `unit` or `package`.
    pub kind: String,
    /// The unit or package name; empty when the path is owned by none.
    pub owner: String,
    /// Empty for a per-unit gap record (`environment_file`).
    pub path: String,
    /// `unit_file`, `drop_in`, `environment_file`, `conffile` or
    /// `included_path`.
    pub role: String,
    /// Closed set: units `confirmed`, `vendor`, `runtime`, `unconfirmed`;
    /// packages `package_default`, `package_modified`,
    /// `package_file_missing`, `admin_added`, `unconfirmed`.
    pub state: String,
    /// The `source_key` of the candidate resource, when one was generated.
    pub source_key: Option<String>,
    pub reason: Option<String>,
    /// A handler the reviewer may add (never generated in the recipe).
    pub handler_candidate: Option<String>,
}

impl Association {
    pub fn to_json(&self) -> J {
        json!({
            "kind": self.kind,
            "owner": self.owner,
            "path": self.path,
            "role": self.role,
            "state": self.state,
            "candidate": self.source_key.is_some(),
            "source_key": self.source_key,
            "reason": self.reason,
            "handler_candidate": self.handler_candidate,
        })
    }
}

/// Where a unit file lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitPlace {
    /// `/etc/systemd/system/<unit>` or `/etc/systemd/system/<unit>.d/*.conf`.
    Admin,
    /// The same names below `/usr/lib/systemd/system` or `/lib/systemd/system`.
    Vendor,
    /// Below `/run/systemd/`: not persistent.
    Runtime,
    /// Anything else (shared drop-ins, other directories).
    Other,
}

fn direct_child(path: &str, dir: &str) -> Option<String> {
    let rest = path.strip_prefix(dir)?.strip_prefix('/')?;
    (!rest.is_empty() && !rest.contains('/')).then(|| rest.to_string())
}

/// Classify a unit's fragment path (pure).
pub fn fragment_place(unit: &str, path: &str) -> UnitPlace {
    if direct_child(path, "/etc/systemd/system").as_deref() == Some(unit) {
        UnitPlace::Admin
    } else if ["/usr/lib/systemd/system", "/lib/systemd/system"]
        .iter()
        .any(|d| direct_child(path, d).as_deref() == Some(unit))
    {
        UnitPlace::Vendor
    } else if path.starts_with("/run/systemd/") {
        UnitPlace::Runtime
    } else {
        UnitPlace::Other
    }
}

/// Classify one drop-in path of `unit` (pure). Only the unit's own `.d`
/// directory counts; type-wide (`service.d`) and prefix drop-ins apply to
/// other units too and are `Other`.
pub fn dropin_place(unit: &str, path: &str) -> UnitPlace {
    let own = |dir: &str| {
        direct_child(path, &format!("{}/{}.d", dir, unit)).is_some_and(|n| n.ends_with(".conf"))
    };
    if own("/etc/systemd/system") {
        UnitPlace::Admin
    } else if own("/usr/lib/systemd/system") || own("/lib/systemd/system") {
        UnitPlace::Vendor
    } else if path.starts_with("/run/systemd/") {
        UnitPlace::Runtime
    } else {
        UnitPlace::Other
    }
}

/// One `${Conffiles}` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conffile {
    pub path: String,
    /// 32 lower-case hex digits, or `None` when dpkg recorded no digest
    /// (`newconffile`).
    pub md5: Option<String>,
    pub obsolete: bool,
}

/// Parse `dpkg-query -W -f='${Conffiles}\n'` (pure). Every non-empty line
/// is ` <path> <md5>[ obsolete][ remove-on-upgrade]`; any other line makes
/// the whole answer unreadable. Exact repeats (several architecture
/// instances) are merged; one path with two digests is an error.
pub fn parse_conffiles(text: &str) -> std::result::Result<Vec<Conffile>, &'static str> {
    let mut out: BTreeMap<String, Conffile> = BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            return Err("unexpected conffiles line");
        }
        let f: Vec<&str> = line.split(' ').filter(|s| !s.is_empty()).collect();
        if f.len() < 2 || f.len() > 4 {
            return Err("unexpected conffiles line");
        }
        let path = f[0];
        if !valid_include_path(path) {
            return Err("conffile path Sinter cannot use");
        }
        let md5 = match f[1] {
            "newconffile" => None,
            h if h.len() == 32
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
            {
                Some(h.to_string())
            }
            _ => return Err("unreadable conffile digest"),
        };
        let mut obsolete = false;
        let mut flags = BTreeSet::new();
        for fl in &f[2..] {
            match *fl {
                "obsolete" => obsolete = true,
                "remove-on-upgrade" => {}
                _ => return Err("unknown conffile flag"),
            }
            if !flags.insert(*fl) {
                return Err("unexpected conffiles line");
            }
        }
        let c = Conffile {
            path: path.to_string(),
            md5,
            obsolete,
        };
        match out.get(path) {
            Some(prev) if *prev != c => return Err("one conffile listed with two digests"),
            _ => {
                out.insert(path.to_string(), c);
            }
        }
    }
    Ok(out.into_values().collect())
}

/// The owner of one path by `dpkg-query -S`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathOwner {
    Package(String),
    NotOwned,
    Unconfirmed(&'static str),
}

/// A path `dpkg-query -S` can be asked about exactly (its operand is a
/// pattern).
pub fn dpkg_s_path_ok(path: &str) -> bool {
    valid_include_path(path) && !path.contains(['*', '?', '[', ']'])
}

/// Parse the answer of `dpkg-query -S -- <path>` (pure). Exit 0: every line
/// is `<pkg>[:<arch>][, <pkg>…]: <path>` with exactly the queried path;
/// diversion lines, other paths and more than one package are
/// `Unconfirmed`. Exit 1 with empty stdout and exactly the reference
/// "no path found" diagnostic is `NotOwned`; anything else is
/// `Unconfirmed`.
pub fn parse_dpkg_owner(path: &str, exit: Option<i32>, stdout: &str, stderr: &str) -> PathOwner {
    match exit {
        Some(0) => {}
        Some(1)
            if stdout.is_empty()
                && stderr == format!("dpkg-query: no path found matching pattern {}\n", path) =>
        {
            return PathOwner::NotOwned
        }
        _ => return PathOwner::Unconfirmed("dpkg-query -S did not answer exactly"),
    }
    let mut owners = BTreeSet::new();
    for line in stdout.lines() {
        if line.is_empty() {
            continue;
        }
        if line.starts_with("diversion by ") || line.starts_with("local diversion") {
            return PathOwner::Unconfirmed("the path is diverted");
        }
        let Some((pkgs, p)) = line.split_once(": ") else {
            return PathOwner::Unconfirmed("unexpected dpkg-query -S line");
        };
        if p != path {
            return PathOwner::Unconfirmed("dpkg-query -S matched another path");
        }
        for item in pkgs.split(", ") {
            let name = match item.split_once(':') {
                Some((n, arch))
                    if !arch.is_empty()
                        && arch
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') =>
                {
                    n
                }
                Some(_) => return PathOwner::Unconfirmed("unexpected dpkg-query -S line"),
                None => item,
            };
            if !valid_package_name(name) {
                return PathOwner::Unconfirmed("unexpected dpkg-query -S line");
            }
            owners.insert(name.to_string());
        }
    }
    let mut it = owners.into_iter();
    match (it.next(), it.next()) {
        (Some(one), None) => PathOwner::Package(one),
        (None, _) => PathOwner::Unconfirmed("dpkg-query -S named no package"),
        _ => PathOwner::Unconfirmed("more than one package owns the path"),
    }
}

/// The result of comparing a file with its recorded digest.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Compared {
    Same,
    Differs,
    Missing,
    Unconfirmed(String),
}

/// Per-run lookups shared by the association collectors.
#[derive(Default)]
pub(super) struct AssocCache {
    conffiles: BTreeMap<String, std::result::Result<Vec<Conffile>, String>>,
    compared: BTreeMap<String, Compared>,
}

const HANDLER_NOTE: &str =
    "systemctl daemon-reload, then restart the unit (add a handler yourself after review)";

impl Engine {
    /// `source_key` of a resource already generated for `path`, if any.
    pub(super) fn generated_for(d: &Discovery, path: &str) -> Option<String> {
        ["file", "link", "directory"]
            .iter()
            .map(|t| format!("{}:{}", t, path))
            .find(|k| d.resources.iter().any(|r| &r.source_key == k))
    }

    /// Take `path` in as an `--include-path` file would be (all exclusion
    /// rules apply); the `source_key` when a resource was generated.
    pub(super) fn take_candidate(&mut self, d: &mut Discovery, path: &str) -> Option<String> {
        if let Some(k) = Self::generated_for(d, path) {
            return Some(k);
        }
        let before = d.resources.len();
        self.collect_file(d, path);
        (d.resources.len() > before).then(|| d.resources[d.resources.len() - 1].source_key.clone())
    }

    /// MIG-04: unit file and drop-ins of every collected service or timer.
    pub(super) fn collect_unit_config(&mut self, d: &mut Discovery) {
        let units: Vec<String> = d
            .resources
            .iter()
            .filter(|r| r.type_ == "service" && r.collector == "units.list-unit-files")
            .filter_map(|r| match r.with.get("name") {
                Some(crate::value::Value::Str(n)) => Some(n.clone()),
                _ => None,
            })
            .collect();
        if !units.is_empty() {
            d.warnings.push(
                "unit-config: EnvironmentFile= and other files a unit reads are not checked (known gap); review each unit yourself".into(),
            );
        }
        for unit in units {
            self.collect_one_unit(d, &unit);
        }
    }

    fn collect_one_unit(&mut self, d: &mut Discovery, unit: &str) {
        let argv: Vec<String> = [
            "/usr/bin/systemctl",
            "show",
            "--property=FragmentPath,DropInPaths",
            "--",
            unit,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let out = self.fs.systemctl_show_unit_files_sensitive(unit, false);
        let text = out.as_ref().ok().and_then(ok_text);
        d.collectors.push(CollectorRun {
            id: format!("unit-config.show:{}", unit),
            argv,
            exit_status: out.as_ref().ok().and_then(exit_of),
            output_sha256: text.as_ref().map(|t| sha256(t.as_bytes())),
        });
        let assoc =
            |path: &str, role: &str, state: &str, key: Option<String>, reason: Option<&str>| {
                Association {
                    kind: "unit".into(),
                    owner: unit.to_string(),
                    path: path.to_string(),
                    role: role.into(),
                    state: state.into(),
                    handler_candidate: key.as_ref().map(|_| HANDLER_NOTE.to_string()),
                    source_key: key,
                    reason: reason.map(str::to_string),
                }
            };
        d.associations.push(assoc(
            "",
            "environment_file",
            "unconfirmed",
            None,
            Some("EnvironmentFile= is not read (known gap)"),
        ));
        let Some(files) = text
            .as_deref()
            .and_then(|t| crate::timer::parse_unit_files(t).ok())
        else {
            d.unsupported("unit-config", unit, "systemctl show did not answer exactly");
            return;
        };
        let frag = files.fragment_path.as_str();
        if frag.is_empty() {
            d.unsupported("unit-config", unit, "no unit file reported");
        } else if !valid_include_path(frag) {
            d.unsupported("unit-config", unit, "unit file path Sinter cannot use");
        } else {
            match fragment_place(unit, frag) {
                UnitPlace::Admin => {
                    let key = self.take_candidate(d, frag);
                    let reason = key.is_none().then_some("not taken in (see unsupported)");
                    d.associations
                        .push(assoc(frag, "unit_file", "confirmed", key, reason));
                }
                UnitPlace::Vendor => d.associations.push(assoc(
                    frag,
                    "unit_file",
                    "vendor",
                    None,
                    Some("vendor unit file: provided by the package"),
                )),
                UnitPlace::Runtime => d.associations.push(assoc(
                    frag,
                    "unit_file",
                    "runtime",
                    None,
                    Some("runtime unit file: not persistent"),
                )),
                UnitPlace::Other => {
                    let r = "unit file outside /etc/systemd/system and the vendor directories";
                    d.unsupported("unit-file", frag, r);
                    d.associations
                        .push(assoc(frag, "unit_file", "unconfirmed", None, Some(r)));
                }
            }
        }
        let dropins: Vec<&str> = files.drop_in_paths.split_whitespace().collect();
        if dropins.len() > MAX_UNIT_DROPINS {
            d.unsupported(
                "unit-config",
                unit,
                "more than 64 drop-ins: none considered",
            );
            return;
        }
        // A path with a space would be split: one unusable token makes the
        // whole list unconfirmed.
        if dropins.iter().any(|p| !valid_include_path(p)) {
            d.unsupported(
                "unit-config",
                unit,
                "drop-in paths Sinter cannot read exactly: none considered",
            );
            return;
        }
        for p in dropins {
            match dropin_place(unit, p) {
                UnitPlace::Admin => {
                    let key = self.take_candidate(d, p);
                    let reason = key.is_none().then_some("not taken in (see unsupported)");
                    d.associations
                        .push(assoc(p, "drop_in", "confirmed", key, reason));
                }
                UnitPlace::Vendor => d.associations.push(assoc(
                    p,
                    "drop_in",
                    "vendor",
                    None,
                    Some("vendor drop-in: provided by the package"),
                )),
                UnitPlace::Runtime => d.associations.push(assoc(
                    p,
                    "drop_in",
                    "runtime",
                    None,
                    Some("runtime drop-in: not persistent"),
                )),
                UnitPlace::Other => {
                    let r = "drop-in shared with other units or outside the known directories";
                    d.unsupported("drop-in", p, r);
                    d.associations
                        .push(assoc(p, "drop_in", "unconfirmed", None, Some(r)));
                }
            }
        }
    }

    /// MIG-03: conffiles of the collected manual packages, and the owner
    /// and state of every `--include-path`. Debian family here; the Red Hat
    /// family in `discover_rpm.rs` (gated by `RPM_FORM_MEASURED`).
    pub(super) fn collect_package_config(&mut self, d: &mut Discovery, include_paths: &[String]) {
        match self.facts.os_family.as_str() {
            "debian" => {}
            "redhat" => {
                self.collect_rpm_package_config(d, include_paths);
                return;
            }
            _ => {
                d.unsupported(
                    "profile",
                    "package-config",
                    "unsupported operating system family: only the Debian family (and, once \
                     measured, the Red Hat family) is supported; name the configuration files \
                     with --include-path instead",
                );
                return;
            }
        }
        let mut cache = AssocCache::default();
        let packages: Vec<String> = d
            .resources
            .iter()
            .filter(|r| r.type_ == "package" && r.collector == "packages.apt-mark")
            .filter_map(|r| match r.with.get("name") {
                Some(crate::value::Value::Str(n)) => Some(n.clone()),
                _ => None,
            })
            .collect();
        if packages.len() > MAX_CONFFILE_PACKAGES {
            d.unsupported(
                "package-config",
                "packages",
                "more than 1024 manual packages: conffiles not listed",
            );
        } else {
            for pkg in &packages {
                self.package_conffiles(d, &mut cache, pkg);
            }
        }
        for path in include_paths {
            self.included_owner(d, &mut cache, path);
        }
    }

    fn conffiles_of(
        &mut self,
        d: &mut Discovery,
        cache: &mut AssocCache,
        pkg: &str,
    ) -> std::result::Result<Vec<Conffile>, String> {
        if let Some(c) = cache.conffiles.get(pkg) {
            return c.clone();
        }
        let q = DiscoverQuery::DpkgConffiles(pkg.to_string());
        let argv = vec![
            "/usr/bin/dpkg-query".to_string(),
            "-W".into(),
            "-f=${Conffiles}\\n".into(),
            "--".into(),
            pkg.to_string(),
        ];
        let out = self.fs.discover_observe(&q);
        let text = out.as_ref().ok().and_then(ok_text);
        d.collectors.push(CollectorRun {
            id: format!("package-config.conffiles:{}", pkg),
            argv,
            exit_status: out.as_ref().ok().and_then(exit_of),
            output_sha256: text.as_ref().map(|t| sha256(t.as_bytes())),
        });
        let r = match text {
            None => Err("dpkg-query did not list the conffiles".to_string()),
            Some(t) => parse_conffiles(&t).map_err(str::to_string),
        };
        cache.conffiles.insert(pkg.to_string(), r.clone());
        r
    }

    fn package_conffiles(&mut self, d: &mut Discovery, cache: &mut AssocCache, pkg: &str) {
        let list = match self.conffiles_of(d, cache, pkg) {
            Ok(l) => l,
            Err(reason) => {
                d.unsupported(
                    "package-config",
                    pkg,
                    &format!("conffiles unconfirmed: {}", reason),
                );
                return;
            }
        };
        for c in list {
            let (state, key, reason) = self.conffile_state(d, cache, &c);
            if state == "unconfirmed" {
                d.unsupported(
                    "conffile",
                    &c.path,
                    reason.as_deref().unwrap_or("unconfirmed"),
                );
            }
            d.associations.push(Association {
                kind: "package".into(),
                owner: pkg.to_string(),
                path: c.path.clone(),
                role: "conffile".into(),
                state: state.into(),
                source_key: key,
                reason,
                handler_candidate: None,
            });
        }
    }

    /// The state of one conffile and, for a changed one, the candidate.
    fn conffile_state(
        &mut self,
        d: &mut Discovery,
        cache: &mut AssocCache,
        c: &Conffile,
    ) -> (&'static str, Option<String>, Option<String>) {
        if c.obsolete {
            return (
                "unconfirmed",
                None,
                Some("marked obsolete by dpkg: not compared".into()),
            );
        }
        let Some(md5) = &c.md5 else {
            return (
                "unconfirmed",
                None,
                Some("dpkg recorded no digest: not compared".into()),
            );
        };
        match self.compare_md5(d, cache, &c.path, md5) {
            Compared::Same => ("package_default", None, None),
            Compared::Missing => (
                "package_file_missing",
                None,
                Some("absent on the host (not emitted)".into()),
            ),
            Compared::Differs => {
                let key = self.take_candidate(d, &c.path);
                let reason = key
                    .is_none()
                    .then(|| "changed, but not taken in (see unsupported)".to_string());
                ("package_modified", key, reason)
            }
            Compared::Unconfirmed(r) => ("unconfirmed", None, Some(r)),
        }
    }

    /// Compare a file with its recorded MD5, in memory only. Secret-like
    /// names, files not readable by others and files over 64 KiB are not
    /// read (unconfirmed).
    fn compare_md5(
        &mut self,
        d: &mut Discovery,
        cache: &mut AssocCache,
        path: &str,
        md5: &str,
    ) -> Compared {
        let k = format!("{}\0{}", path, md5);
        if let Some(c) = cache.compared.get(&k) {
            return c.clone();
        }
        let c = self.compare_md5_once(d, cache, path, md5);
        cache.compared.insert(k, c.clone());
        c
    }

    fn compare_md5_once(
        &mut self,
        d: &mut Discovery,
        cache: &AssocCache,
        path: &str,
        md5: &str,
    ) -> Compared {
        let un = |s: &str| Compared::Unconfirmed(format!("{}: not compared", s));
        // v1.21.1 G2-PEM: a `.pem` / `*.pub` name is read and compared only
        // when its whole content is public certificates or public keys.
        if secret_name(path) && !content_decides_name(path) {
            return un("secret-bearing name");
        }
        if cache.compared.len() >= MAX_CONFFILES {
            return un("more than 4096 conffiles");
        }
        let st1 = match self.fs.inspect(path) {
            Ok(st) => st,
            Err(_) => return un("could not be inspected"),
        };
        match st1.kind {
            ObjKind::File => {}
            ObjKind::Absent => return Compared::Missing,
            ObjKind::Symlink => return un("a symbolic link"),
            _ => return un("not a regular file"),
        }
        if st1.mode & 0o004 == 0 {
            return un("not readable by others");
        }
        if st1.size > MAX_FILE as u64 {
            return un("larger than 64 KiB");
        }
        let out = self
            .fs
            .discover_observe(&DiscoverQuery::Read(path.to_string()));
        d.collectors.push(CollectorRun {
            id: format!("package-config.read:{}", path),
            argv: vec![
                "/usr/bin/dd".into(),
                format!("if={}", path),
                "iflag=nofollow,nonblock".into(),
                format!("bs={}", MAX_FILE + 1),
                "count=1".into(),
                "status=none".into(),
            ],
            exit_status: out.as_ref().ok().and_then(exit_of),
            // File content: never a digest.
            output_sha256: None,
        });
        let bytes = match out {
            Ok(o) if o.completion == Completion::Exited(0) && !o.stdout_truncated => o.stdout,
            _ => return un("could not be read"),
        };
        let same_file = self.fs.inspect(path).is_ok_and(|st2| {
            st2.kind == st1.kind
                && st2.mode == st1.mode
                && st2.size == st1.size
                && st2.dev == st1.dev
                && st2.ino == st1.ino
                && st2.mtime == st1.mtime
                && st2.ctime == st1.ctime
        });
        if !same_file || bytes.len() as u64 != st1.size {
            return un("changed while it was read");
        }
        if secret_name(path) && !crate::collect_class::is_public_key_material(&bytes) {
            return un(
                "secret-bearing name (its content is not only public certificates or public keys)",
            );
        }
        if super::md5::md5_hex(&bytes) == md5 {
            Compared::Same
        } else {
            Compared::Differs
        }
    }

    fn dpkg_owner(&mut self, d: &mut Discovery, path: &str) -> PathOwner {
        if !dpkg_s_path_ok(path) {
            return PathOwner::Unconfirmed("glob character: dpkg-query -S cannot ask exactly");
        }
        let out = self
            .fs
            .discover_observe(&DiscoverQuery::DpkgOwner(path.to_string()));
        let o = match out {
            Ok(o) => o,
            Err(_) => {
                d.collectors.push(CollectorRun {
                    id: format!("package-config.owner:{}", path),
                    argv: vec![
                        "/usr/bin/dpkg-query".into(),
                        "-S".into(),
                        "--".into(),
                        path.into(),
                    ],
                    exit_status: None,
                    output_sha256: None,
                });
                return PathOwner::Unconfirmed("dpkg-query -S did not answer");
            }
        };
        d.collectors.push(CollectorRun {
            id: format!("package-config.owner:{}", path),
            argv: vec![
                "/usr/bin/dpkg-query".into(),
                "-S".into(),
                "--".into(),
                path.into(),
            ],
            exit_status: exit_of(&o),
            output_sha256: None,
        });
        if o.stdout_truncated || o.stderr_truncated {
            return PathOwner::Unconfirmed("dpkg-query -S output was truncated");
        }
        let (Ok(so), Ok(se)) = (
            std::str::from_utf8(&o.stdout),
            std::str::from_utf8(&o.stderr),
        ) else {
            return PathOwner::Unconfirmed("dpkg-query -S output is not UTF-8");
        };
        parse_dpkg_owner(path, exit_of(&o), so, se)
    }

    /// Owner and state of one `--include-path` (already taken in, or not,
    /// by the files profile exactly as before).
    fn included_owner(&mut self, d: &mut Discovery, cache: &mut AssocCache, path: &str) {
        let key = Self::generated_for(d, path);
        let owner = self.dpkg_owner(d, path);
        let (pkg, state, reason): (String, &str, Option<String>) = match owner {
            PathOwner::NotOwned => (String::new(), "admin_added", None),
            PathOwner::Unconfirmed(r) => (String::new(), "unconfirmed", Some(r.to_string())),
            PathOwner::Package(p) => match self.conffiles_of(d, cache, &p) {
                Err(r) => (
                    p,
                    "unconfirmed",
                    Some(format!("conffiles unconfirmed: {}", r)),
                ),
                Ok(list) => match list.iter().find(|c| c.path == path).cloned() {
                    None => (
                        p,
                        "unconfirmed",
                        Some(
                            "owned, but not a configuration file of the package: not compared"
                                .into(),
                        ),
                    ),
                    Some(c) => {
                        let (s, _, r) = if c.obsolete || c.md5.is_none() {
                            self.conffile_state(d, cache, &c)
                        } else {
                            match self.compare_md5(d, cache, path, c.md5.as_deref().unwrap_or("")) {
                                Compared::Same => ("package_default", None, None),
                                Compared::Differs => ("package_modified", None, None),
                                Compared::Missing => ("package_file_missing", None, None),
                                Compared::Unconfirmed(r) => ("unconfirmed", None, Some(r)),
                            }
                        };
                        (p, s, r)
                    }
                },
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
