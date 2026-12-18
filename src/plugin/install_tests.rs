//! PM-3 tests: `plugin install` and `plugin remove` (DESIGN §38.16). Every
//! root is built in a fresh temporary directory, which is the boundary of
//! the ancestor checks, with the production bundle and registry.

use super::bundle::{self, EmbeddedPlugin, FIRST_PARTY_BUNDLE};
use super::install::{self, ChangeReport, Fault, FileNow, InstallRequest, RootSpec};
use super::manage::{self, Source};
use super::protect::sha256_hex;
use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

fn e(version: &str) -> &'static EmbeddedPlugin {
    bundle::embedded(FIRST_PARTY_BUNDLE, "firewalld", version).expect("embedded")
}

fn fw(version: &str) -> PluginRef {
    PluginRef {
        id: "firewalld".into(),
        version: version.into(),
    }
}

struct Fx {
    _tmp: tempfile::TempDir,
    boundary: PathBuf,
    root: PathBuf,
}

fn mode(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

fn mode_of(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().mode() & 0o7777
}

/// A boundary with no root yet: the root is `<boundary>/home/.config/sinter/plugins`.
fn fx() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let boundary = tmp.path().to_path_buf();
    mode(&boundary, 0o700);
    std::fs::create_dir(boundary.join("home")).unwrap();
    mode(&boundary.join("home"), 0o700);
    let root = boundary.join("home/.config/sinter/plugins");
    Fx {
        _tmp: tmp,
        boundary,
        root,
    }
}

/// An existing empty root with its two directories.
fn fx_existing() -> Fx {
    let f = fx();
    for sub in ["", "catalogs", "plugins"] {
        std::fs::create_dir_all(f.root.join(sub)).unwrap();
    }
    for p in [
        f.boundary.join("home/.config"),
        f.boundary.join("home/.config/sinter"),
        f.root.clone(),
        f.root.join("catalogs"),
        f.root.join("plugins"),
    ] {
        mode(&p, 0o700);
    }
    f
}

fn req(version: &str, mutate: &[&str], for_types: &[&str]) -> InstallRequest {
    InstallRequest {
        target: Some(fw(version)),
        allow_mutate: mutate.iter().map(|s| s.to_string()).collect(),
        allow_mutate_for: for_types.iter().map(|s| s.to_string()).collect(),
    }
}

impl Fx {
    fn spec(&self) -> RootSpec {
        RootSpec {
            path: self.root.clone(),
            boundary: Some(self.boundary.clone()),
        }
    }
    fn plan(&self, r: &InstallRequest) -> Result<install::InstallPlan> {
        install::plan_install_with(&self.spec(), r, FIRST_PARTY_BUNDLE, FIRST_PARTY_CATALOGS)
    }
    fn install_at(&self, r: &InstallRequest, at: Option<Fault>) -> ChangeReport {
        let plan = self.plan(r).expect("plan");
        install::execute_install_with(
            &self.spec(),
            r,
            &plan,
            FIRST_PARTY_BUNDLE,
            FIRST_PARTY_CATALOGS,
            at,
        )
    }
    fn install(&self, r: &InstallRequest) -> ChangeReport {
        self.install_at(r, None)
    }
    fn plan_remove(&self, v: &str) -> Result<install::RemovePlan> {
        install::plan_remove_with(
            &self.spec(),
            &fw(v),
            FIRST_PARTY_BUNDLE,
            FIRST_PARTY_CATALOGS,
        )
    }
    fn remove_at(&self, v: &str, at: Option<Fault>) -> ChangeReport {
        let plan = self.plan_remove(v).expect("plan");
        install::execute_remove_with(
            &self.spec(),
            &plan,
            FIRST_PARTY_BUNDLE,
            FIRST_PARTY_CATALOGS,
            at,
        )
    }
    fn remove(&self, v: &str) -> ChangeReport {
        self.remove_at(v, None)
    }
    fn trust(&self) -> Vec<u8> {
        std::fs::read(self.root.join("trust.toml")).unwrap()
    }
    fn write_trust(&self, body: &str) {
        let t = self.root.join("trust.toml");
        std::fs::write(&t, body).unwrap();
        mode(&t, 0o600);
    }
    fn plugin_path(&self, v: &str) -> PathBuf {
        self.root
            .join(format!("plugins/firewalld-{}.plugin.toml", v))
    }
    fn catalog_path(&self, v: &str) -> PathBuf {
        self.root
            .join(format!("catalogs/firewalld-{}.catalog.toml", v))
    }
    fn source_open(&self) -> impl Fn(&Path) -> Result<PluginRoot> {
        let b = self.boundary.clone();
        move |p: &Path| PluginRoot::open_below(p, &b)
    }
    fn verify(&self, v: &str) -> manage::VerifyReport {
        let open = self.source_open();
        manage::verify_with(
            &Source::Root {
                path: self.root.clone(),
                open: &open,
            },
            &[fw(v)],
            FIRST_PARTY_BUNDLE,
            FIRST_PARTY_CATALOGS,
        )
    }
    fn list(&self) -> manage::ListReport {
        let open = self.source_open();
        manage::list_with(
            &Source::Root {
                path: self.root.clone(),
                open: &open,
            },
            FIRST_PARTY_BUNDLE,
            FIRST_PARTY_CATALOGS,
        )
    }
    fn status(&self, v: &str) -> &'static str {
        let l = self.list();
        l.plugins
            .iter()
            .find(|p| p.id == "firewalld" && p.version == v)
            .map(|p| p.status)
            .unwrap()
    }
    /// `before` plus what a failed install into a new root keeps (D-R6-4):
    /// the root and the ancestors it created (mode 0700) and the root's lock
    /// file (0600, empty), which is never removed. Nothing else.
    fn with_kept_root(
        &self,
        before: &[(String, u32, Option<Vec<u8>>)],
    ) -> Vec<(String, u32, Option<Vec<u8>>)> {
        let mut out = before.to_vec();
        let rel = self.root.strip_prefix(&self.boundary).unwrap();
        let mut cur = PathBuf::new();
        for c in rel.components() {
            cur.push(c);
            let k = cur.display().to_string();
            if !out.iter().any(|(p, _, _)| *p == k) {
                out.push((k, 0o700, None));
            }
        }
        out.push((
            cur.join(".lock").display().to_string(),
            0o600,
            Some(Vec::new()),
        ));
        out.sort();
        out
    }
    /// Every path below the boundary, for "nothing changed" checks.
    fn tree(&self) -> Vec<(String, u32, Option<Vec<u8>>)> {
        fn walk(p: &Path, base: &Path, out: &mut Vec<(String, u32, Option<Vec<u8>>)>) {
            let md = std::fs::symlink_metadata(p).unwrap();
            let rel = p.strip_prefix(base).unwrap().display().to_string();
            if md.file_type().is_dir() {
                out.push((rel, md.mode() & 0o7777, None));
                let mut names: Vec<_> = std::fs::read_dir(p)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .collect();
                names.sort();
                for n in names {
                    walk(&n, base, out);
                }
            } else if md.file_type().is_file() {
                out.push((rel, md.mode() & 0o7777, Some(std::fs::read(p).unwrap())));
            } else {
                out.push((rel, md.mode() & 0o7777, None));
            }
        }
        let mut out = Vec::new();
        walk(&self.boundary, &self.boundary, &mut out);
        out
    }
}

fn not_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() != 0 }
}

// ---------------------------------------------------------------------------
// 1, 16. install, then list and verify
// ---------------------------------------------------------------------------

#[test]
fn install_creates_the_root_writes_the_files_and_trusts_only_what_was_shown() {
    let f = fx();
    let r = f.install(&req("0.2.0", &[], &[]));
    assert_eq!(
        (r.result, r.exit_code()),
        ("installed", 0),
        "{:?}",
        r.messages
    );
    assert_eq!(r.verify, Some("ok"));
    assert_eq!(r.trust, "created");
    // Directories from the deepest existing ancestor (home), all 0700.
    assert_eq!(
        r.directories_created.len(),
        5,
        "{:?}",
        r.directories_created
    );
    for d in [
        f.boundary.join("home/.config"),
        f.boundary.join("home/.config/sinter"),
        f.root.clone(),
        f.root.join("catalogs"),
        f.root.join("plugins"),
    ] {
        assert_eq!(mode_of(&d), 0o700, "{}", d.display());
    }
    assert_eq!(
        mode_of(&f.boundary.join("home")),
        0o700,
        "existing ancestor untouched"
    );
    // Files: exactly the embedded bytes, 0600.
    assert_eq!(
        std::fs::read(f.plugin_path("0.2.0")).unwrap(),
        e("0.2.0").plugin
    );
    assert_eq!(
        std::fs::read(f.catalog_path("0.2.0")).unwrap(),
        e("0.2.0").catalog
    );
    for p in [
        f.plugin_path("0.2.0"),
        f.catalog_path("0.2.0"),
        f.root.join("trust.toml"),
    ] {
        assert_eq!(mode_of(&p), 0o600, "{}", p.display());
    }
    // Trust: every observe operation attested, no mutate allowed.
    let t = String::from_utf8(f.trust()).unwrap();
    assert!(t.contains("allowed_mutate = []"), "{}", t);
    assert!(t.contains(e("0.2.0").catalog_sha256) && t.contains(e("0.2.0").plugin_sha256));
    assert_eq!(r.attested_observe.len(), 9);
    assert!(r.allowed_mutate.is_empty());
    assert_eq!(r.mutate_not_allowed.len(), 12);
    // list and verify agree.
    assert_eq!(f.status("0.2.0"), "installed");
    assert_eq!(f.status("0.1.0"), "available");
    let v = f.verify("0.2.0");
    assert_eq!((v.plugins[0].status, v.exit_code()), ("ok", 0));
    // No temporary file is left behind.
    let names: Vec<String> = std::fs::read_dir(&f.root)
        .unwrap()
        .chain(std::fs::read_dir(f.root.join("plugins")).unwrap())
        .chain(std::fs::read_dir(f.root.join("catalogs")).unwrap())
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert!(!names.iter().any(|n| n.contains(".tmp-")), "{:?}", names);
}

// ---------------------------------------------------------------------------
// 3. dry run
// ---------------------------------------------------------------------------

#[test]
fn planning_changes_nothing() {
    let f = fx();
    let before = f.tree();
    let p = f
        .plan(&req("0.2.0", &["add_service_runtime"], &[]))
        .unwrap();
    assert!(!p.nothing_to_do);
    assert_eq!(p.dirs_to_create.len(), 5);
    assert_eq!(p.allowed_mutate, ["add_service_runtime"]);
    assert_eq!(install::plan_report("install", &p, true).exit_code(), 0);
    assert_eq!(f.tree(), before);
    // The same for an existing root and for remove.
    let f = fx_existing();
    f.install(&req("0.2.0", &[], &[]));
    let before = f.tree();
    f.plan(&req("0.1.0", &[], &[])).unwrap();
    f.plan_remove("0.2.0").unwrap();
    assert_eq!(f.tree(), before);
}

// ---------------------------------------------------------------------------
// 4. installing again
// ---------------------------------------------------------------------------

#[test]
fn installing_again_is_nothing_to_do_and_never_changes_an_entry() {
    let f = fx();
    f.install(&req("0.2.0", &[], &["firewalld.service"]));
    let trust = f.trust();
    let again = f.install(&req("0.2.0", &[], &["firewalld.service"]));
    assert_eq!((again.result, again.exit_code()), ("nothing-to-do", 0));
    assert_eq!(f.trust(), trust);
    // Other permissions: refused, nothing changed (never widened or narrowed).
    let before = f.tree();
    for r in [
        req("0.2.0", &[], &[]),
        req("0.2.0", &[], &["firewalld.service", "firewalld.port"]),
    ] {
        let Err(err) = f.plan(&r) else {
            panic!("a different permission set must be refused");
        };
        assert!(
            err.message.contains("never changes an existing entry"),
            "{}",
            err.message
        );
    }
    assert_eq!(f.tree(), before);
}

// ---------------------------------------------------------------------------
// 5. coexistence, and appending keeps the Owner's bytes
// ---------------------------------------------------------------------------

#[test]
fn two_versions_coexist_and_the_existing_trust_bytes_are_kept() {
    let f = fx();
    f.install(&req(
        "0.1.0",
        &["add_service_runtime", "add_service_permanent"],
        &[],
    ));
    // The Owner adds a comment and blank lines by hand.
    let mut t = f.trust();
    t.extend_from_slice(b"\n# reviewed by the owner\n");
    f.write_trust(std::str::from_utf8(&t).unwrap());
    let r = f.install(&req("0.2.0", &[], &[]));
    assert_eq!(
        (r.result, r.trust),
        ("installed", "appended"),
        "{:?}",
        r.messages
    );
    let after = f.trust();
    assert!(after.starts_with(&t), "existing bytes changed");
    assert_eq!(f.status("0.1.0"), "installed");
    assert_eq!(f.status("0.2.0"), "installed");
    assert_eq!(f.verify("0.1.0").exit_code(), 0);
    assert_eq!(f.verify("0.2.0").exit_code(), 0);
}

// ---------------------------------------------------------------------------
// 2, 17. remove, then list and verify
// ---------------------------------------------------------------------------

#[test]
fn remove_takes_out_exactly_one_plugin_and_keeps_the_previous_trust() {
    let f = fx();
    f.install(&req(
        "0.1.0",
        &["add_service_runtime", "add_service_permanent"],
        &[],
    ));
    f.install(&req("0.2.0", &[], &[]));
    let before = f.trust();
    let r = f.remove("0.2.0");
    assert_eq!(
        (r.result, r.exit_code()),
        ("removed", 0),
        "{:?}",
        r.messages
    );
    assert_eq!(r.verify, Some("not-installed"));
    assert_eq!(r.trust, "rewritten");
    assert!(!f.plugin_path("0.2.0").exists() && !f.catalog_path("0.2.0").exists());
    assert!(f.plugin_path("0.1.0").exists() && f.catalog_path("0.1.0").exists());
    assert_eq!(
        std::fs::read(f.root.join("trust.toml.prev")).unwrap(),
        before
    );
    assert_eq!(mode_of(&f.root.join("trust.toml.prev")), 0o600);
    let t = String::from_utf8(f.trust()).unwrap();
    assert!(!t.contains(e("0.2.0").plugin_sha256) && !t.contains(e("0.2.0").catalog_sha256));
    assert!(t.contains(e("0.1.0").plugin_sha256) && t.contains("add_service_permanent"));
    assert_eq!(f.status("0.2.0"), "available");
    assert_eq!(f.status("0.1.0"), "installed");
    assert_eq!(f.verify("0.2.0").plugins[0].status, "not-installed");
    assert_eq!(f.verify("0.1.0").exit_code(), 0);
    // Removing again: nothing to do.
    let again = f.remove("0.2.0");
    assert_eq!((again.result, again.exit_code()), ("nothing-to-do", 0));
    // No root at all: nothing to do.
    let g = fx();
    assert!(g.plan_remove("0.2.0").unwrap().nothing_to_do);
}

#[test]
fn remove_says_when_the_rewrite_drops_comments() {
    let f = fx();
    f.install(&req("0.2.0", &[], &[]));
    assert!(!f.plan_remove("0.2.0").unwrap().formatting_lost);
    let mut t = f.trust();
    t.extend_from_slice(b"# a note\n");
    f.write_trust(std::str::from_utf8(&t).unwrap());
    assert!(f.plan_remove("0.2.0").unwrap().formatting_lost);
}

// ---------------------------------------------------------------------------
// 6. a shared catalog is kept
// ---------------------------------------------------------------------------

/// A second plugin on the firewalld 0.1.0 catalog, installed and pinned by
/// hand (the loader accepts it; it is not a first-party plugin).
const PLUGIN_RT: &str = "format = 1\nid = \"fwruntime\"\nversion = \"0.1.0\"\ncatalog = { id = \"firewalld\", version = \"0.1.0\" }\n\n[[type]]\nname = \"fwruntime.service\"\nfields = { zone = { kind = \"ident\" }, service = { kind = \"ident\" } }\nprecheck = [{ op = \"state\", expect = \"running\" }]\n\n[[type.facet]]\nname = \"runtime\"\nobserve = \"query_service_runtime\"\nwant = \"present\"\nensure = { present = \"add_service_runtime\" }\n";

#[test]
fn remove_keeps_a_catalog_another_plugin_uses_or_may_use() {
    let f = fx();
    f.install(&req(
        "0.1.0",
        &["add_service_runtime", "add_service_permanent"],
        &[],
    ));
    let rt = f.root.join("plugins/fwruntime-0.1.0.plugin.toml");
    std::fs::write(&rt, PLUGIN_RT).unwrap();
    mode(&rt, 0o600);
    let mut t = String::from_utf8(f.trust()).unwrap();
    t.push_str(&format!(
        "\n[[plugin]]\nid = \"fwruntime\"\nversion = \"0.1.0\"\nsha256 = \"{}\"\n",
        sha256_hex(PLUGIN_RT.as_bytes())
    ));
    f.write_trust(&t);
    let p = f.plan_remove("0.1.0").unwrap();
    assert_eq!(p.catalog_kept, Some("used-by-another-plugin"));
    assert!(!p.remove_catalog_entry && !p.delete_catalog_file && p.delete_plugin_file);
    let r = f.remove("0.1.0");
    assert_eq!(r.result, "removed", "{:?}", r.messages);
    assert!(!f.plugin_path("0.1.0").exists());
    assert!(f.catalog_path("0.1.0").exists() && rt.exists());
    let t = String::from_utf8(f.trust()).unwrap();
    assert!(t.contains(e("0.1.0").catalog_sha256), "catalog entry kept");
    assert!(t.contains("fwruntime"), "the other plugin's entry kept");
    assert!(!t.contains(e("0.1.0").plugin_sha256));

    // When the other plugin's file cannot be read, the catalog stays too.
    let g = fx();
    g.install(&req(
        "0.1.0",
        &["add_service_runtime", "add_service_permanent"],
        &[],
    ));
    let mut t = String::from_utf8(g.trust()).unwrap();
    t.push_str("\n[[plugin]]\nid = \"fwruntime\"\nversion = \"0.1.0\"\nsha256 = \"1111111111111111111111111111111111111111111111111111111111111111\"\n");
    g.write_trust(&t);
    let p = g.plan_remove("0.1.0").unwrap();
    assert_eq!(p.catalog_kept, Some("use-unknown"));
    assert!(!p.delete_catalog_file);
}

// ---------------------------------------------------------------------------
// 7. digests
// ---------------------------------------------------------------------------

#[test]
fn files_with_other_bytes_are_never_replaced_or_removed() {
    // install: a plugin file that is not the first-party file.
    let f = fx_existing();
    std::fs::write(f.plugin_path("0.2.0"), b"format = 1\n# not it\n").unwrap();
    mode(&f.plugin_path("0.2.0"), 0o600);
    let before = f.tree();
    let Err(err) = f.plan(&req("0.2.0", &[], &[])) else {
        panic!("expected a refusal");
    };
    assert!(err.message.contains("never replaced"), "{}", err.message);
    assert_eq!(f.tree(), before);

    // remove: the installed file was changed afterwards.
    let g = fx();
    g.install(&req("0.2.0", &[], &[]));
    std::fs::write(g.catalog_path("0.2.0"), b"changed").unwrap();
    let before = g.tree();
    let Err(err) = g.plan_remove("0.2.0") else {
        panic!("expected a refusal");
    };
    assert!(
        err.message.contains("never replaced or removed"),
        "{}",
        err.message
    );
    assert_eq!(g.tree(), before);

    // remove: the trust file pins another digest.
    let h = fx();
    h.install(&req("0.2.0", &[], &[]));
    let t = String::from_utf8(h.trust())
        .unwrap()
        .replace(e("0.2.0").plugin_sha256, &"2".repeat(64));
    h.write_trust(&t);
    let Err(err) = h.plan_remove("0.2.0") else {
        panic!("expected a refusal");
    };
    assert!(err.message.contains("another digest"), "{}", err.message);
}

// ---------------------------------------------------------------------------
// 8. symbolic links and names
// ---------------------------------------------------------------------------

#[test]
fn symbolic_links_are_refused_and_their_targets_untouched() {
    let elsewhere = |f: &Fx| -> PathBuf {
        let d = f.boundary.join("elsewhere");
        std::fs::create_dir_all(&d).unwrap();
        mode(&d, 0o700);
        d
    };
    // plugins/ is a link
    let f = fx_existing();
    let d = elsewhere(&f);
    std::fs::remove_dir(f.root.join("plugins")).unwrap();
    std::os::unix::fs::symlink(&d, f.root.join("plugins")).unwrap();
    assert!(f.plan(&req("0.2.0", &[], &[])).is_err());
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);

    // the plugin file is a link
    let f = fx_existing();
    let d = elsewhere(&f);
    let target = d.join("victim");
    std::fs::write(&target, b"keep").unwrap();
    std::os::unix::fs::symlink(&target, f.plugin_path("0.2.0")).unwrap();
    assert!(f.plan(&req("0.2.0", &[], &[])).is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"keep");

    // trust.toml is a link
    let f = fx_existing();
    let d = elsewhere(&f);
    let target = d.join("trust");
    std::fs::write(&target, b"format = 1\n").unwrap();
    std::os::unix::fs::symlink(&target, f.root.join("trust.toml")).unwrap();
    assert!(f.plan(&req("0.2.0", &[], &[])).is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"format = 1\n");

    // the lock file is a link: refused at execution, nothing left behind
    let f = fx_existing();
    let d = elsewhere(&f);
    let target = d.join("lock");
    std::fs::write(&target, b"").unwrap();
    std::os::unix::fs::symlink(&target, f.root.join(".lock")).unwrap();
    let before = f.tree();
    let r = f.install(&req("0.2.0", &[], &[]));
    assert_eq!(
        (r.result, r.exit_code()),
        ("refused", 2),
        "{:?}",
        r.messages
    );
    assert_eq!(f.tree(), before);

    // the root is a dangling link
    let f = fx();
    std::fs::create_dir_all(f.root.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(f.boundary.join("nowhere"), &f.root).unwrap();
    assert!(f.plan(&req("0.2.0", &[], &[])).is_err());
    assert!(!f.boundary.join("nowhere").exists());
}

#[test]
fn only_embedded_first_party_plugins_and_well_formed_names_are_accepted() {
    let f = fx();
    for bad in [
        "../x@1.0.0",
        "firewalld@0.2",
        "firewalld",
        "Firewalld@0.2.0",
        "a/b@1.0.0",
    ] {
        assert!(manage::parse_target(bad).is_err(), "{}", bad);
    }
    let Err(err) = f.plan(&req("9.9.9", &[], &[])) else {
        panic!("not embedded");
    };
    assert!(
        err.message
            .contains("not a first-party plugin of this Sinter"),
        "{}",
        err.message
    );
    assert!(f.plan_remove("9.9.9").is_err());
    assert!(!f.boundary.join("home/.config").exists());
}

// ---------------------------------------------------------------------------
// 9. permissions
// ---------------------------------------------------------------------------

#[test]
fn an_unwritable_root_is_refused_and_left_as_it_was() {
    if !not_root() {
        return;
    }
    let f = fx_existing();
    mode(&f.root.join("plugins"), 0o500);
    let before = f.tree();
    let r = f.install(&req("0.2.0", &[], &[]));
    mode(&f.root.join("plugins"), 0o700);
    assert_eq!(
        (r.result, r.exit_code()),
        ("refused", 2),
        "{:?}",
        r.messages
    );
    let mut after = f.tree();
    // The lock file is the only trace (the root existed before).
    after.retain(|(p, _, _)| !p.ends_with(".lock"));
    let mut b = before;
    for x in b.iter_mut().chain(after.iter_mut()) {
        if x.0.ends_with("plugins") {
            x.1 = 0;
        }
    }
    assert_eq!(after, b);
}

#[test]
fn an_unsafe_root_or_ancestor_is_refused() {
    // A group-writable root: refused, unchanged.
    let f = fx_existing();
    mode(&f.root, 0o770);
    let before = f.tree();
    assert!(f.plan(&req("0.2.0", &[], &[])).is_err());
    assert_eq!(f.tree(), before);
    mode(&f.root, 0o700);
    // A group-writable existing ancestor of a root still to create: refused
    // before anything is created.
    let g = fx();
    mode(&g.boundary.join("home"), 0o775);
    let before = g.tree();
    let Err(err) = g.plan(&req("0.2.0", &[], &[])) else {
        panic!("expected a refusal");
    };
    assert!(
        err.message.contains("writable by group or others"),
        "{}",
        err.message
    );
    assert_eq!(g.tree(), before);
}

// ---------------------------------------------------------------------------
// 10. the trust file's limit
// ---------------------------------------------------------------------------

#[test]
fn the_sixty_four_entry_limit_is_kept() {
    let f = fx_existing();
    let mut t = "format = 1\n".to_string();
    for i in 0..64 {
        t.push_str(&format!(
            "\n[[catalog]]\nid = \"c{}\"\nversion = \"1.0.0\"\nsha256 = \"{}\"\n",
            i,
            "a".repeat(64)
        ));
    }
    f.write_trust(&t);
    let before = f.tree();
    let Err(err) = f.plan(&req("0.2.0", &[], &[])) else {
        panic!("over the limit");
    };
    assert!(err.message.contains("more than 64"), "{}", err.message);
    assert_eq!(f.tree(), before);
}

// ---------------------------------------------------------------------------
// 11. concurrency
// ---------------------------------------------------------------------------

#[test]
fn a_second_writer_is_refused_without_waiting() {
    let f = fx();
    f.install(&req(
        "0.1.0",
        &["add_service_runtime", "add_service_permanent"],
        &[],
    ));
    let held =
        protect::TrustedDir::open_root(&f.root, &protect::Ancestors::Below(f.boundary.clone()))
            .unwrap();
    let _lock = held.lock(".lock").unwrap();
    let before = f.tree();
    let r = f.install(&req("0.2.0", &[], &[]));
    assert_eq!((r.result, r.exit_code()), ("refused", 2));
    assert!(
        r.messages
            .iter()
            .any(|m| m.0.contains("another plugin install or remove")),
        "{:?}",
        r.messages
    );
    let r = f.remove("0.1.0");
    assert_eq!((r.result, r.exit_code()), ("refused", 2));
    assert_eq!(f.tree(), before);
}

#[test]
fn a_change_between_plan_and_execution_is_refused() {
    let f = fx();
    f.install(&req(
        "0.1.0",
        &["add_service_runtime", "add_service_permanent"],
        &[],
    ));
    let r = req("0.2.0", &[], &[]);
    let plan = f.plan(&r).unwrap();
    // The Owner edits the trust file after the plan was shown.
    let mut t = f.trust();
    t.extend_from_slice(b"# edited\n");
    f.write_trust(std::str::from_utf8(&t).unwrap());
    let before = f.tree();
    let rep = install::execute_install_with(
        &f.spec(),
        &r,
        &plan,
        FIRST_PARTY_BUNDLE,
        FIRST_PARTY_CATALOGS,
        None,
    );
    assert_eq!(
        (rep.result, rep.exit_code()),
        ("refused", 2),
        "{:?}",
        rep.messages
    );
    assert_eq!(f.tree(), before);
}

// ---------------------------------------------------------------------------
// 12. interruption and recovery
// ---------------------------------------------------------------------------

#[test]
fn an_install_interrupted_before_the_trust_file_is_undone_completely() {
    for at in [
        Fault::AfterCatalogFile,
        Fault::AfterPluginFile,
        Fault::BeforeTrust,
    ] {
        // A new root: everything this run created goes again.
        let f = fx();
        let before = f.tree();
        let r = f.install_at(&req("0.2.0", &[], &[]), Some(at));
        assert_eq!(
            (r.result, r.exit_code()),
            ("refused", 2),
            "{:?}: {:?}",
            at,
            r.messages
        );
        // D-R6-4: the new root keeps its lock file (never removed), and
        // nothing else of this run.
        assert_eq!(f.tree(), f.with_kept_root(&before), "{:?}", at);
        // Running it again completes.
        let r = f.install(&req("0.2.0", &[], &[]));
        assert_eq!(r.result, "installed", "{:?}", at);

        // An existing root with another plugin: only this run's files go.
        let g = fx();
        g.install(&req(
            "0.1.0",
            &["add_service_runtime", "add_service_permanent"],
            &[],
        ));
        let before = g.tree();
        let r = g.install_at(&req("0.2.0", &[], &[]), Some(at));
        assert_eq!(r.exit_code(), 2, "{:?}", at);
        assert_eq!(g.tree(), before, "{:?}", at);
        assert_eq!(g.verify("0.1.0").exit_code(), 0);
    }
}

#[test]
fn an_install_interrupted_after_the_trust_file_is_partial_and_recoverable() {
    let f = fx();
    let r = f.install_at(&req("0.2.0", &[], &[]), Some(Fault::AfterTrust));
    assert_eq!(
        (r.result, r.exit_code()),
        ("partial", 5),
        "{:?}",
        r.messages
    );
    // Everything is in place; installing again finishes with nothing to do.
    let again = f.install(&req("0.2.0", &[], &[]));
    assert_eq!(again.result, "nothing-to-do");
    assert_eq!(f.verify("0.2.0").exit_code(), 0);
}

#[test]
fn a_remove_interrupted_at_each_step_never_damages_another_plugin() {
    // Before the trust file changes: refused, trust unchanged.
    let f = fx();
    f.install(&req(
        "0.1.0",
        &["add_service_runtime", "add_service_permanent"],
        &[],
    ));
    f.install(&req("0.2.0", &[], &[]));
    let trust = f.trust();
    let r = f.remove_at("0.2.0", Some(Fault::AfterPrev));
    assert_eq!(
        (r.result, r.exit_code()),
        ("refused", 2),
        "{:?}",
        r.messages
    );
    assert_eq!(f.trust(), trust);
    assert_eq!(f.status("0.2.0"), "installed");

    // After the trust file changed: partial, the plugin is no longer used.
    for at in [Fault::AfterTrust, Fault::AfterPluginRemoved] {
        let f = fx();
        f.install(&req(
            "0.1.0",
            &["add_service_runtime", "add_service_permanent"],
            &[],
        ));
        f.install(&req("0.2.0", &[], &[]));
        let r = f.remove_at("0.2.0", Some(at));
        assert_eq!((r.result, r.exit_code()), ("partial", 5), "{:?}", at);
        assert_ne!(f.status("0.2.0"), "installed");
        assert_eq!(f.verify("0.1.0").exit_code(), 0, "{:?}", at);
        // Recovery: install again (the files left are the same bytes), then
        // remove.
        assert_eq!(
            f.install(&req("0.2.0", &[], &[])).result,
            "installed",
            "{:?}",
            at
        );
        assert_eq!(f.remove("0.2.0").result, "removed", "{:?}", at);
        assert_eq!(f.status("0.1.0"), "installed");
    }
}

// ---------------------------------------------------------------------------
// 15. --yes and mutate permission are separate (the CLI's --yes only
//     confirms; permissions come only from the request)
// ---------------------------------------------------------------------------

#[test]
fn mutate_permission_comes_only_from_named_operations_or_types() {
    let f = fx();
    let p = f.plan(&req("0.2.0", &[], &[])).unwrap();
    assert!(p.allowed_mutate.is_empty());
    let p = f
        .plan(&req(
            "0.2.0",
            &["add_port_runtime", "add_port_permanent"],
            &[],
        ))
        .unwrap();
    assert_eq!(p.allowed_mutate, ["add_port_runtime", "add_port_permanent"]);
    let p = f.plan(&req("0.2.0", &[], &["firewalld.service"])).unwrap();
    assert_eq!(
        p.allowed_mutate,
        [
            "add_service_runtime",
            "add_service_permanent",
            "remove_service_runtime",
            "remove_service_permanent"
        ]
    );
    assert_eq!(p.expanded.len(), 1);
    for (m, t, why) in [
        (vec!["query_port_runtime"], vec![], "an observe operation"),
        (vec!["rm_everything"], vec![], "not an operation"),
        (vec![], vec!["firewalld.zone"], "not a type"),
    ] {
        let Err(err) = f.plan(&req("0.2.0", &m, &t)) else {
            panic!("{}", why);
        };
        assert!(err.message.contains(why), "{}", err.message);
    }
}

// ---------------------------------------------------------------------------
// 18. C1: an installed observe-only plugin
// ---------------------------------------------------------------------------

#[test]
fn an_observe_only_install_loads_for_audit_and_plan_apply_refuse() {
    let f = fx();
    f.install(&req("0.2.0", &[], &[]));
    let ctx = PluginContext::Test {
        root: f.root.clone(),
        boundary: f.boundary.clone(),
        registry: FIRST_PARTY_CATALOGS.to_vec(),
    };
    let recipe = f.boundary.join("r.yml");
    std::fs::write(
        &recipe,
        "version: 1\nplugins:\n  - { id: firewalld, version: 0.2.0 }\nresources:\n  - id: svc\n    type: firewalld.service\n    with: { zone: public, service: http, state: present }\n",
    )
    .unwrap();
    let m = crate::model::load_model_with_plugins(&recipe, &ctx).expect("loads");
    assert!(
        require_allowed_mutations(&m).is_err(),
        "plan and apply refuse"
    );
    // With the service type allowed, the same recipe passes the gate.
    let g = fx();
    g.install(&req("0.2.0", &[], &["firewalld.service"]));
    let ctx = PluginContext::Test {
        root: g.root.clone(),
        boundary: g.boundary.clone(),
        registry: FIRST_PARTY_CATALOGS.to_vec(),
    };
    let recipe = g.boundary.join("r.yml");
    std::fs::write(
        &recipe,
        "version: 1\nplugins:\n  - { id: firewalld, version: 0.2.0 }\nresources:\n  - id: svc\n    type: firewalld.service\n    with: { zone: public, service: http, state: present }\n",
    )
    .unwrap();
    let m = crate::model::load_model_with_plugins(&recipe, &ctx).unwrap();
    assert!(require_allowed_mutations(&m).is_ok());
}

// ---------------------------------------------------------------------------
// 19. JSON and exit codes
// ---------------------------------------------------------------------------

#[test]
fn reports_serialize_states_and_map_exit_codes() {
    let f = fx();
    let r = f.install(&req("0.2.0", &[], &[]));
    let j = serde_json::to_value(&r).unwrap();
    assert_eq!(j["format"], 1);
    assert_eq!(j["command"], "install");
    assert_eq!(j["result"], "installed");
    assert_eq!(j["trust"], "created");
    assert_eq!(j["verify"], "ok");
    assert!(j.get("messages").is_none());
    for (result, code) in [
        ("planned", 0),
        ("installed", 0),
        ("removed", 0),
        ("nothing-to-do", 0),
        ("refused", 2),
        ("partial", 5),
    ] {
        let mut x =
            install::plan_report("install", &f.plan(&req("0.2.0", &[], &[])).unwrap(), false);
        x.result = result;
        assert_eq!(x.exit_code(), code, "{}", result);
    }
}

#[test]
fn file_states_are_reported_for_existing_identical_files() {
    let f = fx_existing();
    std::fs::write(f.plugin_path("0.2.0"), e("0.2.0").plugin).unwrap();
    mode(&f.plugin_path("0.2.0"), 0o644);
    let p = f.plan(&req("0.2.0", &[], &[])).unwrap();
    assert_eq!(p.plugin_file, FileNow::Same);
    assert_eq!(p.catalog_file, FileNow::Absent);
    let r = f.install(&req("0.2.0", &[], &[]));
    assert_eq!(r.result, "installed");
    assert_eq!(r.files_written, ["catalogs/firewalld-0.2.0.catalog.toml"]);
    assert_eq!(
        mode_of(&f.plugin_path("0.2.0")),
        0o644,
        "an existing file is not changed"
    );
}

// ---------------------------------------------------------------------------
// 13. modes whatever the umask (default ACLs: Linux, see the CLI test)
// ---------------------------------------------------------------------------

#[test]
fn created_directories_and_files_have_exact_private_modes() {
    // The process umask is shared by the test threads, so it is not changed
    // here; the CLI test runs the binary under umask 000. This checks that
    // the modes are set explicitly on the new descriptors.
    let f = fx();
    f.install(&req("0.2.0", &[], &[]));
    for d in [
        f.root.clone(),
        f.root.join("catalogs"),
        f.root.join("plugins"),
    ] {
        assert_eq!(mode_of(&d), 0o700);
    }
    for p in [
        f.plugin_path("0.2.0"),
        f.catalog_path("0.2.0"),
        f.root.join("trust.toml"),
        f.root.join(".lock"),
    ] {
        assert_eq!(mode_of(&p), 0o600, "{}", p.display());
    }
}

// ---------------------------------------------------------------------------
// R1: a change that took place, followed by a failed fsync (or a later
// check). The failures are injected at the exact point inside the protected
// writer (`protect::hooks`, test builds only), after the link, rename,
// removal or directory creation and before the directory's fsync.
// ---------------------------------------------------------------------------

/// Run `f` with the given injection points armed on this thread.
fn failing<T>(points: &[&str], f: impl FnOnce() -> T) -> T {
    protect::hooks::fail_at(points);
    let out = f();
    protect::hooks::clear();
    out
}

const CAT2: &str = "firewalld-0.2.0.catalog.toml";
const PLG2: &str = "firewalld-0.2.0.plugin.toml";

#[test]
fn r1_a_b_a_file_linked_before_a_failed_fsync_is_undone_or_reported() {
    for name in [CAT2, PLG2] {
        let link = format!("sync-after-link:{}", name);
        // Undo succeeds: exit 2 and the tree is as before (new root).
        let f = fx();
        let before = f.tree();
        let r = failing(&[&link], || f.install(&req("0.2.0", &[], &[])));
        assert_eq!(
            (r.result, r.exit_code()),
            ("refused", 2),
            "{}: {:?}",
            name,
            r.messages
        );
        assert_eq!(f.tree(), f.with_kept_root(&before), "{}", name);

        // Undo succeeds next to another plugin: its files stay.
        let g = fx();
        g.install(&req(
            "0.1.0",
            &["add_service_runtime", "add_service_permanent"],
            &[],
        ));
        let before = g.tree();
        let r = failing(&[&link], || g.install(&req("0.2.0", &[], &[])));
        assert_eq!(r.exit_code(), 2, "{}: {:?}", name, r.messages);
        assert_eq!(g.tree(), before, "{}", name);
        assert_eq!(g.verify("0.1.0").exit_code(), 0);

        // Undo fails: exit 5, the linked file is reported and left, the
        // trust file is not written.
        let h = fx();
        let remove = format!("remove:{}", name);
        let r = failing(&[&link, &remove], || h.install(&req("0.2.0", &[], &[])));
        assert_eq!(
            (r.result, r.exit_code()),
            ("partial", 5),
            "{}: {:?}",
            name,
            r.messages
        );
        let sub = if name == CAT2 { "catalogs" } else { "plugins" };
        assert!(
            r.files_written.contains(&format!("{}/{}", sub, name)),
            "{:?}",
            r.files_written
        );
        assert!(h.root.join(sub).join(name).exists());
        assert!(!h.root.join("trust.toml").exists());
        assert!(
            r.messages.iter().any(|m| m.0.contains("could not undo")),
            "{:?}",
            r.messages
        );
        // Recovery: installing again keeps the identical file and finishes.
        assert_eq!(h.install(&req("0.2.0", &[], &[])).result, "installed");
    }
}

#[test]
fn r1_c_a_trust_file_created_before_a_failed_fsync_is_partial_and_kept() {
    let f = fx();
    let r = failing(&["sync-after-link:trust.toml"], || {
        f.install(&req("0.2.0", &[], &[]))
    });
    assert_eq!(
        (r.result, r.exit_code()),
        ("partial", 5),
        "{:?}",
        r.messages
    );
    assert_eq!(r.trust, "created");
    // Nothing was undone: the files and the trust file are in place.
    assert!(f.root.join("trust.toml").exists());
    assert!(f.plugin_path("0.2.0").exists() && f.catalog_path("0.2.0").exists());
    assert!(
        r.messages.iter().any(|m| m.0.contains("in effect")),
        "{:?}",
        r.messages
    );
    assert_eq!(f.verify("0.2.0").exit_code(), 0);
    assert_eq!(f.install(&req("0.2.0", &[], &[])).result, "nothing-to-do");
}

#[test]
fn r1_d_a_trust_file_replaced_before_a_failed_fsync_is_partial_and_kept() {
    let f = fx();
    f.install(&req(
        "0.1.0",
        &["add_service_runtime", "add_service_permanent"],
        &[],
    ));
    let before = f.trust();
    let r = failing(&["sync-after-rename:trust.toml"], || {
        f.install(&req("0.2.0", &[], &[]))
    });
    assert_eq!(
        (r.result, r.exit_code()),
        ("partial", 5),
        "{:?}",
        r.messages
    );
    assert_eq!(r.trust, "appended");
    let after = f.trust();
    assert!(after.starts_with(&before) && after.len() > before.len());
    assert!(f.plugin_path("0.2.0").exists() && f.catalog_path("0.2.0").exists());
    assert_eq!(f.verify("0.1.0").exit_code(), 0);
    assert_eq!(f.verify("0.2.0").exit_code(), 0);
    assert_eq!(f.install(&req("0.2.0", &[], &[])).result, "nothing-to-do");
}

#[test]
fn r1_a_directory_created_before_a_failed_step_is_undone() {
    for point in [
        "sync-after-mkdir:sinter",
        "after-mkdir:plugins",
        "after-mkdir:catalogs",
        "sync-after-mkdir:plugins",
    ] {
        let f = fx();
        let before = f.tree();
        let r = failing(&[point], || f.install(&req("0.2.0", &[], &[])));
        assert_eq!(
            (r.result, r.exit_code()),
            ("refused", 2),
            "{}: {:?}",
            point,
            r.messages
        );
        if point.ends_with(":sinter") || point.ends_with(":plugins") {
            // While making the root itself, before the lock: no lock file
            // yet, everything goes.
            assert_eq!(f.tree(), before, "{}", point);
        } else {
            assert_eq!(f.tree(), f.with_kept_root(&before), "{}", point);
        }
    }
}

fn two_installed() -> Fx {
    let f = fx();
    f.install(&req(
        "0.1.0",
        &["add_service_runtime", "add_service_permanent"],
        &[],
    ));
    f.install(&req("0.2.0", &[], &[]));
    f
}

#[test]
fn r1_e_remove_reports_exactly_what_a_failed_fsync_leaves() {
    // .prev renamed, then its fsync fails: trust.toml unchanged, exit 2.
    let f = two_installed();
    let trust = f.trust();
    let r = failing(&["sync-after-rename:trust.toml.prev"], || f.remove("0.2.0"));
    assert_eq!(
        (r.result, r.exit_code()),
        ("refused", 2),
        "{:?}",
        r.messages
    );
    assert_eq!(r.trust, "unchanged");
    assert_eq!(f.trust(), trust);
    assert_eq!(
        std::fs::read(f.root.join("trust.toml.prev")).unwrap(),
        trust
    );
    assert_eq!(f.status("0.2.0"), "installed");
    assert!(
        r.messages
            .iter()
            .any(|m| m.0.contains("trust.toml is unchanged")),
        "{:?}",
        r.messages
    );

    // trust.toml renamed, then its fsync fails: in effect, partial, no file
    // removed.
    let f = two_installed();
    let r = failing(&["sync-after-rename:trust.toml"], || f.remove("0.2.0"));
    assert_eq!(
        (r.result, r.exit_code()),
        ("partial", 5),
        "{:?}",
        r.messages
    );
    assert_eq!(r.trust, "rewritten");
    assert!(r.files_removed.is_empty());
    assert!(f.plugin_path("0.2.0").exists() && f.catalog_path("0.2.0").exists());
    assert_ne!(f.status("0.2.0"), "installed");
    assert_eq!(f.verify("0.1.0").exit_code(), 0);

    // the plugin file removed, then the fsync fails: reported as removed,
    // the catalog not reached.
    let f = two_installed();
    let r = failing(&[&format!("sync-after-unlink:{}", PLG2)], || {
        f.remove("0.2.0")
    });
    assert_eq!(
        (r.result, r.exit_code()),
        ("partial", 5),
        "{:?}",
        r.messages
    );
    assert_eq!(r.files_removed, [format!("plugins/{}", PLG2)]);
    assert!(!f.plugin_path("0.2.0").exists() && f.catalog_path("0.2.0").exists());
    assert_eq!(f.verify("0.1.0").exit_code(), 0);

    // the catalog file removed, then the fsync fails: both reported.
    let f = two_installed();
    let r = failing(&[&format!("sync-after-unlink:{}", CAT2)], || {
        f.remove("0.2.0")
    });
    assert_eq!(
        (r.result, r.exit_code()),
        ("partial", 5),
        "{:?}",
        r.messages
    );
    assert_eq!(
        r.files_removed,
        [format!("plugins/{}", PLG2), format!("catalogs/{}", CAT2)]
    );
    assert!(!f.plugin_path("0.2.0").exists() && !f.catalog_path("0.2.0").exists());
    assert_eq!(f.status("0.2.0"), "available");
    assert_eq!(f.verify("0.1.0").exit_code(), 0);
}

#[test]
fn r1_injection_points_are_off_unless_armed_on_this_thread() {
    // Arming on another thread does not affect this one.
    std::thread::spawn(|| protect::hooks::fail_at(&["sync-after-link:trust.toml"]))
        .join()
        .unwrap();
    let f = fx();
    assert_eq!(f.install(&req("0.2.0", &[], &[])).result, "installed");
}

// ---------------------------------------------------------------------------
// The lock file's mode (Linux combined acceptance, 2026-11-11): `openat` was
// called without its mode argument, so `.lock` was created with an undefined
// mode (000 on Linux) and every later install or remove was refused.
// ---------------------------------------------------------------------------

#[test]
fn the_lock_file_is_private_and_a_wrong_mode_is_set_back() {
    let f = fx();
    f.install(&req(
        "0.1.0",
        &["add_service_runtime", "add_service_permanent"],
        &[],
    ));
    let lock = f.root.join(".lock");
    assert_eq!(mode_of(&lock), 0o600, "a new lock file is exactly 0600");
    // A lock file an earlier build left with mode 000 (which this user cannot
    // open), or with any other mode, is set back to 0600 and works.
    for (m, v) in [
        (0o000, "0.2.0"),
        (0o400, "0.2.0"),
        (0o644, "0.2.0"),
        (0o200, "0.2.0"),
    ] {
        if f.plugin_path(v).exists() {
            assert_eq!(f.remove(v).result, "removed");
        }
        mode(&lock, m);
        let r = f.install(&req(v, &[], &[]));
        assert_eq!(
            (r.result, r.exit_code()),
            ("installed", 0),
            "mode {:o}: {:?}",
            m,
            r.messages
        );
        assert_eq!(mode_of(&lock), 0o600, "mode {:o} set back", m);
        mode(&lock, m);
        let r = f.remove(v);
        assert_eq!(r.result, "removed", "mode {:o}: {:?}", m, r.messages);
        assert_eq!(mode_of(&lock), 0o600);
    }
    assert_eq!(f.verify("0.1.0").exit_code(), 0);
}

#[test]
fn a_lock_file_link_is_still_refused_and_never_followed() {
    let f = fx();
    f.install(&req(
        "0.1.0",
        &["add_service_runtime", "add_service_permanent"],
        &[],
    ));
    let lock = f.root.join(".lock");
    std::fs::remove_file(&lock).unwrap();
    let target = f.boundary.join("lock-target");
    std::fs::write(&target, b"").unwrap();
    mode(&target, 0o000);
    std::os::unix::fs::symlink(&target, &lock).unwrap();
    let r = f.install(&req("0.2.0", &[], &[]));
    assert_eq!(
        (r.result, r.exit_code()),
        ("refused", 2),
        "{:?}",
        r.messages
    );
    assert_eq!(mode_of(&target), 0o000, "the link's target is untouched");
    assert!(std::fs::symlink_metadata(&lock)
        .unwrap()
        .file_type()
        .is_symlink());
}

#[test]
fn p3_install_refuses_a_format2_plugin_before_reading_the_root() {
    // nginx 0.1.0 is format 2: its validator needs `attested_validator`,
    // which install never writes. Refused before anything is read or
    // written; the root stays absent.
    let f = fx();
    let r = InstallRequest {
        target: Some(PluginRef {
            id: "nginx".into(),
            version: "0.1.0".into(),
        }),
        allow_mutate: vec!["reload".into()],
        allow_mutate_for: Vec::new(),
    };
    let e = f.plan(&r).unwrap_err().message;
    assert!(
        e.contains("install supports plugin file format 1 only"),
        "{}",
        e
    );
    assert!(e.contains("sinter plugin verify nginx@0.1.0"), "{}", e);
    assert!(!f.root.exists());
}

// ---------------------------------------------------------------------------
// R7 (D-R6-4): the undo of a failed install runs under the root's lock and
// takes back only what this run provably made; the lock file is never
// removed, so its inode never splits.
// ---------------------------------------------------------------------------

use super::tpcmd::seam;
use std::cell::RefCell;
use std::rc::Rc;

fn held_lock(f: &Fx) -> std::result::Result<protect::DirLock, String> {
    let d = protect::TrustedDir::open_root(&f.root, &protect::Ancestors::Below(f.boundary.clone()))
        .map_err(|e| e.message)?;
    d.lock(".lock").map_err(|e| e.message)
}

fn lock_ident(f: &Fx) -> Option<(u64, u64)> {
    std::fs::symlink_metadata(f.root.join(".lock"))
        .ok()
        .map(|m| (m.dev(), m.ino()))
}

/// D-R6-4: while the undo runs, the failed run still holds the lock (no
/// other writer can take it), and when the lock is released this run's files
/// are already gone.
#[test]
fn r7_the_undo_runs_while_the_lock_is_held() {
    let f = Rc::new(fx());
    let seen: Rc<RefCell<Vec<String>>> = Rc::default();
    let (f2, s2) = (f.clone(), seen.clone());
    seam::at("before-undo", move || {
        s2.borrow_mut().push(match held_lock(&f2) {
            Ok(_) => "before-undo: another writer took the lock".into(),
            Err(m) => format!("before-undo: refused: {}", m),
        });
    });
    let (f3, s3) = (f.clone(), seen.clone());
    seam::at("after-unlock", move || {
        let cat = f3.root.join("catalogs").join(CAT2);
        let plg = f3.root.join("plugins").join(PLG2);
        s3.borrow_mut().push(format!(
            "after-unlock: files still there: {}",
            cat.exists() || plg.exists()
        ));
    });
    let r = f.install_at(&req("0.2.0", &[], &[]), Some(Fault::AfterPluginFile));
    seam::clear();
    let seen = seen.borrow().clone();
    assert_eq!(seen.len(), 2, "{:?}", seen);
    assert!(
        seen[0].starts_with("before-undo: refused")
            && seen[0].contains("another plugin install or remove"),
        "{:?}",
        seen
    );
    assert_eq!(
        seen[1], "after-unlock: files still there: false",
        "{:?}",
        seen
    );
    assert_eq!(
        (r.result, r.exit_code()),
        ("refused", 2),
        "{:?}",
        r.messages
    );
}

/// D-R6-4: another writer that takes the lock right after a failed run
/// released it installs and commits; the failed run never removes the files
/// that writer committed (it undid its own under the lock before).
#[test]
fn r7_a_later_writer_s_committed_files_are_never_removed() {
    for at in [
        Fault::AfterCatalogFile,
        Fault::AfterPluginFile,
        Fault::BeforeTrust,
    ] {
        let f = Rc::new(fx());
        let other: Rc<RefCell<Option<&'static str>>> = Rc::default();
        let (f2, o2) = (f.clone(), other.clone());
        seam::at("after-unlock", move || {
            *o2.borrow_mut() = Some(f2.install(&req("0.2.0", &[], &[])).result);
        });
        let r = f.install_at(&req("0.2.0", &[], &[]), Some(at));
        seam::clear();
        assert_eq!(*other.borrow(), Some("installed"), "{:?}", at);
        assert_eq!(
            f.verify("0.2.0").exit_code(),
            0,
            "{:?}: the later writer's plugin was damaged",
            at
        );
        assert_eq!(f.status("0.2.0"), "installed", "{:?}", at);
        assert_eq!(
            (r.result, r.exit_code()),
            ("refused", 2),
            "{:?}: {:?}",
            at,
            r.messages
        );
    }
}

/// D-R6-4: a failed install into a new root keeps the root's lock file, the
/// very inode it locked; a writer that holds the lock after it keeps the
/// only lock (a third writer is refused, never handed a second lock file).
#[test]
fn r7_the_lock_file_is_never_removed_and_never_splits() {
    let f = Rc::new(fx());
    type Held = Option<(protect::DirLock, Option<(u64, u64)>)>;
    let held: Rc<RefCell<Held>> = Rc::default();
    let (f2, h2) = (f.clone(), held.clone());
    seam::at("after-unlock", move || {
        let l = held_lock(&f2).expect("the lock is free after the failed run released it");
        *h2.borrow_mut() = Some((l, lock_ident(&f2)));
    });
    let r = f.install_at(&req("0.2.0", &[], &[]), Some(Fault::AfterPluginFile));
    seam::clear();
    assert_eq!(
        (r.result, r.exit_code()),
        ("refused", 2),
        "{:?}",
        r.messages
    );
    let id_then = held.borrow().as_ref().and_then(|h| h.1);
    assert!(id_then.is_some());
    assert_eq!(
        lock_ident(&f),
        id_then,
        "the lock file was removed or replaced"
    );
    // B still holds the lock: C is refused (no second lock file exists).
    match held_lock(&f) {
        Ok(_) => panic!("a third writer got a lock while another holds it (split lock inode)"),
        Err(m) => assert!(m.contains("another plugin install or remove"), "{}", m),
    }
    let r2 = f.install(&req("0.2.0", &[], &[]));
    assert_eq!(
        (r2.result, r2.exit_code()),
        ("refused", 2),
        "{:?}",
        r2.messages
    );
    drop(held.borrow_mut().take());
    // Released: the next install completes in the kept root.
    let r3 = f.install(&req("0.2.0", &[], &[]));
    assert_eq!(r3.result, "installed", "{:?}", r3.messages);
    assert_eq!(lock_ident(&f), id_then);
}

/// D-R6-4 (G1-M06 for first-party): the undo never removes what it did not
/// place: a file replaced by other bytes, a directory replaced by a link to
/// an unrelated directory, a file with a second hard link, a file replaced
/// by one with a different inode (created before the old name was removed,
/// so the inode is guaranteed to differ), or the placed file unlinked and
/// recreated with the same bytes (the held descriptor keeps the old inode
/// allocated, so the new file cannot reuse its number). Each is left in
/// place, listed, and the result is partial (5).
#[test]
fn r7_the_undo_never_removes_what_it_did_not_place() {
    for case in [
        "other-bytes",
        "linked-dir",
        "hard-link",
        "other-inode",
        "recreated",
    ] {
        let f = fx();
        let outside = f.boundary.join(format!("unrelated-{}", case));
        std::fs::create_dir_all(&outside).unwrap();
        mode(&outside, 0o700);
        let plg_bytes = b"unrelated plugin file".to_vec();
        std::fs::write(outside.join(PLG2), &plg_bytes).unwrap();
        let (pl, o2) = (f.root.join("plugins"), outside.clone());
        seam::at("before-undo", move || match case {
            "other-bytes" => {
                std::fs::remove_file(pl.join(PLG2)).unwrap();
                std::fs::write(pl.join(PLG2), b"someone else's file").unwrap();
                mode(&pl.join(PLG2), 0o600);
            }
            "other-inode" => {
                let path = pl.join(PLG2);
                let before = std::fs::symlink_metadata(&path).unwrap();
                let b = std::fs::read(&path).unwrap();
                // The replacement exists while the placed file still does, so
                // the file system has to give it a different inode.
                let replacement = pl.join(".other-inode-replacement");
                std::fs::write(&replacement, b).unwrap();
                mode(&replacement, 0o600);
                let middle = std::fs::symlink_metadata(&replacement).unwrap();
                assert_ne!(
                    (before.dev(), before.ino()),
                    (middle.dev(), middle.ino()),
                    "other-inode: replacement must have a different inode"
                );
                std::fs::rename(&replacement, &path).unwrap();
                let after = std::fs::symlink_metadata(&path).unwrap();
                assert_eq!(
                    (after.dev(), after.ino()),
                    (middle.dev(), middle.ino()),
                    "other-inode: replacement must keep its own inode"
                );
            }
            "recreated" => {
                let path = pl.join(PLG2);
                let before = std::fs::symlink_metadata(&path).unwrap();
                let b = std::fs::read(&path).unwrap();
                std::fs::remove_file(&path).unwrap();
                std::fs::write(&path, b).unwrap();
                mode(&path, 0o600);
                let after = std::fs::symlink_metadata(&path).unwrap();
                assert_ne!(
                    (before.dev(), before.ino()),
                    (after.dev(), after.ino()),
                    "recreated: the placed inode must stay allocated while the undo is pending"
                );
            }
            "linked-dir" => {
                std::fs::rename(&pl, pl.with_extension("moved")).unwrap();
                std::os::unix::fs::symlink(&o2, &pl).unwrap();
            }
            _ => std::fs::hard_link(pl.join(PLG2), o2.join("second-link")).unwrap(),
        });
        let r = f.install_at(&req("0.2.0", &[], &[]), Some(Fault::AfterPluginFile));
        seam::clear();
        assert_eq!(
            (r.result, r.exit_code()),
            ("partial", 5),
            "{}: {:?}",
            case,
            r.messages
        );
        assert!(
            r.messages.iter().any(|m| m.0.contains("could not undo")),
            "{}: {:?}",
            case,
            r.messages
        );
        assert_eq!(
            std::fs::read(outside.join(PLG2)).unwrap(),
            plg_bytes,
            "{}",
            case
        );
        assert!(
            f.root.join(".lock").exists(),
            "{}: the lock file was removed",
            case
        );
        if case != "linked-dir" {
            assert!(
                f.root.join("plugins").join(PLG2).exists(),
                "{}: removed what it did not place",
                case
            );
        }
        // trust.toml was never written: nothing is in effect
        assert!(!f.root.join("trust.toml").exists(), "{}", case);
    }
}

/// D-R6-4: a created directory that is removed and recreated in place while
/// the undo is pending is not removed again. The held descriptor keeps the
/// old directory inode allocated, so the new directory has a different inode
/// and the undo refuses it and reports partial (5).
#[test]
fn r7_the_undo_never_removes_a_recreated_directory() {
    let f = fx();
    let plugins = f.root.join("plugins");
    seam::at("before-undo", move || {
        let before = std::fs::symlink_metadata(&plugins).unwrap();
        std::fs::remove_file(plugins.join(PLG2)).unwrap();
        std::fs::remove_dir(&plugins).unwrap();
        std::fs::create_dir(&plugins).unwrap();
        mode(&plugins, 0o700);
        let after = std::fs::symlink_metadata(&plugins).unwrap();
        assert_ne!(
            (before.dev(), before.ino()),
            (after.dev(), after.ino()),
            "recreated directory: the placed inode must stay allocated while the undo is pending"
        );
    });
    let r = f.install_at(&req("0.2.0", &[], &[]), Some(Fault::AfterPluginFile));
    seam::clear();
    assert_eq!(
        (r.result, r.exit_code()),
        ("partial", 5),
        "{:?}",
        r.messages
    );
    assert!(
        r.messages.iter().any(|m| m.0.contains("could not undo")),
        "{:?}",
        r.messages
    );
    assert!(
        f.root.join("plugins").is_dir(),
        "the recreated directory was removed: {:?}",
        r.messages
    );
    assert!(f.root.join(".lock").exists());
    assert!(!f.root.join("trust.toml").exists());
}

/// D-R6-4: nothing is undone once the trust file was written (the undo
/// seam never fires; the result is partial and the files stay).
#[test]
fn r7_a_failure_after_the_trust_file_undoes_nothing() {
    let f = fx();
    let fired = Rc::new(RefCell::new(false));
    let fl = fired.clone();
    seam::at("before-undo", move || *fl.borrow_mut() = true);
    let r = f.install_at(&req("0.2.0", &[], &[]), Some(Fault::AfterTrust));
    seam::clear();
    assert_eq!(
        (r.result, r.exit_code()),
        ("partial", 5),
        "{:?}",
        r.messages
    );
    assert!(
        !*fired.borrow(),
        "an undo ran after the trust file was written"
    );
    assert_eq!(f.verify("0.2.0").exit_code(), 0);
}

/// D-R6-4: when the undo itself fails (the unlink is refused, or the file
/// was removed but the fsync that makes it durable failed), the result is
/// partial (5), the failure is reported, and the lock file stays; a later
/// install still works once the leftover is dealt with.
#[test]
fn r7_a_failed_undo_is_partial_and_keeps_the_lock_file() {
    for (point, says) in [
        (format!("before-undo-unlink:{}", PLG2), "could not undo"),
        (
            format!("sync-after-unlink:{}", PLG2),
            "the file was removed, but making that durable failed",
        ),
    ] {
        let f = fx();
        let r = failing(&[&point], || {
            f.install_at(&req("0.2.0", &[], &[]), Some(Fault::AfterPluginFile))
        });
        assert_eq!(
            (r.result, r.exit_code()),
            ("partial", 5),
            "{}: {:?}",
            point,
            r.messages
        );
        assert!(
            r.messages.iter().any(|m| m.0.contains(says)),
            "{}: {:?}",
            point,
            r.messages
        );
        assert!(
            f.root.join(".lock").exists(),
            "{}: the lock file was removed",
            point
        );
        assert!(!f.root.join("trust.toml").exists(), "{}", point);
        // nothing is in effect; a second run installs (the leftover plugin
        // file has exactly the bytes, so it is kept as it is)
        let r2 = f.install(&req("0.2.0", &[], &[]));
        assert_eq!(r2.result, "installed", "{}: {:?}", point, r2.messages);
        assert_eq!(f.verify("0.2.0").exit_code(), 0, "{}", point);
    }
}

// --- real OS processes (D-R6-4) ---------------------------------------------

const R7_CHILD: &str = "SINTER_R7_CHILD";

/// The child side of the process tests: does nothing unless started by
/// `r7_child` (the test binary run again with `SINTER_R7_CHILD` set).
#[test]
fn r7_child_process() {
    let Ok(what) = std::env::var(R7_CHILD) else {
        return;
    };
    let root = PathBuf::from(std::env::var("SINTER_R7_ROOT").unwrap());
    let boundary = PathBuf::from(std::env::var("SINTER_R7_BOUNDARY").unwrap());
    let spec = RootSpec {
        path: root.clone(),
        boundary: Some(boundary.clone()),
    };
    let lock = || {
        protect::TrustedDir::open_root(&root, &protect::Ancestors::Below(boundary.clone()))
            .and_then(|d| d.lock(".lock"))
    };
    match what.as_str() {
        "install" => {
            let rq = req("0.2.0", &[], &[]);
            let plan =
                install::plan_install_with(&spec, &rq, FIRST_PARTY_BUNDLE, FIRST_PARTY_CATALOGS)
                    .unwrap();
            let r = install::execute_install_with(
                &spec,
                &rq,
                &plan,
                FIRST_PARTY_BUNDLE,
                FIRST_PARTY_CATALOGS,
                None,
            );
            println!("R7CHILD pid={} result={}", std::process::id(), r.result);
        }
        "hold" => {
            let l = lock();
            println!(
                "R7CHILD pid={} hold={}",
                std::process::id(),
                if l.is_ok() { "LOCKED" } else { "REFUSED" }
            );
            use std::io::Read;
            let mut sink = Vec::new();
            let _ = std::io::stdin().read_to_end(&mut sink);
            drop(l);
        }
        _ => {
            let l = lock();
            println!(
                "R7CHILD pid={} try={}",
                std::process::id(),
                if l.is_ok() { "LOCKED" } else { "REFUSED" }
            );
        }
    }
}

fn r7_command(f: &Fx, what: &str) -> std::process::Command {
    let mut c = std::process::Command::new(std::env::current_exe().unwrap());
    c.args([
        "--exact",
        "plugin::install_tests::r7_child_process",
        "--nocapture",
        "--test-threads=1",
        "--quiet",
    ])
    .env(R7_CHILD, what)
    .env("SINTER_R7_ROOT", &f.root)
    .env("SINTER_R7_BOUNDARY", &f.boundary);
    c
}

fn r7_line(out: &str) -> String {
    out.lines()
        .find(|l| l.starts_with("R7CHILD "))
        .unwrap_or_else(|| panic!("no child line in: {}", out))
        .to_string()
}

fn r7_child(f: &Fx, what: &str) -> String {
    let o = r7_command(f, what).output().unwrap();
    r7_line(&String::from_utf8_lossy(&o.stdout))
}

/// D-R6-4 with real OS processes: process A fails before the trust file and
/// releases the lock; at that moment process B (another OS process) installs
/// and commits the same plugin, then process C (another OS process) takes and
/// holds the lock. Afterwards B's plugin is intact, A never removed it, the
/// lock file is the one C holds, and process D is refused while C holds it.
#[test]
fn r7_real_processes_never_lose_a_commit_or_split_the_lock() {
    use std::io::BufRead;
    let f = Rc::new(fx());
    type Holder = (
        std::process::Child,
        std::io::BufReader<std::process::ChildStdout>,
        String,
        Option<(u64, u64)>,
    );
    let state: Rc<RefCell<(Option<String>, Option<Holder>)>> = Rc::default();
    let (f2, s2) = (f.clone(), state.clone());
    seam::at("after-unlock", move || {
        let b = r7_child(&f2, "install");
        let mut c = r7_command(&f2, "hold")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        let mut rd = std::io::BufReader::new(c.stdout.take().unwrap());
        while !line.starts_with("R7CHILD ") {
            line.clear();
            assert!(
                rd.read_line(&mut line).unwrap() > 0,
                "process C ended early"
            );
        }
        let id = lock_ident(&f2);
        *s2.borrow_mut() = (Some(b), Some((c, rd, line.trim().to_string(), id)));
    });
    let r = f.install_at(&req("0.2.0", &[], &[]), Some(Fault::AfterPluginFile));
    seam::clear();
    let (b, holder) = std::mem::take(&mut *state.borrow_mut());
    let (mut c, mut c_out, c_line, c_id) = holder.expect("the seam ran");
    let b = b.unwrap();
    // Every check is collected, so that the negative control shows each
    // effect of the base code at once.
    let mut problems: Vec<String> = Vec::new();
    if !b.ends_with("result=installed") {
        problems.push(format!("process B: {}", b));
    }
    if !c_line.ends_with("hold=LOCKED") {
        problems.push(format!("process C: {}", c_line));
    }
    let v = f.verify("0.2.0").exit_code();
    if v != 0 {
        problems.push(format!(
            "B's committed plugin was damaged by A (verify exit {})",
            v
        ));
    }
    if lock_ident(&f) != c_id {
        problems.push(format!(
            "A removed or replaced the lock file C holds ({:?} -> {:?})",
            c_id,
            lock_ident(&f)
        ));
    }
    let d = r7_child(&f, "try");
    if !d.ends_with("try=REFUSED") {
        problems.push(format!(
            "process D got a second lock while C holds it: {}",
            d
        ));
    }
    if (r.result, r.exit_code()) != ("refused", 2) {
        problems.push(format!("A: {} {:?}", r.result, r.messages));
    }
    drop(c.stdin.take());
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut c_out, &mut rest).unwrap();
    if !c.wait().unwrap().success() {
        problems.push(format!("process C failed: {}", rest));
    }
    let d2 = r7_child(&f, "try");
    if !d2.ends_with("try=LOCKED") {
        problems.push(format!("after C ended: {}", d2));
    }
    println!(
        "R7 processes: A=pid {} B: {} C: {} D: {} D2: {}",
        std::process::id(),
        b,
        c_line,
        d,
        d2
    );
    assert!(problems.is_empty(), "{:#?}", problems);
}
