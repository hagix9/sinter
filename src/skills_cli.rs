//! `sinter skills`: administrator commands for the local Skills registry
//! (ADR 0004 §3.3). Nothing here runs a bundled script, contacts the network
//! (except an explicit git import/check/update), or changes what an MCP
//! client may do: Skills are reference information.

use crate::error::SinterError;
use crate::skills::git::FetchLimits;
use crate::skills::registry::{default_root, Diff, ImportOptions, Namespace, Registry};
use crate::skills::{builtin_skills, Scope, ScriptsPolicy, SkillError};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

fn se(e: SkillError) -> SinterError {
    SinterError::schema(format!("skills: {e}"))
}

/// Resolve the registry root: explicit flag, then `SINTER_SKILLS_REGISTRY`,
/// then the XDG default.
pub fn registry_root(flag: Option<&Path>) -> Result<PathBuf, SinterError> {
    if let Some(p) = flag {
        return Ok(p.to_path_buf());
    }
    if let Some(p) = std::env::var_os("SINTER_SKILLS_REGISTRY") {
        let p = PathBuf::from(p);
        if !p.is_absolute() {
            return Err(SinterError::schema(
                "SINTER_SKILLS_REGISTRY must be an absolute path",
            ));
        }
        return Ok(p);
    }
    default_root().map_err(se)
}

pub fn open(flag: Option<&Path>) -> Result<Registry, SinterError> {
    Registry::open(&registry_root(flag)?).map_err(se)
}

/// Import options from CLI values.
pub fn options(
    scripts: Option<&str>,
    license_exception: Option<&str>,
    license_expires: Option<&str>,
) -> Result<ImportOptions, SinterError> {
    let scripts = ScriptsPolicy::parse(scripts.unwrap_or("withhold")).map_err(se)?;
    let license_exception = match (license_exception, license_expires) {
        (None, None) => None,
        (Some(r), Some(e)) => {
            let ok = e.len() == 10
                && e.as_bytes()[4] == b'-'
                && e.as_bytes()[7] == b'-'
                && e.bytes()
                    .enumerate()
                    .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit());
            if !ok || r.trim().is_empty() {
                return Err(SinterError::schema(
                    "--license-exception needs a reason and --license-expires YYYY-MM-DD",
                ));
            }
            Some((r.to_string(), e.to_string()))
        }
        _ => {
            return Err(SinterError::schema(
                "--license-exception and --license-expires must be given together",
            ))
        }
    };
    Ok(ImportOptions {
        scripts,
        license_exception,
        limits: FetchLimits::default(),
    })
}

fn print_ns(n: &Namespace) {
    println!("{}", n.name);
    println!("  source:   {} {}", n.source_kind, n.source);
    if !n.commit.is_empty() {
        println!("  commit:   {}", n.commit);
        println!("  tree:     {}", n.tree);
    }
    if !n.path.is_empty() {
        println!("  path:     {}", n.path);
    }
    println!(
        "  snapshot: {}{}",
        n.snapshot,
        if n.previous_snapshot.is_empty() {
            String::new()
        } else {
            format!(" (previous {})", n.previous_snapshot)
        }
    );
    println!("  enabled:  {}", n.enabled);
    println!("  scope:    {}", n.scope);
    println!("  scripts:  {}", n.scripts);
    if !n.license_files.is_empty() {
        println!("  license:  {}", n.license_files.join(", "));
    }
    if !n.license_exception.is_empty() {
        println!("  license exception: {}", n.license_exception);
    }
}

pub fn list(reg: &Registry) -> Result<u8, SinterError> {
    let builtin = builtin_skills().map_err(se)?;
    println!("sinter (built-in): {} skills, scope tunnel", builtin.len());
    for n in reg.namespaces().map_err(se)? {
        println!(
            "{}: {} {}{}, enabled={}, scope={}",
            n.name,
            n.source_kind,
            n.source,
            if n.commit.is_empty() {
                String::new()
            } else {
                format!(" @ {}", n.commit)
            },
            n.enabled,
            n.scope
        );
    }
    Ok(0)
}

pub fn show(reg: &Registry, ns: &str) -> Result<u8, SinterError> {
    if ns == crate::skills::BUILTIN_NAMESPACE {
        for s in builtin_skills().map_err(se)? {
            println!("{}  ({} files)", s.skill_md_uri(), s.files.len());
        }
        return Ok(0);
    }
    let n = reg.namespace(ns).map_err(se)?;
    print_ns(&n);
    for s in reg.skills_of(&n).map_err(se)? {
        let req = if s.withheld.is_empty() {
            String::new()
        } else {
            format!(", {} withheld (requires-scripts)", s.withheld.len())
        };
        println!("  {}  ({} files{})", s.skill_md_uri(), s.files.len(), req);
    }
    Ok(0)
}

pub fn add_dir(
    reg: &Registry,
    ns: &str,
    dir: &Path,
    opts: &ImportOptions,
) -> Result<u8, SinterError> {
    let n = reg.add_dir(ns, dir, opts).map_err(se)?;
    print_ns(&n);
    println!("imported; the namespace is disabled with scope none until you run `sinter skills enable` and `sinter skills scope`");
    Ok(0)
}

pub fn add_git(
    reg: &Registry,
    ns: &str,
    url: &str,
    rev: &str,
    path: &str,
    opts: &ImportOptions,
) -> Result<u8, SinterError> {
    let n = reg.add_git(ns, url, rev, path, opts).map_err(se)?;
    print_ns(&n);
    println!("imported; the namespace is disabled with scope none until you run `sinter skills enable` and `sinter skills scope`");
    Ok(0)
}

pub fn set_enabled(reg: &Registry, ns: &str, enabled: bool) -> Result<u8, SinterError> {
    reg.set_enabled(ns, enabled).map_err(se)?;
    println!("{ns}: enabled={enabled}");
    Ok(0)
}

pub fn set_scope(reg: &Registry, ns: &str, scope: &str) -> Result<u8, SinterError> {
    let s = Scope::parse(scope).map_err(se)?;
    reg.set_scope(ns, s).map_err(se)?;
    println!("{ns}: scope={}", s.as_str());
    Ok(0)
}

pub fn verify(reg: &Registry) -> Result<u8, SinterError> {
    let builtin = builtin_skills().map_err(se)?;
    println!("sinter (built-in): ok ({} skills)", builtin.len());
    for line in reg.verify().map_err(se)? {
        println!("{line}");
    }
    Ok(0)
}

fn print_diff(d: &Diff) {
    for p in &d.added {
        println!("  added    {p}");
    }
    for p in &d.removed {
        println!("  removed  {p}");
    }
    for p in &d.changed {
        println!("  changed  {p}");
    }
    println!(
        "{} added, {} removed, {} changed",
        d.added.len(),
        d.removed.len(),
        d.changed.len()
    );
}

pub fn check_update(
    reg: &Registry,
    ns: &str,
    rev: &str,
    opts: &ImportOptions,
) -> Result<u8, SinterError> {
    let d = reg.check_update(ns, rev, opts).map_err(se)?;
    print_diff(&d);
    println!("nothing was changed; run `sinter skills update {ns} --rev {rev}` to promote it");
    Ok(0)
}

/// Promote a reviewed revision. Shows the diff first and needs `yes` typed
/// on a terminal (no non-interactive path).
pub fn update(
    reg: &Registry,
    ns: &str,
    rev: &str,
    opts: &ImportOptions,
) -> Result<u8, SinterError> {
    if !std::io::stdin().is_terminal() {
        return Err(SinterError::schema(
            "skills update needs a terminal for confirmation",
        ));
    }
    let d = reg.check_update(ns, rev, opts).map_err(se)?;
    print_diff(&d);
    print!("promote {ns} to {rev}? type yes: ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|_| SinterError::schema("cannot read confirmation"))?;
    if line.trim() != "yes" {
        println!("not changed");
        return Ok(1);
    }
    reg.update(ns, rev, opts).map_err(se)?;
    println!("{ns} updated to {rev}; the previous snapshot is kept");
    Ok(0)
}

pub fn remove(reg: &Registry, ns: &str) -> Result<u8, SinterError> {
    reg.remove(ns).map_err(se)?;
    println!("{ns} removed");
    Ok(0)
}

pub fn gc(reg: &Registry) -> Result<u8, SinterError> {
    let n = reg.gc().map_err(se)?;
    println!("removed {n} unreferenced quarantine or snapshot directories");
    Ok(0)
}

/// Build the catalog `sinter mcp --skills <audience>` serves: built-in
/// skills plus enabled registry namespaces visible to the audience.
pub fn catalog_for(
    audience: &str,
    registry: Option<&Path>,
) -> Result<crate::skills::Catalog, SinterError> {
    catalog_for_namespaces(audience, registry, None)
}

/// [`catalog_for`] narrowed to registry namespaces (ADR 0007, `[mcp]
/// skills_namespaces` of a tunnel profile): `None` serves every enabled
/// namespace of the audience, `Some(list)` only those of them that are in
/// `list` (an empty list: built-in Skills only). The built-in Skills are
/// always served. A listed namespace can only narrow: it must still be
/// enabled and have the audience's scope. The snapshots are the registry's
/// shared, digest-checked ones; nothing is copied per profile.
pub fn catalog_for_namespaces(
    audience: &str,
    registry: Option<&Path>,
    namespaces: Option<&[String]>,
) -> Result<crate::skills::Catalog, SinterError> {
    let aud = Scope::parse(audience).map_err(se)?;
    if aud == Scope::None {
        return Err(SinterError::schema("--skills must be local or tunnel"));
    }
    let mut skills = builtin_skills().map_err(se)?;
    if namespaces.is_some_and(|n| n.is_empty()) {
        return crate::skills::Catalog::new(skills).map_err(se);
    }
    let root = registry_root(registry)?;
    if root.exists() {
        let reg = Registry::open(&root).map_err(se)?;
        let keep = |name: &str| namespaces.is_none_or(|ns| ns.iter().any(|n| n == name));
        skills.extend(reg.served_where(aud, &keep).map_err(se)?);
    }
    crate::skills::Catalog::new(skills).map_err(se)
}
