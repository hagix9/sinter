//! v1.19.0 G-1 S7: `sinter plugin describe PACKAGE` — what a local
//! third-party package contains, before it is installed.
//!
//! It reads the package with the same reader as install (every archive
//! check applies), parses its manifest, catalog and plugin, and applies the
//! Core rules. It does not check the signature (that needs the registered
//! keys and is what install does), writes nothing, opens no plugin root and
//! starts no process.

use super::*;

/// One operation of the package's catalog.
#[derive(Debug, Clone, Serialize)]
pub struct OpRow {
    pub id: String,
    pub class: String,
    pub program: String,
    pub argv: Vec<String>,
    pub timeout_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

/// One resource type of the package's plugin.
#[derive(Debug, Clone, Serialize)]
pub struct TypeRow {
    pub name: String,
    /// `name: kind` or `name: enum(a|b)`.
    pub fields: Vec<String>,
    /// The mutate operations a resource of this type can run.
    pub mutate: Vec<String>,
}

/// The `describe PACKAGE` document (format 1).
#[derive(Debug, Clone, Serialize)]
pub struct PackageDescription {
    pub format: u32,
    pub command: &'static str,
    pub container: &'static str,
    pub plugin: String,
    pub publisher: String,
    pub summary_en: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary_ja: Option<String>,
    pub license: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    pub compat: CompatInfo,
    pub os: Vec<String>,
    /// Whether the package carries `sinter-plugin.toml.sig`. describe never
    /// checks it: install does, against the registered publisher keys.
    pub signed: bool,
    pub signature_checked: bool,
    pub digests: Digests,
    pub permissions_observe: Vec<String>,
    pub permissions_mutate: Vec<String>,
    pub operations: Vec<OpRow>,
    pub types: Vec<TypeRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotation_next_key: Option<KeyInfo>,
    /// Other files of the package (README, LICENSE): never stored.
    pub extras: Vec<String>,
    /// `ok`, or why the loader would refuse the catalog or plugin.
    pub core_rules: String,
    /// The single problems behind `core_rules` (external API plugins only).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
    /// How many further problems `problems` leaves out.
    #[serde(skip_serializing_if = "is_zero")]
    pub problems_not_listed: usize,
    /// Why install refuses a package whose content passes the rules (a
    /// reserved id).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_refused: Option<String>,
    /// An external API plugin (format 2) that passes the rules: what its
    /// files declare (`operations` and `types` above are then empty).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api: Option<Box<api::ApiDescription>>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

impl PackageDescription {
    /// 0 when install could accept the package's content, 2 otherwise.
    pub fn exit_code(&self) -> u8 {
        if self.core_rules == "ok" && self.compat.ok && self.install_refused.is_none() {
            0
        } else {
            2
        }
    }
}

/// Describe the package at `path` (`this_version`: the Sinter version the
/// compat range is checked against).
pub fn describe_package(path: &Path, this_version: &str) -> Result<PackageDescription> {
    let pkg = package::read_package(path)?;
    let m = &pkg.manifest;
    let id = pkg.id().to_string();
    let version = pkg.version().to_string();
    let mut api = None;
    let mut problems = Vec::new();
    let mut problems_not_listed = 0;
    let (core_rules, operations, types) = if is_api(&pkg) {
        let verdict = match api_check(&pkg) {
            Ok(p) => {
                api = Some(Box::new(api::describe::describe(&p)));
                "ok".to_string()
            }
            Err(p) => {
                problems = p.list.clone();
                problems_not_listed = p.more;
                p.error().message
            }
        };
        (verdict, Vec::new(), Vec::new())
    } else {
        let catalog: CatalogFile =
            verify::parse(&pkg.catalog, &package::catalog_path(&id, &version))?;
        let plugin: PluginFile = verify::parse(&pkg.plugin, &package::plugin_path(&id, &version))?;
        let verdict = match core_check(&pkg) {
            Ok(_) => "ok".to_string(),
            Err(e) => e.message,
        };
        let (operations, types) = program_rows(&catalog, &plugin);
        (verdict, operations, types)
    };
    let compat_ok = package::compat_allows(&m.compat.sinter, this_version)?;
    Ok(PackageDescription {
        format: 1,
        command: "describe",
        container: pkg.container.as_str(),
        plugin: format!("{}@{}", id, version),
        publisher: m.package.publisher.clone(),
        summary_en: m.package.summary.en.clone(),
        summary_ja: m.package.summary.ja.clone(),
        license: m.package.license.clone(),
        homepage: m.package.homepage.clone(),
        compat: CompatInfo {
            sinter: m.compat.sinter.clone(),
            this: this_version.to_string(),
            ok: compat_ok,
            ignored: false,
        },
        os: m.compat.os.clone(),
        signed: pkg.signature.is_some(),
        signature_checked: false,
        digests: Digests {
            manifest: pkg.manifest_sha256.clone(),
            catalog: pkg.catalog_sha256.clone(),
            plugin: pkg.plugin_sha256.clone(),
        },
        permissions_observe: m.permissions.observe.clone(),
        permissions_mutate: m.permissions.mutate.clone(),
        operations,
        types,
        rotation_next_key: m.rotation.as_ref().map(|r| key_info(&r.next_key)),
        extras: pkg.extras.iter().map(|x| x.name.clone()).collect(),
        core_rules,
        problems,
        problems_not_listed,
        install_refused: api::reserved_id(&id),
        api,
    })
}

/// The operation and type rows of a format-1 package.
fn program_rows(catalog: &CatalogFile, plugin: &PluginFile) -> (Vec<OpRow>, Vec<TypeRow>) {
    let operations = catalog
        .op
        .iter()
        .map(|o| OpRow {
            id: o.id.clone(),
            class: o.class.clone(),
            program: o.program.clone(),
            argv: o.argv.clone(),
            timeout_secs: o.timeout_secs,
            role: o.role.clone(),
        })
        .collect();
    let types = plugin
        .types
        .iter()
        .map(|t| TypeRow {
            name: t.name.clone(),
            fields: t
                .fields
                .iter()
                .map(|(k, f)| {
                    if f.values.is_empty() {
                        format!("{}: {}", k, f.kind)
                    } else {
                        format!("{}: {}({})", k, f.kind, f.values.join("|"))
                    }
                })
                .collect(),
            mutate: {
                let ops: BTreeSet<String> = t
                    .facet
                    .iter()
                    .flat_map(|f| f.ensure.values().cloned())
                    .collect();
                ops.into_iter().collect()
            },
        })
        .collect();
    (operations, types)
}

/// The text form. Every value from the package is escaped.
pub fn describe_text(d: &PackageDescription) -> String {
    let e = |s: &str| s.escape_debug().to_string();
    let mut t = String::new();
    t.push_str(&format!(
        "Package {} ({}), publisher {}\n",
        e(&d.plugin),
        d.container,
        e(&d.publisher)
    ));
    t.push_str(&format!("  summary: {}\n", e(&d.summary_en)));
    if let Some(j) = &d.summary_ja {
        t.push_str(&format!("  summary (ja): {}\n", e(j)));
    }
    t.push_str(&format!("  license: {}\n", e(&d.license)));
    if let Some(h) = &d.homepage {
        t.push_str(&format!("  homepage (not opened): {}\n", e(h)));
    }
    t.push_str(&format!(
        "  compat: sinter {} (this is {}: {}), os {}\n",
        e(&d.compat.sinter),
        d.compat.this,
        if d.compat.ok {
            "in range"
        } else {
            "OUT OF RANGE"
        },
        if d.api.is_some() {
            "none (no target host)".to_string()
        } else if d.os.is_empty() {
            "any".to_string()
        } else {
            e(&d.os.join(", "))
        }
    ));
    t.push_str(&format!(
        "  signature: {} (not checked here; install checks it against the registered publisher keys)\n",
        if d.signed { "present" } else { "absent (unsigned: development store only)" }
    ));
    t.push_str(&format!(
        "  sha256: manifest {}\n          catalog  {}   (give it to install --catalog-sha256 after reviewing the operations)\n          plugin   {}\n",
        d.digests.manifest, d.digests.catalog, d.digests.plugin
    ));
    if let Some(a) = &d.api {
        t.push_str(&api::describe::text(a));
    } else if d.problems.is_empty() {
        t.push_str(&programs_text(d));
    } else {
        t.push_str("External API plugin (format 2) that does not pass the rules; its operations are not shown.\nProblems:\n");
        for p in &d.problems {
            t.push_str(&format!("  - {}\n", e(p)));
        }
        if d.problems_not_listed > 0 {
            t.push_str(&format!(
                "  and {} more, not listed; correct the problems above first\n",
                d.problems_not_listed
            ));
        }
    }
    if let Some(k) = &d.rotation_next_key {
        t.push_str(&format!(
            "Announced next key (not registered by install): {}\n",
            k.fingerprint
        ));
    }
    if !d.extras.is_empty() {
        t.push_str(&format!(
            "Other files (not stored): {}\n",
            e(&d.extras.join(", "))
        ));
    }
    if d.problems.is_empty() {
        t.push_str(&format!("Core rules: {}\n", e(&d.core_rules)));
    } else {
        t.push_str(
            "Core rules: not passed (see the problems above); install refuses this package\n",
        );
    }
    if let Some(m) = &d.install_refused {
        t.push_str(&format!("Install refuses this package: {}\n", e(m)));
    }
    t.push_str(SIGNATURE_IS_NOT_SAFETY);
    t.push('\n');
    t
}

/// The operations and types of a format-1 package.
fn programs_text(d: &PackageDescription) -> String {
    let e = |s: &str| s.escape_debug().to_string();
    let mut t = String::new();
    t.push_str(
        "Operations (class, program and arguments as run on targets, as root with --sudo):\n",
    );
    for o in &d.operations {
        t.push_str(&format!(
            "  {:<8} {}  {} {}{}\n",
            e(&o.class),
            e(&o.id),
            e(&o.program),
            e(&o.argv.join(" ")),
            if o.role.is_some() { "   (handler)" } else { "" }
        ));
    }
    t.push_str("Resource types:\n");
    for ty in &d.types {
        t.push_str(&format!(
            "  {}  fields: {}  mutate: {}\n",
            e(&ty.name),
            e(&ty.fields.join(", ")),
            if ty.mutate.is_empty() {
                "none".to_string()
            } else {
                e(&ty.mutate.join(", "))
            }
        ));
    }
    t
}
