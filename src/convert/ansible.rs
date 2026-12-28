//! Ansible playbook → candidate Sinter recipe (design
//! `docs/design/v1.22.0/ansible-convert.md`).
//!
//! The converter reads one playbook (local text only), converts the tasks
//! and handlers of the first play whose meaning it can map argument by
//! argument onto a built-in resource, and reports every item it meets —
//! task, handler, block, include, role, import — exactly once with a status
//! (`converted`, `partial`, `unconverted`) and reason codes. It never
//! evaluates Jinja2 (a plain reference to a literal of the play or of a loop
//! is looked up, [`vars`]), never contacts a host and never falls back to
//! `command`.
//!
//! Every candidate resource is loaded alone with Sinter's own recipe loader
//! before it is accepted, and the whole recipe is loaded at the end; a
//! recipe that does not load is never returned.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::{json, Value as J};
use sha2::{Digest, Sha256};

use super::ayaml::{self, classify_plain, has_jinja, Node, Plain, Style};
use crate::error::{Result, SinterError};
use crate::model;
use crate::plugin::PluginContext;

mod download;
mod files;
mod firewalld;
mod forms;
mod selinux;
mod system;
mod vars;

/// Schema of the conversion report.
pub const REPORT_SCHEMA: &str = "sinter-ansible-convert-report/1";
/// Largest playbook accepted, in bytes.
pub const MAX_INPUT_BYTES: usize = 1024 * 1024;
/// Most items (tasks, handlers, blocks, includes, roles, imports) accepted.
pub const MAX_ITEMS: usize = 2000;
/// Longest task name kept (characters).
const MAX_NAME: usize = 200;

// ---------------------------------------------------------------------------
// Report model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Converted,
    Partial,
    Unconverted,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Converted => "converted",
            Status::Partial => "partial",
            Status::Unconverted => "unconverted",
        }
    }
}

/// Why an item is not (fully) converted. `partial` reasons name an effect
/// of the task the resource does not reproduce; `unconverted` reasons stop
/// the item from producing any resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reason {
    pub code: &'static str,
    pub detail: Option<String>,
    pub unconverted: bool,
}

#[derive(Debug, Clone)]
pub struct Item {
    pub index: usize,
    pub kind: &'static str,
    pub play: usize,
    pub section: &'static str,
    pub line: usize,
    pub name: Option<String>,
    pub module: Option<String>,
    pub status: Status,
    pub ids: Vec<String>,
    pub reasons: Vec<Reason>,
    pub notes: Vec<&'static str>,
}

/// Counts of a conversion.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub items: usize,
    pub converted: usize,
    pub partial: usize,
    pub unconverted: usize,
}

/// The result of a conversion: both texts and the items.
#[derive(Debug, Clone)]
pub struct Conversion {
    pub recipe: String,
    pub report: String,
    pub items: Vec<Item>,
    pub counts: Counts,
    pub complete: bool,
}

fn uncv(code: &'static str, detail: Option<&str>) -> Reason {
    Reason {
        code,
        detail: detail.map(str::to_string),
        unconverted: true,
    }
}

fn part(code: &'static str, detail: Option<&str>) -> Reason {
    Reason {
        code,
        detail: detail.map(str::to_string),
        unconverted: false,
    }
}

/// The fixed text of a note code.
pub fn note_text(code: &str) -> &'static str {
    match code {
        "user_expires_day" => "The expiry is a day in UTC: the time of day in expires is dropped, as Ansible does. Sinter refuses to end root, the account it connects with or that called sudo, and the last administrator; and a day that is not in the future any more when the recipe is applied for the first time.",
        "user_password_aging" => "The age of the password became password_aging: the same fields of the shadow record, and only those the task names. Sinter needs root to read them, and refuses root, the account it connects with or that called sudo, and a system whose tools were not measured.",
        "selinux_existing_files" => "The rule alone does not change files that exist, as in Ansible. relabel: true gives them the type; declare the directory before this resource and new files after it.",
        "selinux_relabel_in_rule" => "The restorecon command became relabel: true of the selinux_fcontext resource before it: Sinter runs restorecon on the same tree when a label differs, not in every run.",
        "download_limits" => "The managed host downloads with /usr/bin/curl, without a proxy, at most 100 MiB in 300 seconds; for more, add max_bytes and timeout_seconds. Ansible uses a proxy from the environment, and its timeout is for a single answer. Nothing is downloaded when the file already has the SHA-256.",
        "firewalld_must_run" => "The resource needs the running firewalld daemon and stops without it; Ansible with offline: true would write the permanent configuration without it.",
        "firewalld_connection_risk" => "Closing something, and every change of a source or an interface, can cut the management connection: sinter plan says whether the change needs an approval.",
        "parents_not_created" => "Ansible creates missing parent directories here; Sinter does not and fails instead. Declare the parents with directory resources if they may be missing.",
        "new_file_mode_default" => "No mode was declared: the mode of a newly created file or directory is each tool's default. Declare mode to make it explicit.",
        "package_backend_by_target" => "Sinter chooses apt or dnf from the target's OS; an apt/dnf/yum task does not pin the backend.",
        "package_list_split" => "Ansible installs the list in one transaction; Sinter declares one package resource per name and stops at the first failure.",
        "uid_never_changed" => "Ansible renumbers an existing user to the declared uid; Sinter refuses a uid mismatch instead of changing it.",
        "gid_never_renumbered" => "Ansible renumbers an existing group to the declared gid; Sinter refuses a gid mismatch instead of changing it.",
        "daemon_reload_automatic" => "daemon_reload is not needed: Sinter reloads the systemd manager itself when a managed unit input changed or the unit needs it.",
        "handler_runs_at_end_of_apply" => "Sinter runs notified handlers once at the end of apply; Ansible flushes them after pre_tasks, roles/tasks and post_tasks.",
        "become_run_level" => "become on a single task: Sinter's privilege is per run (--sudo), not per resource.",
        "when_os_release" => "The condition on the distribution or its major version became when: on every resource of the task, read from ID and VERSION_ID in /etc/os-release; on another system the resource is skipped. An inventory variable that overrides the fact in Ansible is not seen here.",
        "block_flattened" => "The block only groups tasks: each of them has the block's when, become and tags.",
        "sudoers_file" => "The rule file is the one Ansible writes, checked with /usr/sbin/visudo before it is put into place.",
        "when_os_family" => "The condition on the OS family became when: on every resource of the task; on another family the resource is skipped. An inventory variable that overrides the fact in Ansible is not seen here.",
        "tags_dropped" => "Sinter has no tags; every resource runs. Use --skip-resource to leave one out.",
        "systemd_only" => "Sinter manages systemd units only.",
        "ini_formatting" => "Sinter keeps the separator of the file and adds a missing key after the section's last key; Ansible's spacing and placement options are not reproduced (the value is the same).",
        "template_static" => "The template holds no Jinja2, so it became a file with the template as its source. Jinja2 added to it later would be copied as it is.",
        "template_rendered" => "The template names literal play variables or the loop item only: the text Ansible writes for them became the content of a file. Change the values in the recipe from now on, or write a template resource with recipe variables.",
        "authorized_key_exact_line" => "file_merge declares the exact line; other keys in the file stay. A line that already holds the same key with another comment or other options is not replaced: remove it if its options must not apply any more.",
        "ini_settings_merged" => "The iterations of the loop set several options of one file: they became one ini_file resource with all settings, because a recipe declares each file once.",
        "loop_expanded" => "The loop over a literal list was written out: one resource per iteration, in the list's order. Sinter stops at the first one that fails; Ansible runs the remaining iterations.",
        "play_vars_resolved" => "A play variable was replaced by the literal the playbook gives it. A value from ansible-playbook -e (--extra-vars) would have overridden it and is not known here.",
        "ini_strict_reader" => "Sinter refuses an INI file it cannot read with certainty (duplicate keys, valueless options, indented keys); Ansible would edit it.",
        "link_src_not_checked" => "Ansible refuses a link to a missing src unless force is set; Sinter creates the link.",
        "link_force" => "force is not converted: Sinter never replaces an existing file or directory with a link.",
        "sensitive_from_no_log" => "no_log: true became sensitive: true (values are redacted in Sinter's output).",
        "validate_converted" => "validate was converted from Ansible's '<program> <arguments> %s' form: Sinter runs the same argv (no shell) with its staged file as the last argument and publishes only on exit 0. Sinter's default timeout of 300 seconds applies.",
        "copy_src_resolved" => "src was looked up as Ansible looks it up for a playbook task (files/ beside the playbook, then the playbook's directory) when the recipe was converted; source names that file relative to the recipe. Sinter reads it again at plan and apply: keep the recipe and the file where they are.",
        "file_regular_only" => "Sinter's file resource acts on a regular file only and fails when the path is a directory, a symbolic link or another object; Ansible's file module would act on it.",
        "lineinfile_line_eol" => "When the declared line is already the last line and the file does not end with a line feed, Ansible adds the line feed; Sinter leaves the file unchanged.",
        "lineinfile_key_value" => "The regexp names one key: it became a file_merge key_value setting. Sinter compares the value without surrounding blanks and keeps a line whose value is already the declared one (Ansible rewrites it to the exact line). A key set twice, indented, in another letter case or with another separator makes Sinter fail instead of editing. Python's \\s also matches a form feed or vertical tab, which Sinter does not read as a blank.",
        "file_merge_strict_reader" => "file_merge refuses a file it cannot read with certainty (CRLF line ends, not UTF-8, larger than 256 KiB, more than one hard link); Ansible would edit it.",
        "ini_sectionless" => "The option is outside any section: it became a file_merge key_value setting. Sinter refuses a file that has a section header; a missing option is appended at the end of the file.",
        "kernel_module_load_only" => "persistent was disabled (Ansible's default): the module is loaded now (runtime: true) and nothing is written for boot (persist: false).",
        "repo_exclude_alias" => "Ansible writes the key exclude, Sinter writes excludepkgs; DNF reads both as the same option. Sinter refuses a section that already uses exclude.",
        "repo_gpgcheck_written" => "gpgcheck was not given: a section that Sinter creates always gets gpgcheck=1, and enabling a repository needs gpgcheck=1 (Ansible writes no gpgcheck key; DNF then uses the [main] value).",
        "repo_empty_file_kept" => "When the last section of the file is removed, Sinter keeps the empty .repo file; Ansible deletes it.",
        "package_install_option_backend" => "install_weak_deps is a DNF option and install_recommends an APT option: Sinter refuses the resource (exit 2) on a target of the other family, where Ansible's dnf or apt module fails as well. Sinter never maps one onto the other; keep a recipe for both families behind a when on facts.os.family.",
        "package_weak_deps_host_default" => "install_weak_deps was not given: Ansible's dnf module then passes install_weak_deps=True and installs weak dependencies, while Sinter leaves the choice to the host's DNF configuration (dnf.conf). The result differs only on a host whose dnf.conf sets install_weak_deps=False; add install_weak_deps: true to the resource for Ansible's behaviour.",
        "package_weak_deps_backend_unknown" => "The package module does not name its backend. If Ansible selects dnf on the target, the dnf module passes install_weak_deps=True and installs weak dependencies, while Sinter leaves the choice to the host's DNF configuration (dnf.conf); on an APT host this does not apply. The result can differ only on a DNF host whose dnf.conf sets install_weak_deps=False; for Ansible's behaviour there, add install_weak_deps: true to the resource in a recipe for DNF hosts.",
        "package_install_option_on_removal" => "install_weak_deps / install_recommends affect an install only: Ansible does not use them for a removal and Sinter refuses them with state: absent, so the option was left out.",
        "service_mask_link_only" => "masked manages the persistent mask link /etc/systemd/system/<unit> -> /dev/null only. Sinter never replaces a real unit file at that path, refuses a runtime-only mask and does not lift a mask elsewhere (a vendor mask); masked: true alone does not stop a running unit (declare state: stopped).",
        "selinux_boolean_runtime_only" => "persistent was false (Ansible's default): persist: false sets the running value only; it returns to the persistent value at the next boot or policy reload.",
        "selinux_boolean_local_customization" => "persist: true sets the running and the persistent value. Sinter compares the boolean's local customization in the policy store, not the policy default: the first apply may run setsebool -P once although the policy default already matches.",
        "package_trust_rule" => "The file is package trust configuration (rule package-trust): Sinter's plan refuses a change that would weaken package signature or TLS checking unless the resource declares accept_risk: [package-trust] and the run uses --accept-risk package-trust. The converter found no such change in what the task declares and never declares an allowance; Sinter decides again on the real file at plan and apply.",
        "package_name_exact" => "Sinter's rpm observation accepts only a package whose name is exactly the declared name: a name that DNF resolves as name-version instead makes Sinter fail, never declare another package.",
        _ => "",
    }
}

/// Fixed semantic notes printed in every report.
const SEMANTIC_NOTES: &[(&str, &str)] = &[
    ("candidate_only", "The recipe is a candidate. It was not applied and nothing was contacted. A converted task declares the same end state as the Ansible task; it is not proof that the playbook and the recipe behave the same on every host."),
    ("no_jinja2", "Jinja2 was never evaluated. Only a plain reference to a literal play variable or to the item of a literal loop was looked up in the playbook; a task with any other Jinja2 is unconverted."),
    ("fail_fast", "Sinter stops at the first failed resource; Ansible's ignore_errors, rescue and per-host continuation are not reproduced."),
    ("no_variable_precedence", "Inventories, group_vars, host_vars, variable files and --extra-vars were not read. A play variable is used only when nothing in the playbook can override it."),
    ("module_resolution", "Short module names were taken as ansible.builtin (ansible.posix for sysctl and seboolean, community.general for ini_file, timezone, modprobe, kernel_blacklist, sefcontext and seport); a local library/ or collection override was not detected."),
];

// ---------------------------------------------------------------------------
// Values and resources of the generated recipe
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum V {
    S(String),
    I(i64),
    B(bool),
    L(Vec<V>),
    M(Vec<(&'static str, V)>),
}

#[derive(Debug, Clone)]
struct Res {
    id: String,
    ty: &'static str,
    with: Vec<(&'static str, V)>,
    notify: Vec<String>,
    /// Earlier converted user/group resources this one names (Ansible runs
    /// tasks in order; Sinter's plan needs the dependency to defer the
    /// account lookup).
    depends_on: Vec<String>,
    sensitive: bool,
    /// The object the resource owns (`path:/etc/x`, `package:nginx`, ...).
    claim: String,
    /// Text the id slug is made from.
    slug: String,
    /// A resource the task implies beside its own object (the `.ssh`
    /// directory of a key): left out when an equal one was declared before.
    implied: bool,
    /// The task's condition as a Sinter expression.
    when: Option<String>,
}

#[derive(Debug, Clone)]
struct Handler {
    id: String,
    service: String,
    action: &'static str,
}

fn prefix(ty: &str) -> &'static str {
    match ty {
        "package" => "pkg",
        "file" => "file",
        "directory" => "dir",
        "link" => "link",
        "service" => "svc",
        "user" => "user",
        "group" => "group",
        "sysctl" => "sysctl",
        "ini_file" => "ini",
        "file_merge" => "merge",
        "hostname" => "hostname",
        "timezone" => "timezone",
        "kernel_module" => "kmod",
        "dnf_repository" => "repo",
        "dnf_module" => "dnfmod",
        t if firewalld::is_plugin_type(t) => "fw",
        "selinux_boolean" => "sebool",
        "selinux_fcontext" => "fcontext",
        "selinux_port" => "seport",
        _ => "res",
    }
}

fn slugify(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            o.push(c);
        } else if !o.ends_with('-') && !o.is_empty() {
            o.push('-');
        }
        if o.len() >= 48 {
            break;
        }
    }
    let o = o.trim_end_matches('-').to_string();
    if o.is_empty() {
        "x".to_string()
    } else {
        o
    }
}

// ---------------------------------------------------------------------------
// YAML rendering of the recipe
// ---------------------------------------------------------------------------

fn q(s: &str) -> String {
    crate::discover::quote(s)
}

fn render_v(v: &V) -> String {
    match v {
        V::S(s) => q(s),
        V::I(i) => i.to_string(),
        V::B(b) => b.to_string(),
        V::L(l) => format!(
            "[{}]",
            l.iter().map(render_v).collect::<Vec<_>>().join(", ")
        ),
        V::M(m) => format!(
            "{{ {} }}",
            m.iter()
                .map(|(k, v)| format!("{}: {}", k, render_v(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn render_res(r: &Res, o: &mut String) {
    o.push_str(&format!("  - id: {}\n", q(&r.id)));
    o.push_str(&format!("    type: {}\n", r.ty));
    if let Some(w) = &r.when {
        o.push_str(&format!("    when: {}\n", q(w)));
    }
    o.push_str("    with:\n");
    for (k, v) in &r.with {
        match v {
            V::L(items) if items.iter().any(|i| matches!(i, V::M(_))) => {
                o.push_str(&format!("      {}:\n", k));
                for i in items {
                    o.push_str(&format!("        - {}\n", render_v(i)));
                }
            }
            _ => o.push_str(&format!("      {}: {}\n", k, render_v(v))),
        }
    }
    if !r.depends_on.is_empty() {
        let l: Vec<V> = r.depends_on.iter().map(|n| V::S(n.clone())).collect();
        o.push_str(&format!("    depends_on: {}\n", render_v(&V::L(l))));
    }
    if !r.notify.is_empty() {
        let l: Vec<V> = r.notify.iter().map(|n| V::S(n.clone())).collect();
        o.push_str(&format!("    notify: {}\n", render_v(&V::L(l))));
    }
    if r.sensitive {
        o.push_str("    sensitive: true\n");
    }
}

fn render_handler(h: &Handler, o: &mut String) {
    o.push_str(&format!("  - id: {}\n", q(&h.id)));
    o.push_str("    type: service\n");
    o.push_str(&format!("    service: {}\n", q(&h.service)));
    o.push_str(&format!("    action: {}\n", h.action));
}

/// A minimal recipe holding `res` and `handlers` (for the per-resource check).
fn mini_recipe(res: &[Res], handlers: &[Handler]) -> String {
    let mut o = String::from("version: 1\n");
    if res.iter().any(|r| firewalld::is_plugin_type(r.ty)) {
        o.push_str(&firewalld::plugins_block());
    }
    o.push_str(if res.is_empty() {
        "resources: []\n"
    } else {
        "resources:\n"
    });
    for r in res {
        render_res(r, &mut o);
    }
    if !handlers.is_empty() {
        o.push_str("handlers:\n");
        for h in handlers {
            render_handler(h, &mut o);
        }
    }
    o
}

// ---------------------------------------------------------------------------
// Loader check
// ---------------------------------------------------------------------------

struct Checker {
    dir: tempfile::TempDir,
    n: usize,
    /// The plugins a recipe may enable (none without `--firewalld-plugin`).
    plugins: PluginContext,
}

impl Checker {
    fn new(parent: &Path, plugins: PluginContext) -> Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix(".sinter-convert-")
            .tempdir_in(parent)
            .map_err(|e| {
                SinterError::apply(format!(
                    "convert ansible: cannot create a private check directory: {}",
                    e.kind()
                ))
            })?;
        Ok(Checker { dir, n: 0, plugins })
    }

    /// Load `text` with the recipe loader; `Ok((resource ids, handler ids))`.
    fn load(&mut self, text: &str) -> std::result::Result<(Vec<String>, Vec<String>), String> {
        self.n += 1;
        let p = self.dir.path().join(format!("candidate-{}.yaml", self.n));
        crate::securefile::create_exclusive(&p, text.as_bytes(), 0o600)
            .map_err(|e| format!("cannot write the check copy: {}", e.kind()))?;
        let r = crate::bundle::load_source_with_plugins(&p, &self.plugins);
        let _ = std::fs::remove_file(&p);
        match r {
            Ok(crate::bundle::Source::Recipe(u)) => Ok((
                u.model.resources.iter().map(|r| r.id.clone()).collect(),
                u.model.handlers.iter().map(|h| h.id.clone()).collect(),
            )),
            Ok(_) => Err("the candidate loaded as a bundle".to_string()),
            Err(e) => Err(e.message),
        }
    }
}

// ---------------------------------------------------------------------------
// Argument helpers
// ---------------------------------------------------------------------------

/// A string argument as Ansible would read it, or `None` when the node is not
/// certainly a string (tagged, a non-string plain scalar, a collection).
fn as_str(n: &Node) -> Option<String> {
    match n {
        Node::Scalar {
            text,
            style,
            tagged: false,
            ..
        } => match style {
            Style::Quoted | Style::Block => Some(text.clone()),
            Style::Plain => match classify_plain(text) {
                Plain::Str => Some(text.clone()),
                _ => None,
            },
        },
        _ => None,
    }
}

/// A boolean argument (Ansible's `boolean()` accepted forms).
fn as_bool(n: &Node) -> Option<bool> {
    match n {
        Node::Scalar {
            text,
            style,
            tagged: false,
            ..
        } => match style {
            Style::Plain => match classify_plain(text) {
                Plain::Bool(b) => Some(b),
                Plain::Decimal(1) => Some(true),
                Plain::Decimal(0) => Some(false),
                _ => None,
            },
            Style::Quoted => match text.to_ascii_lowercase().as_str() {
                "yes" | "on" | "1" | "true" | "y" | "t" => Some(true),
                "no" | "off" | "0" | "false" | "n" | "f" => Some(false),
                _ => None,
            },
            Style::Block => None,
        },
        _ => None,
    }
}

/// A decimal integer argument (plain decimal, or a quoted decimal string).
fn as_int(n: &Node) -> Option<i64> {
    match n {
        Node::Scalar {
            text,
            style,
            tagged: false,
            ..
        } => match style {
            Style::Plain => match classify_plain(text) {
                Plain::Decimal(v) => Some(v),
                _ => None,
            },
            Style::Quoted => {
                if !text.is_empty()
                    && text.bytes().all(|b| b.is_ascii_digit())
                    && (text == "0" || !text.starts_with('0'))
                {
                    text.parse().ok()
                } else {
                    None
                }
            }
            Style::Block => None,
        },
        _ => None,
    }
}

/// A list of strings.
fn as_str_list(n: &Node) -> Option<Vec<String>> {
    match n {
        Node::Seq {
            items,
            tagged: false,
            ..
        } => items.iter().map(as_str).collect(),
        _ => None,
    }
}

/// A string or a list of strings.
fn as_str_or_list(n: &Node) -> Option<Vec<String>> {
    as_str(n).map(|s| vec![s]).or_else(|| as_str_list(n))
}

/// A file mode (design §5.9): a quoted 3–4 digit octal string, or a plain
/// YAML 1.1 octal integer with a leading zero. Always four digits out.
fn as_mode(n: &Node) -> Option<String> {
    match n {
        Node::Scalar {
            text,
            style,
            tagged: false,
            ..
        } => match style {
            Style::Quoted => {
                let ok = (text.len() == 3 || text.len() == 4)
                    && text.bytes().all(|b| (b'0'..=b'7').contains(&b));
                if ok {
                    u32::from_str_radix(text, 8).ok()
                } else {
                    forms::absolute_symbolic_mode(text)
                }
                .map(|v| format!("{:04o}", v))
            }
            Style::Plain => match classify_plain(text) {
                Plain::Octal(v) if (text.len() == 4 || text.len() == 5) && v <= 0o7777 => {
                    Some(format!("{:04o}", v))
                }
                Plain::Str => forms::absolute_symbolic_mode(text).map(|v| format!("{:04o}", v)),
                _ => None,
            },
            Style::Block => None,
        },
        _ => None,
    }
}

/// An owner or group name: a string that is not all digits.
fn as_account(n: &Node) -> Option<String> {
    as_str(n).filter(|s| !s.is_empty() && !s.bytes().all(|b| b.is_ascii_digit()))
}

/// The module arguments of one task.
struct Args<'a> {
    m: &'a [(String, Node)],
}

impl<'a> Args<'a> {
    fn get(&self, k: &str) -> Option<&'a Node> {
        self.m.iter().find(|(n, _)| n == k).map(|(_, v)| v)
    }

    /// The first present alias; `Err` when two aliases are given.
    fn alias(&self, names: &[&str], out: &mut Out) -> Option<&'a Node> {
        let found: Vec<&&str> = names.iter().filter(|n| self.get(n).is_some()).collect();
        if found.len() > 1 {
            out.reasons.push(uncv(
                "unsupported_argument",
                Some(&format!("{} given twice (aliases)", names[0])),
            ));
            return None;
        }
        found.first().and_then(|n| self.get(n))
    }

    /// Mark every argument not in `allowed` unconverted.
    fn only(&self, allowed: &[&str], out: &mut Out) {
        for (k, _) in self.m {
            if !allowed.contains(&k.as_str()) {
                out.reasons.push(uncv("unsupported_argument", Some(k)));
            }
        }
    }
}

#[derive(Default)]
struct Out {
    res: Vec<Res>,
    reasons: Vec<Reason>,
    notes: Vec<&'static str>,
}

impl Out {
    fn bad_value(&mut self, arg: &str) {
        self.reasons.push(uncv("unsupported_value", Some(arg)));
    }
    fn missing(&mut self, arg: &str) {
        self.reasons.push(uncv("missing_argument", Some(arg)));
    }
    fn note(&mut self, code: &'static str) {
        if !self.notes.contains(&code) {
            self.notes.push(code);
        }
    }
    fn failed(&self) -> bool {
        self.reasons.iter().any(|r| r.unconverted)
    }
}

fn abs_path(n: Option<&Node>, arg: &str, out: &mut Out) -> Option<String> {
    match n {
        None => {
            out.missing(arg);
            None
        }
        Some(n) => match as_str(n) {
            Some(p) if p.starts_with('/') => Some(p),
            _ => {
                out.bad_value(arg);
                None
            }
        },
    }
}

fn opt_bool(a: &Args, k: &str, out: &mut Out) -> Option<bool> {
    let n = a.get(k)?;
    let b = as_bool(n);
    if b.is_none() {
        out.bad_value(k);
    }
    b
}

/// owner, group and mode shared by copy, file and ini_file.
fn metadata(a: &Args, with: &mut Vec<(&'static str, V)>, out: &mut Out) {
    for (k, key) in [("owner", "owner"), ("group", "group")] {
        if let Some(n) = a.get(k) {
            match as_account(n) {
                Some(s) => with.push((key, V::S(s))),
                None => out.bad_value(k),
            }
        }
    }
    if let Some(n) = a.get("mode") {
        match as_mode(n) {
            Some(m) => with.push(("mode", V::S(m))),
            None => out.bad_value("mode"),
        }
    }
}

// ---------------------------------------------------------------------------
// Module mapping (design §5)
// ---------------------------------------------------------------------------

/// The canonical short name of a supported module, or `None`.
fn canonical_module(m: &str) -> Option<&'static str> {
    let short = m.strip_prefix("ansible.builtin.").unwrap_or(m);
    let builtin = [
        "package",
        "apt",
        "dnf",
        "yum",
        "copy",
        "file",
        "service",
        "systemd",
        "systemd_service",
        "user",
        "group",
        "lineinfile",
        "blockinfile",
        "hostname",
        "yum_repository",
        "cron",
        "template",
        "get_url",
        "unarchive",
    ];
    if let Some(b) = builtin.iter().find(|b| **b == short) {
        return Some(b);
    }
    match m {
        "sysctl" | "ansible.posix.sysctl" => Some("sysctl"),
        "ini_file" | "community.general.ini_file" => Some("ini_file"),
        "timezone" | "community.general.timezone" => Some("timezone"),
        "modprobe" | "community.general.modprobe" => Some("modprobe"),
        "kernel_blacklist" | "community.general.kernel_blacklist" => Some("kernel_blacklist"),
        "seboolean" | "ansible.posix.seboolean" => Some("seboolean"),
        "sefcontext" | "community.general.sefcontext" => Some("sefcontext"),
        "seport" | "community.general.seport" => Some("seport"),
        "authorized_key" | "ansible.posix.authorized_key" => Some("authorized_key"),
        "sudoers" | "community.general.sudoers" => Some("sudoers"),
        "firewalld" | "ansible.posix.firewalld" => Some("firewalld"),
        _ => None,
    }
}

/// What an administrator can use instead of a module that has no mapping:
/// fixed texts, shown with `unsupported_module`.
fn module_hint(m: &str) -> Option<&'static str> {
    Some(match m.rsplit('.').next().unwrap_or(m) {
        "firewalld" => "Sinter's first-party plugin firewalld has firewalld.service, firewalld.port, firewalld.source and more; convert again with --firewalld-plugin to get its resources (the recipe then loads only where the plugin is installed)",
        "command" | "shell" | "raw" | "script" | "expect" => "a command is never converted; use a declarative resource, or write a command resource with a guard (creates, removes) yourself",
        "debug" | "assert" | "fail" | "ping" | "stat" | "setup" | "gather_facts" | "pause" | "wait_for" | "wait_for_connection" | "uri" | "getent" | "service_facts" | "package_facts" => "the module declares no state of the host; sinter plan and audit show what differs, and checks: covers ports, HTTP and mounts",
        "meta" => "Sinter runs notified handlers once at the end of apply",
        "nmcli" => "see the nm_connection resource",
        "postgresql_user" => "see the postgresql_role resource",
        "mount" => "Sinter has no mount resource; a systemd .mount unit written with file and started with service mounts it now and at boot, and checks: mount audits it",
        "ufw" | "iptables" | "nftables" => "write the whole rule set as one file (for example /etc/nftables.conf) with validate and a reload handler, or use the first-party plugin firewalld",
        "pam_limits" => "write a file resource in /etc/security/limits.d",
        "ssh_config" => "write a file resource in /etc/ssh/ssh_config.d",
        "known_hosts" => "write a file_merge resource (merge: line) for /etc/ssh/ssh_known_hosts",
        "git_config" => "for all users, write an ini_file resource for /etc/gitconfig",
        "logrotate" => "write a file resource in /etc/logrotate.d",
        "crypttab" => "write a file_merge resource (merge: line) for /etc/crypttab",
        "apt_repository" | "deb822_repository" | "apt_key" => "write file resources for the .sources file in /etc/apt/sources.list.d and for the key it names in signed-by",
        "dnf_versionlock" | "dpkg_selections" => "write the lock as a file: /etc/dnf/plugins/versionlock.list with file_merge, or a pin in /etc/apt/preferences.d with file",
        "selinux" => "Sinter never changes the SELinux mode; for the next boot, write the line SELINUX= of /etc/selinux/config with file_merge",
        "git" | "archive" | "synchronize" | "pip" | "npm" | "snap" | "acl" | "capabilities" | "alternatives" | "debconf" | "parted" | "lvg" | "lvol" | "filesystem" | "xfs_quota" | "zfs" | "mysql_db" | "mysql_user" | "postgresql_db" => "Sinter has no resource for this",
        _ => return None,
    })
}

const SERVICE_MODULES: &[&str] = &["service", "systemd", "systemd_service"];

/// Where controller files named by a task are looked up (`copy src`,
/// design §5.2). Both are absolute, canonical directories.
#[derive(Debug, Clone)]
pub struct Controller {
    /// The directory of the playbook (Ansible's base directory of its tasks).
    pub playbook_dir: std::path::PathBuf,
    /// The directory the recipe is written to (`source` is relative to it).
    pub recipe_dir: std::path::PathBuf,
}

/// What a mapping may look at beside the task's arguments.
struct Ctx<'a> {
    ctl: Option<&'a Controller>,
    scope: &'a mut vars::Scope,
    /// The accounts earlier converted tasks create.
    accounts: &'a BTreeMap<String, Res>,
}

fn convert_module(module: &'static str, a: &Args, out: &mut Out, ctx: &mut Ctx) {
    match module {
        "package" | "apt" | "dnf" | "yum" => m_package(module, a, out),
        "copy" | "template" => m_copy(module, a, out, ctx),
        "authorized_key" => system::m_authorized_key(a, out, ctx.accounts),
        "sudoers" => system::m_sudoers(a, out),
        "file" => m_file(a, out, ctx),
        "firewalld" => firewalld::m_firewalld(a, out),
        "service" | "systemd" | "systemd_service" => m_service(module, a, out),
        "user" => m_user(a, out),
        "group" => m_group(a, out),
        "sysctl" => m_sysctl(a, out),
        "ini_file" => m_ini(a, out),
        "lineinfile" => files::m_lineinfile(a, out),
        "blockinfile" => files::m_blockinfile(a, out),
        "hostname" => system::m_hostname(a, out),
        "timezone" => system::m_timezone(a, out),
        "modprobe" => system::m_modprobe(a, out),
        "kernel_blacklist" => system::m_kernel_blacklist(a, out),
        "yum_repository" => system::m_yum_repository(a, out),
        "seboolean" => system::m_seboolean(a, out),
        "sefcontext" => selinux::m_sefcontext(a, out),
        "seport" => selinux::m_seport(a, out),
        "get_url" => download::m_get_url(a, out, ctx),
        "unarchive" => download::m_unarchive(a, out),
        "cron" => out.reasons.push(uncv(
            "cron_entry_not_exact",
            Some("Ansible edits one named entry of a crontab and keeps the other lines; use a systemd_timer resource, or a file in /etc/cron.d"),
        )),
        _ => out.reasons.push(uncv("unsupported_module", None)),
    }
    if !out.failed() {
        files::package_trust(out);
    }
}

/// A plain package name both tools read the same way. For dnf/yum (and
/// `package`, whose backend is not known) a last `-`-separated part that
/// starts with a digit looks like a version or release (`nginx-1.20.1`,
/// `foo-1.2-3.el9`) and a known architecture suffix selects an architecture:
/// both are refused rather than guessed. A digit after an inner `-`
/// (`java-17-openjdk`, `java-1.8.0-openjdk`) is a real name: DNF tries the
/// whole spec as a name before a name-version form, and Sinter's rpm
/// observation accepts only a record whose name is exactly the declared
/// name, so a spec DNF reads otherwise makes Sinter fail, never declare
/// another package.
fn package_name_ok(module: &str, n: &str) -> bool {
    let plain = n.starts_with(|c: char| c.is_ascii_alphanumeric())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'));
    if !plain {
        return false;
    }
    if module == "apt" {
        return true;
    }
    let dash_digit = n
        .rsplit_once('-')
        .is_some_and(|(_, last)| last.starts_with(|c: char| c.is_ascii_digit()));
    let arch = [
        ".x86_64", ".aarch64", ".noarch", ".i686", ".i386", ".armv7hl", ".ppc64le", ".s390x",
        ".src",
    ]
    .iter()
    .any(|a| n.ends_with(a));
    !dash_digit && !arch
}

fn m_package(module: &str, a: &Args, out: &mut Out) {
    let mut allowed = vec!["name", "pkg", "state"];
    // The resolver option of each backend (design §5.1, Phase 2-B): each is
    // mapped onto its own Sinter field only, never onto the other one.
    let install_key = match module {
        "apt" => Some(model::PACKAGE_INSTALL_RECOMMENDS),
        "dnf" | "yum" => Some(model::PACKAGE_INSTALL_WEAK_DEPS),
        _ => None,
    };
    match module {
        "apt" => allowed.extend(["update_cache", "cache_valid_time"]),
        "dnf" | "yum" => allowed.push("update_cache"),
        _ => {}
    }
    allowed.extend(install_key);
    a.only(&allowed, out);
    let install_opt = install_key.and_then(|k| opt_bool(a, k, out).map(|b| (k, b)));
    let state = match a.get("state") {
        None if module == "package" => {
            out.missing("state");
            None
        }
        None => Some("present"),
        Some(n) => match as_str(n).as_deref() {
            Some("present") | Some("installed") => Some("present"),
            Some("absent") | Some("removed") => Some("absent"),
            Some("latest") => {
                out.reasons.push(uncv("state_latest", None));
                None
            }
            _ => {
                out.bad_value("state");
                None
            }
        },
    };
    let names = match a.alias(&["name", "pkg"], out) {
        None => {
            if !out.failed() {
                out.missing("name");
            }
            None
        }
        Some(n) => match as_str_or_list(n) {
            Some(v) if !v.is_empty() => Some(v),
            _ => {
                out.bad_value("name");
                None
            }
        },
    };
    if let Some(n) = a.get("update_cache") {
        match as_bool(n) {
            Some(true) => out
                .reasons
                .push(part("update_cache_not_converted", Some("update_cache"))),
            Some(false) => {}
            None => out.bad_value("update_cache"),
        }
    }
    if a.get("cache_valid_time").is_some() {
        out.reasons
            .push(part("update_cache_not_converted", Some("cache_valid_time")));
    }
    let names = match names {
        Some(v) => v,
        None => return,
    };
    if module == "dnf" && names.iter().any(|n| n.starts_with('@')) {
        if let Some((k, _)) = install_opt {
            out.reasons.push(uncv(
                "unsupported_argument",
                Some(&format!("{} with a module spec", k)),
            ));
        }
        system::dnf_module_spec(&names, state, out);
        return;
    }
    if names.iter().any(|n| !package_name_ok(module, n)) {
        out.reasons.push(uncv("package_name_spec", Some("name")));
        return;
    }
    let state = match state {
        Some(s) => s,
        None => return,
    };
    out.note("package_backend_by_target");
    if module != "apt"
        && names.iter().any(|n| {
            n.as_bytes()
                .windows(2)
                .any(|w| w[0] == b'-' && w[1].is_ascii_digit())
        })
    {
        out.note("package_name_exact");
    }
    if state == "absent" {
        // Seen on a real host: httpd stays because mod_http2 depends on it.
        out.reasons.push(part(
            "package_dependents_not_removed",
            Some("Ansible's package manager also removes what depends on the package; Sinter removes exactly this package and stops with an error when an installed package depends on it. Add those packages, each with state: absent, before it"),
        ));
    }
    if names.len() > 1 {
        out.note("package_list_split");
    }
    // Sinter refuses the option with state: absent; a removal never asks
    // the resolver for weak or recommended packages in either tool.
    let install_opt = match install_opt {
        Some(_) if state == "absent" => {
            out.note("package_install_option_on_removal");
            None
        }
        Some(o) => {
            out.note("package_install_option_backend");
            Some(o)
        }
        // Owner decision OD-P2B-4: the field is not added for an omitted
        // argument (Sinter keeps the host's dnf.conf default); the note
        // states the difference to Ansible's dnf, which passes True.
        // A value that is given but not a boolean is unsupported_value, not
        // an omission.
        None if matches!(module, "dnf" | "yum")
            && state == "present"
            && a.get(model::PACKAGE_INSTALL_WEAK_DEPS).is_none() =>
        {
            out.note("package_weak_deps_host_default");
            None
        }
        // Owner decision OD-R1-3: the generic package module does not name
        // its backend, so the note is worded conditionally (no claim about
        // the target's package manager).
        None if module == "package"
            && state == "present"
            && a.get(model::PACKAGE_INSTALL_WEAK_DEPS).is_none()
            && a.get(model::PACKAGE_INSTALL_RECOMMENDS).is_none() =>
        {
            out.note("package_weak_deps_backend_unknown");
            None
        }
        None => None,
    };
    for n in names {
        let mut with = vec![
            ("name", V::S(n.clone())),
            ("state", V::S(state.to_string())),
        ];
        if let Some((k, b)) = install_opt {
            with.push((k, V::B(b)));
        }
        out.res.push(Res {
            id: String::new(),
            ty: "package",
            with,
            notify: Vec::new(),
            depends_on: Vec::new(),
            sensitive: false,
            claim: format!("package:{}", n),
            slug: n,
            implied: false,
            when: None,
        });
    }
}

/// `copy`, and `template` for a template that needs no Jinja2 (design §5.2,
/// §5.19).
fn m_copy(module: &str, a: &Args, out: &mut Out, ctx: &mut Ctx) {
    let mut allowed = vec![
        "dest", "src", "owner", "group", "mode", "force", "backup", "validate",
    ];
    if module == "copy" {
        allowed.push("content");
    }
    a.only(&allowed, out);
    let mut dest = abs_path(a.get("dest"), "dest", out);
    if let Some(d) = dest.as_mut().filter(|d| d.ends_with('/')) {
        // Only this form creates the directory in Ansible.
        out.note("parents_not_created");
        // Ansible puts the file into that directory under its own name.
        let src = a.get("src").and_then(as_str).unwrap_or_default();
        match src.rsplit('/').next().unwrap_or_default() {
            "" | "." | ".." => out.reasons.push(uncv("dest_is_directory", None)),
            name => {
                d.truncate(d.trim_end_matches('/').len());
                d.push('/');
                d.push_str(name);
            }
        }
    }
    let body = match (a.get("content"), a.get("src")) {
        (Some(_), Some(_)) => {
            out.reasons.push(uncv(
                "unsupported_argument",
                Some("content and src together (Ansible refuses them)"),
            ));
            None
        }
        (None, None) => {
            out.missing(if module == "copy" { "content" } else { "src" });
            None
        }
        (Some(n), None) => match as_str(n) {
            Some(c) => Some(("content", c)),
            None => {
                out.bad_value("content");
                None
            }
        },
        (None, Some(n)) => match as_str(n) {
            Some(s) if module == "template" => files::template_body(&s, ctx, out),
            Some(s) => files::copy_source("files", &s, ctx.ctl, out).map(|(p, _)| {
                out.note("copy_src_resolved");
                ("source", p)
            }),
            None => {
                out.bad_value("src");
                None
            }
        },
    };
    let validate = a
        .get("validate")
        .and_then(|n| files::convert_validate(n, out));
    if opt_bool(a, "force", out) == Some(false) {
        out.reasons.push(uncv("copy_force_no", None));
    }
    if opt_bool(a, "backup", out) == Some(true) {
        out.reasons
            .push(part("backup_not_converted", Some(BACKUP_DETAIL)));
    }
    let mut with = Vec::new();
    let mut meta = Vec::new();
    metadata(a, &mut meta, out);
    let (dest, (key, body)) = match (dest, body) {
        (Some(d), Some(b)) => (d, b),
        _ => return,
    };
    if a.get("mode").is_none() {
        out.note("new_file_mode_default");
    }
    with.push(("path", V::S(dest.clone())));
    with.push((key, V::S(body)));
    with.extend(meta);
    if let Some(v) = validate {
        with.push(("validate", v));
    }
    out.res.push(Res {
        id: String::new(),
        ty: "file",
        with,
        notify: Vec::new(),
        depends_on: Vec::new(),
        sensitive: false,
        claim: format!("path:{}", dest),
        slug: dest,
        implied: false,
        when: None,
    });
}

/// The detail of `backup_not_converted`: why Sinter's backup is not the same.
const BACKUP_DETAIL: &str = "Ansible keeps a timestamped copy beside the file when it changes; Sinter's recipe backup.paths copies into its own store before every apply, so it is not added";

fn m_file(a: &Args, out: &mut Out, ctx: &Ctx) {
    a.only(
        &[
            "path",
            "dest",
            "name",
            "state",
            "owner",
            "group",
            "mode",
            "recurse",
            "src",
            "force",
            "access_time",
            "modification_time",
        ],
        out,
    );
    let state_text = a.get("state").and_then(as_str);
    if state_text.as_deref() != Some("touch") {
        for k in ["access_time", "modification_time"] {
            if a.get(k).is_some() {
                out.reasons.push(uncv("unsupported_argument", Some(k)));
            }
        }
    }
    let path = abs_path(a.alias(&["path", "dest", "name"], out), "path", out);
    let state = match a.get("state") {
        None => None,
        Some(n) => match as_str(n) {
            Some(s) => Some(s),
            None => {
                out.bad_value("state");
                return;
            }
        },
    };
    match state.as_deref() {
        Some("directory") => {
            if a.get("src").is_some() {
                out.reasons.push(uncv("unsupported_argument", Some("src")));
            }
            if a.get("force").is_some() {
                out.reasons
                    .push(uncv("unsupported_argument", Some("force")));
            }
            if opt_bool(a, "recurse", out) == Some(true) {
                out.reasons.push(uncv("recursive_not_supported", None));
            }
            let mut meta = Vec::new();
            metadata(a, &mut meta, out);
            let path = match path {
                Some(p) => p,
                None => return,
            };
            out.note("parents_not_created");
            if a.get("mode").is_none() {
                out.note("new_file_mode_default");
            }
            let mut with = vec![("path", V::S(path.clone()))];
            with.extend(meta);
            out.res.push(Res {
                id: String::new(),
                ty: "directory",
                with,
                notify: Vec::new(),
                depends_on: Vec::new(),
                sensitive: false,
                claim: format!("path:{}", path),
                slug: path,
                implied: false,
                when: None,
            });
        }
        Some("link") => {
            for k in ["owner", "group", "mode"] {
                if a.get(k).is_some() {
                    out.reasons.push(uncv("link_attributes", Some(k)));
                }
            }
            if a.get("recurse").is_some() {
                out.reasons
                    .push(uncv("unsupported_argument", Some("recurse")));
            }
            if let Some(f) = a.get("force") {
                if as_bool(f).is_none() {
                    out.bad_value("force");
                }
                out.note("link_force");
            }
            let target = match a.get("src") {
                None => {
                    out.missing("src");
                    None
                }
                Some(n) => match as_str(n) {
                    Some(s) if !s.is_empty() => Some(s),
                    _ => {
                        out.bad_value("src");
                        None
                    }
                },
            };
            let (path, target) = match (path, target) {
                (Some(p), Some(t)) => (p, t),
                _ => return,
            };
            out.note("link_src_not_checked");
            out.res.push(Res {
                id: String::new(),
                ty: "link",
                with: vec![("path", V::S(path.clone())), ("target", V::S(target))],
                notify: Vec::new(),
                depends_on: Vec::new(),
                sensitive: false,
                claim: format!("path:{}", path),
                slug: path,
                implied: false,
                when: None,
            });
        }
        Some("absent") => {
            for (k, _) in a.m {
                if !matches!(k.as_str(), "path" | "dest" | "name" | "state") {
                    out.reasons.push(uncv(
                        "unsupported_argument",
                        Some(&format!("{} with state absent", k)),
                    ));
                }
            }
            let path = match path {
                Some(p) => p,
                None => return,
            };
            // Ansible removes what is there, whatever it is; `file` stops at
            // anything but a regular file. The playbook seldom says which.
            if path.ends_with('/') || ctx.scope.names_below(&path) {
                out.reasons.push(uncv(
                    "directory_removal_not_supported",
                    Some("the playbook uses the path as a directory: Ansible removes it with everything in it, Sinter never removes a tree (directory with state: absent removes an empty one)"),
                ));
                return;
            }
            if out.failed() {
                return;
            }
            out.reasons.push(part(
                "removes_regular_file_only",
                Some("Ansible removes whatever is at the path, also a directory with everything in it or a symbolic link; Sinter removes a regular file and stops with an error at anything else. For a link, write a link resource with state: absent"),
            ));
            out.res.push(Res {
                id: String::new(),
                ty: "file",
                with: vec![
                    ("path", V::S(path.clone())),
                    ("state", V::S("absent".into())),
                ],
                notify: Vec::new(),
                depends_on: Vec::new(),
                sensitive: false,
                claim: format!("path:{}", path),
                slug: path,
                implied: false,
                when: None,
            });
        }
        Some("touch") => {
            for k in ["src", "force", "recurse"] {
                if a.get(k).is_some() {
                    out.reasons.push(uncv(
                        "unsupported_argument",
                        Some(&format!("{} with state touch", k)),
                    ));
                }
            }
            for k in ["access_time", "modification_time"] {
                match a.get(k).map(as_str) {
                    None => out
                        .reasons
                        .push(part("touch_timestamps_not_updated", Some(k))),
                    Some(Some(v)) if v == "now" => out
                        .reasons
                        .push(part("touch_timestamps_not_updated", Some(k))),
                    Some(Some(v)) if v == "preserve" => {}
                    Some(_) => out.bad_value(k),
                }
            }
            let mut meta = Vec::new();
            metadata(a, &mut meta, out);
            let path = match path {
                Some(p) => p,
                None => return,
            };
            out.note("file_regular_only");
            if a.get("mode").is_none() {
                out.note("new_file_mode_default");
            }
            let mut with = vec![("path", V::S(path.clone()))];
            with.extend(meta);
            out.res.push(Res {
                id: String::new(),
                ty: "file",
                with,
                notify: Vec::new(),
                depends_on: Vec::new(),
                sensitive: false,
                claim: format!("path:{}", path),
                slug: path,
                implied: false,
                when: None,
            });
        }
        Some("file") | None => out.reasons.push(uncv(
            "file_metadata_only",
            Some(if state_text.is_none() {
                "state omitted"
            } else {
                "file"
            }),
        )),
        Some(other) => out
            .reasons
            .push(uncv("file_state_unsupported", Some(other_state(other)))),
    }
}

/// A state value shown in a reason only when it is one of Ansible's names.
fn other_state(s: &str) -> &'static str {
    match s {
        "hard" => "hard",
        _ => "unknown state",
    }
}

fn m_service(module: &str, a: &Args, out: &mut Out) {
    let mut allowed = vec!["name", "state", "enabled", "daemon_reload", "scope"];
    // ansible.builtin.service has no masked; systemd/systemd_service do.
    if module != "service" {
        allowed.push("masked");
    }
    a.only(&allowed, out);
    let name = match a.get("name") {
        None => {
            out.missing("name");
            None
        }
        Some(n) => match as_str(n) {
            Some(s) if !s.is_empty() => Some(s),
            _ => {
                out.bad_value("name");
                None
            }
        },
    };
    let state = match a.get("state") {
        None => None,
        Some(n) => match as_str(n).as_deref() {
            Some("started") => Some("running"),
            Some("stopped") => Some("stopped"),
            Some("restarted") | Some("reloaded") => {
                out.reasons
                    .push(uncv("state_not_declarative", Some("state")));
                None
            }
            _ => {
                out.bad_value("state");
                None
            }
        },
    };
    let enabled = opt_bool(a, "enabled", out);
    let masked = if module == "service" {
        None
    } else {
        opt_bool(a, "masked", out)
    };
    if opt_bool(a, "daemon_reload", out) == Some(true) {
        out.note("daemon_reload_automatic");
    }
    if let Some(n) = a.get("scope") {
        if as_str(n).as_deref() != Some("system") {
            out.bad_value("scope");
        }
    }
    if a.get("state").is_none()
        && a.get("enabled").is_none()
        && (module == "service" || a.get("masked").is_none())
    {
        out.reasons.push(uncv("nothing_to_declare", None));
    }
    if masked == Some(true) {
        // Ansible masks first and then fails to start or enable the unit;
        // Sinter refuses the combination at load (design §5.4).
        if state == Some("running") {
            out.reasons.push(uncv(
                "masked_conflict",
                Some("masked: true with state: started; a masked unit cannot be started"),
            ));
        }
        if enabled == Some(true) {
            out.reasons.push(uncv(
                "masked_conflict",
                Some("masked: true with enabled: true; a masked unit cannot be enabled"),
            ));
        }
    }
    let name = match name {
        Some(n) => n,
        None => return,
    };
    if masked.is_some() {
        let unit = model::canonical_unit(&name);
        if !model::valid_mask_unit(&unit) {
            out.reasons.push(uncv(
                "masked_unit_name",
                Some("masked needs a plain unit file name: [A-Za-z0-9:_.@-], not starting with . or -"),
            ));
        } else if masked == Some(true) && model::is_ssh_unit(&unit) {
            out.reasons.push(uncv(
                "masked_ssh_unit",
                Some("Sinter refuses to mask the SSH server unit: it would cut remote management at the next restart or boot"),
            ));
        }
    }
    if out.failed() {
        return;
    }
    out.note("systemd_only");
    let mut with = vec![("name", V::S(name.clone()))];
    if let Some(s) = state {
        with.push(("state", V::S(s.to_string())));
    }
    if let Some(e) = enabled {
        with.push(("enabled", V::B(e)));
    }
    if let Some(m) = masked {
        out.note("service_mask_link_only");
        with.push(("masked", V::B(m)));
    }
    out.res.push(Res {
        id: String::new(),
        ty: "service",
        with,
        notify: Vec::new(),
        depends_on: Vec::new(),
        sensitive: false,
        claim: format!("service:{}", name),
        slug: name,
        implied: false,
        when: None,
    });
}

fn account_name(a: &Args, out: &mut Out) -> Option<String> {
    match a.get("name") {
        None => {
            out.missing("name");
            None
        }
        Some(n) => match as_str(n) {
            Some(s) if !s.is_empty() => Some(s),
            _ => {
                out.bad_value("name");
                None
            }
        },
    }
}

fn present_absent(a: &Args, out: &mut Out) -> Option<&'static str> {
    match a.get("state") {
        None => Some("present"),
        Some(n) => match as_str(n).as_deref() {
            Some("present") => Some("present"),
            Some("absent") => Some("absent"),
            _ => {
                out.bad_value("state");
                None
            }
        },
    }
}

fn id_arg(a: &Args, k: &str, out: &mut Out) -> Option<i64> {
    let n = a.get(k)?;
    match as_int(n) {
        Some(v) if (1..=4_294_967_294).contains(&v) => Some(v),
        _ => {
            out.bad_value(k);
            None
        }
    }
}

fn m_user(a: &Args, out: &mut Out) {
    a.only(
        &[
            "name",
            "state",
            "uid",
            "group",
            "groups",
            "append",
            "shell",
            "home",
            "system",
            "create_home",
            "createhome",
            "password",
            "update_password",
            "comment",
            "remove",
            "force",
            "expires",
            "password_expire_max",
            "password_expire_min",
            "password_expire_warn",
            "password_expire_account_disable",
        ],
        out,
    );
    let name = account_name(a, out);
    let state = present_absent(a, out);
    if a.get("password").is_some() {
        // Never read; never written anywhere.
        out.reasons.push(part("password_not_embedded", None));
    }
    if state == Some("absent") {
        for (k, _) in a.m {
            if !matches!(
                k.as_str(),
                "name" | "state" | "remove" | "force" | "password"
            ) {
                out.reasons.push(uncv(
                    "unsupported_argument",
                    Some(&format!("{} with state absent", k)),
                ));
            }
        }
        if opt_bool(a, "force", out) == Some(true) {
            out.bad_value("force");
        }
        if opt_bool(a, "remove", out) == Some(true) {
            out.reasons.push(part(
                "home_not_removed",
                Some("the account is removed, its home directory and its files stay"),
            ));
        }
        if let (Some(n), false) = (name, out.failed()) {
            out.res.push(Res {
                id: String::new(),
                ty: "user",
                with: vec![("name", V::S(n.clone())), ("state", V::S("absent".into()))],
                notify: Vec::new(),
                depends_on: Vec::new(),
                sensitive: false,
                claim: format!("user:{}", n),
                slug: n,
                implied: false,
                when: None,
            });
        }
        return;
    }
    for k in ["remove", "force"] {
        if a.get(k).is_some() {
            out.reasons.push(uncv(
                "unsupported_argument",
                Some(&format!("{} with state present", k)),
            ));
        }
    }
    let mut with = Vec::new();
    let uid = id_arg(a, "uid", out);
    let group = match a.get("group") {
        None => None,
        Some(n) => match as_account(n) {
            Some(g) => Some(g),
            None => {
                out.bad_value("group");
                None
            }
        },
    };
    let append = opt_bool(a, "append", out).unwrap_or(false);
    let groups = match a.get("groups") {
        None => None,
        Some(n) => {
            let list = match as_str(n) {
                Some(s) => Some(
                    s.split(',')
                        .map(|g| g.trim().to_string())
                        .filter(|g| !g.is_empty())
                        .collect::<Vec<_>>(),
                ),
                None => as_str_list(n),
            };
            match list {
                Some(l) if l.iter().all(|g| !g.bytes().all(|b| b.is_ascii_digit())) => {
                    if !append {
                        out.reasons.push(part("groups_exact_membership", None));
                    }
                    Some(l)
                }
                _ => {
                    out.bad_value("groups");
                    None
                }
            }
        }
    };
    let mut paths = Vec::new();
    for k in ["shell", "home"] {
        if let Some(n) = a.get(k) {
            match as_str(n) {
                Some(p) => paths.push((k, p)),
                None => out.bad_value(k),
            }
        }
    }
    let create_home = match a.alias(&["create_home", "createhome"], out) {
        None => true,
        Some(n) => match as_bool(n) {
            Some(b) => b,
            None => {
                out.bad_value("create_home");
                false
            }
        },
    };
    if create_home {
        out.reasons
            .push(part("home_created_for_existing_user", None));
    }
    let system = opt_bool(a, "system", out);
    let comment = match a.get("comment") {
        None => None,
        Some(n) => match as_str(n) {
            Some(c) if crate::accounts::valid_comment(&c) => Some(c),
            Some(_) => {
                out.reasons.push(uncv(
                    "comment_not_representable",
                    Some("Sinter's comment is printable ASCII without ':' and at most 255 bytes"),
                ));
                None
            }
            None => {
                out.bad_value("comment");
                None
            }
        },
    };
    let expires = a.get("expires").and_then(|n| user_expiry(n, out));
    let aging = user_aging(a, out);
    if name.as_deref() == Some("root")
        && (!aging.is_empty() || expires.as_deref().is_some_and(|e| e != "never"))
    {
        out.reasons.push(uncv(
            "user_root_never_expires",
            Some("Sinter never gives root an expiry or a password age, so that nobody is locked out; Ansible would. If it is wanted, set it by hand with chage"),
        ));
    }
    if let Some(n) = a.get("update_password") {
        if as_str(n).is_none() {
            out.bad_value("update_password");
        }
    }
    let name = match name {
        Some(n) => n,
        None => return,
    };
    if out.failed() {
        return;
    }
    with.push(("name", V::S(name.clone())));
    if let Some(u) = uid {
        with.push(("uid", V::I(u)));
        out.note("uid_never_changed");
    }
    if let Some(g) = group {
        with.push(("group", V::S(g)));
    }
    if let Some(gs) = groups {
        if !gs.is_empty() {
            with.push(("groups", V::L(gs.into_iter().map(V::S).collect())));
        }
    }
    for (k, p) in paths {
        with.push((k, V::S(p)));
    }
    if let Some(c) = comment {
        with.push(("comment", V::S(c)));
    }
    if let Some(e) = expires {
        with.push(("expires", V::S(e)));
        out.note("user_expires_day");
    }
    if !aging.is_empty() {
        with.push(("password_aging", V::M(aging)));
        out.note("user_password_aging");
    }
    with.push(("create_home", V::B(create_home)));
    if let Some(s) = system {
        with.push(("system", V::B(s)));
    }
    out.res.push(Res {
        id: String::new(),
        ty: "user",
        with,
        notify: Vec::new(),
        depends_on: Vec::new(),
        sensitive: false,
        claim: format!("user:{}", name),
        slug: name,
        implied: false,
        when: None,
    });
}

/// The password age of Ansible as `password_aging`: both give the same numbers
/// to the same fields of the shadow record, and -1 empties a field.
fn user_aging(a: &Args, out: &mut Out) -> Vec<(&'static str, V)> {
    let mut m = Vec::new();
    for (k, field) in [
        ("password_expire_min", "min_days"),
        ("password_expire_max", "max_days"),
        ("password_expire_warn", "warn_days"),
        ("password_expire_account_disable", "inactive_days"),
    ] {
        let Some(n) = a.get(k) else { continue };
        let days = match n {
            // as_int takes a quoted number without a sign only.
            _ if as_str(n).as_deref() == Some("-1") => Some(-1),
            _ => as_int(n),
        };
        match days {
            Some(d) if (-1..=i64::from(i32::MAX)).contains(&d) => m.push((field, V::I(d))),
            _ => out.bad_value(k),
        }
    }
    m
}

/// `expires` of Ansible (seconds since 1970, below 0: never) as Sinter's day.
/// Ansible drops the time of day in UTC too. A day that has come is reported:
/// Ansible would end the account at once, Sinter refuses such a date.
fn user_expiry(n: &Node, out: &mut Out) -> Option<String> {
    use crate::accounts::{day_text, parse_expiry, Expiry};
    let secs = match n {
        // as_int takes a quoted number without a sign only.
        _ if as_str(n).as_deref() == Some("-1") => Some(-1),
        _ => as_int(n),
    };
    let Some(secs) = secs else {
        out.bad_value("expires");
        return None;
    };
    if secs < 0 {
        return Some("never".to_string());
    }
    let day = secs / 86_400;
    let today = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(i64::MAX, |d| (d.as_secs() / 86_400) as i64);
    if day <= today {
        out.reasons.push(uncv(
            "user_expires_past",
            Some("expires names a day that is not in the future: Ansible ends the account at once. If that is meant, write expires: expired in the recipe, else a later date"),
        ));
        return None;
    }
    let text = day_text(day);
    if parse_expiry(&text) != Some(Expiry::On(day)) {
        out.bad_value("expires");
        return None;
    }
    Some(text)
}

fn m_group(a: &Args, out: &mut Out) {
    a.only(&["name", "state", "gid", "system"], out);
    let name = account_name(a, out);
    let state = present_absent(a, out);
    let gid = id_arg(a, "gid", out);
    let system = opt_bool(a, "system", out);
    let (name, state) = match (name, state) {
        (Some(n), Some(s)) => (n, s),
        _ => return,
    };
    if out.failed() {
        return;
    }
    let mut with = vec![("name", V::S(name.clone()))];
    if state == "absent" {
        if gid.is_some() || system.is_some() {
            out.reasons.push(uncv(
                "unsupported_argument",
                Some("gid or system with state absent"),
            ));
            return;
        }
        with.push(("state", V::S("absent".into())));
    } else {
        if let Some(g) = gid {
            with.push(("gid", V::I(g)));
            out.note("gid_never_renumbered");
        }
        if let Some(s) = system {
            with.push(("system", V::B(s)));
        }
    }
    out.res.push(Res {
        id: String::new(),
        ty: "group",
        with,
        notify: Vec::new(),
        depends_on: Vec::new(),
        sensitive: false,
        claim: format!("group:{}", name),
        slug: name,
        implied: false,
        when: None,
    });
}

/// A value Ansible turns into text the same way Sinter reads it: a string,
/// or a decimal integer (written back in decimal).
fn as_text_or_int(n: &Node) -> Option<V> {
    if let Some(s) = as_str(n) {
        return Some(V::S(s));
    }
    match n {
        Node::Scalar {
            text,
            style: Style::Plain,
            tagged: false,
            ..
        } => match classify_plain(text) {
            Plain::Decimal(v) => Some(V::I(v)),
            _ => None,
        },
        _ => None,
    }
}

fn m_sysctl(a: &Args, out: &mut Out) {
    a.only(
        &[
            "name",
            "value",
            "state",
            "reload",
            "sysctl_set",
            "sysctl_file",
        ],
        out,
    );
    let name = account_name(a, out);
    let absent = match a.get("state") {
        None => false,
        Some(n) => match as_str(n).as_deref() {
            Some("present") => false,
            Some("absent") => true,
            _ => {
                out.bad_value("state");
                false
            }
        },
    };
    // Where Ansible keeps the setting: its file, not Sinter's own drop-in.
    let file_detail = match a.get("sysctl_file") {
        None => "/etc/sysctl.conf",
        Some(n) => match as_str(n) {
            Some(p) if p.starts_with('/') => "sysctl_file",
            _ => {
                out.bad_value("sysctl_file");
                "sysctl_file"
            }
        },
    };
    let reload = opt_bool(a, "reload", out).unwrap_or(true);
    let set = opt_bool(a, "sysctl_set", out).unwrap_or(false);
    if absent {
        // Ansible removes the key's line from its file; the running value
        // is not changed. Sinter removes its own drop-in only.
        for k in ["value", "sysctl_set"] {
            if a.get(k).is_some() {
                out.reasons.push(uncv(
                    "unsupported_argument",
                    Some(&format!("{} with state absent", k)),
                ));
            }
        }
        let name = match name {
            Some(n) => n,
            None => return,
        };
        if out.failed() {
            return;
        }
        out.reasons.push(part(
            "sysctl_absent_file_differs",
            Some(&format!(
                "Ansible removes the line from {}; Sinter removes only its own file in /etc/sysctl.d, so a line there still counts at the next boot. Remove it with file_merge",
                file_detail
            )),
        ));
        out.res.push(Res {
            id: String::new(),
            ty: "sysctl",
            with: vec![
                ("name", V::S(name.clone())),
                ("state", V::S("absent".into())),
            ],
            notify: Vec::new(),
            depends_on: Vec::new(),
            sensitive: false,
            claim: format!("sysctl:{}", name),
            slug: name,
            implied: false,
            when: None,
        });
        return;
    }
    let value = match a.get("value") {
        None => {
            if !out.failed() {
                out.missing("value");
            }
            None
        }
        Some(n) => {
            let v = as_text_or_int(n);
            if v.is_none() {
                out.bad_value("value");
            }
            v
        }
    };
    let (name, value) = match (name, value) {
        (Some(n), Some(v)) => (n, v),
        _ => return,
    };
    if out.failed() {
        return;
    }
    out.reasons
        .push(part("sysctl_persistent_file_differs", Some(file_detail)));
    let mut with = vec![("name", V::S(name.clone())), ("value", value)];
    if !(reload || set) {
        with.push(("runtime", V::B(false)));
    }
    out.res.push(Res {
        id: String::new(),
        ty: "sysctl",
        with,
        notify: Vec::new(),
        depends_on: Vec::new(),
        sensitive: false,
        claim: format!("sysctl:{}", name),
        slug: name,
        implied: false,
        when: None,
    });
}

fn m_ini(a: &Args, out: &mut Out) {
    a.only(
        &[
            "path",
            "dest",
            "section",
            "option",
            "value",
            "state",
            "create",
            "owner",
            "group",
            "mode",
            "no_extra_spaces",
            "exclusive",
            "modify_inactive_option",
            "backup",
        ],
        out,
    );
    let sectionless = match a.get("section") {
        None => true,
        Some(Node::Scalar {
            style: Style::Plain,
            text,
            tagged: false,
            ..
        }) => classify_plain(text) == Plain::Null,
        Some(_) => false,
    };
    if sectionless {
        files::ini_sectionless(a, out);
        return;
    }
    let path = abs_path(a.alias(&["path", "dest"], out), "path", out);
    let section = match a.get("section") {
        None => {
            out.missing("section");
            None
        }
        Some(n) => match as_str(n) {
            Some(s) => Some(s),
            None => {
                out.bad_value("section");
                None
            }
        },
    };
    let state = present_absent(a, out);
    let option = match a.get("option") {
        None => None,
        Some(n) => match as_str(n) {
            Some(s) => Some(s),
            None => {
                out.bad_value("option");
                None
            }
        },
    };
    let value = match a.get("value") {
        None => None,
        Some(n) => match as_text_or_int(n) {
            Some(V::I(i)) => Some(i.to_string()),
            Some(V::S(s)) => Some(s),
            _ => {
                out.bad_value("value");
                None
            }
        },
    };
    let create = opt_bool(a, "create", out).unwrap_or(true);
    for k in ["no_extra_spaces", "exclusive", "modify_inactive_option"] {
        if a.get(k).is_some() {
            opt_bool(a, k, out);
            out.note("ini_formatting");
        }
    }
    if opt_bool(a, "backup", out) == Some(true) {
        out.reasons
            .push(part("backup_not_converted", Some(BACKUP_DETAIL)));
    }
    let mut meta = Vec::new();
    metadata(a, &mut meta, out);
    let setting = match (state, &option, a.get("value").is_some()) {
        (Some("present"), Some(o), true) => value.map(|v| {
            V::M(vec![
                ("section", V::S(section.clone().unwrap_or_default())),
                ("key", V::S(o.clone())),
                ("value", V::S(v)),
            ])
        }),
        (Some("present"), None, _) => {
            if a.get("option").is_none() {
                out.missing("option");
            }
            None
        }
        (Some("present"), Some(_), false) => {
            out.missing("value");
            None
        }
        (Some("absent"), None, _) => {
            if a.get("option").is_none() {
                out.reasons.push(uncv("ini_section_removal", None));
            }
            None
        }
        (Some("absent"), Some(_), true) => {
            out.reasons.push(uncv("ini_absent_with_value", None));
            None
        }
        (Some("absent"), Some(o), false) => Some(V::M(vec![
            ("section", V::S(section.clone().unwrap_or_default())),
            ("key", V::S(o.clone())),
            ("state", V::S("absent".into())),
        ])),
        _ => None,
    };
    let (path, setting) = match (path, setting, section) {
        (Some(p), Some(s), Some(_)) => (p, s),
        _ => return,
    };
    if out.failed() {
        return;
    }
    out.note("ini_strict_reader");
    let mut with = vec![
        ("path", V::S(path.clone())),
        ("create", V::B(create)),
        ("create_sections", V::B(true)),
    ];
    with.extend(meta);
    with.push(("settings", V::L(vec![setting])));
    out.res.push(Res {
        id: String::new(),
        ty: "ini_file",
        with,
        notify: Vec::new(),
        depends_on: Vec::new(),
        sensitive: false,
        claim: format!("path:{}", path),
        slug: path,
        implied: false,
        when: None,
    });
}

// ---------------------------------------------------------------------------
// Playbook walk
// ---------------------------------------------------------------------------

/// Task keywords of Ansible (everything else in a task is the module).
const TASK_KEYWORDS: &[&str] = &[
    "name",
    "action",
    "local_action",
    "args",
    "async",
    "become",
    "become_exe",
    "become_flags",
    "become_method",
    "become_user",
    "changed_when",
    "check_mode",
    "collections",
    "connection",
    "debugger",
    "delay",
    "delegate_facts",
    "delegate_to",
    "diff",
    "environment",
    "failed_when",
    "ignore_errors",
    "ignore_unreachable",
    "loop",
    "loop_control",
    "module_defaults",
    "no_log",
    "notify",
    "poll",
    "port",
    "register",
    "remote_user",
    "retries",
    "run_once",
    "tags",
    "throttle",
    "timeout",
    "until",
    "vars",
    "when",
    "listen",
];

const INCLUDE_KEYS: &[&str] = &[
    "include_tasks",
    "import_tasks",
    "include_role",
    "import_role",
    "include",
    "ansible.builtin.include_tasks",
    "ansible.builtin.import_tasks",
    "ansible.builtin.include_role",
    "ansible.builtin.import_role",
    "ansible.builtin.include",
];

const IMPORT_PLAYBOOK_KEYS: &[&str] = &["import_playbook", "ansible.builtin.import_playbook"];

/// Play keywords that are noted only (design §4.1); `vars` is checked too.
const PLAY_NOTED: &[&str] = &[
    "name",
    "hosts",
    "become",
    "become_user",
    "become_method",
    "gather_facts",
    "remote_user",
    "tags",
    "vars",
    "vars_files",
    "pre_tasks",
    "tasks",
    "post_tasks",
    "handlers",
    "roles",
];

fn is_keyword(k: &str) -> bool {
    TASK_KEYWORDS.contains(&k) || k.starts_with("with_")
}

fn clean_name(n: &Node) -> Option<String> {
    let s = match n {
        Node::Scalar {
            text,
            tagged: false,
            ..
        } => text.clone(),
        _ => return None,
    };
    let s: String = s
        .chars()
        .map(|c| match c {
            '\u{2028}'
            | '\u{2029}'
            | '\u{feff}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => '?',
            c => c,
        })
        .collect();
    let s = crate::diff::sanitize_line(&s);
    Some(if s.chars().count() > MAX_NAME {
        let mut t: String = s.chars().take(MAX_NAME).collect();
        t.push('…');
        t
    } else {
        s
    })
}

fn get<'a>(m: &'a [(String, Node)], k: &str) -> Option<&'a Node> {
    m.iter().find(|(n, _)| n == k).map(|(_, v)| v)
}

/// A play-level fail-closed reason applied to every item of the play.
#[derive(Clone)]
struct PlayGate {
    reason: Option<Reason>,
    privileged: bool,
    /// Facts are gathered (Ansible's default).
    facts: bool,
}

/// Item bookkeeping and the resources accepted so far.
struct Walk<'c> {
    file: String,
    items: Vec<Item>,
    /// Resources per item index (only of accepted items).
    res: BTreeMap<usize, Vec<Res>>,
    handlers: Vec<(usize, Handler)>,
    /// Handler name → converted id (None: the handler is not converted).
    handler_ids: BTreeMap<String, Option<String>>,
    /// `listen` name → the handlers that listen to it, as in `handler_ids`.
    listeners: BTreeMap<String, Vec<Option<String>>>,
    ids: BTreeSet<String>,
    claims: BTreeSet<String>,
    /// `user:<name>` / `group:<name>` → the accepted resource that creates it.
    accounts: BTreeMap<String, Res>,
    /// The packages earlier converted tasks install.
    packages: Vec<Res>,
    /// Claim → the item whose accepted resource owns it.
    claim_owner: BTreeMap<String, usize>,
    /// Accepted items whose object a later task declares again: taken out
    /// at the end, so the recipe never declares a state the playbook leaves.
    dup_earlier: BTreeSet<usize>,
    checker: &'c mut Checker,
    play_notes: Vec<(usize, &'static str, String)>,
    /// Where controller files are looked up (`None`: not resolved).
    ctl: Option<Controller>,
    /// The literals `{{ … }}` may name.
    scope: vars::Scope,
    /// Resources of the firewalld plugin may be written.
    firewalld: bool,
    /// Flattened blocks: the item of the block and of its last task.
    blocks: Vec<(usize, usize)>,
    /// `restorecon` commands taken into a rule: their item and the rule's.
    relabels: Vec<(usize, usize)>,
}

impl<'c> Walk<'c> {
    fn push(&mut self, mut it: Item) -> Result<usize> {
        if self.items.len() >= MAX_ITEMS {
            return Err(SinterError::schema(format!(
                "convert ansible: the playbook has more than {} tasks, handlers, roles and imports; split it",
                MAX_ITEMS
            )));
        }
        it.index = self.items.len() + 1;
        it.status = if it.reasons.iter().any(|r| r.unconverted) {
            Status::Unconverted
        } else if it.reasons.is_empty() {
            Status::Converted
        } else {
            Status::Partial
        };
        if it.status == Status::Unconverted {
            it.ids.clear();
        }
        self.items.push(it);
        Ok(self.items.len())
    }

    fn alloc(&self, base: &str, taken: &BTreeSet<String>) -> String {
        let mut id = base.to_string();
        let mut n = 2;
        while self.ids.contains(&id) || taken.contains(&id) {
            id = format!("{}-{}", base, n);
            n += 1;
        }
        id
    }

    /// Enumerate a task list whose items are all unconverted for `reason`
    /// (blocks recurse so every nested task is counted).
    fn list_unconverted(
        &mut self,
        list: Option<&Node>,
        play: usize,
        section: &'static str,
        reason: &Reason,
    ) -> Result<()> {
        for t in tasks_of(list, section)? {
            let m = t.as_map().unwrap_or(&[]);
            let (kind, module) = classify_task(m);
            let mut reasons = vec![reason.clone()];
            if kind == "block" {
                reasons.push(uncv("block_not_converted", None));
            }
            self.push(Item {
                index: 0,
                kind,
                play,
                section,
                line: t.line(),
                name: get(m, "name").and_then(clean_name),
                module,
                status: Status::Unconverted,
                ids: Vec::new(),
                reasons,
                notes: Vec::new(),
            })?;
            if kind == "block" {
                for k in ["block", "rescue", "always"] {
                    // A play-level reason is kept on every nested task.
                    let inner = if reason.code == "inside_block" {
                        uncv("inside_block", Some(k))
                    } else {
                        reason.clone()
                    };
                    self.list_unconverted(get(m, k), play, section, &inner)?;
                }
            }
        }
        Ok(())
    }

    fn roles(&mut self, list: Option<&Node>, play: usize, extra: Option<&Reason>) -> Result<()> {
        let items: &[Node] = match list {
            None => &[],
            Some(Node::Scalar { style: Style::Plain, text, .. }) if classify_plain(text) == Plain::Null => &[],
            Some(n) => n.as_seq().ok_or_else(|| {
                SinterError::schema(format!(
                    "convert ansible: roles (line {}) is not a list; not a playbook the converter can read",
                    n.line()
                ))
            })?,
        };
        for r in items {
            let name = match r {
                Node::Scalar { .. } => clean_name(r),
                Node::Map { entries, .. } => get(entries, "role")
                    .or_else(|| get(entries, "name"))
                    .and_then(clean_name),
                _ => None,
            };
            let mut reasons = vec![uncv("role_not_followed", None)];
            if let Some(e) = extra {
                reasons.insert(0, e.clone());
            }
            self.push(Item {
                index: 0,
                kind: "role",
                play,
                section: "roles",
                line: r.line(),
                name,
                module: None,
                status: Status::Unconverted,
                ids: Vec::new(),
                reasons,
                notes: Vec::new(),
            })?;
        }
        Ok(())
    }

    /// Convert the handlers of the converted play (before its tasks, so
    /// `notify` can be resolved). Returns the items in source order.
    fn handlers(&mut self, list: Option<&Node>, play: usize, gate: &PlayGate) -> Result<Vec<Item>> {
        let mut out_items = Vec::new();
        let entries = tasks_of(list, "handlers")?;
        let mut name_count: BTreeMap<String, usize> = BTreeMap::new();
        for h in &entries {
            if let Some(n) = h.as_map().and_then(|m| get(m, "name")).and_then(as_str) {
                *name_count.entry(n).or_default() += 1;
            }
        }
        for h in entries {
            let m = h.as_map().unwrap_or(&[]);
            let (kind, module) = classify_task(m);
            let mut reasons = Vec::new();
            let mut notes = Vec::new();
            let mut handler = None;
            let mut listens = Vec::new();
            let hname = get(m, "name").and_then(as_str);
            if let Some(r) = &gate.reason {
                reasons.push(r.clone());
            }
            if kind == "block" {
                reasons.push(uncv("block_not_converted", None));
            } else if kind == "include" {
                reasons.push(uncv("include_not_followed", module.as_deref()));
            } else {
                match &hname {
                    None => reasons.push(uncv("handler_without_name", None)),
                    Some(n) if has_jinja(n) => reasons.push(uncv("jinja_template", Some("name"))),
                    Some(n) if name_count.get(n).copied().unwrap_or(0) > 1 => {
                        reasons.push(uncv("duplicate_handler_name", None))
                    }
                    _ => {}
                }
                for (k, v) in m {
                    if k == "name" {
                        continue;
                    }
                    if v.any_tagged() {
                        reasons.push(uncv("yaml_tag", Some(k)));
                    }
                    if Some(k) == module.as_ref() {
                        continue;
                    }
                    if k == "listen" {
                        match as_str_or_list(v).filter(|l| !l.iter().any(|n| has_jinja(n))) {
                            Some(l) => listens = l,
                            None => reasons.push(uncv("unsupported_value", Some("listen"))),
                        }
                    } else if is_keyword(k) {
                        reasons.push(uncv("unsupported_keyword", Some(k)));
                    }
                }
                match module.as_deref().map(|mm| (mm, canonical_module(mm))) {
                    None => reasons.push(uncv(no_module_code(m), None)),
                    Some((_, Some(c))) if SERVICE_MODULES.contains(&c) => {
                        let mv = get(m, module.as_deref().unwrap_or_default());
                        let read = match mv {
                            Some(Node::Scalar {
                                text,
                                tagged: false,
                                line,
                                ..
                            }) => forms::key_value_arguments(text, *line),
                            _ => None,
                        };
                        let mv = read.as_ref().or(mv);
                        let mut o = Out::default();
                        let resolved = mv.and_then(|v| self.arguments(v, &mut o));
                        match resolved.as_ref().or(mv).and_then(Node::as_map) {
                            None => reasons.push(uncv("free_form_arguments", None)),
                            Some(args) => {
                                let a = Args { m: args };
                                a.only(&["name", "state", "daemon_reload"], &mut o);
                                let svc = account_name(&a, &mut o);
                                let action = match a.get("state").and_then(as_str).as_deref() {
                                    Some("restarted") => Some("restart"),
                                    Some("reloaded") => Some("reload"),
                                    None if a.get("state").is_none() => {
                                        o.missing("state");
                                        None
                                    }
                                    _ => {
                                        o.reasons
                                            .push(uncv("handler_state_unsupported", Some("state")));
                                        None
                                    }
                                };
                                if opt_bool(&a, "daemon_reload", &mut o) == Some(true) {
                                    o.note("daemon_reload_automatic");
                                }
                                reasons.extend(o.reasons);
                                notes.extend(o.notes);
                                if let (Some(s), Some(act)) = (svc, action) {
                                    handler = Some((s, act));
                                }
                            }
                        }
                    }
                    Some(_) => reasons.push(uncv("handler_module_unsupported", None)),
                }
            }
            let mut ids = Vec::new();
            if let (Some((svc, act)), false, Some(n)) = (
                handler,
                reasons.iter().any(|r| r.unconverted),
                hname.clone(),
            ) {
                let id = self.alloc(&format!("handler-{}", slugify(&n)), &BTreeSet::new());
                let h = Handler {
                    id: id.clone(),
                    service: svc,
                    action: act,
                };
                match self
                    .checker
                    .load(&mini_recipe(&[], std::slice::from_ref(&h)))
                {
                    Ok((_, hs)) if hs == vec![id.clone()] => {
                        self.ids.insert(id.clone());
                        ids.push(id.clone());
                        self.handlers.push((usize::MAX, h));
                    }
                    Ok(_) => reasons.push(uncv(
                        "sinter_validation_failed",
                        Some("handler did not load back"),
                    )),
                    Err(e) => {
                        reasons.push(uncv("sinter_validation_failed", Some(&loader_detail(&e))))
                    }
                }
            }
            if let Some(n) = &hname {
                let converted = !reasons.iter().any(|r| r.unconverted) && !ids.is_empty();
                // A duplicate name stays unconverted for every notify.
                let e = self.handler_ids.entry(n.clone()).or_insert(None);
                if converted && name_count.get(n).copied().unwrap_or(0) == 1 {
                    *e = ids.first().cloned();
                }
            }
            for l in listens {
                self.listeners
                    .entry(l)
                    .or_default()
                    .push(ids.first().cloned());
            }
            out_items.push(Item {
                index: 0,
                kind: if kind == "task" { "handler" } else { kind },
                play,
                section: "handlers",
                line: h.line(),
                name: get(m, "name").and_then(clean_name),
                module,
                status: Status::Unconverted,
                ids,
                reasons,
                notes,
            });
        }
        Ok(out_items)
    }

    fn tasks(
        &mut self,
        list: Option<&Node>,
        play: usize,
        section: &'static str,
        gate: &PlayGate,
    ) -> Result<()> {
        for t in tasks_of(list, section)? {
            let m = t.as_map().unwrap_or(&[]);
            let (kind, module) = classify_task(m);
            if let Some(r) = &gate.reason {
                let seq = Node::Seq {
                    items: vec![t.clone()],
                    tagged: false,
                    line: t.line(),
                };
                self.list_unconverted(Some(&seq), play, section, r)?;
                continue;
            }
            match kind {
                "block" if forms::block_tasks(m).is_some() => {
                    let block = self.push(Item {
                        index: 0,
                        kind,
                        play,
                        section,
                        line: t.line(),
                        name: get(m, "name").and_then(clean_name),
                        module: None,
                        status: Status::Converted,
                        ids: Vec::new(),
                        reasons: Vec::new(),
                        notes: vec!["block_flattened"],
                    })?;
                    let inner = Node::Seq {
                        items: forms::block_tasks(m).unwrap_or_default(),
                        tagged: false,
                        line: t.line(),
                    };
                    self.tasks(Some(&inner), play, section, gate)?;
                    self.blocks.push((block, self.items.len()));
                }
                "block" => {
                    self.push(Item {
                        index: 0,
                        kind,
                        play,
                        section,
                        line: t.line(),
                        name: get(m, "name").and_then(clean_name),
                        module: None,
                        status: Status::Unconverted,
                        ids: Vec::new(),
                        reasons: vec![uncv("block_not_converted", None)],
                        notes: Vec::new(),
                    })?;
                    for k in ["block", "rescue", "always"] {
                        self.list_unconverted(
                            get(m, k),
                            play,
                            section,
                            &uncv("inside_block", Some(k)),
                        )?;
                    }
                }
                "include" => {
                    self.push(Item {
                        index: 0,
                        kind,
                        play,
                        section,
                        line: t.line(),
                        name: get(m, "name").and_then(clean_name),
                        module: module.clone(),
                        status: Status::Unconverted,
                        ids: Vec::new(),
                        reasons: vec![uncv("include_not_followed", module.as_deref())],
                        notes: Vec::new(),
                    })?;
                }
                _ => self.task(t, m, module, play, section, gate)?,
            }
        }
        Ok(())
    }

    /// A module's arguments with their literal references looked up; `None`
    /// (and a reason) when one cannot be.
    fn arguments(&mut self, args: &Node, out: &mut Out) -> Option<Node> {
        if !args.any_jinja() {
            return Some(args.clone());
        }
        self.scope.used_play_var = false;
        match self.scope.resolve(args) {
            Ok(n) => {
                if self.scope.used_play_var {
                    out.note("play_vars_resolved");
                }
                Some(n)
            }
            Err(why) => {
                out.reasons.push(uncv("jinja_template", Some(&why)));
                None
            }
        }
    }

    /// Convert one module task, once per iteration of its loop. A task is
    /// converted as a whole: the first iteration that cannot be converted
    /// makes the task unconverted.
    fn module_task(
        &mut self,
        module: &'static str,
        args: &Node,
        notify: Option<&Node>,
        loop_items: Option<(String, Vec<Node>)>,
        out: &mut Out,
    ) {
        let looped = loop_items.is_some();
        // A user's password is never read (design §5.5), so what it names is
        // not looked up either; only that one is given is kept.
        let mut args = args.clone();
        if let (Node::Map { entries, .. }, "user") = (&mut args, module) {
            for (_, v) in entries.iter_mut().filter(|(k, _)| k == "password") {
                *v = Node::Scalar {
                    text: String::new(),
                    style: Style::Quoted,
                    tagged: false,
                    line: v.line(),
                };
            }
        }
        let (var, items) = match loop_items {
            Some((v, l)) => (v, l.into_iter().map(Some).collect()),
            None => (String::new(), vec![None]),
        };
        let mut res = Vec::new();
        for (n, item) in items.into_iter().enumerate() {
            let mut one = Out::default();
            self.scope.set_item(item.map(|i| (var.clone(), i)));
            if let Some(a) = self.arguments(&args, &mut one) {
                convert_module(
                    module,
                    &Args {
                        m: a.as_map().unwrap_or(&[]),
                    },
                    &mut one,
                    &mut Ctx {
                        ctl: self.ctl.as_ref(),
                        scope: &mut self.scope,
                        accounts: &self.accounts,
                    },
                );
            }
            // The handlers this iteration names; resolved to ids later.
            if let Some(names) = notify {
                match self.scope.resolve(names) {
                    Ok(n) => {
                        let l = as_str_or_list(&n).unwrap_or_default();
                        for r in &mut one.res {
                            r.notify = l.clone();
                        }
                    }
                    Err(why) => one
                        .reasons
                        .push(uncv("jinja_template", Some(&format!("notify: {}", why)))),
                }
            }
            self.scope.set_item(None);
            let failed = one.failed();
            for mut r in one.reasons {
                if looped && r.unconverted {
                    r.detail = Some(match r.detail {
                        Some(d) => format!("{}; loop item {}", d, n + 1),
                        None => format!("loop item {}", n + 1),
                    });
                }
                if !out.reasons.contains(&r) {
                    out.reasons.push(r);
                }
            }
            for c in one.notes {
                out.note(c);
            }
            if failed {
                return;
            }
            res.extend(one.res);
        }
        if looped {
            out.note("loop_expanded");
            res = vars::merge_ini(res, out);
        }
        out.res = res;
    }

    fn task(
        &mut self,
        t: &Node,
        m: &[(String, Node)],
        module: Option<String>,
        play: usize,
        section: &'static str,
        gate: &PlayGate,
    ) -> Result<()> {
        let mut out = Out::default();
        let mut sensitive = false;
        let mut when = None;
        let mut notify = None;
        for (k, v) in m {
            if k == "name" {
                continue;
            }
            if v.any_tagged() {
                out.reasons.push(uncv("yaml_tag", Some(k)));
                continue;
            }
            if Some(k) == module.as_ref() {
                continue;
            }
            match k.as_str() {
                "notify" => match as_str_or_list(v) {
                    Some(_) => notify = Some(v),
                    None => out.bad_value("notify"),
                },
                "no_log" => match as_bool(v) {
                    Some(true) => {
                        sensitive = true;
                        out.note("sensitive_from_no_log");
                    }
                    Some(false) => {}
                    None => out.bad_value("no_log"),
                },
                "become" => match as_bool(v) {
                    Some(true) => {
                        if !gate.privileged {
                            out.note("become_run_level");
                        }
                    }
                    Some(false) => {
                        if gate.privileged {
                            out.reasons.push(uncv("become_disabled", None));
                        }
                    }
                    None => out.bad_value("become"),
                },
                "become_user" => {
                    if as_str(v).as_deref() != Some("root") {
                        out.reasons.push(uncv("become_user_not_root", None));
                    }
                }
                "become_method" => {
                    if as_str(v).as_deref() != Some("sudo") {
                        out.bad_value("become_method");
                    }
                }
                "tags" => match as_str_or_list(v) {
                    Some(l) => {
                        if l.iter().any(|x| x == "never") {
                            out.reasons.push(uncv("tag_never", None));
                        } else {
                            out.note("tags_dropped");
                        }
                    }
                    None => out.bad_value("tags"),
                },
                "register" => out.reasons.push(part("register_not_converted", None)),
                "when" => match forms::os_condition(v) {
                    Some(_) if !gate.facts => out.reasons.push(uncv(
                        "conditional_not_converted",
                        Some("the play sets gather_facts: false"),
                    )),
                    Some((w, notes)) => {
                        for c in notes {
                            out.note(c);
                        }
                        when = Some(w);
                    }
                    None => out.reasons.push(uncv(
                        "conditional_not_converted",
                        Some("only comparisons of the OS family, the distribution or its major version with a literal are converted; write the condition as when: of the resource"),
                    )),
                },
                "until" | "retries" | "delay" => {
                    out.reasons.push(uncv("loop_not_converted", Some(k)))
                }
                "loop" | "loop_control" => {} // below
                k if k.starts_with("with_") => {}
                "rescue" | "always" => out.reasons.push(uncv("unsupported_keyword", Some(k))),
                other if !is_keyword(other) => {} // a module candidate: no_module / multiple_modules
                other => out.reasons.push(uncv("unsupported_keyword", Some(other))),
            }
        }
        let mut relabel = None;
        self.scope.used_play_var = false;
        let mut loop_failed = false;
        let loop_items = match self.scope.iterations(m) {
            Ok(l) => {
                if self.scope.used_play_var {
                    out.note("play_vars_resolved");
                }
                l
            }
            Err(why) => {
                loop_failed = true;
                if !out.reasons.iter().any(|r| r.code == "yaml_tag") {
                    out.reasons.push(uncv("loop_not_converted", Some(&why)));
                }
                None
            }
        };
        let canon = module
            .as_deref()
            .and_then(canonical_module)
            .filter(|c| *c != "firewalld" || self.firewalld);
        match (&module, canon) {
            (None, _) => out.reasons.push(uncv(no_module_code(m), None)),
            (Some(mm), None) => {
                let words = get(m, mm)
                    .and_then(|a| self.scope.resolve(a).ok())
                    .and_then(|a| selinux::restorecon_words(mm, &a));
                match words {
                    Some(w) => {
                        let plain = !out.failed() && notify.is_none() && loop_items.is_none();
                        relabel = plain
                            .then(|| self.relabel(&w, &when, play, section, &mut out))
                            .flatten();
                        if relabel.is_none() {
                            out.reasons
                                .push(uncv("unsupported_module", Some(selinux::RESTORECON_HINT)));
                        }
                    }
                    None => out
                        .reasons
                        .push(uncv("unsupported_module", module_hint(mm))),
                }
            }
            (Some(mm), Some(c)) => {
                let mv = get(m, mm);
                match mv {
                    Some(args @ Node::Map { tagged: false, .. }) => {
                        if !args.any_tagged() && !loop_failed {
                            self.module_task(c, args, notify, loop_items, &mut out);
                        }
                    }
                    Some(Node::Scalar {
                        style: Style::Plain,
                        text,
                        tagged: false,
                        ..
                    }) if classify_plain(text) == Plain::Null => {
                        out.reasons.push(uncv("arguments_not_a_map", None))
                    }
                    Some(Node::Scalar {
                        text,
                        tagged: false,
                        line,
                        ..
                    }) => match forms::key_value_arguments(text, *line) {
                        Some(args) => {
                            if !loop_failed {
                                self.module_task(c, &args, notify, loop_items, &mut out);
                            }
                        }
                        None => out.reasons.push(uncv("free_form_arguments", None)),
                    },
                    _ => {
                        if !mv.is_some_and(Node::any_tagged) {
                            out.reasons.push(uncv("arguments_not_a_map", None))
                        }
                    }
                }
            }
        }
        // Resolve notify against the converted handlers: by name, and every
        // handler that listens to it.
        let mut res = std::mem::take(&mut out.res);
        let mut dropped = false;
        for r in &mut res {
            r.when = when.clone();
            let mut to = Vec::new();
            for n in std::mem::take(&mut r.notify) {
                let named = self.handler_ids.get(&n).into_iter();
                let found: Vec<_> = named
                    .chain(self.listeners.get(&n).into_iter().flatten())
                    .collect();
                dropped |= found.is_empty() || found.iter().any(|h| h.is_none());
                for id in found.into_iter().flatten() {
                    if !to.contains(id) {
                        to.push(id.clone());
                    }
                }
            }
            r.notify = to;
        }
        if dropped {
            out.reasons.push(part("notify_dropped", None));
        }
        if res.iter().any(|r| !r.notify.is_empty()) {
            out.note("handler_runs_at_end_of_apply");
        }
        let mut ids = Vec::new();
        if !out.failed() && !res.is_empty() {
            // An implied resource an earlier one already declares.
            let mut kept: Vec<Res> = Vec::new();
            for r in std::mem::take(&mut res) {
                let known = r.implied
                    && self.res.values().flatten().chain(&kept).any(|e| {
                        e.claim == r.claim
                            && e.ty == r.ty
                            && (e.when.is_none() || e.when == r.when)
                            && r.with.iter().all(|w| e.with.contains(w))
                    });
                if !known {
                    kept.push(r);
                }
            }
            res = kept;
            // One object per resource in a recipe.
            let mut claims = BTreeSet::new();
            for r in &res {
                if let Some(earlier) = self.claim_owner.get(&r.claim) {
                    self.dup_earlier.insert(*earlier);
                }
                if self.claims.contains(&r.claim) || !claims.insert(r.claim.clone()) {
                    out.reasons
                        .push(uncv("duplicate_target", Some(claim_kind(&r.claim))));
                    break;
                }
            }
            if !out.failed() {
                let mut taken = BTreeSet::new();
                for r in &mut res {
                    let id = self.alloc(&format!("{}-{}", prefix(r.ty), slugify(&r.slug)), &taken);
                    taken.insert(id.clone());
                    r.id = id;
                    r.sensitive = sensitive;
                    r.depends_on = account_refs(r)
                        .iter()
                        .filter_map(|k| self.accounts.get(k).map(|d| d.id.clone()))
                        .chain(package_refs(&self.packages, r))
                        .collect();
                }
                let hs: Vec<Handler> = self.handlers.iter().map(|(_, h)| h.clone()).collect();
                for r in &res {
                    let mut set: Vec<Res> = Vec::new();
                    add_accounts(&self.accounts, &r.depends_on, &mut set);
                    set.extend(
                        self.packages
                            .iter()
                            .filter(|p| r.depends_on.contains(&p.id))
                            .cloned(),
                    );
                    let want: Vec<String> = set
                        .iter()
                        .map(|x| x.id.clone())
                        .chain([r.id.clone()])
                        .collect();
                    set.push(r.clone());
                    match self.checker.load(&mini_recipe(&set, &hs)) {
                        Ok((rs, _)) if rs == want => {}
                        Ok(_) => {
                            out.reasons
                                .push(uncv("sinter_validation_failed", Some("did not load back")));
                            break;
                        }
                        Err(e) => {
                            out.reasons
                                .push(uncv("sinter_validation_failed", Some(&loader_detail(&e))));
                            break;
                        }
                    }
                }
                if !out.failed() {
                    for r in &res {
                        self.ids.insert(r.id.clone());
                        self.claims.insert(r.claim.clone());
                        ids.push(r.id.clone());
                        let present = !is_absent(r);
                        // A skipped account would block what depends on it;
                        // Ansible goes on with the next task.
                        if matches!(r.ty, "user" | "group") && present && r.when.is_none() {
                            self.accounts.insert(r.claim.clone(), r.clone());
                        }
                        if r.ty == "package" && present {
                            self.packages.push(r.clone());
                        }
                    }
                }
            }
        }
        let accepted = !out.failed() && !ids.is_empty();
        let idx = self.push(Item {
            index: 0,
            kind: "task",
            play,
            section,
            line: t.line(),
            name: get(m, "name").and_then(clean_name),
            module,
            status: Status::Unconverted,
            ids,
            reasons: out.reasons,
            notes: out.notes,
        })?;
        if accepted {
            for r in &res {
                self.claim_owner.insert(r.claim.clone(), idx);
            }
            self.res.insert(idx, res);
        }
        if let Some(rule) = relabel {
            self.relabels.push((idx, rule));
        }
        Ok(())
    }

    /// A `restorecon` command right after the rule for its tree: the rule gets
    /// `relabel: true`. Returns the item of the rule.
    fn relabel(
        &mut self,
        words: &[String],
        when: &Option<String>,
        play: usize,
        section: &str,
        out: &mut Out,
    ) -> Option<usize> {
        let (tree, one_fs) = selinux::restorecon_tree(words)?;
        let idx = self.items.len();
        let before = self.items.last()?;
        if before.play != play || before.section != section {
            return None;
        }
        let rule = self.res.get(&idx)?.last()?;
        if rule.when != *when {
            return None;
        }
        let new = selinux::with_relabel(rule, &tree)?;
        // Sinter does not relabel a whole tree of the system.
        let one = Res {
            depends_on: Vec::new(),
            notify: Vec::new(),
            ..new.clone()
        };
        self.checker.load(&mini_recipe(&[one], &[])).ok()?;
        *self.res.get_mut(&idx)?.last_mut()? = new;
        out.note("selinux_relabel_in_rule");
        if !one_fs {
            out.reasons.push(part(
                "selinux_relabel_one_file_system",
                Some("Sinter's relabel stays on the file system of the tree (restorecon -x); the command also goes into file systems mounted below it"),
            ));
        }
        Some(idx)
    }
}

fn is_absent(r: &Res) -> bool {
    r.with
        .iter()
        .any(|(k, v)| *k == "state" && *v == V::S("absent".into()))
}

/// The accounts a resource names: `user:<owner>`, `group:<group>`, and for a
/// user its primary and supplementary groups. In declaration order, unique.
fn account_refs(r: &Res) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |k: String| {
        if !out.contains(&k) {
            out.push(k)
        }
    };
    for (k, v) in &r.with {
        match (r.ty, *k, v) {
            ("file" | "directory" | "ini_file" | "file_merge", "owner", V::S(n)) => {
                add(format!("user:{}", n))
            }
            ("file" | "directory" | "ini_file" | "file_merge" | "user", "group", V::S(n)) => {
                add(format!("group:{}", n))
            }
            ("user", "groups", V::L(l)) => {
                for g in l {
                    if let V::S(n) = g {
                        add(format!("group:{}", n));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// The earlier packages a service may come from: without them `plan` on a new
/// host fails because the unit does not exist yet. The package with the name of
/// the unit, else all of them. A package with another condition than the
/// service is left out: skipped, it would block the service.
fn package_refs(packages: &[Res], r: &Res) -> Vec<String> {
    if r.ty != "service" {
        return Vec::new();
    }
    let usable = || {
        packages
            .iter()
            .filter(|p| p.when.is_none() || p.when == r.when)
    };
    let unit = r.claim.trim_start_matches("service:");
    let name = format!("package:{}", unit.trim_end_matches(".service"));
    match usable().find(|p| p.claim == name) {
        Some(p) => vec![p.id.clone()],
        None => usable().map(|p| p.id.clone()).collect(),
    }
}

/// The accounts `ids` name and those they depend on in turn, each once and
/// after its own dependencies.
fn add_accounts(accounts: &BTreeMap<String, Res>, ids: &[String], set: &mut Vec<Res>) {
    for id in ids {
        if set.iter().any(|s| s.id == *id) {
            continue;
        }
        if let Some(a) = accounts.values().find(|a| a.id == *id) {
            add_accounts(accounts, &a.depends_on, set);
            set.push(a.clone());
        }
    }
}

fn claim_kind(c: &str) -> &str {
    c.split(':').next().unwrap_or("object")
}

/// The loader message without anything that could be a long value.
fn loader_detail(e: &str) -> String {
    let s = crate::diff::sanitize_line(e);
    if s.chars().count() > 300 {
        let mut t: String = s.chars().take(300).collect();
        t.push('…');
        t
    } else {
        s
    }
}

fn no_module_code(m: &[(String, Node)]) -> &'static str {
    let n = m.iter().filter(|(k, _)| !is_keyword(k)).count();
    if n > 1 {
        "multiple_modules"
    } else {
        "no_module"
    }
}

/// The kind of a task entry and its module key (when exactly one).
fn classify_task(m: &[(String, Node)]) -> (&'static str, Option<String>) {
    if get(m, "block").is_some() {
        return ("block", None);
    }
    if let Some((k, _)) = m.iter().find(|(k, _)| INCLUDE_KEYS.contains(&k.as_str())) {
        return ("include", Some(k.clone()));
    }
    let mods: Vec<&String> = m
        .iter()
        .map(|(k, _)| k)
        .filter(|k| !is_keyword(k) && !matches!(k.as_str(), "rescue" | "always"))
        .collect();
    if mods.len() == 1 {
        ("task", Some(mods[0].clone()))
    } else {
        ("task", None)
    }
}

/// The entries of a task list (`None` or null: empty). A task that is not a
/// mapping, or a list that is not a list, is input the converter refuses.
fn tasks_of<'a>(list: Option<&'a Node>, section: &str) -> Result<Vec<&'a Node>> {
    let items = match list {
        None => return Ok(Vec::new()),
        Some(Node::Scalar { style: Style::Plain, text, tagged: false, .. })
            if classify_plain(text) == Plain::Null =>
        {
            return Ok(Vec::new())
        }
        Some(n) => n.as_seq().ok_or_else(|| {
            SinterError::schema(format!(
                "convert ansible: {} (line {}) is not a list; not a playbook the converter can read",
                section,
                n.line()
            ))
        })?,
    };
    for t in items {
        if t.as_map().is_none() {
            return Err(SinterError::schema(format!(
                "convert ansible: an entry of {} (line {}) is not a mapping; not a playbook the converter can read",
                section,
                t.line()
            )));
        }
    }
    Ok(items.iter().collect())
}

/// Play-level checks (design §4.1): fail-closed reason and notes.
fn play_gate(
    m: &[(String, Node)],
    play: usize,
    notes: &mut Vec<(usize, &'static str, String)>,
) -> PlayGate {
    let mut reason: Option<Reason> = None;
    let mut set = |r: Reason| {
        if reason.is_none() {
            reason = Some(r);
        }
    };
    let mut privileged = false;
    let mut facts = true;
    for (k, v) in m {
        if v.any_tagged()
            && !matches!(
                k.as_str(),
                "tasks" | "pre_tasks" | "post_tasks" | "handlers" | "roles"
            )
        {
            set(uncv("yaml_tag", Some(k)));
            continue;
        }
        match k.as_str() {
            "become" => match as_bool(v) {
                Some(b) => privileged = b,
                None => set(uncv("play_keyword_unsupported", Some("become"))),
            },
            "become_user" => {
                if as_str(v).as_deref() != Some("root") {
                    set(uncv("become_user_not_root", None));
                }
            }
            "become_method" => {
                if as_str(v).as_deref() != Some("sudo") {
                    set(uncv("play_keyword_unsupported", Some("become_method")));
                }
            }
            "vars" => {
                if let Some(vm) = v.as_map() {
                    if vm.iter().any(|(n, _)| n.starts_with("ansible_")) {
                        set(uncv("play_keyword_unsupported", Some("vars with ansible_ names")));
                    }
                } else if !(matches!(v, Node::Scalar { style: Style::Plain, text, .. } if classify_plain(text) == Plain::Null)) {
                    set(uncv("play_keyword_unsupported", Some("vars")));
                }
                notes.push((play, "vars_not_converted", "Play vars did not become recipe variables: a plain reference to a literal one was replaced by its value, and a task that needs any other is unconverted.".into()));
            }
            "vars_files" => notes.push((play, "vars_files_not_converted", "vars_files were not read.".into())),
            "remote_user" => notes.push((play, "remote_user_not_converted", "remote_user was not converted; give --user to plan/apply/audit.".into())),
            "tags" => notes.push((play, "play_tags_dropped", "Play tags were dropped; Sinter has no tags.".into())),
            "gather_facts" => facts = as_bool(v) == Some(true),
            "hosts" => notes.push((play, "hosts_not_converted", "hosts was not converted to targets; run with --host or add targets for an inventory.".into())),
            k if PLAY_NOTED.contains(&k) => {}
            other => set(uncv("play_keyword_unsupported", Some(other))),
        }
    }
    if privileged {
        notes.push((
            play,
            "run_with_sudo",
            "The play uses become: run sinter plan, apply and audit with --sudo.".into(),
        ));
    } else {
        notes.push((play, "run_without_become", "The play does not use become: Ansible ran the tasks as the connecting user. Run Sinter as that user without --sudo, or check the owner of files it creates.".into()));
    }
    PlayGate {
        reason,
        privileged,
        facts,
    }
}

/// Convert one playbook (design §3–§7). `check_dir` receives a private
/// temporary directory for the loader checks; it is removed again. No
/// controller file is looked up: a `copy` with `src` is unconverted
/// (`copy_src_not_resolved`); see [`convert_with`].
pub fn convert(
    source_name: &str,
    input: &[u8],
    recipe_name: &str,
    report_name: &str,
    check_dir: &Path,
) -> Result<Conversion> {
    convert_with(
        source_name,
        input,
        recipe_name,
        report_name,
        check_dir,
        None,
    )
}

/// [`convert`] with the directories a `copy src` is resolved against
/// (design §5.2). Only the file a `src` names is looked at (its kind and
/// whether it starts with an Ansible Vault header); nothing else is read.
pub fn convert_with(
    source_name: &str,
    input: &[u8],
    recipe_name: &str,
    report_name: &str,
    check_dir: &Path,
    ctl: Option<Controller>,
) -> Result<Conversion> {
    convert_with_plugin(
        source_name,
        input,
        recipe_name,
        report_name,
        check_dir,
        ctl,
        None,
    )
}

/// [`convert_with`]; with `plugins` (`--firewalld-plugin`) the tasks of the
/// `firewalld` module become resources of the first-party plugin (design
/// §5.23), which must be installed there: the recipe is checked with it.
pub fn convert_with_plugin(
    source_name: &str,
    input: &[u8],
    recipe_name: &str,
    report_name: &str,
    check_dir: &Path,
    ctl: Option<Controller>,
    plugins: Option<PluginContext>,
) -> Result<Conversion> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(SinterError::schema(format!(
            "convert ansible: the playbook is larger than {} bytes",
            MAX_INPUT_BYTES
        )));
    }
    let text = std::str::from_utf8(input)
        .map_err(|_| SinterError::schema("convert ansible: the playbook is not valid UTF-8"))?;
    if text.contains('\0') {
        return Err(SinterError::schema(
            "convert ansible: the playbook contains a NUL byte",
        ));
    }
    let root =
        ayaml::parse(text).map_err(|e| SinterError::schema(format!("convert ansible: {}", e)))?;
    let entries = match root.as_seq() {
        Some(s) if !s.is_empty() => s,
        _ => {
            return Err(SinterError::schema(
                "convert ansible: the file is not a playbook (a non-empty list of plays)",
            ))
        }
    };
    let firewalld = plugins.is_some();
    let mut checker = Checker::new(check_dir, plugins.unwrap_or_default())?;
    if firewalld {
        let empty = format!("version: 1\n{}resources: []\n", firewalld::plugins_block());
        checker.load(&empty).map_err(|e| {
            let (id, version) = firewalld::PLUGIN;
            SinterError::schema(format!(
                "--firewalld-plugin: the recipe is checked with the plugin {id}@{version}, which cannot be used here: {}. Install it first: sinter plugin install {id}@{version} (nothing was written)",
                loader_detail(&e)
            ))
        })?;
    }
    let mut w = Walk {
        file: source_name.to_string(),
        items: Vec::new(),
        res: BTreeMap::new(),
        handlers: Vec::new(),
        handler_ids: BTreeMap::new(),
        listeners: BTreeMap::new(),
        ids: BTreeSet::new(),
        claims: BTreeSet::new(),
        accounts: BTreeMap::new(),
        packages: Vec::new(),
        claim_owner: BTreeMap::new(),
        dup_earlier: BTreeSet::new(),
        checker: &mut checker,
        play_notes: Vec::new(),
        ctl,
        scope: vars::Scope::default(),
        firewalld,
        blocks: Vec::new(),
        relabels: Vec::new(),
    };
    let mut play_no = 0usize;
    let mut converted_play = false;
    for e in entries {
        let m = e.as_map().ok_or_else(|| {
            SinterError::schema(format!(
                "convert ansible: the entry at line {} is not a play; not a playbook",
                e.line()
            ))
        })?;
        if let Some((k, _)) = m
            .iter()
            .find(|(k, _)| IMPORT_PLAYBOOK_KEYS.contains(&k.as_str()) || k == "include")
        {
            w.push(Item {
                index: 0,
                kind: "import_playbook",
                play: 0,
                section: "playbook",
                line: e.line(),
                name: get(m, "name").and_then(clean_name),
                module: Some(k.clone()),
                status: Status::Unconverted,
                ids: Vec::new(),
                reasons: vec![uncv("import_playbook_not_followed", None)],
                notes: Vec::new(),
            })?;
            continue;
        }
        if get(m, "hosts").is_none() {
            return Err(SinterError::schema(format!(
                "convert ansible: the entry at line {} has no hosts; the file is not a playbook (a role's task list is not converted)",
                e.line()
            )));
        }
        play_no += 1;
        if converted_play {
            let r = uncv("additional_play", None);
            w.list_unconverted(get(m, "pre_tasks"), play_no, "pre_tasks", &r)?;
            w.roles(get(m, "roles"), play_no, Some(&r))?;
            w.list_unconverted(get(m, "tasks"), play_no, "tasks", &r)?;
            w.list_unconverted(get(m, "post_tasks"), play_no, "post_tasks", &r)?;
            w.list_unconverted(get(m, "handlers"), play_no, "handlers", &r)?;
            relabel_handlers(&mut w.items, play_no);
            continue;
        }
        converted_play = true;
        let gate = play_gate(m, play_no, &mut w.play_notes);
        w.scope = vars::Scope::of_play(m, !w.items.is_empty());
        let handler_items = w.handlers(get(m, "handlers"), play_no, &gate)?;
        w.tasks(get(m, "pre_tasks"), play_no, "pre_tasks", &gate)?;
        w.roles(get(m, "roles"), play_no, gate.reason.as_ref())?;
        w.tasks(get(m, "tasks"), play_no, "tasks", &gate)?;
        w.tasks(get(m, "post_tasks"), play_no, "post_tasks", &gate)?;
        for it in handler_items {
            let ids = it.ids.clone();
            let idx = w.push(it)?;
            for (slot, h) in w.handlers.iter_mut() {
                if ids.contains(&h.id) {
                    *slot = idx;
                }
            }
        }
    }
    if play_no == 0 {
        return Err(SinterError::schema(
            "convert ansible: the file holds no play with hosts; nothing to convert",
        ));
    }
    let file = w.file.clone();
    let mut items = std::mem::take(&mut w.items);
    let mut res = std::mem::take(&mut w.res);
    let handlers = std::mem::take(&mut w.handlers);
    let mut play_notes = std::mem::take(&mut w.play_notes);
    let dup_earlier = std::mem::take(&mut w.dup_earlier);
    let blocks = std::mem::take(&mut w.blocks);
    let relabels = std::mem::take(&mut w.relabels);
    drop(w);
    // An object several tasks declare is not converted at all: the earlier
    // task's resource would declare a state the playbook does not end with.
    for k in dup_earlier {
        res.remove(&k);
        if let Some(it) = items.get_mut(k - 1) {
            it.reasons.push(uncv(
                "duplicate_target",
                Some("declared again by a later task"),
            ));
            it.status = Status::Unconverted;
            it.ids.clear();
        }
    }
    let digest = hex(&Sha256::digest(input));
    let hs: Vec<Handler> = handlers.iter().map(|(_, h)| h.clone()).collect();

    // Each resource loaded alone; together they can still conflict (for
    // example a file on the path a sysctl resource owns). Then accumulate in
    // order and take out every item whose resources do not load with the
    // ones before it.
    let all: Vec<Res> = res.values().flatten().cloned().collect();
    let all_ids: Vec<String> = all.iter().map(|r| r.id.clone()).collect();
    let together = matches!(checker.load(&mini_recipe(&all, &hs)), Ok((r, _)) if r == all_ids);
    if !together {
        let mut acc: Vec<Res> = Vec::new();
        let keys: Vec<usize> = res.keys().copied().collect();
        for k in keys {
            let mut trial = acc.clone();
            trial.extend(res.get(&k).cloned().unwrap_or_default());
            let want: Vec<String> = trial.iter().map(|r| r.id.clone()).collect();
            match checker.load(&mini_recipe(&trial, &hs)) {
                Ok((r, _)) if r == want => acc = trial,
                other => {
                    res.remove(&k);
                    if let Some(it) = items.get_mut(k - 1) {
                        let detail = match other {
                            Err(e) => format!(
                                "conflicts with an earlier converted resource: {}",
                                loader_detail(&e)
                            ),
                            Ok(_) => "conflicts with an earlier converted resource".to_string(),
                        };
                        it.reasons
                            .push(uncv("sinter_validation_failed", Some(&detail)));
                        it.status = Status::Unconverted;
                        it.ids.clear();
                    }
                }
            }
        }
    }

    // A restorecon command is converted only together with its rule.
    for (item, rule) in relabels {
        if !res.contains_key(&rule) {
            let it = &mut items[item - 1];
            it.reasons
                .push(uncv("unsupported_module", Some(selinux::RESTORECON_HINT)));
            it.status = Status::Unconverted;
        }
    }

    let mut types: Vec<&str> = res
        .values()
        .flatten()
        .map(|r| r.ty)
        .filter(|t| firewalld::is_plugin_type(t))
        .collect();
    types.sort_unstable();
    types.dedup();
    if let (false, Some(play)) = (
        types.is_empty(),
        items.iter().map(|i| i.play).find(|p| *p > 0),
    ) {
        play_notes.push((
            play,
            "firewalld_plugin_needed",
            format!(
                "The recipe needs the plugin {}@{} on the controller; plan and apply also need its permission to change: sinter plugin install {}@{} --allow-mutate-for {}.",
                firewalld::PLUGIN.0, firewalld::PLUGIN.1, firewalld::PLUGIN.0, firewalld::PLUGIN.1,
                types.join(",")
            ),
        ));
    }

    // A block is as complete as its tasks (inner blocks come first).
    for (block, last) in blocks {
        let inside = &items[block..last];
        if inside.iter().all(|i| i.status == Status::Converted) {
            continue;
        }
        let none = inside.iter().all(|i| i.status == Status::Unconverted);
        let b = &mut items[block - 1];
        b.status = if none {
            b.reasons.push(uncv("block_tasks_incomplete", None));
            Status::Unconverted
        } else {
            b.reasons.push(part("block_tasks_incomplete", None));
            Status::Partial
        };
    }

    let counts = Counts {
        items: items.len(),
        converted: items
            .iter()
            .filter(|i| i.status == Status::Converted)
            .count(),
        partial: items.iter().filter(|i| i.status == Status::Partial).count(),
        unconverted: items
            .iter()
            .filter(|i| i.status == Status::Unconverted)
            .count(),
    };
    let complete = counts.partial == 0 && counts.unconverted == 0;
    let recipe = render_recipe(
        &file,
        &digest,
        report_name,
        &items,
        &res,
        &handlers,
        &play_notes,
        counts,
        complete,
    );

    // The whole recipe must load and give exactly the generated ids.
    let want_res: Vec<String> = res.values().flatten().map(|r| r.id.clone()).collect();
    let want_h: Vec<String> = handlers.iter().map(|(_, h)| h.id.clone()).collect();
    match checker.load(&recipe) {
        Ok((r, h)) if r == want_res && h == want_h => {}
        Ok(_) => {
            return Err(SinterError::apply(
                "convert ansible: the generated recipe does not load back to the converted resources (a converter defect); nothing was written",
            ))
        }
        Err(e) => {
            return Err(SinterError::apply(format!(
                "convert ansible: the generated recipe does not load ({}) (a converter defect); nothing was written",
                loader_detail(&e)
            )))
        }
    }
    let recipe_sha = hex(&Sha256::digest(recipe.as_bytes()));
    let report = render_report(
        &file,
        &digest,
        recipe_name,
        &recipe_sha,
        &items,
        &play_notes,
        counts,
        complete,
    );
    Ok(Conversion {
        recipe,
        report,
        items,
        counts,
        complete,
    })
}

/// Handler entries of an additional play are listed as handlers.
fn relabel_handlers(items: &mut [Item], play: usize) {
    for it in items
        .iter_mut()
        .filter(|i| i.play == play && i.section == "handlers" && i.kind == "task")
    {
        it.kind = "handler";
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn item_head(file: &str, it: &Item) -> String {
    let mut s = format!("[{}] {}:{} {}", it.index, file, it.line, it.kind);
    if let Some(n) = &it.name {
        s.push_str(&format!(" {}", q(n)));
    }
    if let Some(m) = &it.module {
        s.push_str(&format!(" ({})", crate::diff::sanitize_line(m)));
    }
    s
}

fn reason_list(it: &Item) -> String {
    it.reasons
        .iter()
        .map(|r| match &r.detail {
            Some(d) => format!("{} ({})", r.code, d),
            None => r.code.to_string(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[allow(clippy::too_many_arguments)]
fn render_recipe(
    file: &str,
    digest: &str,
    report_name: &str,
    items: &[Item],
    res: &BTreeMap<usize, Vec<Res>>,
    handlers: &[(usize, Handler)],
    play_notes: &[(usize, &'static str, String)],
    c: Counts,
    complete: bool,
) -> String {
    let mut o = String::new();
    o.push_str("# Candidate Sinter recipe converted from an Ansible playbook by `sinter convert ansible`.\n");
    o.push_str("# NOT APPLIED and nothing was contacted. Review it, run `sinter validate`, then\n");
    o.push_str("# `sinter plan` against a test host, before any apply.\n");
    o.push_str(&format!(
        "# Source: {} (sha256 {})\n",
        crate::diff::sanitize_line(file),
        digest
    ));
    o.push_str(&format!(
        "# Report: {}\n",
        crate::diff::sanitize_line(report_name)
    ));
    if complete {
        o.push_str(&format!(
            "# Result: COMPLETE: all {} items converted.\n",
            c.items
        ));
    } else {
        o.push_str(&format!(
            "# Result: INCOMPLETE: {} converted, {} partial, {} unconverted of {} items. This recipe does NOT do everything the playbook does.\n",
            c.converted, c.partial, c.unconverted, c.items
        ));
    }
    for (p, _, text) in play_notes {
        o.push_str(&format!("# Play {}: {}\n", p, text));
    }
    o.push_str("version: 1\n");
    if res
        .values()
        .flatten()
        .any(|r| firewalld::is_plugin_type(r.ty))
    {
        o.push_str(&firewalld::plugins_block());
    }
    let any_res = res.values().any(|v| !v.is_empty());
    o.push_str(if any_res {
        "resources:\n"
    } else {
        "resources: []\n"
    });
    let handler_items: BTreeSet<usize> = handlers.iter().map(|(i, _)| *i).collect();
    for it in items {
        if handler_items.contains(&it.index) {
            continue;
        }
        let status = it.status.as_str().to_ascii_uppercase();
        let mut line = format!("  # {} {}", item_head(file, it), status);
        if !it.reasons.is_empty() {
            line.push_str(&format!(": {}", reason_list(it)));
        }
        o.push_str(&line);
        o.push('\n');
        if let Some(rs) = res.get(&it.index) {
            for r in rs {
                render_res(r, &mut o);
            }
        }
    }
    if !handlers.is_empty() {
        o.push_str("handlers:\n");
        for (idx, h) in handlers {
            if let Some(it) = items.iter().find(|i| i.index == *idx) {
                o.push_str(&format!(
                    "  # {} {}\n",
                    item_head(file, it),
                    it.status.as_str().to_ascii_uppercase()
                ));
            }
            render_handler(h, &mut o);
        }
    }
    o
}

#[allow(clippy::too_many_arguments)]
fn render_report(
    file: &str,
    digest: &str,
    recipe_name: &str,
    recipe_sha: &str,
    items: &[Item],
    play_notes: &[(usize, &'static str, String)],
    c: Counts,
    complete: bool,
) -> String {
    let kinds = |k: &str| items.iter().filter(|i| i.kind == k).count();
    let items_j: Vec<J> = items
        .iter()
        .map(|it| {
            json!({
                "index": it.index,
                "kind": it.kind,
                "play": it.play,
                "section": it.section,
                "line": it.line,
                "name": it.name,
                "module": it.module.as_deref().map(crate::diff::sanitize_line),
                "status": it.status.as_str(),
                "ids": it.ids,
                "reasons": it.reasons.iter().map(|r| json!({
                    "code": r.code,
                    "detail": r.detail,
                    "effect": if r.unconverted { "unconverted" } else { "partial" },
                })).collect::<Vec<_>>(),
                "notes": it.notes.iter().map(|n| json!({"code": n, "text": note_text(n)})).collect::<Vec<_>>(),
            })
        })
        .collect();
    let doc = json!({
        "schema": REPORT_SCHEMA,
        "source": {"file": crate::diff::sanitize_line(file), "sha256": digest},
        "recipe": crate::diff::sanitize_line(recipe_name),
        "recipe_sha256": recipe_sha,
        "complete": complete,
        "summary": {
            "items": c.items,
            "converted": c.converted,
            "partial": c.partial,
            "unconverted": c.unconverted,
            // Four questions, never added up (v1.25.0): the converter answers
            // the first two only.
            "levels": {
                "written": c.converted + c.partial,
                "same_meaning": c.converted,
                "purpose_reached": "not_checked",
                "confirmed_on_host": "not_checked",
            },
            "kinds": {
                "task": kinds("task"),
                "handler": kinds("handler"),
                "block": kinds("block"),
                "include": kinds("include"),
                "role": kinds("role"),
                "import_playbook": kinds("import_playbook"),
            },
        },
        "validation": "passed",
        "play_notes": play_notes.iter().map(|(p, code, text)| json!({"play": p, "code": code, "text": text})).collect::<Vec<_>>(),
        "items": items_j,
        "semantic_notes": SEMANTIC_NOTES.iter().map(|(c, t)| json!({"code": c, "text": t})).collect::<Vec<_>>(),
        "next_steps": [
            format!("sinter validate {}", crate::diff::sanitize_line(recipe_name)),
            "sinter plan <recipe> --host <test host> (add --sudo when the play used become); review every change".to_string(),
            "convert or rewrite every partial and unconverted item by hand before relying on the recipe".to_string(),
            "sinter apply, then sinter audit".to_string(),
        ],
    });
    let mut s = serde_json::to_string_pretty(&doc).unwrap_or_default();
    s.push('\n');
    s
}
