//! `sinter convert ansible` (v1.22.0 track F, design
//! `docs/design/v1.22.0/ansible-convert.md`): convert an Ansible playbook into
//! a candidate Sinter recipe and a conversion report.
//!
//! Local input only. Nothing is contacted, run or evaluated (no Ansible, no
//! Jinja2, no Python, no network, no AI service). Both outputs are new files
//! (mode 0600) and nothing is ever overwritten. The report is written first,
//! because it is what says the recipe is incomplete.

pub mod ansible;
pub mod ayaml;

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::error::{Result, SinterError};

#[derive(clap::Args, Debug)]
pub struct ConvertArgs {
    #[command(subcommand)]
    pub command: ConvertCommand,
}

#[derive(clap::Subcommand, Debug)]
pub enum ConvertCommand {
    /// Convert an Ansible playbook into a candidate recipe (offline).
    ///
    /// Reads one local playbook (at most 1 MiB, one YAML document, no
    /// anchors or aliases) and converts the tasks and handlers of its first
    /// play that map onto a built-in resource with the same meaning:
    /// package/apt/dnf/yum, copy (content, or src looked up beside the
    /// playbook), file (directory, link, touch, absent), service/systemd,
    /// user, group, sysctl, ini_file, lineinfile/blockinfile (file_merge),
    /// hostname, timezone, modprobe/kernel_blacklist, seboolean, yum_repository and
    /// dnf @module:stream. Every other task, handler,
    /// block, include, role and import is listed in the report with a reason
    /// code; nothing is dropped silently and nothing becomes a `command`
    /// resource. Jinja2 is never evaluated, no include or role is read, and
    /// no host is contacted. The recipe is checked with Sinter's recipe
    /// loader before it is written. Exit: 0 everything converted, 2 invalid
    /// input or output refused (nothing written), 4 written but incomplete
    /// (INCOMPLETE CONVERSION on stderr: some items are partial or
    /// unconverted), 5 a file could not be written or the generated recipe
    /// did not load (the message says what was written).
    Ansible(AnsibleArgs),
}

#[derive(clap::Args, Debug)]
pub struct AnsibleArgs {
    /// The playbook (a YAML file with a list of plays).
    pub playbook: PathBuf,
    /// New file for the candidate recipe (must not exist).
    #[arg(short = 'o', long, value_name = "PATH")]
    pub output: PathBuf,
    /// New file for the JSON report (default: <output>.convert.json; must not exist).
    #[arg(long, value_name = "PATH")]
    pub report: Option<PathBuf>,
    /// Convert tasks of the firewalld module into resources of the first-party
    /// plugin firewalld 0.3.0. The plugin must be installed on this controller
    /// (`sinter plugin install firewalld@0.3.0`); the recipe loads only where
    /// it is. Without this option such tasks are reported as unconverted.
    #[arg(long)]
    pub firewalld_plugin: bool,
    /// The plugin root to look in, as for `sinter plan`.
    #[arg(long, value_name = "DIR", requires = "firewalld_plugin")]
    pub plugin_root: Option<PathBuf>,
}

/// The default report path: `<output>.convert.json`.
pub fn report_path(out: &Path) -> PathBuf {
    let mut s = out.as_os_str().to_os_string();
    s.push(".convert.json");
    PathBuf::from(s)
}

fn shown(p: &Path) -> String {
    crate::diff::sanitize_line(&p.display().to_string())
}

fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// An output must not exist, its name must be printable ASCII without a
/// leading dot, and its directory must be a real directory owned by this
/// account and not writable by group or others. Returns the directory.
fn check_output(p: &Path, what: &str) -> Result<PathBuf> {
    let name_ok = p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        !n.is_empty() && !n.starts_with('.') && n.bytes().all(|b| (0x21..0x7f).contains(&b))
    });
    if !name_ok {
        return Err(SinterError::schema(format!(
            "{}: the file name must be printable ASCII without spaces and must not start with a dot",
            what
        )));
    }
    match std::fs::symlink_metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => {
            return Err(SinterError::schema(format!(
                "{}: {} already exists (convert never overwrites; choose a new name)",
                what,
                shown(p)
            )))
        }
    }
    let parent = match p.parent() {
        Some(x) if !x.as_os_str().is_empty() => x.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let m = std::fs::symlink_metadata(&parent).map_err(|e| {
        SinterError::schema(format!(
            "{}: the directory {} cannot be used: {}",
            what,
            shown(&parent),
            e.kind()
        ))
    })?;
    if !m.file_type().is_dir() || m.uid() != euid() || m.mode() & 0o022 != 0 {
        return Err(SinterError::schema(format!(
            "{}: the directory {} must be a real directory owned by this account and not writable by group or others",
            what,
            shown(&parent)
        )));
    }
    Ok(parent)
}

/// Read the playbook: a regular file (a final symbolic link is not
/// followed), at most [`ansible::MAX_INPUT_BYTES`] bytes.
pub fn read_input(p: &Path) -> Result<Vec<u8>> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .map_err(|e| {
            SinterError::schema(format!(
                "convert ansible: cannot open the playbook {}: {}",
                shown(p),
                e.kind()
            ))
        })?;
    let m = f.metadata().map_err(|e| {
        SinterError::schema(format!(
            "convert ansible: cannot read the playbook: {}",
            e.kind()
        ))
    })?;
    if !m.file_type().is_file() {
        return Err(SinterError::schema(format!(
            "convert ansible: the playbook {} is not a regular file",
            shown(p)
        )));
    }
    if m.len() > ansible::MAX_INPUT_BYTES as u64 {
        return Err(SinterError::schema(format!(
            "convert ansible: the playbook is larger than {} bytes",
            ansible::MAX_INPUT_BYTES
        )));
    }
    let mut buf = Vec::new();
    f.take(ansible::MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            SinterError::schema(format!(
                "convert ansible: cannot read the playbook: {}",
                e.kind()
            ))
        })?;
    if buf.len() > ansible::MAX_INPUT_BYTES {
        return Err(SinterError::schema(format!(
            "convert ansible: the playbook is larger than {} bytes",
            ansible::MAX_INPUT_BYTES
        )));
    }
    Ok(buf)
}

fn out_err(e: std::io::Error) -> SinterError {
    SinterError::apply(format!("output error: {}", e))
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "playbook".to_string())
}

pub fn run(args: ConvertArgs, out: &mut dyn Write, err: &mut dyn Write) -> Result<u8> {
    match args.command {
        ConvertCommand::Ansible(a) => run_ansible(&a, out, err),
    }
}

fn run_ansible(a: &AnsibleArgs, out: &mut dyn Write, err: &mut dyn Write) -> Result<u8> {
    let report = a.report.clone().unwrap_or_else(|| report_path(&a.output));
    if report == a.output {
        return Err(SinterError::schema(
            "--report: must be another file than --output",
        ));
    }
    let parent = check_output(&a.output, "--output")?;
    check_output(&report, "--report")?;
    let input = read_input(&a.playbook)?;
    // `copy src` is looked up beside the playbook, as Ansible does, and
    // named relative to the recipe. When either directory cannot be made
    // canonical, no controller file is looked up (such a task is then
    // unconverted, `copy_src_not_resolved`).
    let dir_of = |p: &Path| match p.parent() {
        Some(x) if !x.as_os_str().is_empty() => x.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let ctl = match (
        std::fs::canonicalize(dir_of(&a.playbook)),
        std::fs::canonicalize(&parent),
    ) {
        (Ok(playbook_dir), Ok(recipe_dir)) => Some(ansible::Controller {
            playbook_dir,
            recipe_dir,
        }),
        _ => None,
    };
    let plugins = a
        .firewalld_plugin
        .then(|| crate::plugin::PluginContext::controller(a.plugin_root.as_deref()));
    let c = ansible::convert_with_plugin(
        &file_name(&a.playbook),
        &input,
        &file_name(&a.output),
        &file_name(&report),
        &parent,
        ctl,
        plugins,
    )?;
    // Checked again just before publication; `publish_new` never replaces.
    check_output(&a.output, "--output")?;
    check_output(&report, "--report")?;
    crate::securefile::publish_new(&report, c.report.as_bytes(), 0o600).map_err(|e| {
        SinterError::apply(format!(
            "convert ansible: the report {} was not written ({}); nothing was written",
            shown(&report),
            e.kind()
        ))
    })?;
    crate::securefile::publish_new(&a.output, c.recipe.as_bytes(), 0o600).map_err(|e| {
        SinterError::apply(format!(
            "convert ansible: the recipe {} was not written ({}); the report {} was written and stays",
            shown(&a.output),
            e.kind(),
            shown(&report)
        ))
    })?;
    let n = c.counts;
    writeln!(
        out,
        "convert ansible: {} items: {} converted, {} partial, {} unconverted",
        n.items, n.converted, n.partial, n.unconverted
    )
    .map_err(out_err)?;
    writeln!(
        out,
        "convert ansible: recipe written to {} (checked with the recipe loader; not applied)",
        shown(&a.output)
    )
    .map_err(out_err)?;
    writeln!(out, "convert ansible: report written to {}", shown(&report)).map_err(out_err)?;
    let src = file_name(&a.playbook);
    for it in c
        .items
        .iter()
        .filter(|i| i.status != ansible::Status::Converted)
    {
        let reasons: Vec<String> = it
            .reasons
            .iter()
            .map(|r| match &r.detail {
                Some(d) => format!("{} ({})", r.code, crate::diff::sanitize_line(d)),
                None => r.code.to_string(),
            })
            .collect();
        writeln!(
            out,
            "  {} {}:{} {}{}: {}",
            it.status.as_str(),
            crate::diff::sanitize_line(&src),
            it.line,
            it.kind,
            it.name
                .as_ref()
                .map(|n| format!(" {}", crate::discover::quote(n)))
                .unwrap_or_default(),
            reasons.join(", ")
        )
        .map_err(out_err)?;
    }
    writeln!(
        out,
        "next: sinter validate {}; then sinter plan against a test host and review before apply (no host was asked: whether the recipe reaches the purpose of the playbook shows only there)",
        shown(&a.output)
    )
    .map_err(out_err)?;
    if c.complete {
        Ok(0)
    } else {
        writeln!(
            err,
            "INCOMPLETE CONVERSION: {} of {} items are partial or unconverted; the recipe does not do everything the playbook does (see {})",
            n.partial + n.unconverted,
            n.items,
            shown(&report)
        )
        .map_err(out_err)?;
        Ok(4)
    }
}
