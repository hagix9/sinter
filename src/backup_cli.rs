//! `sinter backup list` and `sinter backup restore` (DESIGN §40.13): the
//! command line, what is shown, and the question. The work is
//! [`sinter::backup_restore`].

use clap::{Args, Subcommand};
use sinter::approval_mode::{self as am, Mode as Approval};
use sinter::backup_restore::{self as br, Outcome, Place, Preview, Request, StoredCopy};
use sinter::diff::sanitize_line;
use sinter::engine::{Mode, RunOptions, TargetSpec};
use sinter::error::{Result, SinterError};
use sinter::project::{load_project, ProjectFile};
use sinter::sshconfig::TargetRequest;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;

#[derive(Args, Debug)]
pub struct BackupArgs {
    #[command(subcommand)]
    command: BackupCommand,
}

#[derive(Subcommand, Debug)]
enum BackupCommand {
    /// List the copies the backup store of one host holds. Read-only; no
    /// content is read or shown.
    List(Box<ListArgs>),
    /// Put one backed-up file or symbolic link back.
    ///
    /// Without --from the newest copy under <store>/<host>/latest is used. The
    /// copy is checked, the new file is prepared beside the destination, the
    /// present file is backed up, and only then is it replaced, in one step.
    /// No service is reloaded or restarted.
    #[command(after_long_help = sinter::applylock::LIMITS)]
    Restore(Box<PutBackArgs>),
}

#[derive(Args, Debug)]
struct HostArgs {
    /// One host outside any inventory (excludes a selector and --inventory).
    #[arg(short = 'H', long)]
    host: Option<String>,
    /// This machine, without a connection.
    #[arg(long, conflicts_with_all = ["host", "selector", "inventory"])]
    local: bool,
    /// Inventory for the selector (default: that of the project file, else the
    /// one in the current directory).
    #[arg(long, visible_alias = "hosts", value_name = "PATH")]
    inventory: Option<PathBuf>,
    /// The environment of the project file whose bound inventory is used.
    #[arg(long, value_name = "NAME")]
    env: Option<String>,
    /// The project file to use instead of detecting one.
    #[arg(long, value_name = "PATH", conflicts_with = "no_config")]
    config: Option<PathBuf>,
    /// Do not read a project file.
    #[arg(long)]
    no_config: bool,
    #[arg(short = 'p', long)]
    port: Option<u16>,
    #[arg(short = 'u', long)]
    user: Option<String>,
    #[arg(long)]
    known_hosts: Option<PathBuf>,
    /// SSH private key file.
    #[arg(short = 'i', long = "identity", value_name = "PATH")]
    identity: Vec<PathBuf>,
    #[arg(long)]
    no_ssh_config: bool,
    /// Run on the target through sudo.
    #[arg(long)]
    sudo: bool,
    /// The backup store on the target (default: that of the project file, else
    /// the default store). Give it when the recipe named another one.
    #[arg(long, value_name = "ABS_PATH")]
    store: Option<String>,
    /// Output format: text or json.
    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    format: String,
}

#[derive(Args, Debug)]
struct ListArgs {
    /// One inventory host: NAME, or a group with exactly one host.
    #[arg(value_name = "SELECTOR")]
    selector: Vec<String>,
    /// Only the copies of this path.
    #[arg(long, value_name = "ABS_PATH")]
    path: Option<String>,
    #[command(flatten)]
    at: HostArgs,
}

#[derive(Args, Debug)]
struct PutBackArgs {
    /// The file on the target to put back.
    #[arg(value_name = "PATH")]
    path: String,
    /// One inventory host: NAME, or a group with exactly one host.
    #[arg(value_name = "SELECTOR")]
    selector: Vec<String>,
    /// The copy to use: an absolute path on the target, of any store layout
    /// (see `sinter backup list`).
    #[arg(long, value_name = "ABS_PATH")]
    from: Option<String>,
    /// Age identity file that opens an encrypted copy (default:
    /// SINTER_IDENTITY, then the default identity, as `sinter secrets
    /// decrypt`). It is read here and never sent to the target.
    #[arg(long, value_name = "PATH")]
    age_identity: Option<PathBuf>,
    /// Age public key for the copy of the present file when it must be
    /// encrypted (repeatable; default: backup.recipients of the project file).
    #[arg(long = "recipient", value_name = "AGE1")]
    recipient: Vec<String>,
    /// Replace the present file without keeping a copy of it.
    #[arg(long)]
    no_backup: bool,
    /// How the restore is confirmed: strict, short, confirm or auto (no
    /// question). Without it the configured mode, else confirm.
    #[arg(long, value_name = "MODE")]
    mode: Option<String>,
    /// Show the checks the file passed; -dd also shows their commands and
    /// results. Never file content.
    #[arg(short = 'd', long, action = clap::ArgAction::Count)]
    detail: u8,
    /// Wait up to SECONDS (at most 3600) for an apply or restore that is
    /// active on the host. Default 0: refused at once (exit 3,
    /// host_lock_busy).
    #[arg(long, value_name = "SECONDS", default_value_t = 0,
          value_parser = clap::value_parser!(u32).range(0..=3600))]
    host_lock_wait: u32,
    /// Restore without a lock on a host that cannot give one, as `sinter
    /// apply --allow-no-host-lock`.
    #[arg(long)]
    allow_no_host_lock: bool,
    #[command(flatten)]
    at: HostArgs,
}

pub fn run(a: BackupArgs) -> Result<u8> {
    match a.command {
        BackupCommand::List(a) => list(&a),
        BackupCommand::Restore(a) => restore(&a),
    }
}

/// The one host, how to reach it and where its copies are.
struct Reached {
    spec: TargetSpec,
    place: Place,
    recipients: Vec<String>,
}

fn reach(at: &HostArgs, selector: &[String]) -> Result<Reached> {
    let project = load_project(at.config.as_deref(), at.no_config)?;
    let d = project.as_ref().map(|p| p.defaults.clone());
    let d = d.unwrap_or_default();
    let selector = crate::selector_of(selector);
    if at.host.is_some() && (selector.is_some() || at.inventory.is_some()) {
        return Err(SinterError::schema(
            "backup: --host excludes a selector and --inventory: name exactly one host",
        ));
    }
    let port = at.port.or(d.port);
    let user = at.user.clone().or(d.user.clone());
    let (host, req) = match (&at.host, selector) {
        _ if at.local => ("localhost".to_string(), None),
        (Some(h), _) => (
            h.clone(),
            Some(TargetRequest {
                label: h.clone(),
                host: h.clone(),
                port,
                user,
                known_hosts: at.known_hosts.clone(),
                identity_files: at.identity.clone(),
            }),
        ),
        (None, Some(sel)) => {
            let (inv, _) = crate::list_inventory_source(&crate::InventoryListArgs {
                selector: Vec::new(),
                inventory: at.inventory.clone(),
                env: at.env.clone(),
                config: at.config.clone(),
                no_config: at.no_config,
                format: "text".to_string(),
            })?;
            let limit = sinter::inventory::parse_selector(&sel)?;
            let r = sinter::inventory::resolve_with_selector(&inv, None, "backup", &limit, false)?;
            let hosts: Vec<&str> = r.selected().collect();
            let [name] = hosts.as_slice() else {
                return Err(SinterError::schema(format!(
                    "sinter backup needs exactly one host; the selector names {}",
                    hosts.len()
                )));
            };
            let h = &inv.hosts[*name];
            (
                name.to_string(),
                Some(TargetRequest {
                    label: name.to_string(),
                    host: h.address.clone(),
                    port: at.port.or(h.port).or(d.port),
                    user: at.user.clone().or(h.user.clone()).or(d.user.clone()),
                    known_hosts: at.known_hosts.clone().or(h.known_hosts.clone()),
                    identity_files: if at.identity.is_empty() {
                        h.identity_files.clone()
                    } else {
                        at.identity.clone()
                    },
                }),
            )
        }
        (None, None) => {
            return Err(SinterError::schema(
                "sinter backup needs exactly one host: a selector naming one inventory host, --host H, or --local for this machine",
            ))
        }
    };
    let store = match (&at.store, &project) {
        (Some(s), _) => {
            sinter::paths::validate_path(s)?;
            Some(s.trim_end_matches('/').to_string()).filter(|s| !s.is_empty())
        }
        (None, p) => p
            .as_ref()
            .and_then(|p: &ProjectFile| p.backup_directory.clone()),
    };
    let no_ssh_config = at.no_ssh_config || d.no_ssh_config == Some(true);
    let ssh = match req {
        Some(req) => Some(crate::resolve_request(&req, !no_ssh_config)?),
        None => None,
    };
    Ok(Reached {
        spec: TargetSpec { ssh },
        place: Place { store, host },
        recipients: project.map(|p| p.backup_recipients).unwrap_or_default(),
    })
}

fn options(at: &HostArgs, mode: Mode, spec: TargetSpec) -> RunOptions {
    RunOptions {
        mode,
        sudo: at.sudo,
        target: spec,
        verbose: false,
        fault: None,
        fake_target: crate::test_fake_target(),
    }
}

fn out(text: &str) -> Result<()> {
    let mut o = std::io::stdout().lock();
    o.write_all(text.as_bytes())
        .and_then(|()| o.flush())
        .map_err(|e| SinterError::schema(format!("cannot write the output: {}", e.kind())))
}

fn when(copied: &str) -> String {
    let secs = copied.split('.').next().and_then(|s| s.parse().ok());
    secs.map_or_else(|| "-".to_string(), sinter::discover::rfc3339)
}

fn layout_text(c: &StoredCopy) -> &'static str {
    match (c.layout.as_str(), c.newest) {
        ("latest", true) => "newest",
        ("latest", false) => "older",
        ("host", true) => "v1.23 layout, newest",
        ("host", false) => "v1.23 layout, older",
        ("host-run", _) => "run directory",
        _ => "run directory, v1.22 layout",
    }
}

fn list(a: &ListArgs) -> Result<u8> {
    let r = reach(&a.at, &a.selector)?;
    let copies = br::list(
        options(&a.at, Mode::Plan, r.spec),
        &r.place,
        a.path.as_deref(),
    )?;
    if a.at.format == "json" {
        let list: Vec<_> = copies
            .iter()
            .map(|c| {
                serde_json::json!({
                    "path": c.path, "copy": c.copy, "layout": c.layout, "newest": c.newest,
                    "encrypted": c.encrypted, "type": c.kind,
                    "copied_at": c.copied.as_deref().map(when),
                })
            })
            .collect();
        let v = serde_json::json!({
            "schema": "sinter-backup-list/1", "host": r.place.host, "copies": list,
        });
        out(&format!("{v:#}\n"))?;
        return Ok(0);
    }
    let mut text = format!("host: {}\n", sanitize_line(&r.place.host));
    if copies.is_empty() {
        text.push_str("no copies\n");
    }
    let mut last = None;
    for c in &copies {
        if last != Some(&c.path) {
            text.push_str(&format!("{}\n", sanitize_line(&c.path)));
            last = Some(&c.path);
        }
        let mut what = vec![layout_text(c).to_string(), c.kind.clone()];
        match c.encrypted {
            Some(true) => what.push("encrypted".into()),
            Some(false) => {}
            None => what.push("an .age file, or an encrypted copy".into()),
        }
        if let Some(t) = &c.copied {
            what.push(format!("copied {}", when(t)));
        }
        text.push_str(&format!(
            "  {}  ({})\n",
            sanitize_line(&c.copy),
            what.join(", ")
        ));
    }
    out(&text)?;
    Ok(0)
}

fn describe(p: &Preview, host: &str, approval: &am::Effective) -> String {
    let mut t = format!(
        "restore {} on {}\n  from: {}{}\n  {}: mode {:04o}, owner {}:{}, modified {}, {} bytes\n",
        sanitize_line(&p.path),
        sanitize_line(host),
        sanitize_line(&p.copy),
        if p.encrypted { " (encrypted)" } else { "" },
        p.kind,
        p.mode & 0o7777,
        p.uid,
        p.gid,
        sanitize_line(&p.mtime),
        p.size
    );
    match &p.present {
        Some(now) => t.push_str(&format!("  replaces: {}\n", sanitize_line(now))),
        None => t.push_str("  replaces: nothing, there is no file now\n"),
    }
    match (&p.backup, &p.present) {
        (Some((at, encrypted)), _) => t.push_str(&format!(
            "  kept first at: {}{}\n",
            sanitize_line(at),
            if *encrypted { " (encrypted)" } else { "" }
        )),
        (None, Some(_)) => t.push_str("  NOT kept: --no-backup, the present file will be lost\n"),
        _ => {}
    }
    if p.connection {
        t.push_str("  this file can cut the connection to the host or the login\n");
    }
    if let Some(c) = p.check {
        t.push_str(&format!(
            "  checked with {c} before it replaces anything{}\n",
            if c.starts_with("visudo") {
                ", and put back if it takes sudo away from the connecting account"
            } else {
                ""
            }
        ));
    }
    for n in &p.notes {
        t.push_str(&format!("  note: {}\n", sanitize_line(n)));
    }
    t.push_str("  no service is reloaded or restarted\n");
    t.push_str(&format!("{}\n", sanitize_line(&approval.line())));
    t
}

/// Ask as the mode says. Only a mode other than `auto` gets here.
fn question(p: &Preview, mode: Approval, w: &mut dyn Write) -> Result<bool> {
    let io = |e: std::io::Error| SinterError::schema(format!("cannot ask: {}", e.kind()));
    // `confirm` is a yes for an ordinary file only.
    let mode = mode.for_request(p.connection);
    let want = match mode {
        Approval::Strict => {
            use sha2::{Digest, Sha256};
            let digest = Sha256::digest(format!("{p:?}").as_bytes());
            digest[..8].iter().map(|b| format!("{b:02x}")).collect()
        }
        Approval::Short => am::short_code()?,
        _ => String::new(),
    };
    if want.is_empty() {
        write!(w, "restore this file? [y/N]: ").map_err(io)?;
    } else {
        write!(
            w,
            "\n    approval code:  {want}\n\ntype the approval code to restore this file: "
        )
        .map_err(io)?;
    }
    w.flush().map_err(io)?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(io)?;
    Ok(match mode {
        Approval::Strict => line.trim() == want,
        Approval::Short => am::code_matches(&line, &want),
        _ => am::is_yes(&line),
    })
}

fn restore(a: &PutBackArgs) -> Result<u8> {
    let approval = am::effective(a.mode.as_deref(), a.at.config.as_deref(), a.at.no_config)?;
    let mode = approval.mode;
    let json = a.at.format == "json";
    let shown = if json {
        std::io::stderr().is_terminal()
    } else {
        std::io::stdout().is_terminal()
    };
    if mode != Approval::Auto && !(shown && std::io::stdin().is_terminal()) {
        return Err(SinterError::schema(format!(
            "{}: this mode asks before a restore, and there is no terminal to ask on; nothing was changed. Only the mode auto restores without a question",
            sanitize_line(&approval.line())
        )));
    }
    let r = reach(&a.at, &a.selector)?;
    let recipients = if a.recipient.is_empty() {
        r.recipients.clone()
    } else {
        let list: Vec<&str> = a.recipient.iter().map(String::as_str).collect();
        sinter::backup::parse_recipient_keys("--recipient", &list).map_err(SinterError::schema)?
    };
    let req = Request {
        path: &a.path,
        from: a.from.as_deref(),
        place: &r.place,
        backup: !a.no_backup,
        recipients: &recipients,
    };
    let mut keys = |sealed: &[u8]| -> Result<sinter::secrets::Keys> {
        use sinter::secrets_cli as sc;
        let env = sc::Env::from_process();
        let (mut stdin, mut stdout, mut stderr) =
            (std::io::empty(), std::io::sink(), std::io::stderr());
        let mut prompter = sc::TtyPrompter;
        let mut io = sc::Io {
            stdin: &mut stdin,
            stdin_is_tty: false,
            stdout: &mut stdout,
            stdout_is_tty: false,
            stderr: &mut stderr,
            prompter: &mut prompter,
            env: &env,
        };
        sc::keys_for(
            sealed,
            a.age_identity.as_deref(),
            "--age-identity",
            &env.cwd,
            &mut io,
        )
    };
    let mut seen = None;
    let mut ask = |p: &Preview| -> Result<bool> {
        seen = Some(p.clone());
        let text = describe(p, &r.place.host, &approval);
        let mut err = std::io::stderr();
        let mut stdout = std::io::stdout();
        let w: &mut dyn Write = if json { &mut err } else { &mut stdout };
        w.write_all(text.as_bytes())
            .and_then(|()| w.flush())
            .map_err(|e| SinterError::schema(format!("cannot write: {}", e.kind())))?;
        if mode == Approval::Auto {
            return Ok(true);
        }
        question(p, mode, w)
    };
    let lock = sinter::applylock::Request::new(sinter::backup::new_run_id())
        .wait(a.host_lock_wait)
        .allow_unavailable(a.allow_no_host_lock);
    let done = br::restore(
        options(&a.at, Mode::Apply, r.spec),
        &req,
        &lock,
        &mut keys,
        &mut ask,
    );
    let done = match done {
        Err(e) if json && e.code.is_some() => {
            let mut v = crate::execution_error_json(&e);
            v["schema"] = "sinter-backup-restore/1".into();
            // Refused before anything was changed, or not known.
            let refused = e.kind == sinter::error::ErrorKind::Connect;
            v["restored"] = if refused {
                false.into()
            } else {
                serde_json::Value::Null
            };
            out(&format!("{v:#}\n"))?;
            return Err(e);
        }
        done => done?,
    };
    let (backup, notes, checks, lock) = match &done {
        Outcome::Declined => {
            if json {
                let v = serde_json::json!({
                    "schema": "sinter-backup-restore/1", "restored": false,
                    "approval": approval.json(),
                });
                out(&format!("{v:#}\n"))?;
            } else {
                out("not restored; nothing was changed\n")?;
            }
            // As a declined `sinter approve`.
            return Ok(2);
        }
        Outcome::Restored {
            backup,
            notes,
            checks,
            lock,
        } => (
            backup,
            notes,
            checks
                .iter()
                .map(|c| c.split('\t').map(sanitize_line).collect::<Vec<_>>())
                .collect::<Vec<_>>(),
            lock,
        ),
    };
    for n in lock.notes_before() {
        eprintln!("sinter: note: {}", sanitize_line(&n));
    }
    for n in lock.notes_after() {
        eprintln!("sinter: warning: {}", sanitize_line(&n));
    }
    let entry = backup.as_ref().and_then(|b| b.entries.first());
    let kept = entry.and_then(|e| e.destination.clone());
    let Some(p) = seen else {
        return Err(SinterError::apply("the restore was not shown"));
    };
    if json {
        let mut v = serde_json::json!({
            "schema": "sinter-backup-restore/1", "restored": true, "host": r.place.host,
            "path": p.path, "from": p.copy, "type": p.kind, "encrypted": p.encrypted,
            "present_file_kept_at": kept,
            "present_file_status": entry.map(|e| e.status.label()),
            "approval": approval.json(), "notes": notes, "checks": checks,
        });
        if lock.notable() {
            v["host_lock"] = lock.to_json();
        }
        out(&format!("{v:#}\n"))?;
        return Ok(0);
    }
    let mut text = format!("restored {}\n", sanitize_line(&p.path));
    if let (Some(at), Some(e)) = (&kept, entry) {
        text.push_str(&format!(
            "the file before is at {} ({})\n",
            sanitize_line(at),
            e.status.label()
        ));
    }
    for c in checks.iter().filter(|_| a.detail > 0) {
        text.push_str(&match (c.as_slice(), a.detail) {
            ([what, command, result], 2..) => format!("checked {what}: {command}: {result}\n"),
            _ => format!("checked {}\n", c.first().map_or("", |w| w)),
        });
    }
    for n in notes.iter().filter(|n| !p.notes.contains(n)) {
        text.push_str(&format!("note: {}\n", sanitize_line(n)));
    }
    text.push_str("no service was reloaded or restarted; do that yourself where it is needed\n");
    out(&text)?;
    Ok(0)
}
