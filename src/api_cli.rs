//! The command line of `--api` (ADR 0012 Stage 2a, v1.25.0): validate, plan
//! and audit read an external HTTPS API; apply and everything else refuse.
//! Without the cargo feature `api` every use of the option is refused. With
//! the feature `api-emulator-write`, apply writes to an AWS Emulator on this
//! machine (DESIGN §77.9).

use crate::{junit, parse_format, print_junit, ExecOpts, Phase, TargetArgs, ValidateArgs};
use sinter::error::SinterError;
use sinter::output::OutputFormat;
use std::path::Path;

/// `--api` in a command that has no use for it.
pub(crate) fn refuse(exec: &ExecOpts) -> Result<(), SinterError> {
    match exec.api {
        Some(_) => Err(SinterError::schema(
            if cfg!(feature = "api-emulator-write") {
                "--api is for validate, plan, audit and apply only"
            } else {
                "--api is for validate, plan and audit only"
            },
        )),
        None => Ok(()),
    }
}

/// What the command line says beside its [`ExecOpts`].
struct Run<'a> {
    recipe: &'a Path,
    /// An option that needs a host, an approval or a project was given.
    other: bool,
    level: u8,
}

struct Done {
    exit: u8,
    text: String,
    doc: serde_json::Value,
}

pub(crate) fn validate(a: &ValidateArgs) -> Result<u8, SinterError> {
    let format = parse_format(&a.format)?;
    let run = Run {
        recipe: &a.recipe,
        other: !a.selector.is_empty(),
        level: 0,
    };
    let done = run_api("validate", &a.exec, &run)?;
    print_done(&done, format);
    Ok(done.exit)
}

/// `plan`, `audit` and the refusal of `apply`.
pub(crate) fn phase(phase: Phase, a: &TargetArgs) -> Result<u8, SinterError> {
    let name = match phase {
        Phase::Plan => "plan",
        Phase::Audit => "audit",
        #[cfg(all(feature = "api-emulator-write", unix))]
        Phase::Apply => return apply(a),
        #[cfg(not(all(feature = "api-emulator-write", unix)))]
        Phase::Apply => {
            return Err(SinterError::schema(
                "apply cannot use an external API plugin: this Sinter only reads with one (--api with validate, plan and audit). Nothing was read and nothing was sent",
            ))
        }
    };
    let run = Run {
        recipe: &a.recipe,
        other: !a.selector.is_empty()
            || a.approval_request.is_some()
            || a.mode.is_some()
            || for_a_host(a),
        level: if a.verbose { 2 } else { a.level() },
    };
    let done = run_api(name, &a.exec, &run)?;
    print_phase(&done, a)?;
    Ok(done.exit)
}

/// An option of plan, audit or apply that only a host can have a use for.
fn for_a_host(a: &TargetArgs) -> bool {
    !a.approvals.is_empty()
        || a.management_path.is_some()
        || !a.accept_risk.is_empty()
        || a.require_target_tools
        || a.host_lock_wait > 0
        || a.allow_no_host_lock
}

fn print_phase(done: &Done, a: &TargetArgs) -> Result<(), SinterError> {
    if a.junit {
        print_junit(
            &[junit::Execution {
                recipe: &a.recipe.file_stem().unwrap_or_default().to_string_lossy(),
                host: "api",
                exit_code: Some(done.exit),
                doc: &serde_json::json!({ "result": done.doc }),
            }],
            a,
        );
    } else {
        print_done(done, parse_format(&a.format)?);
    }
    Ok(())
}

/// `sinter apply --api`: everything that is sent is shown and asked for here,
/// in the approval mode of this command. Nothing else can approve it.
#[cfg(all(feature = "api-emulator-write", unix))]
fn apply(a: &TargetArgs) -> Result<u8, SinterError> {
    use crate::{confirmation_line, confirms, sanitize_line};
    use sinter::approval_mode as am;
    use sinter::plugin::api::{run, write};
    if !a.selector.is_empty()
        || a.approval_request.is_some()
        || for_a_host(a)
        || host_options(&a.exec)
    {
        return Err(only("--mode, "));
    }
    let eff = am::effective(a.mode.as_deref(), None, a.exec.no_config)?;
    // SAFETY: isatty has no preconditions. The question is on stderr.
    let terminal = unsafe { libc::isatty(0) == 1 && libc::isatty(2) == 1 };
    if eff.mode != am::Mode::Auto && !terminal {
        return Err(SinterError::schema(format!(
            "sinter apply --api asks before it writes and needs a terminal on stdin and stderr ({}); only the approval mode auto works without one, and no answer is read from a pipe or a script. Nothing was read and nothing was sent",
            sanitize_line(&eff.line())
        )));
    }
    let args = run_args(run::Phase::Plan, &a.recipe, &a.exec)?;
    let mut ask = |p: &write::Plan| {
        // Not on stdout: with `--format json` that is one document.
        eprintln!("{}{}", p.text, sanitize_line(&eff.line()));
        // A delete always needs a code, like a request that accepts a risk.
        let mode = eff.mode.for_request(p.deletes);
        let mut code = String::new();
        match mode {
            am::Mode::Auto => {
                eprintln!("approved without a question (approval mode auto)");
                return Ok(Some(serde_json::json!(eff.mode.label())));
            }
            am::Mode::Strict => eprint!(
                "{}type the confirmation value (the first 16 hex digits of the approval digest) to write: ",
                confirmation_line("approval digest", &p.digest)
            ),
            am::Mode::Short => {
                code = am::short_code()?;
                eprint!("\n    approval code:  {code}\n\ntype the 4 characters of the approval code to write: ");
            }
            am::Mode::Confirm => eprint!("write this? [y/N]: "),
        }
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .map_err(|e| SinterError::schema(format!("cannot read the answer: {e}")))?;
        let yes = match mode {
            am::Mode::Short => am::code_matches(&line, &code),
            am::Mode::Confirm => am::is_yes(&line),
            _ => confirms(&line, &p.digest),
        };
        Ok(yes.then(|| serde_json::json!(mode.label())))
    };
    let store = sinter::risk::approval::Store::default_location()?;
    let secrets = sinter::secret_source::process_secrets();
    let done = write::apply(&args, &mut *secrets.borrow_mut(), &store, &mut ask)?;
    let done = Done {
        exit: done.exit,
        text: done.text,
        doc: done.doc,
    };
    print_phase(&done, a)?;
    Ok(done.exit)
}

fn print_done(d: &Done, format: OutputFormat) {
    match format {
        OutputFormat::Text => print!("{}", d.text),
        OutputFormat::Json => println!("{:#}", d.doc),
    }
}

#[cfg(not(all(feature = "api", unix)))]
fn run_api(_: &str, _: &ExecOpts, r: &Run) -> Result<Done, SinterError> {
    let _ = (r.recipe, r.other, r.level);
    Err(SinterError::schema(
        "--api: this Sinter was built without the cargo feature `api`, so it has no HTTPS operations. Nothing was contacted",
    ))
}

#[cfg(all(feature = "api", unix))]
fn run_api(command: &str, x: &ExecOpts, r: &Run) -> Result<Done, SinterError> {
    use sinter::plugin::api::run;
    if r.other || host_options(x) {
        return Err(only(""));
    }
    let phase = match command {
        "validate" => run::Phase::Validate,
        "plan" => run::Phase::Plan,
        _ => run::Phase::Audit,
    };
    let args = run_args(phase, r.recipe, x)?;
    let secrets = sinter::secret_source::process_secrets();
    let done = run::run(&args, &mut *secrets.borrow_mut())?;
    Ok(Done {
        exit: done.exit_code(),
        text: done.text(r.level),
        doc: done.json(),
    })
}

#[cfg(all(feature = "api", unix))]
fn host_options(x: &ExecOpts) -> bool {
    x.host.is_some()
        || x.inventory.is_some()
        || x.port.is_some()
        || x.user.is_some()
        || x.known_hosts.is_some()
        || !x.identity.is_empty()
        || x.no_ssh_config
        || x.sudo
        || !x.vars_file.is_empty()
        || x.strict_vars
        || x.env.is_some()
        || !x.var.is_empty()
        || x.expect_vars_digest.is_some()
        || x.config.is_some()
        || !x.skip_recipe.is_empty()
        || !x.skip_resource.is_empty()
        || x.limit.is_some()
        || x.install_weak_deps.is_some()
}

#[cfg(all(feature = "api", unix))]
fn only(more: &str) -> SinterError {
    SinterError::schema(format!(
        "--api takes the recipe, {more}--plugin-root, --dev-plugins, --no-config, --format, --audit-policy and the detail options only: such a run has no host, no variables, no project file and no approval{}",
        if more.is_empty() { "" } else { " but the question of this command" }
    ))
}

#[cfg(all(feature = "api", unix))]
fn run_args<'a>(
    phase: sinter::plugin::api::run::Phase,
    recipe: &'a Path,
    x: &'a ExecOpts,
) -> Result<sinter::plugin::api::run::Args<'a>, SinterError> {
    Ok(sinter::plugin::api::run::Args {
        phase,
        recipe,
        profile: x.api.as_deref().unwrap_or_default(),
        config_dir: sinter::plugin::user_config_dir().ok_or_else(|| {
            SinterError::schema("--api: no configuration directory (HOME is not set)")
        })?,
        plugins: crate::plugin_ctx(x),
    })
}
