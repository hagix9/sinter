mod backup_cli;
mod limited;

mod api_cli;

use clap::{Args, Parser, Subcommand};
use limited::Limited;
use sinter::audit::{run_audit, AuditReport};
#[cfg(test)]
use sinter::bundle::load_source;
use sinter::bundle::{load_source_with_plugins, prepare_source_with_plugins, RecipeUnit, Source};
use sinter::diff::sanitize_line;
use sinter::engine::{Engine, Mode, RunOptions, RunReport, SshSpec, TargetSpec};
use sinter::error::{ErrorKind, SinterError};
use sinter::inventory::{
    load_inventory, parse_limit, parse_selector, resolve_with_selector, Inventory, ParsedLimit,
    Resolution,
};
use sinter::inventory_detect::{detect_inventory, detect_inventory_here};
use sinter::junit;
use sinter::model::Model;
use sinter::output::{
    audit_report_json, leaves_out_details, render_apply_detail, render_audit_detail,
    render_plan_detail, run_report_json, Head, OutputFormat, RenderOptions,
};
use sinter::progress::{ProgressSink, RunKind, RunOutcome};
use sinter::progress_plain::stderr_plain_consumer_factory;
use sinter::progress_session::{
    mode_from_environment, outcome_of_audit, outcome_of_error, outcome_of_report,
    references_secrets, ConsumerFactory, ProgressMode, ProgressOptions, ProgressSession,
    SessionInfo,
};
use sinter::progress_tty::stderr_consumer_factory;
use sinter::project::{
    check_named_file, check_resolved_file, load_project, resolve, ProjectFile, RecipeMatch,
    RecipeVia,
};
use sinter::skips::{SkipPlan, SkipRequest, UnitView};
use sinter::sshconfig::TargetRequest;
use sinter::style;
use sinter::summary;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, OnceLock};

#[derive(Parser, Debug)]
#[command(
    name = "sinter",
    version,
    about = "Sinter: a lightweight, agentless configuration-management tool"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Validate a recipe or bundle without connecting to a target.
    ///
    /// Only the recipe (or bundle and its recipes) is checked. Target options
    /// (--host, --inventory, --user, --port, --identity, ...) are accepted for
    /// a uniform command line and ignored: no host, inventory, key or
    /// known_hosts file is read. A selector is checked the way plan checks it:
    /// the inventory is read and the selection evaluated. With --vars-file the recipes are checked with
    /// the values that file gives, exactly as plan, apply and audit check them
    /// before contacting a host; the variables file and, with --inventory, the
    /// inventory are then read (and --host and --inventory stay exclusive).
    /// Nothing is contacted and ssh is not run.
    Validate(ValidateArgs),
    /// Preview changes against a target without mutating it.
    ///
    /// Shows what apply would change (WILL CHANGE), what it may change
    /// (POSSIBLE) and a summary per host. Set SINTER_PROGRESS=plain to get
    /// progress lines where stderr is not a terminal (CI, tee).
    Plan(TargetArgs),
    /// Apply a recipe to a target.
    ///
    /// Ends with a summary per host and the list of changed resources. Set
    /// SINTER_PROGRESS=plain to get progress lines where stderr is not a
    /// terminal (CI, tee).
    #[command(after_long_help = sinter::applylock::LIMITS)]
    Apply(TargetArgs),
    /// Audit whether a target already satisfies a recipe. Read-only.
    Audit(AuditArgs),
    /// Run a read-only MCP (Model Context Protocol) endpoint on stdio.
    Mcp(McpArgs),
    /// Connect read-only MCP to ChatGPT via the official Secure MCP Tunnel client
    ///
    /// Runs in the foreground until stopped.
    /// Starts one official `tunnel-client` process, which runs `sinter mcp` as
    /// its stdio child, after checking the configuration file, the runtime key
    /// file (never read), the client executable and the targets file. The
    /// client gets a cleared environment with an allowlist only. Ctrl+C,
    /// SIGTERM, SIGHUP or --max-duration stop it (SIGKILL after 10 seconds).
    /// Opens no listener and is not a central server or an agent; it grants a
    /// connection to the read-only tools, nothing else. Linux only; under
    /// systemd, use the documented unit instead. Exit: 0 stopped on request or
    /// at the time limit, 2 configuration invalid, 3 tunnel-client could not
    /// start or exited by itself.
    Serve(ServeArgs),
    /// Encrypt, decrypt and list secret files (standard age format).
    Secrets(SecretsArgs),
    /// Manage the local Skills registry served by `sinter mcp --skills`.
    ///
    /// Skills are reference information for MCP clients (SKILL.md and
    /// supporting files). Importing, enabling or publishing a Skill grants no
    /// permission and approves nothing. Imports are copied into immutable,
    /// digest-checked snapshots; a git import fetches one exact commit over
    /// https into a quarantine without a working tree. Bundled scripts are
    /// never run and are withheld from publication by default. A new
    /// namespace starts disabled with scope `none`. Nothing updates itself.
    Skills(SkillsArgs),
    /// Show, check, install and remove the Resource Plugins of this controller.
    ///
    /// `list` shows the first-party plugins this Sinter carries and what the
    /// plugin root holds; `verify` checks installed plugins against the trust
    /// file, this Sinter's first-party files and the plugin loader (both only
    /// read). `install` writes one of this Sinter's first-party plugins and
    /// its trust entries into the plugin root after the Owner's confirmation;
    /// `remove` takes them out again. None of them reads a recipe, contacts a
    /// host or enables a plugin (a recipe does, with `plugins:`).
    Plugin(PluginArgs),
    /// Show where each variable of a run comes from (DESIGN §19.6). Read-only.
    Vars(VarsArgs),
    /// Approve an approval request on this terminal (DESIGN §43.4).
    ///
    /// Shows every resource of the request and asks for the first 16 hex
    /// digits of its content digest, or in the way the approval mode names
    /// (--mode, or `[approval] mode = "short"` in
    /// ~/.config/sinter/config.toml). Needs a terminal on stdin and stdout.
    /// Writes one approval record (one per request) into the approval store
    /// and prints its id for `sinter apply --approval`. Contacts no host.
    Approve(ApproveArgs),
    /// List approvals of this controller account and their state.
    Approvals(ApprovalsArgs),
    /// Execute approved tunnel applies (ADR 0005 W2; Linux with systemd).
    ///
    /// Reads only signed approvals from the operate store, verifies each
    /// against allowed_signers and the policy, claims it once before any
    /// contact, re-plans every host read-only and applies only the exact
    /// approved set. `init` prints (or, with --apply as root, performs) the
    /// account, store and systemd unit setup.
    Runner(RunnerArgs),
    /// Show runs of the operate store, sign cancellations, export the
    /// ledger head (ADR 0005 §4.5, §6).
    Runs(RunsArgs),
    /// Read one host's state into a candidate recipe (DESIGN §46), and
    /// optionally collect named secrets into an encrypted artifact. Read-only.
    ///
    /// Exactly one host (--host, or a selector naming one inventory host).
    /// Collects manually installed packages (Debian family; the RPM list is
    /// not collected), enabled service and timer unit files, local accounts
    /// in the login.defs UID/GID ranges and the --include-path files, on a
    /// read-only connection, and writes the candidate recipe (--output) and
    /// <OUTPUT>.discover.json (provenance), both mode 0600, never over an
    /// existing file. Nothing is planned or applied; review the candidate
    /// before use. File content is taken in only when a heuristic classifies
    /// it as not secret; excluded items are listed with path and reason only.
    ///
    /// Secrets (--secrets preview|encrypt, --secret-purpose required): only
    /// the --include-secret paths and --include-password-hash users are
    /// read, streamed into an age artifact (--secrets-output, mode 0600, no
    /// plaintext on disk) for recipients listed in the root-owned allow-list
    /// /etc/sinter/discover-recipients. The shadow family is never collected;
    /// private keys need --allow-private-keys; SSH host keys also need
    /// --allow-host-keys, purpose restore and a specific inventory host. A
    /// target-side session recording check runs first (with --sudo it
    /// includes the sudo I/O policy). The run asks on the terminal for "yes"
    /// and the last 8 characters of a recipient. Failed and excluded entries
    /// are listed on stderr by path and reason, with a summary by reason;
    /// `sinter secrets inspect` and `sinter secrets restore-recipe` read the
    /// artifact. --snapshot and --procedure write a state snapshot and a
    /// migration procedure. The opt-in profiles unit-config and
    /// package-config associate configuration with units and packages;
    /// --inventory-candidate writes an inventory candidate for review.
    ///
    /// Exit: 0 written, 2 invalid or refused request, including a declined
    /// confirmation (no secret is read), 3 connection, or recording on the
    /// target, 4 a selection refused at preflight (nothing written), a
    /// partial artifact (PARTIAL ARTIFACT on stderr), or a candidate that did
    /// not load back, 5 a file could not be written (the message says which
    /// exists).
    Discover(DiscoverArgs),
    /// Check, explain, render and compare discover snapshots offline.
    ///
    /// `verify` checks a snapshot written by `sinter discover --snapshot`,
    /// `explain` summarizes it, `render` writes a candidate recipe from it,
    /// and `diff` compares two of them. None of them contacts a host,
    /// decrypts an artifact or applies anything; a discover snapshot is
    /// unrelated to the Skills snapshots of `sinter skills`.
    Snapshot(sinter::snapshot_cli::SnapshotArgs),
    /// Show the hosts and groups of an inventory without connecting.
    ///
    /// `list` reads the inventory a selector would use (--inventory, else the
    /// project file's inventory or, with environments, the one --env is bound
    /// to, else hosts.yaml, hosts.yml, hosts.toml, inventory.yaml,
    /// inventory.yml or inventory.toml in the current directory) and prints
    /// each host's name, address, port, user and groups, and each group's
    /// members. With a selector it shows only the hosts the selector names,
    /// as plan would select them for a recipe without `targets`. Nothing is
    /// contacted, `ssh -G` is not run and no variables file is read.
    Inventory(InventoryArgs),
    /// List the backups on a host, or put a backed-up file back.
    Backup(backup_cli::BackupArgs),
    /// Convert another tool's configuration into a candidate recipe
    /// (offline). `ansible` converts an Ansible playbook; nothing is
    /// contacted, run or evaluated, and what cannot be converted with the
    /// same meaning is listed in a report, never dropped silently.
    Convert(sinter::convert::ConvertArgs),
}

#[derive(Args, Debug)]
struct InventoryArgs {
    #[command(subcommand)]
    command: InventoryCommand,
}

#[derive(Subcommand, Debug)]
enum InventoryCommand {
    /// List hosts and groups (offline). Exit: 0 listed, 2 no or invalid
    /// inventory, or a selector the inventory does not define.
    List(InventoryListArgs),
}

#[derive(Args, Debug)]
struct InventoryListArgs {
    /// Show only these hosts: NAME, @GROUP, @all (as for plan; several
    /// arguments or a comma-separated list).
    #[arg(value_name = "SELECTOR")]
    selector: Vec<String>,
    /// The inventory to read (no fallback to any other file).
    #[arg(long, visible_alias = "hosts", value_name = "PATH")]
    inventory: Option<PathBuf>,
    /// The environment of the project file whose bound inventory is listed.
    #[arg(long, value_name = "NAME")]
    env: Option<String>,
    /// The project file to use instead of detecting one.
    #[arg(long, value_name = "PATH", conflicts_with = "no_config")]
    config: Option<PathBuf>,
    /// Do not read a project file.
    #[arg(long)]
    no_config: bool,
    /// Output format: text or json (schema sinter-inventory-list/1).
    #[arg(long, default_value = "text")]
    format: String,
}

#[derive(Args, Debug)]
struct DiscoverArgs {
    /// One inventory host: NAME, host:NAME, or a group with exactly one host.
    #[arg(value_name = "SELECTOR")]
    selector: Vec<String>,
    /// One host outside any inventory (excludes a selector and --inventory).
    #[arg(short = 'H', long)]
    host: Option<String>,
    /// Inventory for the selector (default: the one in the current directory).
    #[arg(long, visible_alias = "hosts", value_name = "PATH")]
    inventory: Option<PathBuf>,
    #[arg(short = 'p', long)]
    port: Option<u16>,
    #[arg(short = 'u', long)]
    user: Option<String>,
    #[arg(long)]
    known_hosts: Option<PathBuf>,
    #[arg(short = 'i', long = "identity")]
    identity: Vec<PathBuf>,
    #[arg(long)]
    no_ssh_config: bool,
    /// Observe through sudo (needed for files only root can stat or read).
    #[arg(long)]
    sudo: bool,
    /// The candidate recipe to write (must not exist). Optional when
    /// --secrets-output is given or with --secrets preview.
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// An absolute path to take in (repeatable; not walked recursively).
    #[arg(long = "include-path", value_name = "ABS_PATH")]
    include_path: Vec<String>,
    /// Collectors: packages,units,accounts,files (default: all). Opt-in:
    /// unit-config (unit files and drop-ins of the units; needs units) and
    /// package-config (Debian family: conffiles changed from the package,
    /// owner of each --include-path; needs packages or files).
    #[arg(long, value_name = "LIST")]
    profile: Option<String>,
    /// Encrypted secret collection (v1.18.0 MIG): exclude (default),
    /// preview (walk only, reads no content) or encrypt.
    #[arg(long, value_name = "MODE", value_parser = ["exclude", "preview", "encrypt"], default_value = "exclude")]
    secrets: String,
    /// A file or directory (walked recursively) to collect encrypted
    /// (repeatable).
    #[arg(long = "include-secret", value_name = "ABS_PATH")]
    include_secret: Vec<String>,
    /// A glob relative to the roots to leave out (repeatable; wins).
    #[arg(long = "exclude-secret", value_name = "PATTERN")]
    exclude_secret: Vec<String>,
    /// A local user whose password hash and aging are collected (repeatable).
    #[arg(long = "include-password-hash", value_name = "NAME")]
    include_password_hash: Vec<String>,
    /// Permit collecting files holding private keys.
    #[arg(long)]
    allow_private_keys: bool,
    /// Permit collecting SSH host identity (see the warning it prints).
    #[arg(long)]
    allow_host_keys: bool,
    /// restore or deploy (required with --secrets preview|encrypt).
    #[arg(long = "secret-purpose", value_name = "PURPOSE", value_parser = ["restore", "deploy"])]
    secret_purpose: Option<String>,
    /// An age recipient (age1...) of the artifact (repeatable).
    #[arg(long = "recipient", value_name = "AGE1")]
    recipient: Vec<String>,
    /// A file of age recipients, one per line.
    #[arg(long = "recipients-file", value_name = "FILE")]
    recipients_file: Option<PathBuf>,
    /// The encrypted artifact to write (FILE.age; must not exist).
    #[arg(long = "secrets-output", value_name = "FILE.age")]
    secrets_output: Option<PathBuf>,
    /// A sinter-discover-snapshot/1 JSON file to write (must not exist).
    #[arg(long, value_name = "FILE")]
    snapshot: Option<PathBuf>,
    /// A migration/recovery procedure text to write (must not exist).
    #[arg(long, value_name = "FILE")]
    procedure: Option<PathBuf>,
    /// An inventory YAML candidate for this host to write (must not exist);
    /// never used automatically, review it before naming it with --inventory.
    #[arg(long = "inventory-candidate", value_name = "FILE")]
    inventory_candidate: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct ApproveArgs {
    /// The request file written by `sinter plan --approval-request` (local
    /// approval, DESIGN §43.4). Not used with the tunnel options below.
    #[arg(required_unless_present_any = ["show", "sign", "cosign", "list", "show_mode"])]
    request: Option<PathBuf>,
    /// Validity in minutes (local: default 30, at most 1440; tunnel: default
    /// and maximum from the operate policy).
    #[arg(long)]
    expires: Option<u64>,
    /// Tunnel apply (ADR 0005): show a request from the operate store,
    /// verified and rendered exactly as it would be signed. Writes nothing.
    #[arg(long, value_name = "REQUEST_ID", conflicts_with_all = ["request", "sign", "cosign", "list"])]
    show: Option<String>,
    /// Tunnel apply: review and sign a request with `ssh-keygen -Y sign`
    /// (needs a terminal; asks for the first 16 hex digits of the digest).
    #[arg(long, value_name = "REQUEST_ID", requires = "key", conflicts_with_all = ["request", "cosign", "list"])]
    sign: Option<String>,
    /// Tunnel apply: add the second signature of a two-person approval.
    #[arg(long, value_name = "APPROVAL_DIGEST", requires = "key", conflicts_with_all = ["request", "list"])]
    cosign: Option<String>,
    /// Tunnel apply: list requests and cancel wishes.
    #[arg(long, conflicts_with = "request")]
    list: bool,
    /// Local approval: how this approval is given. confirm: answer y, or type a
    /// 4-character code when the request can cut the management connection or
    /// accepts a risk. short: always the code. strict: type the first 16 hex
    /// digits of the content digest. auto: no question at all, for any request;
    /// the only mode that works without a terminal. Without it: approval.mode of
    /// the project file, else `[approval] mode` of ~/.config/sinter/config.toml,
    /// else confirm. Never used for tunnel approvals.
    #[arg(long, value_name = "MODE", value_parser = sinter::approval_mode::Mode::NAMES, conflicts_with_all = ["show", "sign", "cosign", "list"])]
    mode: Option<String>,
    /// Local approval: show the approval mode in effect here and what names it.
    /// Reads no request, approves nothing, needs no terminal.
    #[arg(long, conflicts_with_all = ["request", "show", "sign", "cosign", "list", "expires", "key", "store"])]
    show_mode: bool,
    /// Local approval: the project file whose `approval.mode` is used
    /// [default: sinter.yaml, .yml or .toml in the current directory; parents
    /// are never searched].
    #[arg(long, value_name = "PATH", conflicts_with_all = ["no_config", "show", "sign", "cosign", "list"])]
    config: Option<PathBuf>,
    /// Local approval: ignore any project file.
    #[arg(long, conflicts_with_all = ["show", "sign", "cosign", "list"])]
    no_config: bool,
    /// The approver's SSH key (an sk-* FIDO2 key by default policy).
    #[arg(long, value_name = "FILE")]
    key: Option<PathBuf>,
    /// The operate store (default /var/lib/sinter-apply).
    #[arg(long, value_name = "DIR")]
    store: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct RunnerArgs {
    #[command(subcommand)]
    command: Option<RunnerCommand>,
    /// The operate store (default /var/lib/sinter-apply).
    #[arg(long, global = true)]
    store: Option<PathBuf>,
    /// Process what is there once and exit (after the startup sweep).
    #[arg(long)]
    once: bool,
    /// Seconds between polls (default 5).
    #[arg(long, default_value_t = 5)]
    poll: u64,
}

#[derive(Subcommand, Debug)]
enum RunnerCommand {
    /// Print the setup steps; with --apply (root, Linux) perform them.
    Init {
        /// The approver account.
        #[arg(long)]
        approver: String,
        #[arg(long, default_value = "sinter-runner")]
        runner_user: String,
        #[arg(long, default_value = "sinter-mcp")]
        mcp_user: String,
        #[arg(long, default_value = "sinter-runview")]
        runview_group: String,
        /// The sinter executable named in the unit.
        #[arg(long, default_value = "/usr/local/bin/sinter")]
        sinter: String,
        #[arg(long)]
        apply: bool,
        /// Set up the store of a tunnel profile (ADR 0007): store
        /// /var/lib/sinter-apply-<NAME>, `[operate] profile = "<NAME>"`, its
        /// own write key and the template unit sinter-runner@.service. Give
        /// each profile its own --mcp-user and --runview-group.
        #[arg(long, value_name = "NAME")]
        profile: Option<String>,
    },
}

#[derive(Args, Debug)]
struct RunsArgs {
    #[command(subcommand)]
    command: RunsCommand,
    /// The operate store (default /var/lib/sinter-apply).
    #[arg(long, global = true)]
    store: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum RunsCommand {
    /// List runs and their state.
    List,
    /// Show one run (public view; --full as root or sinter-runner).
    Show {
        run_id: String,
        #[arg(long)]
        full: bool,
    },
    /// Sign a cancellation of a run (not claimed yet: never claimed, no
    /// host contacted; claimed, before any change: cancelled, nothing
    /// changed; applying: stops before the next resource). One authorised
    /// principal suffices, also on a two_person target.
    Cancel {
        run_id: String,
        #[arg(long)]
        sign: bool,
        #[arg(long)]
        key: PathBuf,
        /// Validity in minutes (default 10, at most 60).
        #[arg(long, default_value_t = 10)]
        expires: u64,
        /// Do not run the handlers of changes already applied.
        #[arg(long)]
        skip_handlers: bool,
    },
    /// Verify the runner ledger's hash chain and print its head (export it
    /// off the host; ADR 0005 §11 L-6).
    LedgerHead,
}

#[derive(Args, Debug)]
struct ApprovalsArgs {
    #[command(subcommand)]
    command: ApprovalsCommand,
}

#[derive(Subcommand, Debug)]
enum ApprovalsCommand {
    /// Show each approval: id, host, state (unused, used, expired) and
    /// whether a used one finished (interrupted runs have no final event).
    List,
}

#[derive(Args, Debug)]
struct PluginArgs {
    #[command(subcommand)]
    command: PluginCommand,
}

#[derive(Subcommand, Debug)]
enum PluginCommand {
    /// List the first-party plugins of this Sinter and their state in the
    /// plugin root. Exit 0, or 2 when the root or its trust file cannot be
    /// read.
    List(PluginListArgs),
    /// Verify installed plugins: the root's protection, the trust file, the
    /// files' digests against the trust file, the first-party registry and
    /// this Sinter's embedded files, and loading. Without ID@VERSION every
    /// plugin the trust file pins is verified. Exit 0 when all pass, else 2.
    Verify(PluginVerifyArgs),
    /// Install a first-party plugin of this Sinter (ID@VERSION), or a
    /// third-party plugin package from a local directory or .tar / .tar.gz
    /// file (PACKAGE: an argument with a `/` or an archive suffix).
    ///
    /// First-party: writes the embedded plugin and catalog files and appends
    /// their entries to trust.toml (existing bytes are never changed, an
    /// existing file is never replaced). Third-party: the package must be
    /// signed by a key registered with `sinter plugin publisher add`; its
    /// files go to third-party/ and its pin and catalog approval to
    /// third-party.toml (one commit; the previous content is kept in
    /// third-party.toml.prev). A valid signature shows who published the
    /// files, not that they are safe. --unsigned installs an unsigned
    /// package into the development store dev/ of a plugin root of its own;
    /// the development store is not an OS sandbox (its operations run real
    /// programs on the targets, as root with --sudo); recipes use it only
    /// with --dev-plugins. github: sources and URLs are refused: download
    /// the file yourself (offline install).
    ///
    /// A package for an external HTTPS API (plugin format 2) is checked and
    /// stored the same way, but this Sinter cannot run it: nothing is
    /// attested, --allow-mutate is refused, and a recipe that enables it is
    /// refused before any contact.
    ///
    /// The confirmation attests that the catalog's observe operations are
    /// read-only (and approves a third-party catalog); mutate operations are
    /// allowed only by --allow-mutate / --allow-mutate-for (by default none:
    /// audit only). Exit 0 installed, nothing to do or dry run; 2 refused,
    /// nothing changed; 5 a failure after a change began.
    Install(PluginInstallArgs),
    /// Update an installed third-party (or, with --unsigned, development)
    /// plugin from a newer local package. The new version is installed
    /// beside the old one; recipes are not changed. Its catalog is approved
    /// again; mutate permissions are not carried unless --keep-mutate, and
    /// then only for operations whose definition is unchanged and only when
    /// the same key signed both versions. The same version signed by
    /// another registered key is re-pinned (approvals asked again).
    /// Exit codes as for install.
    Update(PluginUpdateArgs),
    /// Allow mutate operations of an installed third-party or development
    /// plugin (its catalog approval and pin stay). --yes never allows more
    /// than the operations named. Exit codes as for install.
    Permit(PluginPermitArgs),
    /// Remove mutate permissions of an installed third-party or development
    /// plugin. Exit codes as for install.
    Unpermit(PluginUnpermitArgs),
    /// Register, list, revoke and rotate the publisher keys that sign
    /// third-party packages (kept in third-party.toml). A registered key
    /// approves no catalog and allows no operation.
    Publisher(PluginPublisherArgs),
    /// Remove an installed plugin from the plugin root.
    ///
    /// First-party: rewrites trust.toml without its entries (the previous
    /// content is kept in trust.toml.prev; comments are not kept) and removes
    /// its files only when they are exactly the first-party bytes. A catalog
    /// another plugin uses is kept. Third-party (or development with --dev):
    /// removes its pin and approvals from the store in one commit (a
    /// tombstone keeps the version from being reused with other bytes unless
    /// --forget), then its files when they are unchanged. Exit codes as for
    /// install.
    Remove(PluginRemoveArgs),
    /// Describe a first-party plugin of this Sinter: its types, fields and
    /// their documentation, OS profiles, facets or expansion parts,
    /// operations, examples, and the MCP and tunnel position. Reads only the
    /// files embedded in this Sinter; opens no plugin root, reads no recipe
    /// and contacts nothing. Exit 0, or 2 when the plugin or type is not
    /// one of this Sinter.
    Describe(PluginDescribeArgs),
}

#[derive(Args, Debug)]
struct PluginDescribeArgs {
    /// The first-party plugin, as ID@VERSION (see `sinter plugin list`), or
    /// a local third-party package (a directory, .tar or .tar.gz file): its
    /// manifest, digests, operations and types, before it is installed
    /// (nothing is written, the signature is not checked here). For an
    /// external HTTPS API package (plugin format 2): hosts, requests and
    /// every problem found; no host is contacted. Exit 2 when install would
    /// refuse its content.
    #[arg(value_name = "ID@VERSION|PACKAGE")]
    plugin: String,
    /// Only this resource type of the plugin.
    #[arg(value_name = "TYPE")]
    type_name: Option<String>,
    /// Language of the plugin's own documentation in the text form: en or
    /// ja (format-2 plugins carry both; labels stay English).
    #[arg(long, value_name = "LANG", default_value = "en")]
    lang: String,
    /// Print one JSON document on stdout (both languages).
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct PluginInstallArgs {
    /// A first-party plugin as ID@VERSION (see `sinter plugin list`), or a
    /// local third-party package: a directory, .tar or .tar.gz file.
    #[arg(value_name = "ID@VERSION|PACKAGE")]
    plugin: String,
    /// Install an unsigned package into the development store (dev/) of a
    /// plugin root of its own (refused in a root with trust.toml or
    /// third-party.toml). Development only, and not an OS sandbox.
    #[arg(long)]
    unsigned: bool,
    /// The catalog digest shown in the plan; required with --yes for a
    /// package (it confirms that the approved catalog is the one reviewed).
    #[arg(long, value_name = "HEX")]
    catalog_sha256: Option<String>,
    /// Install a package whose compat.sinter range excludes this Sinter.
    #[arg(long)]
    ignore_compat: bool,
    /// Resource Plugin root on this controller [default:
    /// $XDG_CONFIG_HOME/sinter/plugins, else ~/.config/sinter/plugins].
    #[arg(long, value_name = "DIR")]
    plugin_root: Option<PathBuf>,
    /// Allow this mutate operation (repeat, or separate with commas).
    #[arg(long, value_name = "OP", value_delimiter = ',')]
    allow_mutate: Vec<String>,
    /// Allow every operation that changes resources of this type (repeat, or
    /// separate with commas); the operations are listed before confirmation.
    #[arg(long, value_name = "TYPE", value_delimiter = ',')]
    allow_mutate_for: Vec<String>,
    /// Confirm without a prompt (needed without a terminal). It attests the
    /// observe operations shown; it never allows a mutate operation.
    #[arg(long)]
    yes: bool,
    /// Show what would be done and change nothing.
    #[arg(long)]
    dry_run: bool,
    /// Print one JSON document on stdout (the plan and messages go to stderr).
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct PluginRemoveArgs {
    /// The installed plugin, as ID@VERSION.
    #[arg(value_name = "ID@VERSION")]
    plugin: String,
    /// Remove from the development store (dev/).
    #[arg(long)]
    dev: bool,
    /// Third-party and development: also forget the version (no tombstone),
    /// so it can be installed again with other bytes.
    #[arg(long)]
    forget: bool,
    /// Resource Plugin root on this controller [default:
    /// $XDG_CONFIG_HOME/sinter/plugins, else ~/.config/sinter/plugins].
    #[arg(long, value_name = "DIR")]
    plugin_root: Option<PathBuf>,
    /// Confirm without a prompt (needed without a terminal).
    #[arg(long)]
    yes: bool,
    /// Show what would be done and change nothing.
    #[arg(long)]
    dry_run: bool,
    /// Print one JSON document on stdout (the plan and messages go to stderr).
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct PluginUpdateArgs {
    /// The local package: a directory, .tar or .tar.gz file.
    #[arg(value_name = "PACKAGE")]
    package: String,
    /// Resource Plugin root on this controller [default:
    /// $XDG_CONFIG_HOME/sinter/plugins, else ~/.config/sinter/plugins].
    #[arg(long, value_name = "DIR")]
    plugin_root: Option<PathBuf>,
    /// Allow this mutate operation (repeat, or separate with commas).
    #[arg(long, value_name = "OP", value_delimiter = ',')]
    allow_mutate: Vec<String>,
    /// Allow every operation that changes resources of this type.
    #[arg(long, value_name = "TYPE", value_delimiter = ',')]
    allow_mutate_for: Vec<String>,
    /// Carry the mutate permissions of the installed version for operations
    /// whose definition is unchanged (same signing key only).
    #[arg(long)]
    keep_mutate: bool,
    /// Accept a version lower than the highest installed one.
    #[arg(long)]
    allow_downgrade: bool,
    /// The catalog digest shown in the plan; required with --yes.
    #[arg(long, value_name = "HEX")]
    catalog_sha256: Option<String>,
    /// Update in the development store (unsigned packages; not an OS
    /// sandbox).
    #[arg(long)]
    unsigned: bool,
    /// Accept a package whose compat.sinter range excludes this Sinter.
    #[arg(long)]
    ignore_compat: bool,
    /// Confirm without a prompt (needs --catalog-sha256).
    #[arg(long)]
    yes: bool,
    /// Show what would be done and change nothing.
    #[arg(long)]
    dry_run: bool,
    /// Print one JSON document on stdout (the plan and messages go to stderr).
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct PluginPermitArgs {
    /// The installed third-party or development plugin, as ID@VERSION.
    #[arg(value_name = "ID@VERSION")]
    plugin: String,
    /// Allow this mutate operation (repeat, or separate with commas).
    #[arg(long, value_name = "OP", value_delimiter = ',')]
    allow_mutate: Vec<String>,
    /// Allow every operation that changes resources of this type.
    #[arg(long, value_name = "TYPE", value_delimiter = ',')]
    allow_mutate_for: Vec<String>,
    /// The plugin is in the development store.
    #[arg(long)]
    dev: bool,
    /// Resource Plugin root on this controller [default:
    /// $XDG_CONFIG_HOME/sinter/plugins, else ~/.config/sinter/plugins].
    #[arg(long, value_name = "DIR")]
    plugin_root: Option<PathBuf>,
    /// Confirm without a prompt (allows only the operations named).
    #[arg(long)]
    yes: bool,
    /// Show what would be done and change nothing.
    #[arg(long)]
    dry_run: bool,
    /// Print one JSON document on stdout (the plan and messages go to stderr).
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct PluginUnpermitArgs {
    /// The installed third-party or development plugin, as ID@VERSION.
    #[arg(value_name = "ID@VERSION")]
    plugin: String,
    /// The mutate operations to remove.
    #[arg(value_name = "OP")]
    ops: Vec<String>,
    /// Remove every mutate permission.
    #[arg(long)]
    all: bool,
    /// The plugin is in the development store.
    #[arg(long)]
    dev: bool,
    /// Resource Plugin root on this controller [default:
    /// $XDG_CONFIG_HOME/sinter/plugins, else ~/.config/sinter/plugins].
    #[arg(long, value_name = "DIR")]
    plugin_root: Option<PathBuf>,
    /// Confirm without a prompt.
    #[arg(long)]
    yes: bool,
    /// Show what would be done and change nothing.
    #[arg(long)]
    dry_run: bool,
    /// Print one JSON document on stdout (the plan and messages go to stderr).
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct PluginPublisherArgs {
    #[command(subcommand)]
    command: PluginPublisherCommand,
}

#[derive(Subcommand, Debug)]
enum PluginPublisherCommand {
    /// Register a publisher's public key (one OpenSSH line; Ed25519 or
    /// ECDSA, RSA refused). Check the fingerprint with the publisher through
    /// another channel; with --yes, --fingerprint is required.
    Add(PluginPublisherKeyArgs),
    /// List the registered keys, their state and the rotations.
    List(PluginPublisherListArgs),
    /// Revoke a publisher key: every plugin it signed stops loading from the
    /// next run (a run that already started finishes).
    Revoke(PluginPublisherRevokeArgs),
    /// Add the publisher's next key (and, with --retire-old, retire the
    /// current one: its installed packages keep loading, it signs no new
    /// install). Approvals are never carried to the new key.
    Rotate(PluginPublisherKeyArgs),
}

#[derive(Args, Debug)]
struct PluginPublisherKeyArgs {
    /// The publisher id (the principal its packages name).
    #[arg(value_name = "PUBLISHER")]
    publisher: String,
    /// The public key file (one line).
    #[arg(value_name = "PUBKEY_FILE")]
    pubkey: PathBuf,
    /// The expected fingerprint (SHA256:...); required with --yes.
    #[arg(long, value_name = "SHA256:...")]
    fingerprint: Option<String>,
    /// rotate: retire the current key.
    #[arg(long)]
    retire_old: bool,
    /// rotate: the current key, when the publisher has more than one.
    #[arg(long, value_name = "SHA256:...")]
    key: Option<String>,
    /// Resource Plugin root on this controller [default:
    /// $XDG_CONFIG_HOME/sinter/plugins, else ~/.config/sinter/plugins].
    #[arg(long, value_name = "DIR")]
    plugin_root: Option<PathBuf>,
    /// Confirm without a prompt.
    #[arg(long)]
    yes: bool,
    /// Show what would be done and change nothing.
    #[arg(long)]
    dry_run: bool,
    /// Print one JSON document on stdout (the plan and messages go to stderr).
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct PluginPublisherListArgs {
    /// Resource Plugin root on this controller [default:
    /// $XDG_CONFIG_HOME/sinter/plugins, else ~/.config/sinter/plugins].
    #[arg(long, value_name = "DIR")]
    plugin_root: Option<PathBuf>,
    /// Print one JSON document on stdout (the plan and messages go to stderr).
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct PluginPublisherRevokeArgs {
    /// The publisher id whose key is revoked.
    #[arg(value_name = "PUBLISHER")]
    publisher: String,
    /// The key to revoke, when the publisher has more than one.
    #[arg(long, value_name = "SHA256:...")]
    key: Option<String>,
    /// Resource Plugin root on this controller [default:
    /// $XDG_CONFIG_HOME/sinter/plugins, else ~/.config/sinter/plugins].
    #[arg(long, value_name = "DIR")]
    plugin_root: Option<PathBuf>,
    /// Confirm without a prompt.
    #[arg(long)]
    yes: bool,
    /// Show what would be done and change nothing.
    #[arg(long)]
    dry_run: bool,
    /// Print one JSON document on stdout (the plan and messages go to stderr).
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct PluginListArgs {
    /// Resource Plugin root on this controller [default:
    /// $XDG_CONFIG_HOME/sinter/plugins, else ~/.config/sinter/plugins].
    #[arg(long, value_name = "DIR")]
    plugin_root: Option<PathBuf>,
    /// Also show the development store's plugins.
    #[arg(long)]
    dev_plugins: bool,
    /// Print one JSON document on stdout (messages stay on stderr).
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct PluginVerifyArgs {
    /// Plugins to verify, as ID@VERSION (for example firewalld@0.2.0).
    #[arg(value_name = "ID@VERSION")]
    plugins: Vec<String>,
    /// Resource Plugin root on this controller [default:
    /// $XDG_CONFIG_HOME/sinter/plugins, else ~/.config/sinter/plugins].
    #[arg(long, value_name = "DIR")]
    plugin_root: Option<PathBuf>,
    /// Also verify the development store's plugins.
    #[arg(long)]
    dev_plugins: bool,
    /// Print one JSON document on stdout (messages stay on stderr).
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct VarsArgs {
    #[command(subcommand)]
    command: VarsCommand,
}

#[derive(Subcommand, Debug)]
enum VarsCommand {
    /// Show, for every execution (recipe, host), each variable's final value,
    /// type, layer, file with its SHA-256 and the layers it overrides.
    ///
    /// Runs the static gate plan runs before it contacts a host, with the same
    /// options (--env, --var, --vars-file, --inventory, a selector, ...);
    /// nothing is contacted and ssh is not run. A sensitive value is shown as
    /// <redacted>. The digest is the one plan and apply print and
    /// --expect-vars-digest takes.
    Explain(ValidateArgs),
}

#[derive(Args, Debug)]
struct SecretsArgs {
    #[command(subcommand)]
    command: SecretsCommand,
}

#[derive(Subcommand, Debug)]
enum SecretsCommand {
    /// Encrypt FILE (or stdin, `-`) to a new age file, FILE.age by default.
    ///
    /// With no --passphrase and no -r, the nearest recipients.txt (inside the
    /// repository) is used; otherwise a terminal is asked. The original file
    /// is never changed or deleted. An existing output is never replaced
    /// silently.
    Encrypt(SecretsEncryptArgs),
    /// Decrypt FILE to stdout. Refuses a terminal; never writes a file.
    ///
    /// A passphrase-encrypted secret asks for the passphrase on the terminal.
    /// A recipient-encrypted secret uses an identity: --identity, then
    /// SINTER_IDENTITY (a path), then the default identity
    /// (~/.config/sinter/identity), then a passphrase-protected identity.age in
    /// the repository.
    Decrypt(SecretsDecryptArgs),
    /// List age files (derived from the files; nothing is decrypted).
    List(SecretsListArgs),
    /// Generate a new age identity (private key) file, like age-keygen.
    ///
    /// The key goes only to the new file given with -o (mode 600, never
    /// replacing an existing file); "Public key: age1..." is printed on
    /// stderr. With --passphrase the file is protected by a passphrase typed
    /// on the terminal. With -y, print the public key (recipient) of each
    /// identity in an existing identity file instead.
    Keygen(SecretsKeygenArgs),
    /// Describe an encrypted collection artifact (offline). Without
    /// --identity: the sidecar, the age header and the ciphertext digest.
    /// With --identity: a full streaming decryption and validation in memory,
    /// then the entry and account table (never content or hashes).
    Inspect(SecretsInspectArgs),
    /// Write a candidate restore recipe from an encrypted collection artifact
    /// (offline; never contacts a host, never extracts anything). Every
    /// carried file and hash is re-encrypted to the explicit recipients; the
    /// recipe is then restored with `sinter plan` / `apply` / `audit`.
    RestoreRecipe(Box<SecretsRestoreRecipeArgs>),
}

#[derive(Args, Debug)]
struct SecretsInspectArgs {
    /// The artifact (`.age`).
    file: PathBuf,
    /// Identity file; given, the artifact is decrypted and validated in memory.
    #[arg(long, value_name = "PATH")]
    identity: Option<PathBuf>,
    /// Output format: text or json.
    #[arg(long, default_value = "text")]
    format: String,
}

#[derive(Args, Debug)]
struct SecretsRestoreRecipeArgs {
    /// The artifact (`.age`).
    file: PathBuf,
    /// Identity file that opens the artifact.
    #[arg(long, value_name = "PATH")]
    identity: PathBuf,
    /// Inventory label of the target host (written as the recipe's targets).
    #[arg(long, value_name = "LABEL")]
    target_host: String,
    /// New directory for the recipe, the report and the re-encrypted secrets
    /// (must not exist).
    #[arg(long, value_name = "DIR")]
    output_dir: PathBuf,
    /// Re-encryption recipient (age1...); repeatable.
    #[arg(long = "recipient", value_name = "RECIPIENT")]
    recipient: Vec<String>,
    /// File of re-encryption recipients.
    #[arg(long, value_name = "FILE")]
    recipients_file: Option<PathBuf>,
    /// restore or deploy (default: the artifact's purpose; may only narrow).
    #[arg(long, value_name = "PURPOSE")]
    secret_purpose: Option<String>,
    /// Emit private key entries.
    #[arg(long)]
    allow_private_keys: bool,
    /// Emit host identity entries (with --allow-private-keys).
    #[arg(long)]
    allow_host_keys: bool,
    /// Emit `on_conflict: replace` instead of `refuse`.
    #[arg(long)]
    allow_overwrite: bool,
    /// Emit setuid/setgid modes as collected.
    #[arg(long)]
    allow_setid: bool,
    /// SRC=DST whole-component path prefix mapping; repeatable.
    #[arg(long, value_name = "SRC=DST")]
    map_path: Vec<String>,
    /// SRC=DST owner name mapping; repeatable.
    #[arg(long, value_name = "SRC=DST")]
    map_owner: Vec<String>,
    /// SRC=DST group name mapping; repeatable.
    #[arg(long, value_name = "SRC=DST")]
    map_group: Vec<String>,
    /// Use numeric uid/gid instead of names.
    #[arg(long)]
    owner_by_id: bool,
    /// existing-only: emit no user/group resources.
    #[arg(long, value_name = "MODE")]
    users: Option<String>,
    /// Keep only entries at or below this source path; repeatable.
    #[arg(long, value_name = "PATH")]
    select: Vec<String>,
    /// Emit a restorecon command resource per restored root.
    #[arg(long)]
    selinux_relabel: bool,
    /// Ciphertext SHA-256 recorded at collection (defends against a forged
    /// or substituted artifact when recorded outside its directory).
    #[arg(long, value_name = "HEX")]
    expect_sha256: Option<String>,
    /// Artifact id (mix-up check only; does not check authenticity).
    #[arg(long, value_name = "HEX")]
    expect_artifact_id: Option<String>,
    /// Recorded source SSH host key (required for host identity entries).
    #[arg(long, value_name = "SHA256:...")]
    confirm_source_host_key: Option<String>,
    /// Rebuilt-host recovery of host identity entries: the rebuilt target's
    /// current SSH host key, as verified in known_hosts (machine-id is then
    /// not compared; see the migration guide).
    #[arg(long, value_name = "SHA256:...")]
    rebuilt_host_recovery: Option<String>,
}

#[derive(Args, Debug)]
struct SecretsKeygenArgs {
    /// New identity file (required; never stdout, never replaced).
    #[arg(short = 'o', long, value_name = "OUT", conflicts_with = "public")]
    output: Option<PathBuf>,
    /// Protect the new identity with a passphrase typed on the terminal
    /// (never argv, env or stdin).
    #[arg(long, conflicts_with = "public")]
    passphrase: bool,
    /// Print the recipient of each identity in IDENTITY (`-` for stdin), one
    /// per line, and generate nothing. A protected identity asks for its
    /// passphrase on the terminal.
    #[arg(short = 'y', value_name = "IDENTITY")]
    public: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct SecretsEncryptArgs {
    /// File to encrypt, or `-` for stdin (then -o is required).
    file: PathBuf,
    /// Encrypt with a passphrase typed on the terminal (never argv, env or stdin).
    #[arg(long, conflicts_with = "recipient")]
    passphrase: bool,
    /// age recipient (age1...); may be repeated.
    #[arg(short = 'r', long = "recipient", value_name = "RECIPIENT")]
    recipient: Vec<String>,
    /// Output file [default: FILE.age].
    #[arg(short = 'o', long, value_name = "OUT")]
    output: Option<PathBuf>,
    /// Replace an existing age file at the output.
    #[arg(short = 'f', long)]
    force: bool,
}

#[derive(Args, Debug)]
struct SecretsDecryptArgs {
    /// Secret file to decrypt.
    file: PathBuf,
    /// Identity file (private key, or passphrase-protected private key).
    #[arg(short = 'i', long, value_name = "PATH")]
    identity: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct SecretsListArgs {
    /// Files or directories [default: current directory]. Directories list
    /// their *.age files.
    paths: Vec<PathBuf>,
    /// Output format: text or json.
    #[arg(long, default_value = "text")]
    format: String,
    /// Also report which resources of this recipe (or bundle) use each
    /// secret, and which listed secrets it does not reference. Repeatable;
    /// only the recipes named are considered. Never decrypts.
    #[arg(long, value_name = "FILE")]
    recipe: Vec<PathBuf>,
}

#[derive(Args, Debug)]
struct McpArgs {
    /// Named SSH target profiles for read-only plan/audit tools (TOML).
    /// Omitted: host tools are registered but fail closed as unknown target.
    #[arg(long)]
    targets_file: Option<PathBuf>,
    /// Enable the MCP Skills extension (protocol 2026-07-28 clients only) for
    /// this audience: `local` serves built-in Skills and registry namespaces
    /// with scope local or tunnel; `tunnel` serves built-in Skills and
    /// namespaces with scope tunnel. Omitted: no Skills.
    #[arg(long, value_parser = ["local", "tunnel"])]
    skills: Option<String>,
    /// Skills registry directory (default: $SINTER_SKILLS_REGISTRY, else
    /// $XDG_DATA_HOME/sinter/skills or ~/.local/share/sinter/skills).
    #[arg(long, requires = "skills")]
    skills_registry: Option<PathBuf>,
    /// `operate`: add the request-only tunnel-apply tools (ADR 0005). Off
    /// unless given and enabled in the store's policy.toml; must run as the
    /// configured sinter-mcp account; needs --targets-file.
    #[arg(long, value_parser = ["operate"], requires = "targets_file")]
    profile: Option<String>,
    /// The operate store (default /var/lib/sinter-apply).
    #[arg(long, requires = "profile")]
    store: Option<PathBuf>,
    /// Serve only these tools (comma-separated names). Enforced on
    /// tools/list and on every tools/call of both protocol revisions; any
    /// other tool is answered as unknown. Omitted: every tool.
    #[arg(long, value_delimiter = ',', value_name = "TOOLS")]
    allow_tools: Option<Vec<String>>,
    /// Serve only these Skills registry namespaces (comma-separated) besides
    /// the built-in Skills; each must still be enabled with the audience's
    /// scope. Omitted: every such namespace.
    #[arg(
        long,
        value_delimiter = ',',
        requires = "skills",
        conflicts_with = "no_registry_skills"
    )]
    skills_namespaces: Option<Vec<String>>,
    /// Serve the built-in Skills only (no registry namespace).
    #[arg(long, requires = "skills")]
    no_registry_skills: bool,
    /// The named tunnel profile this server runs for (set by `sinter serve
    /// --name`; ADR 0007). With --profile operate the store's policy must
    /// name the same profile. Never taken from MCP input.
    #[arg(long, value_name = "NAME")]
    tunnel_profile: Option<String>,
}

#[derive(Args, Debug)]
struct SkillsArgs {
    #[command(subcommand)]
    command: SkillsCommand,
    /// Registry directory (default: $SINTER_SKILLS_REGISTRY, else
    /// $XDG_DATA_HOME/sinter/skills or ~/.local/share/sinter/skills).
    #[arg(long, global = true)]
    registry: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct SkillsImportOpts {
    /// Bundled scripts: `withhold` (default, stored but never served) or
    /// `publish-as-text` (served as text, never executed).
    #[arg(long, value_parser = ["withhold", "publish-as-text"])]
    scripts: Option<String>,
    /// Reason for importing a source that has no license file and whose
    /// skills do not all declare a license (requires --license-expires).
    #[arg(long)]
    license_exception: Option<String>,
    /// Expiry date (YYYY-MM-DD) of the license exception.
    #[arg(long)]
    license_expires: Option<String>,
}

#[derive(Subcommand, Debug)]
enum SkillsCommand {
    /// List the built-in Skills and the registry namespaces.
    List,
    /// Show a namespace (`sinter` for the built-in Skills) and its Skills.
    Show { namespace: String },
    /// Import Skills: from a local directory (--dir, copied) or one exact
    /// git commit (--git URL --rev SHA [--path SUBDIR], https only).
    Add {
        namespace: String,
        #[arg(long, conflicts_with_all = ["git", "rev", "path"])]
        dir: Option<PathBuf>,
        #[arg(long, requires = "rev")]
        git: Option<String>,
        /// Full 40-character commit SHA (branch and tag names are refused).
        #[arg(long)]
        rev: Option<String>,
        #[arg(long, default_value = "")]
        path: String,
        #[command(flatten)]
        opts: SkillsImportOpts,
    },
    /// Serve a namespace (after re-verifying it).
    Enable { namespace: String },
    /// Stop serving a namespace.
    Disable { namespace: String },
    /// Set the publication scope: none, local or tunnel.
    Scope {
        namespace: String,
        #[arg(value_parser = ["none", "local", "tunnel"])]
        scope: String,
    },
    /// Re-hash every snapshot against its manifest.
    Verify,
    /// Fetch a candidate commit into quarantine and show the diff. Changes nothing.
    CheckUpdate {
        namespace: String,
        #[arg(long)]
        rev: String,
        #[command(flatten)]
        opts: SkillsImportOpts,
    },
    /// Promote a reviewed commit after typing `yes` (terminal only).
    Update {
        namespace: String,
        #[arg(long)]
        rev: String,
        #[command(flatten)]
        opts: SkillsImportOpts,
    },
    /// Remove a namespace and its snapshots (the ledger keeps the record).
    Remove { namespace: String },
    /// Remove abandoned quarantines and unreferenced snapshots.
    Gc,
}

#[derive(Args, Debug)]
#[command(args_conflicts_with_subcommands = true)]
struct ServeArgs {
    #[command(subcommand)]
    command: Option<ServeCommand>,
    /// Configuration file (TOML). Default: $XDG_CONFIG_HOME/sinter/serve.toml
    /// when XDG_CONFIG_HOME is absolute, else ~/.config/sinter/serve.toml.
    #[arg(long, conflicts_with = "name")]
    config: Option<PathBuf>,
    /// Run the named tunnel profile <profiles dir>/<NAME>.toml (ADR 0007):
    /// it must be enabled, owned by root, and run as its service_user
    /// (never as root). systemd runs `sinter serve --name %i`.
    #[arg(long, value_name = "NAME")]
    name: Option<String>,
    /// Profiles directory (default /etc/sinter/tunnels); with this option
    /// the directory and profiles may also be owned by you.
    #[arg(long, value_name = "DIR", requires = "name")]
    profiles_dir: Option<PathBuf>,
    /// Stop after this time, e.g. 90s, 30m, 1h, 1h30m (at most 720h).
    /// Default: no limit.
    #[arg(long, value_parser = sinter::serve::parse_duration)]
    max_duration: Option<std::time::Duration>,
}

/// `--name` / `--all` of the multi-profile subcommands.
#[derive(Args, Debug)]
struct ProfileSelect {
    /// The named profile.
    #[arg(long, value_name = "NAME", conflicts_with = "all")]
    name: Option<String>,
    /// Every profile (start: only enabled profiles that pass the checks).
    #[arg(long)]
    all: bool,
}

#[derive(Args, Debug)]
struct ProfilesDirArg {
    /// Profiles directory (default /etc/sinter/tunnels).
    #[arg(long, value_name = "DIR")]
    profiles_dir: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum ServeCommand {
    /// Set up an EXISTING tunnel: ask for the tunnel ID and the Restricted key
    ///
    /// The key (Tunnels Read + Use) is read on the terminal with echo off and
    /// stored in a 0600 file; the configuration names that file and holds no
    /// key. Nothing existing is ever replaced, and a failure removes what this
    /// run created. Then the serve checks and `tunnel-client doctor` run
    /// (and, with --check-online, `tunnel-client admin tunnels get` with the
    /// key passed as a file: reference). Creating the tunnel and the key, and
    /// adding the app in ChatGPT, stay manual. Exit: 0 ready, 2 invalid input
    /// or nothing written, 3 written but a client check failed.
    Init(ServeInitArgs),
    /// Check an existing setup without starting it or writing anything
    ///
    /// The serve checks (the key file is never read), then `tunnel-client
    /// doctor`, and with --online the online lookup. Exit: 0 OK, 2 invalid
    /// configuration, 3 a client check failed.
    Check(ServeCheckArgs),
    /// Replace the key file of an existing setup with a new Restricted key
    ///
    /// The current key file must be a regular 0600 file owned by you. The new
    /// key is read on the terminal with echo off and replaces it atomically;
    /// the old key is not kept. Revoke the old key in the OpenAI Platform.
    RotateKey(ServeRotateKeyArgs),
    /// List the named tunnel profiles (never shows a key)
    List {
        #[command(flatten)]
        dir: ProfilesDirArg,
    },
    /// Show systemd's process state of profiles (never claims a connection)
    ///
    /// Reports ActiveState, SubState, Result, NRestarts and the start time
    /// of sinter-tunnel@<name>.service; "connection: not reported", because
    /// tunnel-client gives Sinter no trusted connection state.
    Status {
        /// One profile (default: every profile).
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        #[command(flatten)]
        dir: ProfilesDirArg,
    },
    /// Ask systemd to start profiles (sinter-tunnel@<name>.service)
    ///
    /// A disabled profile is refused. --all starts only enabled profiles
    /// that pass the static checks and the cross-profile refusals. Uses
    /// /usr/bin/systemctl; the authority is systemd's. Never enables
    /// autostart. Exit: 0 requested, 2 refused, 3 systemctl failed.
    Start {
        #[command(flatten)]
        select: ProfileSelect,
        #[command(flatten)]
        dir: ProfilesDirArg,
    },
    /// Ask systemd to stop profiles (--all: every sinter-tunnel@ unit)
    ///
    /// Stopping a tunnel never stops an approved or running tunnel apply;
    /// that needs a signed cancellation (sinter runs cancel --sign).
    Stop {
        #[command(flatten)]
        select: ProfileSelect,
    },
}

#[derive(Args, Debug)]
struct ServeInitArgs {
    /// Configuration file to create. Default: as for `sinter serve`.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Key file to create. Default: runtime-key next to the configuration.
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// Absolute path of the official tunnel-client (asked if omitted).
    #[arg(long)]
    client: Option<PathBuf>,
    /// Targets file for `sinter mcp --targets-file` (optional).
    #[arg(long)]
    targets_file: Option<PathBuf>,
    /// The tunnel ID (asked if omitted). It is an identifier, not a secret.
    #[arg(long)]
    tunnel_id: Option<String>,
    /// Store the key root-owned for systemd's LoadCredential= and print the
    /// filled unit (run as root; the unit is not installed).
    #[arg(long)]
    systemd: bool,
    /// User in the printed systemd unit (default sinter-tunnel); for a
    /// named profile set up as root, the existing account the profile runs
    /// as, which then owns its key file.
    #[arg(long)]
    service_user: Option<String>,
    /// Also check online that this key can read this tunnel (via tunnel-client).
    #[arg(long)]
    check_online: bool,
    /// Create the named profile <profiles dir>/<NAME>.toml instead of
    /// --config (written disabled; key default <profiles dir>/keys/<NAME>/runtime-key).
    #[arg(long, value_name = "NAME", conflicts_with = "config")]
    name: Option<String>,
    /// Profiles directory (default /etc/sinter/tunnels).
    #[arg(long, value_name = "DIR", requires = "name")]
    profiles_dir: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct ServeCheckArgs {
    /// Configuration file. Default: as for `sinter serve`.
    #[arg(long, conflicts_with_all = ["name", "all"])]
    config: Option<PathBuf>,
    /// Also check online that the key can read the tunnel (via tunnel-client).
    #[arg(long)]
    online: bool,
    #[command(flatten)]
    select: ProfileSelect,
    /// Profiles directory (default /etc/sinter/tunnels).
    #[arg(long, value_name = "DIR")]
    profiles_dir: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct ServeRotateKeyArgs {
    /// Configuration file. Default: as for `sinter serve`.
    #[arg(long, conflicts_with = "name")]
    config: Option<PathBuf>,
    /// Also check online that the new key can read the tunnel.
    #[arg(long)]
    check_online: bool,
    /// Rotate the key of this named profile (run as its service user).
    #[arg(long, value_name = "NAME")]
    name: Option<String>,
    /// Profiles directory (default /etc/sinter/tunnels).
    #[arg(long, value_name = "DIR", requires = "name")]
    profiles_dir: Option<PathBuf>,
}

/// Execution-target options shared by validate, plan, apply and audit.
/// Every phase accepts the same set; each uses only what it needs
/// (validate uses none of them, except --vars-file and what that needs:
/// --inventory, --host and --limit).
#[derive(Args, Debug, Default, Clone)]
struct ExecOpts {
    /// SSH host or ~/.ssh/config Host alias. If omitted (and no inventory is
    /// given), the target is localhost.
    #[arg(short = 'H', long)]
    host: Option<String>,
    /// Inventory file (YAML or TOML) defining hosts and groups. Each recipe
    /// runs only on the hosts its own `targets` select. Mutually exclusive
    /// with --host.
    #[arg(long, visible_alias = "hosts", value_name = "PATH")]
    inventory: Option<PathBuf>,
    /// SSH port [default: inventory port, ssh_config Port, else 22].
    #[arg(short = 'p', long)]
    port: Option<u16>,
    /// SSH user [default: inventory user, ssh_config User, else $USER].
    #[arg(short = 'u', long)]
    user: Option<String>,
    /// known_hosts file [default: inventory known_hosts, ssh_config
    /// UserKnownHostsFile, else ~/.ssh/known_hosts].
    #[arg(long)]
    known_hosts: Option<PathBuf>,
    /// SSH identity file (may be repeated); replaces inventory and
    /// ssh_config IdentityFile.
    #[arg(short = 'i', long = "identity")]
    identity: Vec<PathBuf>,
    /// Do not consult the OpenSSH client configuration (`ssh -G`).
    #[arg(long)]
    no_ssh_config: bool,
    /// Enable passwordless sudo (non-interactive `sudo -n`). A target user that
    /// is already root runs directly, without sudo.
    #[arg(long)]
    sudo: bool,
    /// Variables file (YAML or TOML): common (`vars`), per-group (`groups`,
    /// needs --inventory) and per-host (`hosts`) values for variables the
    /// recipes declare. May be repeated: a later file wins, variable by variable
    /// and layer by layer, after any `vars_files` of the project file. Every
    /// host is checked before any is contacted. Plain text: never put secrets in
    /// it; sensitive variables cannot be set here.
    #[arg(long, value_name = "PATH")]
    vars_file: Vec<PathBuf>,
    /// A variable no recipe of this run declares is an error, not a warning.
    #[arg(long)]
    strict_vars: bool,
    /// The environment to use, one of the project file's `environments`
    /// names. Required when the project file has `environments` (there is no
    /// default environment); refused otherwise. It selects the environment's
    /// files (below `vars_files`, `recipe_vars` and --vars-file, which may
    /// not override their values) and its bound inventory (--host and any
    /// other --inventory are refused).
    #[arg(long = "env", value_name = "NAME")]
    env: Option<String>,
    /// Give a declared variable a value (may be repeated, at most 64): one
    /// YAML literal, typed exactly as written (8080 is an integer,
    /// '"8080"' a string). Above every file. Not for sensitive variables;
    /// the value appears in shell history and process lists, never in
    /// Sinter's output.
    #[arg(long = "var", value_name = "NAME=VALUE")]
    var: Vec<String>,
    /// Stop before contacting any host unless the run's resolved-variables
    /// digest (shown by plan and `sinter vars explain`) is this one.
    #[arg(long, value_name = "SHA256")]
    expect_vars_digest: Option<String>,
    /// Project file to use [default: sinter.yaml, .yml or .toml in the
    /// current directory; parents are never searched].
    #[arg(long, value_name = "PATH", conflicts_with = "no_config")]
    config: Option<PathBuf>,
    /// Ignore any project file (and its defaults).
    #[arg(long)]
    no_config: bool,
    /// Leave this recipe of a bundle out (may be repeated). It is still validated.
    #[arg(long, value_name = "NAME")]
    skip_recipe: Vec<String>,
    /// Leave this resource out (may be repeated): an id, a loop's base id, or
    /// recipe/id. Refused if an included resource depends on it.
    #[arg(long, value_name = "ID")]
    skip_resource: Vec<String>,
    /// What the project file and the checks settled for this run.
    #[arg(skip)]
    resolved: Resolved,
    /// Run only on these inventory hosts (needs --inventory). A comma-separated
    /// list of host names, group names, `host:NAME`, `group:NAME` and patterns
    /// (`*`, `?`; quote them) that match host names only. It narrows what the
    /// recipes' `targets` select, never widens it; a host left out is not
    /// resolved or contacted, and a problem found only in its host-specific
    /// variables does not stop the run. validate checks it, with or without
    /// --vars-file; a recipe it leaves no host is skipped, not frozen.
    #[arg(long, value_name = "ITEMS")]
    limit: Option<String>,
    /// Resource Plugin root on this controller (DESIGN §38.5): the directory
    /// with trust.toml, catalogs/ and plugins/ [default:
    /// $XDG_CONFIG_HOME/sinter/plugins, else ~/.config/sinter/plugins]. Read
    /// only when a recipe enables plugins (`plugins:`).
    #[arg(long, value_name = "DIR")]
    plugin_root: Option<PathBuf>,
    /// Also load plugins installed with `sinter plugin install --unsigned`
    /// (the development store dev/dev.toml of the plugin root; development
    /// only, every result is marked unsigned-dev). The development store is
    /// not an OS sandbox: its operations run real programs on the targets
    /// (as root with --sudo) and can change them. Use disposable targets and
    /// a dedicated plugin root. Only this command-line option enables it
    /// (no project file, environment variable or recipe can).
    #[arg(long)]
    dev_plugins: bool,
    /// validate, plan and audit, in a Sinter built with the cargo feature
    /// `api`: compare the recipe with an external HTTPS API (one external API
    /// plugin, no host). NAME is a table [api.NAME] of api.toml in Sinter's
    /// configuration directory ($XDG_CONFIG_HOME/sinter, else
    /// ~/.config/sinter); it holds the hosts, the account and the age file of
    /// the token. Only GET requests are sent. apply refuses it, except in a
    /// Sinter built with the feature `api-emulator-write`, for an AWS Emulator
    /// on this machine.
    #[arg(long, value_name = "NAME", hide = !cfg!(feature = "api"))]
    api: Option<String>,
    /// plan and apply only: install every built-in `package` resource of the
    /// run that installs on a DNF target with (true) or without (false) its
    /// weak dependencies (DNF install_weak_deps), over the recipe's own
    /// install_weak_deps. Not applied on APT targets (use the recipe's
    /// install_recommends there) or to packages of plugin types; plan says per
    /// host which resources take it. Nothing already installed is removed.
    /// Bound into an approval. validate, audit and vars explain refuse it.
    #[arg(long, value_name = "true|false", value_parser = ["true", "false"])]
    install_weak_deps: Option<String>,
}

/// What a run took from its project file (DESIGN §40), and what its static checks
/// found that later steps and the output need.
#[derive(Debug, Default, Clone)]
struct Resolved {
    project: Option<Arc<ProjectFile>>,
    recipe_via: RecipeVia,
    /// How the recipe argument matched, and the argument when it was not
    /// used exactly as written (DESIGN §40.2).
    recipe_match: RecipeMatch,
    recipe_query: Option<String>,
    inventory_from_project: bool,
    default_target: bool,
    backup_dir: Option<String>,
    backup_timestamp: Option<bool>,
    /// The project file's `backup.recipients`.
    backup_recipients: Vec<String>,
    strict_vars: bool,
    /// `defaults.user` / `defaults.port` of the project file (v1.19.0): used
    /// for a target when neither the command line nor its inventory entry
    /// gives one.
    default_user: Option<String>,
    default_port: Option<u16>,
    /// The project defaults this run took, as `key = value (where it applies)`,
    /// for the output (only the ones the command line did not override).
    defaults_used: Vec<(String, String)>,
    /// The project file's `recipe_vars` (DESIGN §40.5): each recipe's own
    /// variables files. Set only when the project file has the field.
    recipe_vars: Option<std::collections::BTreeMap<String, Vec<PathBuf>>>,
    /// Which files each recipe of this run was given, in run order, once the
    /// variables gate has matched `recipe_vars` to the recipes.
    recipe_vars_used: OnceLock<Vec<(String, Vec<PathBuf>)>>,
    /// Warnings of the variables gate, for JSON output.
    vars_warnings: OnceLock<Vec<String>>,
    /// `--env` (v1.18.0 V1), once checked against the project file.
    environment: Option<String>,
    /// The files of that environment, lowest precedence first.
    environment_files: Vec<PathBuf>,
    /// The resolved variables of the run (provenance and digests), set by the
    /// variables gate.
    vars_summary: OnceLock<VarsSummary>,
    /// The checked exclusions, set once before anything is resolved.
    skips: OnceLock<SkipPlan>,
    /// The detail level of a text plan or apply (v1.24.0 B2). `None` for the
    /// other commands and for JSON, which have no levels here.
    text_level: Option<u8>,
}

impl Resolved {
    /// Whether the output shows how the run was put together (which files,
    /// defaults and hosts): a detail in plan and apply, except for what
    /// Sinter picked by itself, which a reader must be able to notice.
    fn shows_setup(&self) -> bool {
        self.text_level != Some(0)
    }
}

impl ExecOpts {
    /// `--install-weak-deps` (v1.22.0 P2A-01): `None` when not given. clap
    /// accepts only `true` and `false`.
    fn install_weak_deps(&self) -> Option<bool> {
        self.install_weak_deps.as_deref().map(|v| v == "true")
    }

    /// OD-W2: `--install-weak-deps` is refused, never ignored, by a command
    /// that installs nothing (exit 2).
    fn refuse_install_weak_deps(&self, command: &str) -> Result<(), SinterError> {
        if self.install_weak_deps.is_some() {
            return Err(SinterError::schema(format!(
                "--install-weak-deps is for plan and apply; {} installs nothing, so it is refused rather than ignored",
                command
            )));
        }
        Ok(())
    }

    fn backup_store(&self) -> Option<String> {
        self.resolved.backup_dir.clone()
    }

    fn skips(&self) -> Option<&SkipPlan> {
        self.resolved.skips.get()
    }

    /// Whether anything of recipe `unit` runs.
    fn unit_runs(&self, unit: usize) -> bool {
        self.skips().is_none_or(|s| s.runs(unit))
    }

    /// Whether the run goes through the variables gate: a variables file, or
    /// the project file's `recipe_vars`.
    fn has_vars(&self) -> bool {
        !self.vars_file.is_empty() || self.resolved.recipe_vars.is_some() || self.uses_v1_vars()
    }

    /// Whether the run uses what v1.18.0 V1 added: an environment, `--var`
    /// or `--expect-vars-digest`. Only such runs show the resolved variables
    /// in their output (other output is unchanged).
    fn uses_v1_vars(&self) -> bool {
        self.resolved.environment.is_some()
            || !self.var.is_empty()
            || self.expect_vars_digest.is_some()
    }
}

/// The resolved variables of a run (v1.18.0 V1): the environment, the run's
/// digest and, per execution, its digest and provenance (no values).
#[derive(Debug, Clone)]
struct VarsSummary {
    environment: Option<String>,
    digest: String,
    variables: usize,
    executions: Vec<(String, String, String, Vec<serde_json::Value>)>,
}

impl VarsSummary {
    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "environment": self.environment,
            "resolved_vars_digest": self.digest,
            "variable_count": self.variables,
            "resolved": self.executions.iter().map(|(recipe, host, digest, vars)| serde_json::json!({
                "recipe": recipe,
                "host": host,
                "resolved_vars_digest": digest,
                "vars": vars,
            })).collect::<Vec<_>>(),
        })
    }

    fn line(&self) -> String {
        format!(
            "vars: environment {}, {} variable(s), digest sha256:{}",
            self.environment.as_deref().unwrap_or("(none)"),
            self.variables,
            self.digest
        )
    }
}

/// Say so when a project file lies above the current directory: it is not used.
fn note_unused_parent_project() {
    let Ok(cwd) = std::env::current_dir() else {
        return;
    };
    let home = std::env::var_os("HOME").map(PathBuf::from);
    if let Some(p) = sinter::project::unused_parent_project(&cwd, home.as_deref()) {
        eprintln!(
            "note: {} exists but is not used: run from that directory or use --config",
            sanitize_line(&p.display().to_string())
        );
    }
}

/// The inventory `sinter inventory list` reads, and how it was found: the same
/// order as a run with a selector (DESIGN §39.3, §40.1, §40.4), without a
/// recipe. A project file's inventory is held to the rules of a detected one.
fn list_inventory_source(a: &InventoryListArgs) -> Result<(Inventory, String), SinterError> {
    let project = load_project(a.config.as_deref(), a.no_config)?;
    let envs = project.as_ref().and_then(|p| p.environments.as_ref());
    let bound = match (envs, &a.env) {
        (Some(envs), Some(env)) => {
            if !envs.names.contains(env) {
                return Err(SinterError::schema(format!(
                    "environment_unknown: --env {} is not one of the environments of the project file ({})",
                    if sinter::project::valid_environment_name(env) {
                        sanitize_line(env)
                    } else {
                        "(an invalid name, not shown)".to_string()
                    },
                    envs.names.join(", ")
                )));
            }
            Some(envs.bind.get(env).cloned().ok_or_else(|| {
                SinterError::schema(format!(
                    "environment_unbound: environment {env} has no inventory"
                ))
            })?)
        }
        (Some(envs), None) if a.inventory.is_none() => {
            return Err(SinterError::schema(format!(
                "environment_required: the project file defines environments ({}); name one with --env, or give --inventory",
                envs.names.join(", ")
            )));
        }
        (None, Some(_)) => {
            return Err(SinterError::schema(
                "environment_not_configured: --env needs a project file with environments",
            ));
        }
        _ => None,
    };
    if let (Some(cli), Some(b)) = (&a.inventory, &bound) {
        let same = matches!(
            (std::fs::canonicalize(cli), std::fs::canonicalize(b)),
            (Ok(x), Ok(y)) if x == y
        );
        if !same {
            return Err(SinterError::schema(format!(
                "environment_inventory_mismatch: --inventory {} is not the inventory the environment is bound to ({})",
                sanitize_line(&cli.display().to_string()),
                b.display()
            )));
        }
    }
    let from_project = bound.clone().or_else(|| match &a.inventory {
        Some(_) => None,
        None => project.as_ref().and_then(|p| p.inventory.clone()),
    });
    if let Some(path) = from_project {
        check_named_file(&path)?;
        let inv = load_inventory(&path)?;
        sinter::inventory_detect::check_project_inventory_fields(&inv)?;
        return Ok((inv, "project file".to_string()));
    }
    match &a.inventory {
        Some(path) => Ok((load_inventory(path)?, "--inventory".to_string())),
        None => {
            if project.is_none() && !a.no_config {
                note_unused_parent_project();
            }
            Ok((detect_inventory_here()?, "auto-detected".to_string()))
        }
    }
}

/// `sinter inventory list` (V19-UX-16): the hosts and groups of an inventory,
/// read only; nothing is contacted.
fn inventory_list(a: &InventoryListArgs, out: &mut dyn std::io::Write) -> Result<u8, SinterError> {
    let json = match a.format.as_str() {
        "text" => false,
        "json" => true,
        other => {
            return Err(SinterError::schema(format!(
                "unsupported output format: {} (expected text or json)",
                sanitize_line(other)
            )))
        }
    };
    let (inv, how) = list_inventory_source(a)?;
    let selector = selector_of(&a.selector);
    let shown: Vec<&sinter::inventory::InventoryHost> = match &selector {
        None => inv.hosts.values().collect(),
        Some(sel) => {
            let limit = parse_selector(sel)?;
            let r = resolve_with_selector(&inv, None, "inventory list", &limit, false)?;
            let names: BTreeSet<&str> = r.selected().collect();
            inv.hosts
                .values()
                .filter(|h| names.contains(h.name.as_str()))
                .collect()
        }
    };
    let groups_of = |name: &str| -> Vec<&str> {
        inv.groups
            .iter()
            .filter(|(_, m)| m.iter().any(|h| h == name))
            .map(|(g, _)| g.as_str())
            .collect()
    };
    let err = |e: std::io::Error| SinterError::apply(format!("output error: {e}"));
    if json {
        let doc = serde_json::json!({
            "schema": "sinter-inventory-list/1",
            "inventory": inv.path.display().to_string(),
            "inventory_source": how,
            "selector": a.selector,
            "hosts": shown.iter().map(|h| serde_json::json!({
                "name": h.name,
                "address": h.address,
                "port": h.port,
                "user": h.user,
                "groups": groups_of(&h.name),
                "management_path": if h.management_loopback { "loopback" } else { "ssh" },
            })).collect::<Vec<_>>(),
            "groups": inv.groups,
            "contacted": false,
        });
        let text = serde_json::to_string_pretty(&doc)
            .map_err(|e| SinterError::apply(format!("inventory list: {e}")))?;
        writeln!(out, "{text}").map_err(err)?;
        return Ok(0);
    }
    let mut t = format!(
        "inventory: {} ({how})\n",
        sanitize_line(&inv.path.display().to_string())
    );
    if let Some(sel) = &selector {
        t.push_str(&format!("selector: {}\n", sanitize_line(sel)));
    }
    t.push_str(&format!("hosts ({}):\n", shown.len()));
    for h in &shown {
        let mut parts = vec![format!("address {}", sanitize_line(&h.address))];
        if let Some(p) = h.port {
            parts.push(format!("port {p}"));
        }
        if let Some(u) = &h.user {
            parts.push(format!("user {}", sanitize_line(u)));
        }
        let g = groups_of(&h.name);
        if !g.is_empty() {
            parts.push(format!("groups {}", g.join(",")));
        }
        if h.management_loopback {
            parts.push("management_path loopback".to_string());
        }
        t.push_str(&format!(
            "  {}  {}\n",
            sanitize_line(&h.name),
            parts.join("  ")
        ));
    }
    t.push_str(&format!("groups ({}):\n", inv.groups.len()));
    for (g, members) in &inv.groups {
        t.push_str(&format!("  {}: {}\n", sanitize_line(g), members.join(", ")));
    }
    t.push_str("nothing was contacted (read from the inventory file only)\n");
    out.write_all(t.as_bytes()).map_err(err)?;
    Ok(0)
}

/// The selector arguments of a command as one list; none means no selector.
fn selector_of(args: &[String]) -> Option<String> {
    (!args.is_empty()).then(|| args.join(","))
}

/// Apply the project file (DESIGN §40) to what the command line said: the recipe
/// to run, the selector and the options the rest of the run reads. The command
/// line wins every time, and without a project file nothing changes.
fn apply_project(
    phase: Option<Phase>,
    recipe: &Path,
    selector: Option<&str>,
    exec: &ExecOpts,
) -> Result<(PathBuf, Option<String>, ExecOpts), SinterError> {
    let mut exec = exec.clone();
    let mut selector = selector.map(str::to_string);
    let project = load_project(exec.config.as_deref(), exec.no_config)?;
    let Some(project) = project else {
        if exec.env.is_some() {
            return Err(SinterError::schema(if exec.no_config {
                "environment_not_configured: --env needs the project file's environments, and --no-config ignores the project file".to_string()
            } else {
                "environment_not_configured: --env needs a project file with environments, and there is none".to_string()
            }));
        }
        if !exec.no_config {
            note_unused_parent_project();
        }
        // Without a project file only a bundle directory in the current
        // directory is resolved; anything else is used as given.
        let found = resolve(recipe, None)?;
        check_recipe_exists(recipe, &found.path, selector.as_deref())?;
        note_resolution(&mut exec, recipe, found.via, found.how);
        return Ok((found.path, selector, exec));
    };
    let found = resolve(recipe, Some(&project))?;
    check_recipe_exists(recipe, &found.path, selector.as_deref())?;
    note_resolution(&mut exec, recipe, found.via, found.how);
    let recipe = found.path;
    exec.resolved.strict_vars = project.strict_vars;
    exec.resolved.backup_dir = project.backup_directory.clone();
    exec.resolved.backup_timestamp = project.backup_timestamp;
    exec.resolved.backup_recipients = project.backup_recipients.clone();
    apply_connection_defaults(&mut exec, &project.defaults);
    let cli_inventory = exec.inventory.is_some();
    // v1.18.0 V1 (DESIGN §19.6): with `environments`, `--env` is required and
    // names one of them (no default, no fallback); it brings the
    // environment's files and its bound inventory.
    let project_inventory: Option<PathBuf> = match &project.environments {
        None => {
            if exec.env.is_some() {
                return Err(SinterError::schema(format!(
                    "environment_not_configured: --env needs environments in project file {}, which has none",
                    project.path.display()
                )));
            }
            project.inventory.clone()
        }
        Some(envs) => {
            let Some(env) = exec.env.clone() else {
                return Err(SinterError::schema(format!(
                    "environment_required: project file {} defines environments ({}); name one with --env (there is no default environment)",
                    project.path.display(),
                    envs.names.join(", ")
                )));
            };
            if !envs.names.contains(&env) {
                return Err(SinterError::schema(format!(
                    "environment_unknown: --env {} is not one of the environments of project file {} ({})",
                    if sinter::project::valid_environment_name(&env) {
                        sanitize_line(&env)
                    } else {
                        "(an invalid name, not shown)".to_string()
                    },
                    project.path.display(),
                    envs.names.join(", ")
                )));
            }
            if exec.host.is_some() {
                return Err(SinterError::schema(format!(
                    "environment_host_refused: --host cannot be used with --env {env}: environment {env} runs on the hosts of its bound inventory only"
                )));
            }
            let bound = envs.bind.get(&env).cloned().ok_or_else(|| {
                SinterError::schema(format!(
                    "environment_unbound: environment {env} has no inventory"
                ))
            })?;
            check_named_file(&bound)?;
            if let Some(cli) = &exec.inventory {
                let same = match (std::fs::canonicalize(cli), std::fs::canonicalize(&bound)) {
                    (Ok(a), Ok(b)) => a == b,
                    _ => false,
                };
                if !same {
                    return Err(SinterError::schema(format!(
                        "environment_inventory_mismatch: --inventory {} is not the inventory environment {env} is bound to ({})",
                        sanitize_line(&cli.display().to_string()),
                        bound.display()
                    )));
                }
                // The bound inventory is read under the rules of a file the
                // project file names, whoever else named it; naming it on the
                // command line still names the hosts (DESIGN §40.4).
                exec.inventory = Some(bound.clone());
                exec.resolved.inventory_from_project = true;
            }
            exec.resolved.environment_files = envs.files_of(&env)?;
            exec.resolved.environment = Some(env);
            Some(bound)
        }
    };
    // `--host` means that host: the project's hosts do not come into it.
    if exec.host.is_none() {
        if !cli_inventory {
            if let Some(path) = &project_inventory {
                check_named_file(path)?;
                exec.inventory = Some(path.clone());
                exec.resolved.inventory_from_project = true;
            }
        }
        if selector.is_none() && exec.limit.is_none() && !cli_inventory {
            // An apply that names no host must not reach machines because of a file
            // nobody on this command line mentioned (DESIGN §40.4).
            let reaches = project.default_target.as_deref().or(project_inventory
                .as_ref()
                .map(|_| "the targets of the recipes"));
            if let (Some(what), Some(Phase::Apply), false) =
                (reaches, phase, project.allow_implicit_apply)
            {
                return Err(SinterError::schema(format!(
                    "apply names no host, and project file {} would select {}: name the hosts on the command line, or set allow_implicit_apply: true in that file",
                    project.path.display(),
                    what
                )));
            }
            if let Some(default) = &project.default_target {
                selector = Some(default.clone());
                exec.resolved.default_target = true;
            }
        }
    }
    if let Some(rv) = &project.recipe_vars {
        // Which of the command line's files would belong to which recipe is
        // not something to guess (DESIGN §40.5).
        if !exec.vars_file.is_empty() {
            return Err(SinterError::schema(format!(
                "--vars-file cannot be used with the recipe_vars of project file {}: list the file under its recipes in recipe_vars, or run with --no-config",
                project.path.display()
            )));
        }
        // The files are checked and read by the variables gate, and only
        // those of the recipes this run has.
        exec.resolved.recipe_vars = Some(rv.clone());
    }
    let mut files = Vec::with_capacity(project.vars_files.len() + exec.vars_file.len());
    for path in &project.vars_files {
        check_named_file(path)?;
        files.push(path.clone());
    }
    files.append(&mut exec.vars_file);
    exec.vars_file = files;
    exec.resolved.project = Some(Arc::new(project));
    Ok((recipe, selector, exec))
}

/// A recipe that does not exist gets the loader's message plus what to do
/// next (V19-UX-16). Text only: a recipe that exists, or a failure other
/// than "not found", goes on exactly as before (the loader reports it).
fn check_recipe_exists(arg: &Path, path: &Path, selector: Option<&str>) -> Result<(), SinterError> {
    let e = match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => e,
        _ => return Ok(()),
    };
    let Some(hint) = missing_recipe_hint(arg, selector) else {
        return Ok(());
    };
    Err(SinterError::schema(format!(
        "cannot read recipe {}: {}; {}",
        path.display(),
        e,
        hint
    )))
}

const RECIPE_EXTENSIONS: [&str; 3] = ["yaml", "yml", "toml"];

fn has_recipe_extension(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| RECIPE_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
}

/// What to do about a recipe argument that names no file, if anything useful
/// can be said: a selector written first, a missing extension, or a near file
/// name in the same directory (at most three, in name order).
fn missing_recipe_hint(arg: &Path, selector: Option<&str>) -> Option<String> {
    let text = arg.to_str()?;
    let name = arg.file_name()?.to_str()?;
    let first_is_selector = text.starts_with('@')
        || text.starts_with("host:")
        || text.starts_with("group:")
        || text.contains(',')
        || (!text.contains('/')
            && !has_recipe_extension(text)
            && selector.is_some_and(|s| s.split(',').any(has_recipe_extension)));
    if first_is_selector {
        return Some(
            "the first argument is the recipe and every further argument a selector: write the recipe first (for example: site.yaml web01 @db)"
                .to_string(),
        );
    }
    let dir = match arg.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    if !has_recipe_extension(name) {
        let with_ext: Vec<String> = RECIPE_EXTENSIONS
            .iter()
            .map(|e| format!("{name}.{e}"))
            .filter(|n| {
                std::fs::symlink_metadata(dir.join(n)).is_ok_and(|m| m.file_type().is_file())
            })
            .collect();
        if !with_ext.is_empty() {
            return Some(format!(
                "no extension is added to a recipe name: did you mean {}?",
                sanitize_line(&with_ext.join(" or "))
            ));
        }
    }
    let limit = if name.chars().count() <= 6 { 1 } else { 2 };
    let mut near: Vec<String> = std::fs::read_dir(&dir)
        .ok()?
        .take(4096)
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| !n.starts_with('.') && has_recipe_extension(n) && n != name)
        .filter(|n| edit_distance(n, name) <= limit)
        .collect();
    near.sort();
    near.truncate(3);
    (!near.is_empty()).then(|| format!("did you mean {}?", sanitize_line(&near.join(" or "))))
}

/// Levenshtein distance over characters (short names only).
fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let sub = prev[j] + usize::from(ca != cb);
            cur.push(sub.min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

/// The connection defaults of the project file (v1.19.0 V19-UX-02). An option
/// on the command line always wins; `user` and `port` also yield to an
/// inventory host's own value (they are applied when the target is built).
/// A boolean default can only switch an option on: there is no negated flag,
/// so `--no-config` is the way to run once without it.
fn apply_connection_defaults(exec: &mut ExecOpts, d: &sinter::project::ProjectDefaults) {
    if exec.user.is_none() {
        if let Some(u) = &d.user {
            exec.resolved.default_user = Some(u.clone());
            exec.resolved.defaults_used.push(("user".into(), u.clone()));
        }
    }
    if exec.port.is_none() {
        if let Some(p) = d.port {
            exec.resolved.default_port = Some(p);
            exec.resolved
                .defaults_used
                .push(("port".into(), p.to_string()));
        }
    }
    if d.no_ssh_config == Some(true) && !exec.no_ssh_config {
        exec.no_ssh_config = true;
        exec.resolved
            .defaults_used
            .push(("no_ssh_config".into(), "true".into()));
    }
}

/// The display defaults of the project file (v1.19.0 V19-UX-02): `format`
/// unless `--format` was given, `verbose` unless `--verbose` was. Returns the
/// format and verbosity the command runs with.
fn display_defaults(
    format: &str,
    format_given: bool,
    verbose: bool,
    exec: &mut ExecOpts,
) -> (String, bool) {
    let Some(d) = exec.resolved.project.as_ref().map(|p| p.defaults.clone()) else {
        return (format.to_string(), verbose);
    };
    let mut out = (format.to_string(), verbose);
    if let (Some(f), false) = (&d.format, format_given) {
        out.0 = f.clone();
        exec.resolved
            .defaults_used
            .push(("format".into(), f.clone()));
    }
    if d.verbose == Some(true) && !verbose {
        out.1 = true;
        exec.resolved
            .defaults_used
            .push(("verbose".into(), "true".into()));
    }
    out
}

/// Keep how the recipe argument was resolved, for the output and the checks.
fn note_resolution(exec: &mut ExecOpts, arg: &Path, via: RecipeVia, how: RecipeMatch) {
    exec.resolved.recipe_via = via;
    exec.resolved.recipe_match = how;
    exec.resolved.recipe_query = (how != RecipeMatch::Exact).then(|| arg.display().to_string());
}

/// How the recipe line describes the resolution.
fn recipe_how(r: &Resolved) -> String {
    let query = r.recipe_query.as_deref().unwrap_or("");
    match (r.recipe_match, r.recipe_via) {
        (RecipeMatch::Exact, RecipeVia::RecipePaths) => "found through recipe_paths".to_string(),
        (RecipeMatch::Exact, _) => "as given".to_string(),
        (RecipeMatch::Search, _) => format!("{query} found by searching recipe_paths"),
        (RecipeMatch::BundleDirectory, RecipeVia::CurrentDirectory) => {
            format!("bundle directory {query} in the current directory")
        }
        (RecipeMatch::BundleDirectory, _) => {
            format!("bundle directory {query} found by searching recipe_paths")
        }
    }
}

/// What the run is about to use, before anything runs. Text goes to stdout; with
/// JSON, where stdout is one document, to stderr (the document has `resolved`).
fn print_resolved(recipe: &Path, selector: Option<&str>, exec: &ExecOpts, format: OutputFormat) {
    let mut lines = Vec::new();
    if !exec.resolved.shows_setup() {
        // Only what Sinter picked: a recipe found by its name, the hosts of
        // the project file's default_target.
        if exec.resolved.recipe_match != RecipeMatch::Exact {
            lines.push(format!(
                "recipe: {} ({})",
                sanitize_line(&recipe.display().to_string()),
                sanitize_line(&recipe_how(&exec.resolved))
            ));
        }
        if let (Some(s), true) = (selector, exec.resolved.default_target) {
            lines.push(format!(
                "target: {} (default_target of the project file)",
                sanitize_line(s)
            ));
        }
    } else if let Some(p) = &exec.resolved.project {
        lines.push(format!(
            "config: {} ({})",
            sanitize_line(&p.path.display().to_string()),
            p.source.label()
        ));
        lines.push(format!(
            "recipe: {} ({})",
            sanitize_line(&recipe.display().to_string()),
            sanitize_line(&recipe_how(&exec.resolved))
        ));
        if let Some(env) = &exec.resolved.environment {
            lines.push(format!("environment: {} (--env)", sanitize_line(env)));
            for f in &exec.resolved.environment_files {
                lines.push(format!(
                    "vars: {} (environment {})",
                    sanitize_line(&f.display().to_string()),
                    sanitize_line(env)
                ));
            }
        }
        // With a selector the inventory is shown when it is loaded.
        match (selector, &exec.inventory) {
            (None, Some(inv)) => lines.push(format!(
                "inventory: {} ({})",
                sanitize_line(&inv.display().to_string()),
                match (
                    &exec.resolved.environment,
                    exec.resolved.inventory_from_project
                ) {
                    (Some(_), _) => "bound to the environment".to_string(),
                    (None, true) => "project file".to_string(),
                    (None, false) => "--inventory".to_string(),
                }
            )),
            (None, None) => lines.push(format!("target: {}", sanitize_line(one_target_name(exec)))),
            _ => {}
        }
        if let (Some(s), true) = (selector, exec.resolved.default_target) {
            lines.push(format!(
                "target: {} (default_target of the project file)",
                sanitize_line(s)
            ));
        }
        for f in &exec.vars_file {
            lines.push(format!("vars: {}", sanitize_line(&f.display().to_string())));
        }
        if exec.resolved.recipe_vars.is_some() {
            lines.push(
                "vars: recipe_vars of the project file (each recipe's own files)".to_string(),
            );
        }
        if !exec.resolved.defaults_used.is_empty() {
            let list: Vec<String> = exec
                .resolved
                .defaults_used
                .iter()
                .map(|(k, v)| format!("{k}={}", sanitize_line(v)))
                .collect();
            lines.push(format!(
                "defaults: {} (defaults of the project file; an option on the command line wins{})",
                list.join(", "),
                if exec.resolved.default_user.is_some() || exec.resolved.default_port.is_some() {
                    ", and an inventory host's own user and port"
                } else {
                    ""
                }
            ));
        }
    } else if exec.resolved.recipe_match != RecipeMatch::Exact {
        // No project file, and the argument was not used as written: say
        // which file it means before anything runs.
        lines.push(format!(
            "recipe: {} ({})",
            sanitize_line(&recipe.display().to_string()),
            sanitize_line(&recipe_how(&exec.resolved))
        ));
    }
    if let Some(dir) = exec.backup_store().filter(|_| exec.resolved.shows_setup()) {
        lines.push(format!(
            "backup store: {} (on each target)",
            sanitize_line(&dir)
        ));
    }
    for line in lines {
        match format {
            OutputFormat::Text => println!("{line}"),
            OutputFormat::Json => eprintln!("{line}"),
        }
    }
}

/// The `resolved` object of JSON documents: only when a project file or a named
/// backup store is in effect, so other documents are unchanged.
fn resolved_json(recipe: &Path, exec: &ExecOpts) -> Option<serde_json::Value> {
    let r = &exec.resolved;
    if r.project.is_none() && exec.backup_store().is_none() && r.recipe_match == RecipeMatch::Exact
    {
        return None;
    }
    let inventory_source = if r.inventory_from_project {
        "project"
    } else {
        "explicit"
    };
    Some(serde_json::json!({
        "config": r.project.as_ref().map(|p| serde_json::json!({
            "path": p.path.display().to_string(),
            "source": p.source.key(),
        })),
        "recipe": recipe_json(recipe, r),
        "inventory": exec.inventory.as_ref().map(|p| serde_json::json!({
            "path": p.display().to_string(),
            "source": inventory_source,
        })),
        "default_target": r.default_target,
        "vars_files": exec.vars_file.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "backup_directory": exec.backup_store(),
    }))
    .map(|mut v| {
        // Only with an environment, so other documents are unchanged.
        if let Some(env) = &r.environment {
            v["environment"] = serde_json::json!({
                "name": env,
                "files": r.environment_files.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            });
            if v["inventory"].is_object() {
                v["inventory"]["source"] = serde_json::json!("environment");
            }
        }
        // Only with project defaults in effect, so other documents are unchanged.
        if !r.defaults_used.is_empty() {
            v["defaults"] = serde_json::Value::Object(
                r.defaults_used
                    .iter()
                    .map(|(k, val)| (k.clone(), serde_json::json!(val)))
                    .collect(),
            );
        }
        // Only with `recipe_vars`, so other documents are unchanged.
        if r.recipe_vars.is_some() {
            v["recipe_vars"] = match r.recipe_vars_used.get() {
                Some(used) => serde_json::Value::Array(
                    used.iter()
                        .map(|(label, files)| {
                            serde_json::json!({
                                "recipe": label,
                                "files": files.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                            })
                        })
                        .collect(),
                ),
                None => serde_json::Value::Null,
            };
        }
        v
    })
}

/// `resolved.recipe`: `path` and `via` as before; `match` and `query` only when
/// the argument was not used exactly as written (DESIGN §40.2).
fn recipe_json(recipe: &Path, r: &Resolved) -> serde_json::Value {
    let mut v = serde_json::json!({
        "path": recipe.display().to_string(),
        "via": r.recipe_via.key(),
    });
    if r.recipe_match != RecipeMatch::Exact {
        v["match"] = serde_json::json!(r.recipe_match.key());
        v["query"] = serde_json::json!(r.recipe_query);
    }
    v
}

/// Add what this section's features contribute to a JSON document.
fn add_run_extras(doc: &mut serde_json::Value, recipe: &Path, exec: &ExecOpts) {
    if let Some(v) = resolved_json(recipe, exec) {
        doc["resolved"] = v;
    }
    if let Some(s) = exec.skips() {
        doc["skips"] = s.json();
    }
    if let Some(w) = exec.resolved.vars_warnings.get().filter(|w| !w.is_empty()) {
        doc["vars_warnings"] = serde_json::json!(w);
    }
    // v1.18.0 V1: only for runs with an environment, --var or
    // --expect-vars-digest, so other documents are unchanged. Names, types,
    // layers, files and digests; never a value.
    if exec.uses_v1_vars() {
        if let Some(sum) = exec.resolved.vars_summary.get() {
            let v = sum.json();
            match doc.get_mut("variables").and_then(|x| x.as_object_mut()) {
                Some(obj) => {
                    for (k, val) in v.as_object().into_iter().flatten() {
                        obj.insert(k.clone(), val.clone());
                    }
                }
                None => doc["variables"] = v,
            }
        }
    }
}

/// The checks that need the loaded recipes and come before `ssh -G` or any
/// contact: files of a bundle found by search, and the exclusions (DESIGN §40.8).
/// The preview is shown whether or not the exclusions can run.
fn skip_gate(
    phase: &str,
    strict_audit: bool,
    exec: &ExecOpts,
    source: &Source,
    frozen: Option<&[FrozenExecution]>,
    format: OutputFormat,
) -> Result<(), SinterError> {
    if exec.resolved.recipe_via != RecipeVia::Given {
        for u in source.units() {
            check_resolved_file(exec.resolved.recipe_via, &u.path)?;
        }
        for b in source.nested() {
            check_resolved_file(exec.resolved.recipe_via, &b.path)?;
        }
    }
    let request = SkipRequest {
        recipes: exec.skip_recipe.clone(),
        resources: exec.skip_resource.clone(),
    };
    if request.is_empty() {
        return Ok(());
    }
    if strict_audit {
        return Err(SinterError::schema(
            "--audit-policy strict answers for the whole recipe and cannot exclude anything",
        ));
    }
    let views: Vec<UnitView<'_>> = source
        .units()
        .iter()
        .enumerate()
        .map(|(i, u)| UnitView {
            label: &u.label,
            unfrozen: u.unfrozen,
            models: match frozen {
                Some(all) if !u.unfrozen => all
                    .iter()
                    .filter(|f| f.unit == i)
                    .map(|f| &f.model)
                    .collect(),
                _ => vec![&u.model],
            },
        })
        .collect();
    let plan = SkipPlan::build(&request, &views)?;
    if format == OutputFormat::Text {
        println!("== partial {phase} ==");
        let stdout = std::io::stdout();
        plan.render(style::stdout_color(), &mut stdout.lock())
            .map_err(io_error)?;
        println!();
    }
    if let Some(e) = plan.refusal() {
        return Err(e);
    }
    exec.resolved
        .skips
        .set(plan)
        .map_err(|_| model_mismatch("the exclusions were checked twice"))
}

/// C1 (DESIGN §38.4, §38.11): before `ssh -G` or any contact with a host,
/// `plan` and `apply` refuse the whole run (exit 2) when any model it will
/// execute has a plugin resource that could need a mutate operation the
/// trust file does not allow. Every execution is checked here, so a run of
/// several recipes or hosts never stops part-way with some changes made for
/// want of a permission. The models are those the run executes: the frozen
/// per-host models of a variables file, the recipes' own models otherwise,
/// with the exclusions of `--skip-recipe` / `--skip-resource` applied (called
/// after `skip_gate`). `audit` runs observe operations only and is not gated.
fn mutation_gate(
    phase: Phase,
    exec: &ExecOpts,
    source: &Source,
    frozen: Option<&[FrozenExecution]>,
) -> Result<(), SinterError> {
    if phase == Phase::Audit {
        return Ok(());
    }
    for (i, u) in source.units().iter().enumerate() {
        if u.unfrozen || !exec.unit_runs(i) {
            continue;
        }
        let models: Vec<&Model> = match frozen {
            Some(all) => all
                .iter()
                .filter(|f| f.unit == i)
                .map(|f| &f.model)
                .collect(),
            None => vec![&u.model],
        };
        for m in models {
            match exec.skips() {
                Some(s) => sinter::plugin::require_allowed_mutations(&s.filter(i, m.clone()))?,
                None => sinter::plugin::require_allowed_mutations(m)?,
            }
        }
    }
    Ok(())
}

/// The controller's plugin context for these options (DESIGN §38.7).
fn plugin_ctx(exec: &ExecOpts) -> sinter::plugin::PluginContext {
    use sinter::plugin::PluginContext;
    let ctx = PluginContext::controller(exec.plugin_root.as_deref());
    match ctx {
        #[cfg(unix)]
        PluginContext::Root(p) if exec.dev_plugins => {
            eprintln!(
                "{} --dev-plugins: development plugins (unsigned) are loaded too. {}",
                style::status("sinter: warning:", style::stderr_color()),
                sinter::plugin::tier::DEV_NOT_A_SANDBOX
            );
            PluginContext::RootDev(p)
        }
        other => other,
    }
}

#[derive(Args, Debug)]
struct ValidateArgs {
    /// Recipe file (with its extension: .yaml, .yml, .toml), bundle file, or
    /// the name of a bundle directory (holding bundle.yaml, .yml or .toml). A
    /// name is looked for in the current directory and, with a project file's
    /// `recipe_paths`, below those directories; `dir/name` narrows it. No
    /// extension is ever added. A path that exists is used as given.
    recipe: PathBuf,
    /// Inventory hosts to run on: NAME or host:NAME is a host, @NAME or
    /// group:NAME a group, and exactly @all every inventory host (refused if
    /// the inventory has a group named all). Give several, or a
    /// comma-separated list (web01 web02, @web @db web01, web01,group:db): the
    /// first argument is always the recipe, every further one a selector. A
    /// name that is both a host and a group must say which.
    /// The inventory is
    /// --inventory, else the project file's inventory, else hosts.yaml,
    /// hosts.yml, hosts.toml, inventory.yaml, inventory.yml or inventory.toml
    /// in the current directory or the recipe's directory (only one may
    /// exist). It narrows a recipe's `targets`; a single recipe without
    /// `targets` runs on exactly the hosts named.
    /// Without a selector nothing is detected and the target stays --host or
    /// localhost. Excludes --host and --limit.
    #[arg(value_name = "SELECTOR")]
    selector: Vec<String>,
    /// Output format: text or json (a project file's defaults.format, if
    /// set, replaces the default).
    #[arg(long, default_value = "text")]
    format: String,
    /// `--format` was given on the command line (a project default yields).
    #[arg(skip)]
    format_given: bool,
    /// Accepted for a uniform command line; validate output is unchanged.
    #[arg(long)]
    verbose: bool,
    /// Accepted by validate and ignored, except --vars-file (with --inventory
    /// or --host), which validate checks, and --limit with it.
    #[command(flatten)]
    exec: ExecOpts,
}

#[derive(Args, Debug)]
struct TargetArgs {
    #[arg(skip)]
    audit_strict: bool,
    /// The detail level the text output runs with (see [`TargetArgs::level`]
    /// and [`run_phase`]).
    #[arg(skip)]
    text_level: u8,
    /// audit `--format junit`: a JSON run whose document is written as JUnit
    /// XML (`sinter::junit`), so nothing else about the run differs.
    #[arg(skip)]
    junit: bool,
    /// Recipe file (with its extension: .yaml, .yml, .toml), bundle file, or
    /// the name of a bundle directory (holding bundle.yaml, .yml or .toml). A
    /// name is looked for in the current directory and, with a project file's
    /// `recipe_paths`, below those directories; `dir/name` narrows it. No
    /// extension is ever added. A path that exists is used as given.
    recipe: PathBuf,
    /// Inventory hosts to run on: NAME or host:NAME is a host, @NAME or
    /// group:NAME a group, and exactly @all every inventory host (refused if
    /// the inventory has a group named all). Give several, or a
    /// comma-separated list (web01 web02, @web @db web01, web01,group:db): the
    /// first argument is always the recipe, every further one a selector. A
    /// name that is both a host and a group must say which.
    /// The inventory is
    /// --inventory, else the project file's inventory, else hosts.yaml,
    /// hosts.yml, hosts.toml, inventory.yaml, inventory.yml or inventory.toml
    /// in the current directory or the recipe's directory (only one may
    /// exist). It narrows a recipe's `targets`; a single recipe without
    /// `targets` runs on exactly the hosts named.
    /// Without a selector nothing is detected and the target stays --host or
    /// localhost. Excludes --host and --limit.
    #[arg(value_name = "SELECTOR")]
    selector: Vec<String>,
    #[command(flatten)]
    exec: ExecOpts,
    /// Verbose output: for plan and apply the same as -dd.
    #[arg(long)]
    verbose: bool,
    /// show more in the text output. audit: every result with what was
    /// observed, one line each. plan and apply: the reason of each result,
    /// diffs, where backups go, package effects, facts and how the hosts were
    /// selected. What is checked, decided and changed, the exit code, JSON
    /// and JUnit are the same
    #[arg(short = 'd', long, action = clap::ArgAction::Count)]
    detail: u8,
    /// show everything (same as -dd): audit also what was expected and the
    /// evidence, plan and apply also every note and the unchanged backups. It
    /// wins over --detail when both are given
    #[arg(long)]
    full_detail: bool,
    /// Output format: text or json; audit also takes junit (JUnit XML for CI
    /// systems). A project file's defaults.format, if set, replaces the
    /// default.
    #[arg(long, default_value = "text")]
    format: String,
    /// `--format` was given on the command line (a project default yields).
    #[arg(skip)]
    format_given: bool,
    /// plan only: write an approval request for each host into DIR
    /// (DESIGN §43.4). Review and approve it with `sinter approve`.
    #[arg(long, value_name = "DIR")]
    approval_request: Option<PathBuf>,
    /// apply only: an approval id from `sinter approve` (repeatable, at most
    /// one per host). Checked and spent before any host is contacted; apply
    /// then re-plans read-only and stops if anything differs.
    #[arg(long = "approval", value_name = "ID")]
    approvals: Vec<String>,
    /// apply only: how an approval this run needs is given. auto: apply makes,
    /// approves and uses it itself, without a question (CI, timers, unattended
    /// runs). With any other mode the run needs --approval. Without it:
    /// approval.mode of the project file, else `[approval] mode` of
    /// ~/.config/sinter/config.toml, else confirm.
    #[arg(long, value_name = "MODE", value_parser = sinter::approval_mode::Mode::NAMES)]
    mode: Option<String>,
    /// With --host: declare the connection a direct local connection over
    /// the loopback interface (DESIGN §43.3). Only `loopback` exists.
    #[arg(long, value_parser = ["loopback"])]
    management_path: Option<String>,
    /// plan and apply only: enable the administrator allowance RULE for this
    /// run (repeatable): package-trust, crypto-policy-weaker or
    /// writable-parent. It takes effect only for resources that declare it
    /// (`accept_risk: [RULE]`); plan lists every allowance used. Never a
    /// project default or an environment variable.
    #[arg(long = "accept-risk", value_name = "RULE")]
    accept_risk: Vec<String>,
    /// apply only: stop before the backup and the first change (exit 3) when
    /// a program this run needs is missing on a target (/usr/bin/getfattr,
    /// package attr) and no earlier package resource is sure to install it.
    /// With several executions every host is checked before any is changed.
    /// Sinter never installs it on its own.
    #[arg(long)]
    require_target_tools: bool,
    /// apply only: wait up to SECONDS (at most 3600) for another apply that
    /// is active on the host. Default 0: refused at once (exit 3,
    /// host_lock_busy).
    #[arg(long, value_name = "SECONDS", default_value_t = 0,
          value_parser = clap::value_parser!(u32).range(0..=3600))]
    host_lock_wait: u32,
    /// apply only: run without a lock on a host that cannot give one (no
    /// flock, one session per SSH connection). Nothing then keeps another
    /// apply from changing it at the same time. An active or unfinished
    /// apply is refused all the same.
    #[arg(long)]
    allow_no_host_lock: bool,
    /// The approvals of this run, per host, once checked and spent.
    #[arg(skip)]
    risk_run: std::cell::OnceCell<std::collections::BTreeMap<String, serde_json::Value>>,
    /// The approval mode of this apply, once it was asked for ([`risk_gate`]).
    #[arg(skip)]
    approval_setting: std::cell::OnceCell<sinter::approval_mode::Effective>,
    /// The approvals used, for JSON output: host and approval id.
    #[arg(skip)]
    approvals_used: std::cell::RefCell<Vec<serde_json::Value>>,
    /// The plan an apply makes for its own approval request (mode auto): it
    /// prints nothing of its own.
    #[arg(skip)]
    own_request: bool,
}

#[derive(Args, Debug)]
struct AuditArgs {
    #[command(flatten)]
    target: TargetArgs,
    /// strict: exit 8 when the audit contains resources that cannot be audited
    #[arg(long, value_parser = ["default", "strict"], default_value = "default")]
    audit_policy: String,
}

impl TargetArgs {
    /// 0, 1 (`-d`) or 2 (`-dd`, `--full-detail`); more is the same as 2.
    fn level(&self) -> u8 {
        if self.full_detail {
            2
        } else {
            self.detail.min(2)
        }
    }
}

impl AuditArgs {
    /// Hand what only audit has to the run.
    fn settle(&mut self) {
        self.target.audit_strict = self.audit_policy == "strict";
        self.target.text_level = self.target.level();
        if self.target.format == "junit" {
            self.target.junit = true;
            self.target.format = "json".into();
        }
    }
}

/// Parse the command line, and note which options were given on it, so that a
/// project file's `defaults` (v1.19.0) yield to them.
fn parse_cli() -> Cli {
    use clap::{CommandFactory, FromArgMatches};
    let matches = Cli::command().get_matches();
    let mut cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    mark_given(&mut cli, &matches);
    cli
}

fn mark_given(cli: &mut Cli, matches: &clap::ArgMatches) {
    let given = |m: &clap::ArgMatches| {
        m.value_source("format") == Some(clap::parser::ValueSource::CommandLine)
    };
    let Some((_, sub)) = matches.subcommand() else {
        return;
    };
    match &mut cli.command {
        Command::Validate(a) => a.format_given = given(sub),
        Command::Plan(a) | Command::Apply(a) => a.format_given = given(sub),
        Command::Audit(a) => a.target.format_given = given(sub),
        Command::Vars(VarsArgs {
            command: VarsCommand::Explain(a),
        }) => {
            if let Some((_, m)) = sub.subcommand() {
                a.format_given = given(m);
            }
        }
        _ => {}
    }
}

fn main() -> ExitCode {
    let cli = parse_cli();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!(
                "{} {}",
                style::status("sinter:", style::stderr_color()),
                sanitize_line(&e.message)
            );
            ExitCode::from(e.kind.exit_code() as u8)
        }
    }
}

fn run(cli: Cli) -> Result<u8, SinterError> {
    match cli.command {
        Command::Validate(a) if a.exec.api.is_some() => api_cli::validate(&a),
        Command::Validate(a) => {
            a.exec.refuse_install_weak_deps("validate")?;
            let (recipe, selector, mut exec) = apply_project(
                None,
                &a.recipe,
                selector_of(&a.selector).as_deref(),
                &a.exec,
            )?;
            let (format, verbose) =
                display_defaults(&a.format, a.format_given, a.verbose, &mut exec);
            let a = ValidateArgs {
                recipe,
                selector: selector.into_iter().collect(),
                exec,
                format,
                format_given: a.format_given,
                verbose,
            };
            validate(&a)
        }
        Command::Plan(a) => run_phase(Phase::Plan, &a),
        Command::Apply(a) => run_phase(Phase::Apply, &a),
        Command::Audit(mut a) => {
            a.settle();
            let done = run_phase(Phase::Audit, &a.target);
            if let (Err(e), true) = (&done, a.target.junit) {
                // Nothing was written yet. An empty file could be taken for
                // "no findings", so the error is the result.
                let t = &a.target;
                let one = t.selector.is_empty() && t.exec.inventory.is_none();
                print_junit(
                    &[junit::Execution {
                        recipe: &t.recipe.file_stem().unwrap_or_default().to_string_lossy(),
                        host: if one { one_target_name(&t.exec) } else { "all" },
                        exit_code: Some(e.kind.exit_code() as u8),
                        doc: &execution_error_json(e),
                    }],
                    t,
                );
            }
            done
        }
        Command::Vars(VarsArgs {
            command: VarsCommand::Explain(a),
        }) => {
            api_cli::refuse(&a.exec)?;
            a.exec.refuse_install_weak_deps("vars explain")?;
            let (recipe, selector, mut exec) = apply_project(
                None,
                &a.recipe,
                selector_of(&a.selector).as_deref(),
                &a.exec,
            )?;
            let (format, verbose) =
                display_defaults(&a.format, a.format_given, a.verbose, &mut exec);
            let a = ValidateArgs {
                recipe,
                selector: selector.into_iter().collect(),
                exec,
                format,
                format_given: a.format_given,
                verbose,
            };
            vars_explain(&a)
        }
        Command::Secrets(a) => secrets_command(a),
        Command::Skills(a) => skills_command(a),
        Command::Plugin(a) => plugin_command(a),
        Command::Approve(a) => approve_command(a),
        Command::Approvals(a) => approvals_command(a),
        Command::Runner(a) => runner_command(a),
        Command::Runs(a) => runs_command(a),
        Command::Discover(a) => discover_command(a),
        Command::Snapshot(a) => sinter::snapshot_cli::run(a, &mut std::io::stdout().lock()),
        Command::Convert(a) => sinter::convert::run(
            a,
            &mut std::io::stdout().lock(),
            &mut std::io::stderr().lock(),
        ),
        Command::Backup(a) => backup_cli::run(a),
        Command::Inventory(InventoryArgs {
            command: InventoryCommand::List(a),
        }) => inventory_list(&a, &mut std::io::stdout().lock()),
        Command::Serve(a) => serve_command(a),
        Command::Mcp(a) => {
            // Load once, fail closed: a missing/unreadable/malformed targets
            // file aborts startup; the registry is immutable while serving.
            let targets = match &a.targets_file {
                Some(p) => sinter::targets::TargetRegistry::load(p)?,
                None => sinter::targets::TargetRegistry::default(),
            };
            if let Some(p) = &a.tunnel_profile {
                if !sinter::serve_profiles::name_is_wellformed(p) {
                    return Err(SinterError::schema(
                        "--tunnel-profile must match ^[a-z][a-z0-9-]{0,31}$",
                    ));
                }
            }
            let allowed_tools = match &a.allow_tools {
                Some(list) => Some(sinter::mcp::parse_allowlist(list)?),
                None => None,
            };
            let namespaces: Option<Vec<String>> = if a.no_registry_skills {
                Some(Vec::new())
            } else {
                a.skills_namespaces.clone()
            };
            if let Some(ns) = &namespaces {
                if ns.iter().any(|n| !sinter::skills::valid_namespace(n)) {
                    return Err(SinterError::schema(
                        "--skills-namespaces names an invalid namespace",
                    ));
                }
            }
            let skills = match &a.skills {
                Some(aud) => Some(sinter::skills_cli::catalog_for_namespaces(
                    aud,
                    a.skills_registry.as_deref(),
                    namespaces.as_deref(),
                )?),
                None => None,
            };
            // ADR 0005: the operate profile only when asked for and enabled
            // in the store's policy; any check failure stops startup.
            let operate = match a.profile.as_deref() {
                Some("operate") => {
                    let ctx = sinter::operate::tools::open(
                        &a.store
                            .clone()
                            .unwrap_or_else(|| PathBuf::from(sinter::operate::DEFAULT_STORE)),
                        &targets,
                    )?;
                    // ADR 0007: the store must belong to this tunnel profile
                    // (checked again here; serve checks it before start).
                    sinter::operate::tools::check_tunnel_profile(
                        &ctx,
                        a.tunnel_profile.as_deref(),
                    )?;
                    Some(ctx)
                }
                _ => None,
            };
            sinter::mcp::serve_with(sinter::mcp::modern::ServerState {
                targets,
                skills,
                operate,
                allowed_tools,
            })?;
            Ok(0)
        }
    }
}

fn skills_command(a: SkillsArgs) -> Result<u8, SinterError> {
    use sinter::skills_cli as sk;
    let reg = sk::open(a.registry.as_deref())?;
    let opts = |o: &SkillsImportOpts| {
        sk::options(
            o.scripts.as_deref(),
            o.license_exception.as_deref(),
            o.license_expires.as_deref(),
        )
    };
    match a.command {
        SkillsCommand::List => sk::list(&reg),
        SkillsCommand::Show { namespace } => sk::show(&reg, &namespace),
        SkillsCommand::Add {
            namespace,
            dir,
            git,
            rev,
            path,
            opts: o,
        } => {
            let o = opts(&o)?;
            match (dir, git, rev) {
                (Some(d), None, None) => sk::add_dir(&reg, &namespace, &d, &o),
                (None, Some(url), Some(rev)) => {
                    sk::add_git(&reg, &namespace, &url, &rev, &path, &o)
                }
                _ => Err(SinterError::schema(
                    "skills add needs either --dir DIR or --git URL --rev SHA",
                )),
            }
        }
        SkillsCommand::Enable { namespace } => sk::set_enabled(&reg, &namespace, true),
        SkillsCommand::Disable { namespace } => sk::set_enabled(&reg, &namespace, false),
        SkillsCommand::Scope { namespace, scope } => sk::set_scope(&reg, &namespace, &scope),
        SkillsCommand::Verify => sk::verify(&reg),
        SkillsCommand::CheckUpdate {
            namespace,
            rev,
            opts: o,
        } => sk::check_update(&reg, &namespace, &rev, &opts(&o)?),
        SkillsCommand::Update {
            namespace,
            rev,
            opts: o,
        } => sk::update(&reg, &namespace, &rev, &opts(&o)?),
        SkillsCommand::Remove { namespace } => sk::remove(&reg, &namespace),
        SkillsCommand::Gc => sk::gc(&reg),
    }
}

fn serve_config_or_default(p: Option<PathBuf>) -> Result<PathBuf, SinterError> {
    match p {
        Some(p) => Ok(p),
        None => sinter::serve::default_config_path(
            std::env::var_os("XDG_CONFIG_HOME"),
            std::env::var_os("HOME"),
        ),
    }
}

/// `sinter serve` and its setup subcommands (ADR 0002 §6, §18).
fn serve_command(a: ServeArgs) -> Result<u8, SinterError> {
    let Some(cmd) = a.command else {
        if let Some(name) = a.name {
            #[cfg(unix)]
            {
                let dir = sinter::serve_profiles::ProfilesDir::new(a.profiles_dir);
                return sinter::serve::serve_named(&dir, &name, a.max_duration);
            }
            #[cfg(not(unix))]
            {
                let _ = name;
                return Err(SinterError::schema(
                    "serve: named profiles need a Unix controller",
                ));
            }
        }
        let config = serve_config_or_default(a.config)?;
        return sinter::serve::serve(&config, a.max_duration);
    };
    serve_setup_command(cmd)
}

#[cfg(unix)]
fn profile_selection(s: ProfileSelect) -> Result<sinter::serve_setup::Selection, SinterError> {
    match (s.name, s.all) {
        (Some(n), false) => Ok(sinter::serve_setup::Selection::One(n)),
        (None, true) => Ok(sinter::serve_setup::Selection::All),
        _ => Err(SinterError::schema("serve: give --name <profile> or --all")),
    }
}

#[cfg(unix)]
fn serve_setup_command(cmd: ServeCommand) -> Result<u8, SinterError> {
    use sinter::serve_profiles::ProfilesDir;
    use sinter::serve_setup;
    let exe = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|e| {
            SinterError::schema(format!(
                "serve: cannot determine the path of this sinter executable: {e}"
            ))
        })?;
    let mut out = std::io::stdout();
    match cmd {
        ServeCommand::Init(a) => {
            let profile = match a.name {
                Some(n) => {
                    if !sinter::serve_profiles::name_is_wellformed(&n) {
                        return Err(SinterError::schema(
                            "serve: a profile name must match ^[a-z][a-z0-9-]{0,31}$",
                        ));
                    }
                    Some((n, ProfilesDir::new(a.profiles_dir)))
                }
                None => None,
            };
            if profile.is_some() && a.service_user.is_none() && unsafe { libc::geteuid() } == 0 {
                return Err(SinterError::schema(
                    "serve: init --name as root needs --service-user <account> (each profile runs as its own account)",
                ));
            }
            let config = match &profile {
                Some((n, d)) => d.profile_path(n),
                None => serve_config_or_default(a.config)?,
            };
            let opts = serve_setup::InitOptions {
                config,
                key_file: a.key_file,
                client: a.client,
                targets_file: a.targets_file,
                tunnel_id: a.tunnel_id,
                systemd: a.systemd,
                service_user: a.service_user.unwrap_or_else(|| "sinter-tunnel".into()),
                check_online: a.check_online,
                profile,
            };
            serve_setup::init(&opts, &mut sinter::secrets_cli::TtyPrompter, &exe, &mut out)
        }
        ServeCommand::Check(a) => {
            if a.select.name.is_some() || a.select.all {
                let dir = ProfilesDir::new(a.profiles_dir);
                let sel = profile_selection(a.select)?;
                return serve_setup::check_profiles(&dir, &sel, &exe, a.online, &mut out);
            }
            if a.profiles_dir.is_some() {
                return Err(SinterError::schema(
                    "serve: --profiles-dir needs --name or --all",
                ));
            }
            serve_setup::check(
                &serve_config_or_default(a.config)?,
                &exe,
                a.online,
                &mut out,
            )
        }
        ServeCommand::RotateKey(a) => match a.name {
            Some(n) => serve_setup::rotate_key_named(
                &ProfilesDir::new(a.profiles_dir),
                &n,
                &mut sinter::secrets_cli::TtyPrompter,
                &exe,
                a.check_online,
                &mut out,
            ),
            None => serve_setup::rotate_key(
                &serve_config_or_default(a.config)?,
                &mut sinter::secrets_cli::TtyPrompter,
                &exe,
                a.check_online,
                &mut out,
            ),
        },
        ServeCommand::List { dir } => {
            serve_setup::list(&ProfilesDir::new(dir.profiles_dir), &mut out)
        }
        ServeCommand::Status { name, dir } => serve_setup::status(
            &ProfilesDir::new(dir.profiles_dir),
            name.as_deref(),
            &sinter::serve_profiles::RealSystemctl,
            &mut out,
        ),
        ServeCommand::Start { select, dir } => serve_setup::start(
            &ProfilesDir::new(dir.profiles_dir),
            &profile_selection(select)?,
            &exe,
            &sinter::serve_profiles::RealSystemctl,
            &mut out,
        ),
        ServeCommand::Stop { select } => serve_setup::stop(
            &profile_selection(select)?,
            &sinter::serve_profiles::RealSystemctl,
            &mut out,
        ),
    }
}

#[cfg(not(unix))]
fn serve_setup_command(_cmd: ServeCommand) -> Result<u8, SinterError> {
    Err(SinterError::schema(
        "serve: the setup commands need a Unix controller",
    ))
}

/// `sinter plugin ...` (DESIGN §38.15, §38.16; third-party G-CLI-SPEC).
fn plugin_command(a: PluginArgs) -> Result<u8, SinterError> {
    match a.command {
        PluginCommand::Install(a) => plugin_install(a),
        PluginCommand::Remove(a) => plugin_remove(a),
        PluginCommand::Describe(a) => plugin_describe(a),
        PluginCommand::Update(a) => plugin_update(a),
        PluginCommand::Permit(a) => plugin_permit(a),
        PluginCommand::Unpermit(a) => plugin_unpermit(a),
        PluginCommand::Publisher(a) => plugin_publisher(a),
        PluginCommand::List(a) => plugin_list_all(a),
        PluginCommand::Verify(a) => plugin_verify_all(a),
    }
}

/// `sinter plugin list` without the store part (no Unix controller).
#[cfg(not(unix))]
fn plugin_list_all(a: PluginListArgs) -> Result<u8, SinterError> {
    use sinter::plugin::manage;
    let source = manage::Source::controller(a.plugin_root.as_deref());
    let r = manage::list(&source);
    plugin_print_report(&r, &r.messages, &plugin_list_text(&r), a.json)?;
    Ok(r.exit_code())
}

/// `sinter plugin verify` without the store part (no Unix controller).
#[cfg(not(unix))]
fn plugin_verify_all(a: PluginVerifyArgs) -> Result<u8, SinterError> {
    use sinter::plugin::manage;
    let mut targets = Vec::new();
    for t in &a.plugins {
        targets.push(
            manage::parse_target(t)
                .map_err(|m| SinterError::schema(format!("plugin verify: {}", m)))?,
        );
    }
    let source = manage::Source::controller(a.plugin_root.as_deref());
    let r = manage::verify(&source, &targets);
    plugin_print_report(&r, &r.messages, &plugin_verify_text(&r), a.json)?;
    Ok(r.exit_code())
}

#[cfg(not(unix))]
fn plugin_print_report<T: serde::Serialize>(
    r: &T,
    messages: &[sinter::plugin::manage::Message],
    text: &str,
    json: bool,
) -> Result<(), SinterError> {
    for m in messages {
        eprintln!(
            "{} {}",
            style::status("sinter:", style::stderr_color()),
            sanitize_line(&m.0)
        );
    }
    if json {
        let j = serde_json::to_string_pretty(r)
            .map_err(|e| SinterError::schema(format!("plugin: JSON: {}", e)))?;
        println!("{}", j);
    } else {
        print!("{}", text);
    }
    Ok(())
}

/// `sinter plugin describe` (plugin-platform §3.4): read-only.
fn plugin_describe(a: PluginDescribeArgs) -> Result<u8, SinterError> {
    use sinter::plugin::{describe, manage, v2::Lang};
    #[cfg(unix)]
    {
        use sinter::plugin::tpcmd;
        match tpcmd::classify(&a.plugin) {
            Ok(tpcmd::Source::FirstParty) => {}
            Ok(tpcmd::Source::Package(path)) => {
                if a.type_name.is_some() {
                    return Err(SinterError::schema(
                        "plugin describe: TYPE is for first-party plugins; a package is described as a whole",
                    ));
                }
                let d = tpcmd::describe_package(&path, env!("CARGO_PKG_VERSION"))
                    .map_err(|e| SinterError::schema(format!("plugin describe: {}", e.message)))?;
                if a.json {
                    let j = serde_json::to_string_pretty(&d)
                        .map_err(|e| SinterError::schema(format!("plugin: JSON: {}", e)))?;
                    println!("{}", j);
                } else {
                    print!("{}", sanitize_block(&tpcmd::describe_text(&d)));
                }
                return Ok(d.exit_code());
            }
            Err(m) => return Err(SinterError::schema(format!("plugin describe: {}", m))),
        }
    }
    let target = manage::parse_target(&a.plugin)
        .map_err(|m| SinterError::schema(format!("plugin describe: {}", m)))?;
    let lang = match a.lang.as_str() {
        "en" => Lang::En,
        "ja" => Lang::Ja,
        _ => return Err(SinterError::schema("plugin describe: --lang is en or ja")),
    };
    let r = describe::describe(
        &describe::Sources::release(),
        &target.id,
        &target.version,
        a.type_name.as_deref(),
    )?;
    if a.json {
        let j = serde_json::to_string_pretty(&r)
            .map_err(|e| SinterError::schema(format!("plugin: JSON: {}", e)))?;
        println!("{}", j);
    } else {
        print!("{}", describe::render_text(&r, lang));
    }
    Ok(0)
}

#[cfg(not(unix))]
fn plugin_install(_a: PluginInstallArgs) -> Result<u8, SinterError> {
    Err(SinterError::schema(
        "plugin install: Resource Plugins require a Unix controller",
    ))
}

#[cfg(not(unix))]
fn plugin_remove(_a: PluginRemoveArgs) -> Result<u8, SinterError> {
    Err(SinterError::schema(
        "plugin remove: Resource Plugins require a Unix controller",
    ))
}

#[cfg(not(unix))]
fn plugin_update(_a: PluginUpdateArgs) -> Result<u8, SinterError> {
    Err(SinterError::schema(
        "plugin update: Resource Plugins require a Unix controller",
    ))
}

#[cfg(not(unix))]
fn plugin_permit(_a: PluginPermitArgs) -> Result<u8, SinterError> {
    Err(SinterError::schema(
        "plugin permit: Resource Plugins require a Unix controller",
    ))
}

#[cfg(not(unix))]
fn plugin_unpermit(_a: PluginUnpermitArgs) -> Result<u8, SinterError> {
    Err(SinterError::schema(
        "plugin unpermit: Resource Plugins require a Unix controller",
    ))
}

#[cfg(not(unix))]
fn plugin_publisher(_a: PluginPublisherArgs) -> Result<u8, SinterError> {
    Err(SinterError::schema(
        "plugin publisher: Resource Plugins require a Unix controller",
    ))
}

/// Ask the Owner to confirm `what` (DESIGN §38.16): `--yes`, or `yes` typed on
/// a terminal. Without a terminal and without `--yes` nothing is confirmed.
#[cfg(unix)]
fn plugin_confirm(yes: bool, what: &str) -> Result<(), String> {
    use std::io::{BufRead, IsTerminal, Write};
    if yes {
        return Ok(());
    }
    if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
        return Err(
            "confirmation needed: run this on a terminal, or pass --yes (it confirms what is shown above; it never allows a mutate operation); nothing was changed"
                .into(),
        );
    }
    eprint!("Type yes to {}: ", what);
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the confirmation: {}", e.kind()))?;
    if line.trim() == "yes" {
        Ok(())
    } else {
        Err("not confirmed; nothing was changed".into())
    }
}

/// Show a plan: on stdout, or on stderr when stdout carries JSON.
#[cfg(unix)]
fn plugin_show_plan(text: &str, json: bool) {
    if json {
        eprint!("{}", text);
    } else {
        print!("{}", text);
    }
}

#[cfg(unix)]
fn plugin_install_plan_text(p: &sinter::plugin::install::InstallPlan) -> String {
    use sinter::plugin::install::FileNow;
    let mut out = format!(
        "Plugin install: {}@{} into {}\n",
        p.target.id, p.target.version, p.plugin_root
    );
    if p.nothing_to_do {
        out.push_str("  already installed with these permissions; nothing to do\n");
        return out;
    }
    for d in &p.dirs_to_create {
        out.push_str(&format!("  create directory (0700): {}\n", d));
    }
    for (name, state) in [
        (format!("catalogs/{}", p.catalog_file_name), &p.catalog_file),
        (format!("plugins/{}", p.plugin_file_name), &p.plugin_file),
    ] {
        match state {
            FileNow::Absent => out.push_str(&format!("  write file (0600): {}\n", name)),
            FileNow::Same => out.push_str(&format!("  keep file (same bytes): {}\n", name)),
        }
    }
    let mut entries = Vec::new();
    if p.add_catalog_entry {
        entries.push("[[catalog]]");
    }
    if p.add_plugin_entry {
        entries.push("[[plugin]]");
    }
    match (&p.new_trust, p.trust_before_sha.is_some()) {
        (None, _) => out.push_str("  trust.toml: unchanged\n"),
        (Some(_), false) => out.push_str(&format!(
            "  trust.toml: create with {}\n",
            entries.join(" and ")
        )),
        (Some(_), true) => out.push_str(&format!(
            "  trust.toml: append {} (existing content is not changed)\n",
            entries.join(" and ")
        )),
    }
    out.push_str(
        "Observe operations to attest (the read-only checks plan, apply and audit run):\n",
    );
    out.push_str(&format!("  {}\n", p.attested_observe.join(", ")));
    out.push_str("Residual risk (DESIGN §38.13): Sinter enforces which operations run, but it cannot prove that an attested observe operation is read-only on the host; a misclassified operation would change the host during audit. Confirming attests, as the owner of this plugin root, that these observe operations are read-only.\n");
    if p.allowed_mutate.is_empty() {
        out.push_str("Mutate operations allowed: none (audit only: plan and apply refuse every resource that could need a mutate operation)\n");
    } else {
        out.push_str(&format!(
            "Mutate operations allowed: {}\n",
            p.allowed_mutate.join(", ")
        ));
        for (t, ops) in &p.expanded {
            out.push_str(&format!(
                "  from --allow-mutate-for {}: {}\n",
                t,
                ops.join(", ")
            ));
        }
    }
    if !p.mutate_not_allowed.is_empty() {
        out.push_str(&format!(
            "Mutate operations not allowed: {}\n",
            p.mutate_not_allowed.join(", ")
        ));
    }
    out.push_str("Nothing is enabled: a recipe enables the plugin with `plugins:`.\n");
    out
}

#[cfg(unix)]
fn plugin_remove_plan_text(p: &sinter::plugin::install::RemovePlan) -> String {
    let mut out = format!(
        "Plugin remove: {}@{} from {}\n",
        p.target.id, p.target.version, p.plugin_root
    );
    if p.nothing_to_do {
        out.push_str("  not installed; nothing to do\n");
        return out;
    }
    let mut entries = vec!["[[plugin]]"];
    if p.remove_catalog_entry {
        entries.push("[[catalog]]");
    }
    out.push_str(&format!(
        "  trust.toml: rewrite without its {} (previous content kept in trust.toml.prev)\n",
        entries.join(" and ")
    ));
    if p.formatting_lost {
        out.push_str(
            "  note: the rewrite does not keep the comments and formatting of trust.toml\n",
        );
    }
    if p.delete_plugin_file {
        out.push_str(&format!("  remove file: plugins/{}\n", p.plugin_file_name));
    }
    if p.delete_catalog_file {
        out.push_str(&format!(
            "  remove file: catalogs/{}\n",
            p.catalog_file_name
        ));
    }
    match p.catalog_kept {
        Some("used-by-another-plugin") => {
            out.push_str("  keep the catalog: another plugin in the trust file uses it\n")
        }
        Some(_) => {
            out.push_str("  keep the catalog: whether another plugin uses it cannot be told\n")
        }
        None => {}
    }
    out.push_str("Recipes that enable this plugin are refused until it is installed again.\n");
    out
}

#[cfg(unix)]
fn plugin_finish(r: sinter::plugin::install::ChangeReport, json: bool) -> Result<u8, SinterError> {
    for m in &r.messages {
        eprintln!(
            "{} {}",
            style::status("sinter:", style::stderr_color()),
            sanitize_line(&m.0)
        );
    }
    if json {
        let j = serde_json::to_string_pretty(&r)
            .map_err(|e| SinterError::schema(format!("plugin: JSON: {}", e)))?;
        println!("{}", j);
    } else {
        for d in &r.directories_created {
            println!("created directory: {}", d);
        }
        for f in &r.files_written {
            println!("wrote: {}", f);
        }
        for f in &r.files_removed {
            println!("removed: {}", f);
        }
        if r.trust != "unchanged" {
            println!("trust.toml: {}", r.trust);
        }
        match r.verify {
            Some(v) => println!("Result: {} (verify: {})", r.result, v),
            None => println!("Result: {}", r.result),
        }
    }
    Ok(r.exit_code())
}

/// Print a store command's messages and report; the exit code.
#[cfg(unix)]
fn plugin_tp_finish(r: sinter::plugin::tpcmd::TpReport, json: bool) -> Result<u8, SinterError> {
    for m in &r.messages {
        eprintln!(
            "{} {}",
            style::status("sinter:", style::stderr_color()),
            sanitize_line(&m.0)
        );
    }
    if json {
        let j = serde_json::to_string_pretty(&r)
            .map_err(|e| SinterError::schema(format!("plugin: JSON: {}", e)))?;
        println!("{}", j);
    } else {
        for d in &r.directories_created {
            println!("created directory: {}", sanitize_line(d));
        }
        for f in &r.files_written {
            println!("wrote: {}", sanitize_line(f));
        }
        for f in &r.files_removed {
            println!("removed: {}", sanitize_line(f));
        }
        if let (Some(store), true) = (r.store, r.result != "refused" && !r.dry_run) {
            if let Some(g) = r.generation {
                println!("{}: {} (generation {})", store, r.store_change, g);
            }
        }
        match r.verify {
            Some(v) => println!("Result: {} (verify: {})", r.result, v),
            None => println!("Result: {}", r.result),
        }
    }
    Ok(r.exit_code())
}

/// The plugin root of a store command, or the refusal.
#[cfg(unix)]
fn plugin_spec(
    root: Option<&std::path::Path>,
    what: &str,
) -> Result<sinter::plugin::install::RootSpec, SinterError> {
    sinter::plugin::install::RootSpec::controller(root).ok_or_else(|| {
        SinterError::schema(format!(
            "plugin {}: no plugin root: pass --plugin-root (HOME is not set)",
            what
        ))
    })
}

/// Install or update a local package (third-party or, with --unsigned,
/// development).
#[cfg(unix)]
fn plugin_package(
    spec: &sinter::plugin::install::RootSpec,
    req: sinter::plugin::tpcmd::InstallRequest,
    dry_run: bool,
    json: bool,
) -> Result<u8, SinterError> {
    use sinter::plugin::tpcmd;
    let command = if req.update { "update" } else { "install" };
    let report = match tpcmd::plan_install(spec, &req) {
        Err(e) => tpcmd::TpReport::refused(command, Some(spec.shown()), dry_run, e),
        Ok(plan) => {
            plugin_show_plan(&sanitize_block(plan.text()), json);
            if plan.nothing_to_do() || dry_run {
                plan.report_planned(dry_run, None)
            } else {
                match plugin_confirm(req.yes, plan.confirm_what()) {
                    Ok(()) => tpcmd::execute_install(spec, &req, &plan),
                    Err(m) => plan.report_planned(false, Some(m)),
                }
            }
        }
    };
    plugin_tp_finish(report, json)
}

/// Each line of a block through `sanitize_line`.
#[cfg(unix)]
fn sanitize_block(text: &str) -> String {
    let mut out = String::new();
    for l in text.lines() {
        out.push_str(&sanitize_line(l));
        out.push('\n');
    }
    out
}

/// Run a store-only plan (remove, permit, unpermit, publisher).
#[cfg(unix)]
fn plugin_store_cmd(
    spec: &sinter::plugin::install::RootSpec,
    command: &'static str,
    plan: &dyn Fn() -> Result<sinter::plugin::tpcmd::StorePlan, SinterError>,
    done: &'static str,
    yes: bool,
    dry_run: bool,
    json: bool,
) -> Result<u8, SinterError> {
    use sinter::plugin::tpcmd;
    let report = match plan() {
        Err(e) => tpcmd::TpReport::refused(command, Some(spec.shown()), dry_run, e),
        Ok(p) => {
            plugin_show_plan(&sanitize_block(p.text()), json);
            if p.nothing_to_do() || dry_run {
                p.report_planned(dry_run, None)
            } else {
                match plugin_confirm(yes, p.confirm_what()) {
                    Ok(()) => tpcmd::execute_store(spec, &p, plan, done),
                    Err(m) => p.report_planned(false, Some(m)),
                }
            }
        }
    };
    plugin_tp_finish(report, json)
}

/// `sinter plugin update` (G-CLI-SPEC §3).
#[cfg(unix)]
fn plugin_update(a: PluginUpdateArgs) -> Result<u8, SinterError> {
    use sinter::plugin::tpcmd::{self, Source};
    let path = match tpcmd::classify(&a.package) {
        Err(m) => return Err(SinterError::schema(format!("plugin update: {}", m))),
        Ok(Source::FirstParty) => {
            return Err(SinterError::schema(format!(
                "plugin update: {}: update takes a local package (a directory or .tar / .tar.gz file); a first-party plugin is updated by installing its new version",
                a.package.escape_debug()
            )))
        }
        Ok(Source::Package(p)) => p,
    };
    let spec = plugin_spec(a.plugin_root.as_deref(), "update")?;
    let mut req = tpcmd::InstallRequest::new(path, true);
    req.unsigned = a.unsigned;
    req.allow_mutate = a.allow_mutate;
    req.allow_mutate_for = a.allow_mutate_for;
    req.keep_mutate = a.keep_mutate;
    req.allow_downgrade = a.allow_downgrade;
    req.catalog_sha256 = a.catalog_sha256;
    req.ignore_compat = a.ignore_compat;
    req.yes = a.yes;
    plugin_package(&spec, req, a.dry_run, a.json)
}

/// `sinter plugin permit` (G-CLI-SPEC §5).
#[cfg(unix)]
fn plugin_permit(a: PluginPermitArgs) -> Result<u8, SinterError> {
    use sinter::plugin::{manage, tpcmd};
    let t = manage::parse_target(&a.plugin)
        .map_err(|m| SinterError::schema(format!("plugin permit: {}", m)))?;
    let spec = plugin_spec(a.plugin_root.as_deref(), "permit")?;
    let plan = || {
        tpcmd::plan_permit(
            &spec,
            &t,
            a.dev,
            true,
            &a.allow_mutate,
            &a.allow_mutate_for,
            false,
        )
    };
    plugin_store_cmd(
        &spec,
        "permit",
        &plan,
        "permitted",
        a.yes,
        a.dry_run,
        a.json,
    )
}

/// `sinter plugin unpermit` (G-CLI-SPEC §5).
#[cfg(unix)]
fn plugin_unpermit(a: PluginUnpermitArgs) -> Result<u8, SinterError> {
    use sinter::plugin::{manage, tpcmd};
    let t = manage::parse_target(&a.plugin)
        .map_err(|m| SinterError::schema(format!("plugin unpermit: {}", m)))?;
    if a.all && !a.ops.is_empty() {
        return Err(SinterError::schema(
            "plugin unpermit: name operations or --all, not both",
        ));
    }
    let spec = plugin_spec(a.plugin_root.as_deref(), "unpermit")?;
    let plan = || tpcmd::plan_permit(&spec, &t, a.dev, false, &a.ops, &[], a.all);
    plugin_store_cmd(
        &spec,
        "unpermit",
        &plan,
        "unpermitted",
        a.yes,
        a.dry_run,
        a.json,
    )
}

/// `sinter plugin publisher add|list|revoke|rotate` (G-CLI-SPEC §6).
#[cfg(unix)]
fn plugin_publisher(a: PluginPublisherArgs) -> Result<u8, SinterError> {
    use sinter::plugin::tpcmd;
    match a.command {
        PluginPublisherCommand::List(l) => {
            let spec = plugin_spec(l.plugin_root.as_deref(), "publisher list")?;
            let r = tpcmd::publisher_list(&spec)?;
            if l.json {
                let j = serde_json::to_string_pretty(&r)
                    .map_err(|e| SinterError::schema(format!("plugin: JSON: {}", e)))?;
                println!("{}", j);
            } else {
                println!(
                    "Plugin root: {} (third-party.toml generation {})",
                    sanitize_line(r.plugin_root.as_deref().unwrap_or("-")),
                    r.generation
                );
                if r.keys.is_empty() {
                    println!("No publisher key is registered.");
                }
                for k in &r.keys {
                    println!(
                        "  {:<20} {:<12} {} {:?}  added {}",
                        sanitize_line(&k.publisher),
                        k.key.key_type,
                        k.key.fingerprint,
                        k.state,
                        k.added_at
                    );
                }
                for x in &r.rotations {
                    println!(
                        "  rotation {}: {} -> {} ({})",
                        sanitize_line(&x.publisher),
                        &x.from[..16.min(x.from.len())],
                        &x.to[..16.min(x.to.len())],
                        x.confirmed_at
                    );
                }
            }
            Ok(0)
        }
        PluginPublisherCommand::Add(k) => {
            if k.retire_old || k.key.is_some() {
                return Err(SinterError::schema(
                    "plugin publisher add: --retire-old and --key are options of rotate",
                ));
            }
            let spec = plugin_spec(k.plugin_root.as_deref(), "publisher add")?;
            let plan = || {
                tpcmd::plan_publisher_key(
                    &spec,
                    &k.publisher,
                    &k.pubkey,
                    k.fingerprint.as_deref(),
                    k.yes,
                    false,
                    false,
                    None,
                )
            };
            plugin_store_cmd(
                &spec,
                "publisher add",
                &plan,
                "added",
                k.yes,
                k.dry_run,
                k.json,
            )
        }
        PluginPublisherCommand::Rotate(k) => {
            let spec = plugin_spec(k.plugin_root.as_deref(), "publisher rotate")?;
            let plan = || {
                tpcmd::plan_publisher_key(
                    &spec,
                    &k.publisher,
                    &k.pubkey,
                    k.fingerprint.as_deref(),
                    k.yes,
                    true,
                    k.retire_old,
                    k.key.as_deref(),
                )
            };
            plugin_store_cmd(
                &spec,
                "publisher rotate",
                &plan,
                "rotated",
                k.yes,
                k.dry_run,
                k.json,
            )
        }
        PluginPublisherCommand::Revoke(k) => {
            let spec = plugin_spec(k.plugin_root.as_deref(), "publisher revoke")?;
            let plan = || tpcmd::plan_revoke(&spec, &k.publisher, k.key.as_deref());
            plugin_store_cmd(
                &spec,
                "publisher revoke",
                &plan,
                "revoked",
                k.yes,
                k.dry_run,
                k.json,
            )
        }
    }
}

/// `sinter plugin list` with the store plugins.
#[cfg(unix)]
fn plugin_list_all(a: PluginListArgs) -> Result<u8, SinterError> {
    use sinter::plugin::{install, manage, tpcmd};
    let source = manage::Source::controller(a.plugin_root.as_deref());
    let r = manage::list(&source);
    let mut code = r.exit_code();
    let mut messages = r.messages.clone();
    // The store part only for a root that opened (an unset, absent or
    // refused root is reported by the first-party part).
    let spec = install::RootSpec::controller(a.plugin_root.as_deref()).filter(|_| r.root == "ok");
    let stores = match spec {
        None => tpcmd::StoresReport::default(),
        Some(spec) => match tpcmd::stores_report(
            &spec,
            a.dev_plugins,
            false,
            std::path::Path::new(sinter::operate::SSH_KEYGEN),
        ) {
            Ok(s) => s,
            Err(e) => {
                messages.push(manage::Message(e.message));
                code = 2;
                tpcmd::StoresReport::default()
            }
        },
    };
    for m in &messages {
        eprintln!(
            "{} {}",
            style::status("sinter:", style::stderr_color()),
            sanitize_line(&m.0)
        );
    }
    if a.json {
        let mut v = serde_json::to_value(&r)
            .map_err(|e| SinterError::schema(format!("plugin: JSON: {}", e)))?;
        v["stores"] = serde_json::to_value(&stores)
            .map_err(|e| SinterError::schema(format!("plugin: JSON: {}", e)))?;
        println!(
            "{}",
            serde_json::to_string_pretty(&v)
                .map_err(|e| SinterError::schema(format!("plugin: JSON: {}", e)))?
        );
    } else {
        print!("{}", plugin_list_text(&r));
        print!("{}", sanitize_block(&tpcmd::stores_text(&stores)));
    }
    Ok(code)
}

/// `sinter plugin verify` with the store plugins: a named store plugin is
/// verified by the store check; the others as before.
#[cfg(unix)]
fn plugin_verify_all(a: PluginVerifyArgs) -> Result<u8, SinterError> {
    use sinter::plugin::{install, manage, tpcmd};
    let mut targets = Vec::new();
    for t in &a.plugins {
        targets.push(
            manage::parse_target(t)
                .map_err(|m| SinterError::schema(format!("plugin verify: {}", m)))?,
        );
    }
    let source = manage::Source::controller(a.plugin_root.as_deref());
    let root_ok = manage::list(&source).root == "ok";
    let spec = install::RootSpec::controller(a.plugin_root.as_deref()).filter(|_| root_ok);
    let mut messages = Vec::new();
    let mut stores = tpcmd::StoresReport::default();
    let mut store_ok = true;
    let mut fp_targets = Vec::new();
    if let Some(spec) = &spec {
        match tpcmd::stores_report(
            spec,
            a.dev_plugins,
            true,
            std::path::Path::new(sinter::operate::SSH_KEYGEN),
        ) {
            Ok(s) => stores = s,
            Err(e) => {
                messages.push(manage::Message(e.message));
                store_ok = false;
            }
        }
        for t in &targets {
            let in_store = stores
                .plugins
                .iter()
                .any(|p| p.id == t.id && p.version == t.version);
            if !in_store {
                fp_targets.push(t.clone());
            }
        }
        if !targets.is_empty() {
            stores.plugins.retain(|p| {
                targets
                    .iter()
                    .any(|t| t.id == p.id && t.version == p.version)
            });
            stores.problems = stores.plugins.iter().filter(|p| p.reason.is_some()).count()
                + stores
                    .findings
                    .iter()
                    .filter(|f| !f.starts_with("stale-prev"))
                    .count();
        }
    } else {
        fp_targets = targets.clone();
    }
    let skip_fp = !targets.is_empty() && fp_targets.is_empty();
    let r = manage::verify(&source, &fp_targets);
    let store_has = !stores.plugins.is_empty();
    // Nothing first-party to verify is not a failure when store plugins were.
    let fp_ok = skip_fp
        || r.ok
        || (store_has
            && matches!(
                r.nothing_verified,
                Some("trust-absent") | Some("nothing-pinned")
            ));
    if !(skip_fp || (store_has && fp_ok && !r.ok)) {
        messages.splice(0..0, r.messages.iter().cloned());
    }
    let ok = fp_ok && store_ok && stores.problems == 0;
    for m in &messages {
        eprintln!(
            "{} {}",
            style::status("sinter:", style::stderr_color()),
            sanitize_line(&m.0)
        );
    }
    if a.json {
        let mut v = serde_json::to_value(&r)
            .map_err(|e| SinterError::schema(format!("plugin: JSON: {}", e)))?;
        v["ok"] = serde_json::Value::Bool(ok);
        v["stores"] = serde_json::to_value(&stores)
            .map_err(|e| SinterError::schema(format!("plugin: JSON: {}", e)))?;
        println!(
            "{}",
            serde_json::to_string_pretty(&v)
                .map_err(|e| SinterError::schema(format!("plugin: JSON: {}", e)))?
        );
    } else {
        // Nothing first-party verified while store plugins were: the
        // first-party part is not a failure, so it does not print one.
        let fp_quiet = !skip_fp && store_has && fp_ok && !r.ok;
        if fp_quiet {
            print!(
                "{}",
                plugin_root_line(r.plugin_root.as_deref(), r.root, r.trust)
            );
            println!("No first-party plugin to verify.");
        } else if !skip_fp {
            print!("{}", plugin_verify_text(&r));
        }
        print!("{}", sanitize_block(&tpcmd::stores_text(&stores)));
        if store_has || !stores.findings.is_empty() {
            println!(
                "Result (first-party and stores): {}",
                if ok { "OK" } else { "FAILED" }
            );
        }
    }
    Ok(if ok { 0 } else { 2 })
}

/// `sinter plugin install` (DESIGN §38.16; third-party G-CLI-SPEC §2).
#[cfg(unix)]
fn plugin_install(a: PluginInstallArgs) -> Result<u8, SinterError> {
    use sinter::plugin::install;
    use sinter::plugin::manage::{self, Message};
    use sinter::plugin::tpcmd::{self, Source};
    match tpcmd::classify(&a.plugin) {
        Err(m) => return Err(SinterError::schema(format!("plugin install: {}", m))),
        Ok(Source::Package(path)) => {
            let spec = plugin_spec(a.plugin_root.as_deref(), "install")?;
            let mut req = tpcmd::InstallRequest::new(path, false);
            req.unsigned = a.unsigned;
            req.allow_mutate = a.allow_mutate.clone();
            req.allow_mutate_for = a.allow_mutate_for.clone();
            req.catalog_sha256 = a.catalog_sha256.clone();
            req.ignore_compat = a.ignore_compat;
            req.yes = a.yes;
            return plugin_package(&spec, req, a.dry_run, a.json);
        }
        Ok(Source::FirstParty) => {
            for (set, flag) in [
                (a.unsigned, "--unsigned"),
                (a.catalog_sha256.is_some(), "--catalog-sha256"),
                (a.ignore_compat, "--ignore-compat"),
            ] {
                if set {
                    return Err(SinterError::schema(format!(
                        "plugin install: {} is an option for a local package; a first-party plugin (ID@VERSION) is part of this Sinter",
                        flag
                    )));
                }
            }
        }
    }
    let target = manage::parse_target(&a.plugin)
        .map_err(|m| SinterError::schema(format!("plugin install: {}", m)))?;
    let Some(spec) = install::RootSpec::controller(a.plugin_root.as_deref()) else {
        return Err(SinterError::schema(
            "plugin install: no plugin root: pass --plugin-root (HOME is not set)",
        ));
    };
    let req = install::InstallRequest {
        target: Some(target.clone()),
        allow_mutate: a.allow_mutate.clone(),
        allow_mutate_for: a.allow_mutate_for.clone(),
    };
    let shown = Some(spec.path.to_string_lossy().escape_debug().to_string());
    let report = match install::plan_install(&spec, &req) {
        Err(e) => install::refused_report("install", &target, shown, a.dry_run, e),
        Ok(plan) => {
            plugin_show_plan(&plugin_install_plan_text(&plan), a.json);
            if plan.nothing_to_do || a.dry_run {
                install::plan_report("install", &plan, a.dry_run)
            } else {
                match plugin_confirm(a.yes, "attest the observe operations above and install") {
                    Ok(()) => install::execute_install(&spec, &req, &plan),
                    Err(m) => {
                        let mut r = install::plan_report("install", &plan, false);
                        r.result = "refused";
                        r.messages.push(Message(m));
                        r
                    }
                }
            }
        }
    };
    plugin_finish(report, a.json)
}

/// `sinter plugin remove` (DESIGN §38.16).
#[cfg(unix)]
fn plugin_remove(a: PluginRemoveArgs) -> Result<u8, SinterError> {
    use sinter::plugin::install;
    use sinter::plugin::manage::{self, Message};
    use sinter::plugin::tpcmd;
    let target = manage::parse_target(&a.plugin)
        .map_err(|m| SinterError::schema(format!("plugin remove: {}", m)))?;
    let Some(spec) = install::RootSpec::controller(a.plugin_root.as_deref()) else {
        return Err(SinterError::schema(
            "plugin remove: no plugin root: pass --plugin-root (HOME is not set)",
        ));
    };
    // A third-party or development plugin is removed from its store.
    let kind = if a.dev {
        Some(sinter::plugin::tpstore::Kind::Dev)
    } else {
        tpcmd::store_of(&spec, &target, false)?
    };
    if let Some(kind) = kind {
        let plan = || tpcmd::plan_remove(&spec, &target, kind, a.forget);
        return plugin_store_cmd(&spec, "remove", &plan, "removed", a.yes, a.dry_run, a.json);
    }
    if a.forget {
        return Err(SinterError::schema(
            "plugin remove: --forget is for third-party and development plugins",
        ));
    }
    let shown = Some(spec.path.to_string_lossy().escape_debug().to_string());
    let report = match install::plan_remove(&spec, &target) {
        Err(e) => install::refused_report("remove", &target, shown, a.dry_run, e),
        Ok(plan) => {
            plugin_show_plan(&plugin_remove_plan_text(&plan), a.json);
            if plan.nothing_to_do || a.dry_run {
                install::remove_report(&plan, a.dry_run)
            } else {
                match plugin_confirm(a.yes, "remove this plugin") {
                    Ok(()) => install::execute_remove(&spec, &plan),
                    Err(m) => {
                        let mut r = install::remove_report(&plan, false);
                        r.result = "refused";
                        r.messages.push(Message(m));
                        r
                    }
                }
            }
        }
    };
    plugin_finish(report, a.json)
}

fn plugin_count(on: Option<usize>, total: Option<usize>) -> String {
    match (on, total) {
        (Some(a), Some(b)) => format!("{}/{}", a, b),
        (None, Some(b)) => format!("?/{}", b),
        _ => "-".to_string(),
    }
}

fn plugin_root_line(root: Option<&str>, state: &str, trust: &str) -> String {
    format!(
        "Plugin root: {} ({}, trust file {})\n",
        sanitize_line(root.unwrap_or("-")),
        state,
        trust
    )
}

fn plugin_list_text(r: &sinter::plugin::manage::ListReport) -> String {
    let mut out = plugin_root_line(r.plugin_root.as_deref(), r.root, r.trust);
    let rows: Vec<[String; 7]> = r
        .plugins
        .iter()
        .map(|p| {
            [
                sanitize_line(&p.id),
                sanitize_line(&p.version),
                if p.available { "yes" } else { "no" }.to_string(),
                match p.installed {
                    Some(true) => "yes",
                    Some(false) => "no",
                    None => "?",
                }
                .to_string(),
                p.status.to_string(),
                plugin_count(p.observe_attested, p.observe_total),
                plugin_count(p.mutate_allowed, p.mutate_total),
            ]
        })
        .collect();
    let head = [
        "ID",
        "VERSION",
        "AVAILABLE",
        "INSTALLED",
        "STATUS",
        "OBSERVE",
        "MUTATE",
    ];
    let mut w: Vec<usize> = head.iter().map(|h| h.len()).collect();
    for row in &rows {
        for (i, c) in row.iter().enumerate() {
            w[i] = w[i].max(c.len());
        }
    }
    let line = |cells: Vec<&str>| -> String {
        let mut s = String::new();
        for (i, c) in cells.iter().enumerate() {
            if i + 1 == cells.len() {
                s.push_str(c);
            } else {
                s.push_str(&format!("{:<width$}  ", c, width = w[i]));
            }
        }
        s.push('\n');
        s
    };
    out.push_str(&line(head.to_vec()));
    for row in &rows {
        out.push_str(&line(row.iter().map(String::as_str).collect()));
    }
    out
}

fn plugin_verify_text(r: &sinter::plugin::manage::VerifyReport) -> String {
    let mut out = plugin_root_line(r.plugin_root.as_deref(), r.root, r.trust);
    if r.plugins.is_empty() {
        out.push_str("No plugin to verify.\n");
    }
    for p in &r.plugins {
        out.push_str(&format!(
            "{}@{}: {}\n",
            sanitize_line(&p.id),
            sanitize_line(&p.version),
            p.status
        ));
        for c in &p.checks {
            out.push_str(&format!("  {:<4} {}\n", c.result, c.name));
        }
        out.push_str(&format!(
            "  observe attested {}, mutate allowed {}\n",
            plugin_count(p.observe_attested, p.observe_total),
            plugin_count(p.mutate_allowed, p.mutate_total)
        ));
        if !p.required_not_enabled.is_empty() {
            out.push_str(&format!(
                "  not attested in the trust file (the loader refuses the plugin): {}\n",
                p.required_not_enabled.join(", ")
            ));
        }
        if !p.mutate_not_allowed.is_empty() {
            out.push_str(&format!(
                "  mutate not allowed (audit works; plan and apply refuse resources that could need them): {}\n",
                p.mutate_not_allowed.join(", ")
            ));
        }
    }
    out.push_str(if r.ok {
        "Result: OK\n"
    } else {
        "Result: FAILED\n"
    });
    out
}

fn secrets_command(a: SecretsArgs) -> Result<u8, SinterError> {
    use sinter::secrets_cli as sc;
    use std::io::IsTerminal;
    let env = sc::Env::from_process();
    // Raw, unbuffered descriptors: plaintext must not pass through the standard
    // library's stdin/stdout buffers (extra copies that nothing zeroizes). The
    // `File`s are not closed on drop.
    use std::os::fd::FromRawFd;
    let mut stdin = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(0) });
    let stdin_is_tty = std::io::stdin().is_terminal();
    let mut stdout = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(1) });
    let stdout_is_tty = std::io::stdout().is_terminal();
    let mut stderr = std::io::stderr().lock();
    let mut prompter = sc::TtyPrompter;
    let mut io = sc::Io {
        stdin: &mut *stdin,
        stdin_is_tty,
        stdout: &mut *stdout,
        stdout_is_tty,
        stderr: &mut stderr,
        prompter: &mut prompter,
        env: &env,
    };
    match a.command {
        SecretsCommand::Encrypt(e) => sc::encrypt(
            &sc::EncryptArgs {
                file: e.file,
                output: e.output,
                passphrase: e.passphrase,
                recipients: e.recipient,
                force: e.force,
            },
            &mut io,
        ),
        SecretsCommand::Decrypt(d) => sc::decrypt(
            &sc::DecryptArgs {
                file: d.file,
                identity: d.identity,
            },
            &mut io,
        ),
        SecretsCommand::Keygen(k) => sc::keygen(
            &sc::KeygenArgs {
                output: k.output,
                passphrase: k.passphrase,
                public: k.public,
            },
            &mut io,
        ),
        SecretsCommand::Inspect(i) => {
            let json = matches!(parse_format(&i.format)?, OutputFormat::Json);
            sinter::restore_recipe::inspect(
                &sinter::restore_recipe::InspectArgs {
                    file: i.file,
                    identity: i.identity,
                    json,
                },
                &mut io,
            )
        }
        SecretsCommand::RestoreRecipe(r) => {
            let r = *r;
            sinter::restore_recipe::restore_recipe(
                &sinter::restore_recipe::RestoreArgs {
                    file: r.file,
                    identity: r.identity,
                    target_host: r.target_host,
                    output_dir: r.output_dir,
                    recipients: r.recipient,
                    recipients_file: r.recipients_file,
                    secret_purpose: r.secret_purpose,
                    allow_private_keys: r.allow_private_keys,
                    allow_host_keys: r.allow_host_keys,
                    allow_overwrite: r.allow_overwrite,
                    allow_setid: r.allow_setid,
                    map_path: r.map_path,
                    map_owner: r.map_owner,
                    map_group: r.map_group,
                    owner_by_id: r.owner_by_id,
                    users: r.users,
                    select: r.select,
                    selinux_relabel: r.selinux_relabel,
                    expect_sha256: r.expect_sha256,
                    expect_artifact_id: r.expect_artifact_id,
                    confirm_source_host_key: r.confirm_source_host_key,
                    rebuilt_host_recovery: r.rebuilt_host_recovery,
                },
                &mut io,
            )
        }
        SecretsCommand::List(l) => {
            let json = matches!(parse_format(&l.format)?, OutputFormat::Json);
            sc::list_for_recipes(
                &sc::ListArgs {
                    paths: l.paths,
                    json,
                },
                &l.recipe,
                &mut io,
            )
        }
    }
}

/// What `validate --vars-file` reports besides the usual document: the file
/// as given, how many (recipe, host) executions were checked with it, and
/// each recipe's warnings over all of them (DESIGN §19.5).
struct VarsReport {
    /// The files, lowest precedence first.
    files: Vec<String>,
    executions: usize,
    /// Per recipe, in order: its executions' warnings, without repeats.
    warnings: Vec<Vec<String>>,
}

/// What `--limit` or a selector selected among what the recipes' `targets`
/// select.
struct LimitReport {
    items: Vec<String>,
    /// A selector: the inventory it used and where that came from.
    selector: Option<(String, &'static str)>,
    /// (recipe, host) executions `--limit` leaves.
    selected: usize,
    /// (recipe, host) executions before `--limit`.
    targeted: usize,
}

impl LimitReport {
    fn of(
        limited: &Limited,
        limit: &ParsedLimit,
        inventory: Option<&Inventory>,
        exec: &ExecOpts,
    ) -> Option<LimitReport> {
        limit.given().then(|| {
            let rs = limited.resolutions();
            LimitReport {
                items: limit.items(),
                selector: limit.is_selector().then(|| {
                    (
                        inventory
                            .map(|i| i.path.display().to_string())
                            .unwrap_or_default(),
                        inventory_source(exec),
                    )
                }),
                selected: rs.iter().map(|r| r.selected().count()).sum(),
                targeted: rs.iter().map(|r| r.targeted().count()).sum(),
            }
        })
    }

    /// How text output names what narrowed the run.
    fn option(&self) -> &'static str {
        if self.selector.is_some() {
            "selector"
        } else {
            "--limit"
        }
    }
}

/// `inventory_source` of a selector run: `--inventory` always wins.
fn inventory_source(exec: &ExecOpts) -> &'static str {
    if exec.resolved.inventory_from_project {
        "project"
    } else if exec.inventory.is_some() {
        "explicit"
    } else {
        "detected"
    }
}

/// Static validation. Without `--vars-file` and `--limit` only the recipe (or
/// bundle) is checked and every target option is accepted and ignored: no
/// inventory, key or known_hosts file is read. With `--limit` (and no
/// variables file) the inventory is read as well, the recipes' `targets` are
/// resolved and `--limit` is evaluated, as `plan` does before it contacts a
/// host; no variable is resolved beyond what loading a recipe does for the
/// recipes some host runs. With `--vars-file` the recipes are checked
/// with the values the file gives, by the very static gate `plan`, `apply`
/// and `audit` run before they contact a host (DESIGN §19.5): the
/// variables file and, with `--inventory`, the inventory are read, and still
/// nothing is contacted and no `ssh -G` runs. A selector (DESIGN §39.2) is
/// handled as `--limit` is, with the inventory it found.
fn validate(a: &ValidateArgs) -> Result<u8, SinterError> {
    let format = parse_format(&a.format)?;
    let selector = selector_of(&a.selector);
    let selector = selector.as_deref();
    print_resolved(&a.recipe, selector, &a.exec, format);
    if !a.exec.has_vars() {
        if a.exec.limit.is_none() && selector.is_none() {
            let source = load_source_with_plugins(&a.recipe, &plugin_ctx(&a.exec))?;
            skip_gate("validate", false, &a.exec, &source, None, format)?;
            return print_validate(&source, format, None, None, a);
        }
        // An explicit `--limit` is checked even without a variables file: its
        // syntax, the inventory and which hosts it selects (DESIGN §19.2).
        exclusive_target_options(&a.exec, selector)?;
        let limit = limit_option(&a.exec, selector)?;
        let gate = limit_source(&a.recipe, &a.exec, &limit, format)?;
        skip_gate("validate", false, &a.exec, &gate.source, None, format)?;
        let report = LimitReport::of(&gate.limited, &limit, Some(&gate.inventory), &a.exec);
        return print_validate(&gate.source, format, None, report.as_ref(), a);
    }
    exclusive_target_options(&a.exec, selector)?;
    let limit = limit_option(&a.exec, selector)?;
    let gate = vars_gate(&a.recipe, &a.exec, &a.exec.vars_file, &limit, format)?;
    skip_gate(
        "validate",
        false,
        &a.exec,
        &gate.source,
        Some(&gate.frozen),
        format,
    )?;
    // The first thing `plan` checks of `--host` after the gate (a pure check).
    if let Some(host) = &a.exec.host {
        sinter::sshconfig::validate_host_arg(host)?;
    }
    let mut warnings: Vec<Vec<String>> = vec![Vec::new(); gate.source.units().len()];
    for f in &gate.frozen {
        if let Some(list) = warnings.get_mut(f.unit) {
            for w in &f.model.warnings {
                if !list.contains(w) {
                    list.push(w.clone());
                }
            }
        }
    }
    let limit_report = gate
        .limited
        .as_ref()
        .and_then(|l| LimitReport::of(l, &limit, gate.inventory.as_ref(), &a.exec));
    let report = VarsReport {
        files: vars_files_in_effect(&a.exec),
        executions: gate.frozen.len(),
        warnings,
    };
    print_validate(
        &gate.source,
        format,
        Some(&report),
        limit_report.as_ref(),
        a,
    )
}

/// `sinter vars explain` (DESIGN §19.6): the static gate of plan, then every
/// execution's variables with their provenance. Nothing is contacted.
fn vars_explain(a: &ValidateArgs) -> Result<u8, SinterError> {
    use sinter::varsresolve::{provenance, value_json};
    let format = parse_format(&a.format)?;
    let selector = selector_of(&a.selector);
    let selector = selector.as_deref();
    exclusive_target_options(&a.exec, selector)?;
    let limit = limit_option(&a.exec, selector)?;
    let gate = vars_gate(&a.recipe, &a.exec, &a.exec.vars_file, &limit, format)?;
    let summary = a
        .exec
        .resolved
        .vars_summary
        .get()
        .ok_or_else(|| model_mismatch("the variables were not resolved"))?;
    if summary.executions.len() != gate.frozen.len() {
        return Err(model_mismatch(
            "the resolved variables do not match the executions",
        ));
    }
    let mut executions = Vec::with_capacity(gate.frozen.len());
    for (f, (label, host, digest, _)) in gate.frozen.iter().zip(&summary.executions) {
        if &f.host != host {
            return Err(model_mismatch(
                "the resolved variables do not match the executions",
            ));
        }
        let mut vars = provenance(&f.model);
        for (entry, v) in vars.iter_mut().zip(f.model.vars.values()) {
            entry["value"] = if v.sensitive {
                serde_json::json!("<redacted>")
            } else {
                value_json(&v.value)
            };
        }
        executions.push((label.clone(), host.clone(), digest.clone(), vars));
    }
    match format {
        OutputFormat::Json => {
            let doc = serde_json::json!({
                "command": "vars explain",
                "status": "ok",
                "environment": summary.environment,
                "resolved_vars_digest": summary.digest,
                "executions": executions.iter().map(|(r, h, d, v)| serde_json::json!({
                    "recipe": r, "host": h, "resolved_vars_digest": d, "vars": v,
                })).collect::<Vec<_>>(),
            });
            println!("{}", serde_json::to_string_pretty(&doc).unwrap());
        }
        OutputFormat::Text => {
            if !a.exec.uses_v1_vars() {
                println!("{}", sanitize_line(&summary.line()));
            }
            for (r, h, d, vars) in &executions {
                println!(
                    "recipe {} on {} (digest sha256:{})",
                    sanitize_line(r),
                    sanitize_line(h),
                    d
                );
                if vars.is_empty() {
                    println!("  (no variables)");
                }
                for v in vars {
                    let value = match &v["value"] {
                        serde_json::Value::String(s) if v["sensitive"] == true => s.clone(),
                        other => other.to_string(),
                    };
                    let file = match (v["file"].as_str(), v["file_sha256"].as_str()) {
                        (Some(f), Some(d)) => format!(" {} sha256:{}", f, d),
                        (Some(f), None) => format!(" {}", f),
                        _ => String::new(),
                    };
                    println!(
                        "  {} = {} ({}; {}{})",
                        sanitize_line(v["name"].as_str().unwrap_or("?")),
                        sanitize_line(&value),
                        v["type"].as_str().unwrap_or("?"),
                        sanitize_line(v["layer"].as_str().unwrap_or("?")),
                        sanitize_line(&file),
                    );
                    if let Some(over) = v["overridden"].as_array().filter(|o| !o.is_empty()) {
                        let list: Vec<String> = over
                            .iter()
                            .map(|o| sanitize_line(o.as_str().unwrap_or("?")))
                            .collect();
                        println!("      overrides: {}", list.join(", "));
                    }
                }
            }
        }
    }
    Ok(0)
}

/// A recipe's warnings to show, and how many more are left out.
fn shown_warnings(vars: Option<&VarsReport>, i: usize, u: &RecipeUnit) -> (Vec<String>, usize) {
    match vars {
        None => (u.model.warnings.clone(), 0),
        Some(v) => {
            let all = v.warnings.get(i).cloned().unwrap_or_default();
            let omitted = all
                .len()
                .saturating_sub(sinter::model::MAX_VALIDATE_WARNINGS);
            (
                all.into_iter()
                    .take(sinter::model::MAX_VALIDATE_WARNINGS)
                    .collect(),
                omitted,
            )
        }
    }
}

/// `variables` is present only when `--vars-file` was given, `limit` only
/// when `--limit` was, and `selector`, `inventory` and `inventory_source` only
/// when a selector was.
fn add_variables(
    doc: &mut serde_json::Value,
    vars: Option<&VarsReport>,
    limit: Option<&LimitReport>,
) {
    if let Some(v) = vars {
        doc["variables"] = serde_json::json!({
            "executions": v.executions,
        });
        // One file keeps the established `file`; several are `files`, in order.
        match v.files.as_slice() {
            [one] => doc["variables"]["file"] = serde_json::json!(one),
            many => doc["variables"]["files"] = serde_json::json!(many),
        }
    }
    if let Some(l) = limit {
        match &l.selector {
            Some((inventory, source)) => {
                doc["selector"] = serde_json::json!(l.items);
                doc["inventory"] = serde_json::json!(inventory);
                doc["inventory_source"] = serde_json::json!(source);
            }
            None => doc["limit"] = serde_json::json!(l.items),
        }
        match vars {
            Some(_) => doc["variables"]["targeted_executions"] = serde_json::json!(l.targeted),
            None => {
                doc["selected_executions"] = serde_json::json!(l.selected);
                doc["targeted_executions"] = serde_json::json!(l.targeted);
            }
        }
    }
}

fn print_validate(
    source: &Source,
    format: OutputFormat,
    vars: Option<&VarsReport>,
    limit: Option<&LimitReport>,
    a: &ValidateArgs,
) -> Result<u8, SinterError> {
    let color = style::stdout_color();
    let counts = |m: &Model| (m.resources.len(), m.handlers.len(), m.vars.len());
    match (source, format) {
        (Source::Recipe(u), OutputFormat::Json) => {
            let (r, h, v) = counts(&u.model);
            let mut doc = serde_json::json!({
                "command": "validate",
                "status": "ok",
                "resources": r,
                "handlers": h,
                "vars": v,
            });
            let (warnings, omitted) = shown_warnings(vars, 0, u);
            if !warnings.is_empty() {
                doc["warnings"] = serde_json::json!(warnings);
                if omitted > 0 {
                    doc["warnings_omitted"] = serde_json::json!(omitted);
                }
            }
            add_variables(&mut doc, vars, limit);
            add_run_extras(&mut doc, &a.recipe, &a.exec);
            println!("{}", serde_json::to_string_pretty(&doc).unwrap());
        }
        (Source::Recipe(u), OutputFormat::Text) => {
            let (warnings, omitted) = shown_warnings(vars, 0, u);
            for w in &warnings {
                eprintln!("warning: {}", sanitize_line(w));
            }
            if omitted > 0 {
                eprintln!("warning: ... and {omitted} more warning(s)");
            }
            let (r, h, v) = counts(&u.model);
            println!(
                "{}: {} resource(s), {} handler(s), {} var(s)",
                style::status("ok", color),
                r,
                h,
                v
            );
        }
        (Source::Bundle(b), OutputFormat::Json) => {
            let recipes: Vec<serde_json::Value> = b
                .recipes
                .iter()
                .enumerate()
                .map(|(i, u)| {
                    let (r, h, v) = counts(&u.model);
                    let mut rec = serde_json::json!({
                        "recipe": u.label,
                        "path": u.path.display().to_string(),
                        "bundle": sinter::bundle::label_bundle(&u.label),
                        "resources": r,
                        "handlers": h,
                        "vars": v,
                        "targets": u.model.targets.as_ref().map(|t| serde_json::json!({
                            "hosts": t.hosts,
                            "groups": t.groups,
                        })),
                    });
                    if u.unfrozen {
                        // Not frozen: no host runs it, so nothing is counted.
                        rec["resources"] = serde_json::Value::Null;
                        rec["handlers"] = serde_json::Value::Null;
                        rec["vars"] = serde_json::Value::Null;
                        rec["excluded_by"] = serde_json::json!(narrowing_key(
                            limit.is_some_and(|l| l.selector.is_some())
                        ));
                    }
                    let (warnings, omitted) = shown_warnings(vars, i, u);
                    if !warnings.is_empty() {
                        rec["warnings"] = serde_json::json!(warnings);
                        if omitted > 0 {
                            rec["warnings_omitted"] = serde_json::json!(omitted);
                        }
                    }
                    rec
                })
                .collect();
            let total =
                |f: fn(&Model) -> usize| b.recipes.iter().map(|u| f(&u.model)).sum::<usize>();
            let mut doc = serde_json::json!({
                "command": "validate",
                "status": "ok",
                "resources": total(|m| m.resources.len()),
                "handlers": total(|m| m.handlers.len()),
                "vars": total(|m| m.vars.len()),
                "bundle": b.name,
                "recipes": recipes,
            });
            if !b.nested.is_empty() {
                doc["nested_bundles"] = serde_json::json!(b
                    .nested
                    .iter()
                    .map(|n| serde_json::json!({
                        "bundle": n.label,
                        "path": n.path.display().to_string(),
                    }))
                    .collect::<Vec<_>>());
            }
            add_variables(&mut doc, vars, limit);
            add_run_extras(&mut doc, &a.recipe, &a.exec);
            println!("{}", serde_json::to_string_pretty(&doc).unwrap());
        }
        (Source::Bundle(b), OutputFormat::Text) => {
            for (i, u) in b.recipes.iter().enumerate() {
                let (warnings, omitted) = shown_warnings(vars, i, u);
                for w in &warnings {
                    eprintln!("warning: {}: {}", sanitize_line(&u.label), sanitize_line(w));
                }
                if omitted > 0 {
                    eprintln!(
                        "warning: {}: ... and {omitted} more warning(s)",
                        sanitize_line(&u.label)
                    );
                }
            }
            let nested = if b.nested.is_empty() {
                String::new()
            } else {
                format!(" from {} nested bundle(s)", b.nested.len())
            };
            println!(
                "{}: bundle {}: {} recipe(s){nested}",
                style::status("ok", color),
                sanitize_line(&b.name),
                b.recipes.len()
            );
            for u in &b.recipes {
                let (r, h, v) = counts(&u.model);
                let targets = match &u.model.targets {
                    None => "targets: none".to_string(),
                    Some(t) => format!(
                        "targets: hosts [{}] groups [{}]",
                        t.hosts.join(", "),
                        t.groups.join(", ")
                    ),
                };
                if u.unfrozen {
                    println!(
                        "  {}  {}: excluded by {}, not frozen; {}",
                        style::status("skip", color),
                        sanitize_line(&u.label),
                        limit.map_or("--limit", LimitReport::option),
                        targets
                    );
                    continue;
                }
                println!(
                    "  {}  {}: {} resource(s), {} handler(s), {} var(s); {}",
                    style::status("ok", color),
                    sanitize_line(&u.label),
                    r,
                    h,
                    v,
                    targets
                );
            }
        }
    }
    if format == OutputFormat::Text {
        // The environment's files are checked by the same gate (v1.18.0 V1;
        // AUDIT-V1 L-1): they are named here, and "no variables file
        // applies" is said only when none did.
        let r = &a.exec.resolved;
        if let (Some(v), Some(env)) = (vars, r.environment.as_deref()) {
            let files: Vec<String> = r
                .environment_files
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            println!(
                "{}: environment {}: file{} {} checked: {} execution(s)",
                style::status("ok", color),
                sanitize_line(env),
                if files.len() == 1 { "" } else { "s" },
                sanitize_line(&files.join(", ")),
                v.executions
            );
        }
        if let Some(v) = vars.filter(|v| v.files.is_empty()) {
            if r.recipe_vars.is_some() {
                println!(
                    "{}: no variables file applies to the recipes of this run (recipe_vars): {} execution(s)",
                    style::status("ok", color),
                    v.executions
                );
            } else if r.environment.is_none() {
                println!(
                    "{}: no variables file applies to the recipes of this run: {} execution(s)",
                    style::status("ok", color),
                    v.executions
                );
            }
        } else if let Some(v) = vars {
            println!(
                "{}: variables file{} {} checked: {} execution(s)",
                style::status("ok", color),
                if v.files.len() == 1 { "" } else { "s" },
                sanitize_line(&v.files.join(", ")),
                v.executions
            );
        }
        if let Some(l) = limit {
            println!(
                "{}: {} {} selects {} of {} execution(s)",
                style::status("ok", color),
                l.option(),
                sanitize_line(&l.items.join(",")),
                l.selected,
                l.targeted
            );
        }
        if let Some(s) = a.exec.skips() {
            println!("{}", s.summary_line("validate", color));
        }
    }
    Ok(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Plan,
    Apply,
    Audit,
}

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Phase::Plan => "plan",
            Phase::Apply => "apply",
            Phase::Audit => "audit",
        }
    }

    fn summary(self) -> summary::Command {
        match self {
            Phase::Plan => summary::Command::Plan,
            Phase::Apply => summary::Command::Apply,
            Phase::Audit => summary::Command::Audit,
        }
    }

    fn kind(self) -> RunKind {
        match self {
            Phase::Plan => RunKind::Plan,
            Phase::Apply => RunKind::Apply,
            Phase::Audit => RunKind::Audit,
        }
    }
}

/// Progress facts about one recipe, known before it runs.
fn unit_info(phase: Phase, unit: &RecipeUnit) -> SessionInfo {
    SessionInfo {
        kind: phase.kind(),
        references_secrets: references_secrets(&unit.model),
    }
}

/// Progress facts about a whole source (the resolution scope of a multi-
/// execution invocation).
fn source_info(phase: Phase, source: &Source) -> SessionInfo {
    SessionInfo {
        kind: phase.kind(),
        references_secrets: source.units().iter().any(|u| references_secrets(&u.model)),
    }
}

/// How a progress scope that ran `result` ended. Closed vocabulary only.
fn scope_outcome<T>(result: &Result<T, SinterError>) -> RunOutcome {
    match result {
        Ok(_) => RunOutcome::Completed,
        Err(e) => outcome_of_error(e),
    }
}

/// How an execution ended, for progress: a report maps through its status, a
/// returned error is never a completed run.
fn run_outcome_of(result: &Result<Outcome, SinterError>) -> RunOutcome {
    match result {
        Ok(outcome) => outcome.run_outcome(),
        Err(e) => outcome_of_error(e),
    }
}

enum Outcome {
    Run(Box<RunReport>),
    Audit(AuditReport),
}

impl Outcome {
    fn exit_code(&self) -> u8 {
        match self {
            Outcome::Run(r) => report_status_code(&r.status),
            Outcome::Audit(report) => report.exit_code(),
        }
    }

    fn policy_exit_code(&self, strict: bool) -> u8 {
        let code = self.exit_code();
        match self {
            Outcome::Audit(report) if strict && code == 0 && report.unconfirmed() > 0 => 8,
            _ => code,
        }
    }

    /// Closed run outcome for progress; never carries report content.
    fn run_outcome(&self) -> RunOutcome {
        match self {
            Outcome::Run(r) => outcome_of_report(r),
            Outcome::Audit(r) => outcome_of_audit(r),
        }
    }

    /// This execution in the closing summary (v1.23.0 P1-B).
    fn entry(&self, phase: Phase, host: &str, names: &summary::Names) -> summary::Entry {
        match self {
            Outcome::Run(r) => summary::Entry::of_run(host, phase.summary(), names, r),
            Outcome::Audit(r) => summary::Entry::of_audit(host, names, r),
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Outcome::Run(r) => aggregate_label(r.status),
            Outcome::Audit(r) => r.aggregate_label(),
        }
    }

    fn render(
        &self,
        phase: Phase,
        ro: &RenderOptions,
        strict: bool,
        detail: u8,
        head: Head<'_>,
    ) -> Result<(), SinterError> {
        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        if strict && matches!(self, Outcome::Audit(_)) && ro.format == OutputFormat::Json {
            use std::io::Write;
            let json = self.json(phase, strict);
            serde_json::to_writer_pretty(&mut lock, &json)
                .map_err(|e| io_error(std::io::Error::other(e)))?;
            return writeln!(lock).map_err(io_error);
        }
        match (self, phase) {
            (Outcome::Audit(r), _) => render_audit_detail(r, ro, detail, &mut lock),
            (Outcome::Run(r), Phase::Apply) => render_apply_detail(r, ro, detail, head, &mut lock),
            (Outcome::Run(r), _) => render_plan_detail(r, ro, detail, head, &mut lock),
        }
        .map_err(io_error)?;
        if strict {
            if let Outcome::Audit(report) = self {
                use std::io::Write;
                writeln!(
                    lock,
                    "audit policy: strict; {} not_auditable; exit {}",
                    report.unconfirmed(),
                    self.policy_exit_code(true)
                )
                .map_err(io_error)?;
            }
        }
        Ok(())
    }

    /// Whether the normal output of this result left something out that a
    /// reader may look for with `-d` or `-dd`.
    fn leaves_out_details(&self) -> bool {
        matches!(self, Outcome::Run(r) if leaves_out_details(r))
    }

    fn json(&self, phase: Phase, strict: bool) -> serde_json::Value {
        match self {
            Outcome::Run(r) => run_report_json(r, phase.name()),
            Outcome::Audit(r) => {
                let mut json = audit_report_json(r);
                if strict {
                    json["audit_policy"] = serde_json::json!({
                        "mode": "strict", "not_auditable_total": r.unconfirmed(),
                        "effective_exit_code": self.policy_exit_code(true)
                    });
                }
                json
            }
        }
    }
}

/// The renderer that belongs to the decided mode. The decision itself is
/// `mode_from_environment`, once per invocation; this only maps its result to
/// the consumer, and neither renderer looks at the terminal, `TERM`, the
/// format or the environment again. Neither builds a surface for a recipe that
/// references secrets (OQ-5).
fn consumer_factory_for(mode: ProgressMode) -> ConsumerFactory {
    match mode {
        ProgressMode::Plain => stderr_plain_consumer_factory(),
        // `Disabled` never builds a consumer; any other mode is the terminal one.
        _ => stderr_consumer_factory(),
    }
}

fn run_phase(phase: Phase, a: &TargetArgs) -> Result<u8, SinterError> {
    // An invalid --format is refused before the project file is read.
    parse_format(&a.format)?;
    if a.exec.api.is_some() {
        return api_cli::phase(phase, a);
    }
    if phase == Phase::Audit {
        a.exec.refuse_install_weak_deps("audit")?;
    }
    // v1.22.0 (DESIGN §1.6): --accept-risk is for plan and apply, with known
    // rule ids only; checked before anything is read or contacted.
    accept_risk_flags(phase, a)?;
    require_target_tools_flag(phase, a)?;
    if a.mode.is_some() && phase != Phase::Apply {
        return Err(SinterError::schema(
            "--mode is for apply and approve; plan and audit never need an approval",
        ));
    }
    if phase != Phase::Apply && (a.host_lock_wait > 0 || a.allow_no_host_lock) {
        return Err(SinterError::schema(
            "--host-lock-wait and --allow-no-host-lock are for apply; plan and audit take no lock on the host",
        ));
    }
    let (recipe, selector, mut exec) = apply_project(
        Some(phase),
        &a.recipe,
        selector_of(&a.selector).as_deref(),
        &a.exec,
    )?;
    let (format_name, mut verbose) =
        display_defaults(&a.format, a.format_given, a.verbose, &mut exec);
    let format = parse_format(&format_name)?;
    let mut text_level = a.level();
    if phase != Phase::Audit && format == OutputFormat::Text {
        // v1.24.0 B2: --verbose is -dd here. A level on the command line wins
        // over the project file's `verbose`; JSON has no levels, so there the
        // default is reported as ever.
        if text_level > 0 && verbose && !a.verbose {
            verbose = false;
            exec.resolved.defaults_used.retain(|(k, _)| k != "verbose");
        }
        if verbose {
            text_level = 2;
        }
        exec.resolved.text_level = Some(text_level);
    }
    // Phase 1 of the progress decision (see `sinter::progress_session`): JSON
    // means no progress at all; otherwise `SINTER_PROGRESS=plain` asks for the
    // plain renderer (S5) and without it an eligible terminal gets the
    // transient line (S4) and everything else (pipes, CI, TERM=dumb) none.
    let mode = mode_from_environment(format == OutputFormat::Json);
    let progress = ProgressOptions::new(mode).with_consumer_factory(consumer_factory_for(mode));
    let a = TargetArgs {
        audit_strict: a.audit_strict,
        text_level,
        detail: a.detail,
        full_detail: a.full_detail,
        junit: a.junit,
        recipe,
        selector: selector.into_iter().collect(),
        exec,
        verbose,
        format: format_name,
        format_given: a.format_given,
        approval_request: a.approval_request.clone(),
        approvals: a.approvals.clone(),
        management_path: a.management_path.clone(),
        accept_risk: a.accept_risk.clone(),
        require_target_tools: a.require_target_tools,
        mode: a.mode.clone(),
        host_lock_wait: a.host_lock_wait,
        allow_no_host_lock: a.allow_no_host_lock,
        risk_run: Default::default(),
        approval_setting: Default::default(),
        approvals_used: Default::default(),
        own_request: false,
    };
    print_resolved(
        &a.recipe,
        selector_of(&a.selector).as_deref(),
        &a.exec,
        format,
    );
    run_phase_with(phase, &a, format, &progress)
}

/// `--host` names one target and `--inventory` selects several through the
/// recipes' `targets`: giving both is a validation error (exit 2).
fn exclusive_target_options(exec: &ExecOpts, selector: Option<&str>) -> Result<(), SinterError> {
    if exec.host.is_some() && exec.inventory.is_some() {
        return Err(SinterError::schema(
            "--host and --inventory (--hosts) are mutually exclusive: give one host, or select hosts through the recipe targets and an inventory",
        ));
    }
    if selector.is_some() && exec.host.is_some() {
        return Err(SinterError::schema(
            "a selector and --host are mutually exclusive: a selector names inventory hosts, --host one host outside any inventory",
        ));
    }
    if selector.is_some() && exec.limit.is_some() {
        return Err(SinterError::schema(
            "a selector and --limit are mutually exclusive: give the hosts in one of them",
        ));
    }
    Ok(())
}

/// `--limit` (DESIGN §19.2): its syntax, and that an inventory is there to
/// narrow. A selector (DESIGN §39.2) takes the same road; it finds its own
/// inventory later if none is named. Nothing is read and nothing is contacted.
fn limit_option(exec: &ExecOpts, selector: Option<&str>) -> Result<ParsedLimit, SinterError> {
    if let Some(selector) = selector {
        return parse_selector(selector);
    }
    let parsed = parse_limit(exec.limit.as_deref())?;
    if parsed.given() && exec.inventory.is_none() {
        return Err(SinterError::schema(
            "--limit needs --inventory: a single target (--host or the local host) has nothing to narrow",
        ));
    }
    Ok(parsed)
}

fn run_phase_with(
    phase: Phase,
    a: &TargetArgs,
    format: OutputFormat,
    progress: &ProgressOptions,
) -> Result<u8, SinterError> {
    let selector = selector_of(&a.selector);
    exclusive_target_options(&a.exec, selector.as_deref())?;
    let limit = limit_option(&a.exec, selector.as_deref())?;
    let ro = RenderOptions {
        verbose: a.verbose,
        format,
        color: format == OutputFormat::Text && style::stdout_color(),
    };
    if a.exec.has_vars() {
        return run_phase_vars(phase, a, &a.exec.vars_file, &limit, &ro, progress);
    }
    if limit.given() {
        let LimitGate {
            source,
            inventory,
            limited,
        } = limit_source(&a.recipe, &a.exec, &limit, format)?;
        skip_gate(phase.name(), a.audit_strict, &a.exec, &source, None, format)?;
        mutation_gate(phase, &a.exec, &source, None)?;
        let session = progress.begin(source_info(phase, &source));
        let planned = inventory_targets(&inventory, limited, a, &session);
        session.end(scope_outcome(&planned));
        return run_executions(phase, &source, planned?, a, &ro, progress);
    }
    let source = load_source_with_plugins(&a.recipe, &plugin_ctx(&a.exec))?;
    skip_gate(phase.name(), a.audit_strict, &a.exec, &source, None, format)?;
    mutation_gate(phase, &a.exec, &source, None)?;
    if let Some(inv) = &a.exec.inventory {
        // Several executions follow, so target resolution is a progress scope
        // of its own; each execution then gets its own.
        let session = progress.begin(source_info(phase, &source));
        let planned = inventory_plan(&source, a, inv, &limit, &session);
        session.end(scope_outcome(&planned));
        return run_executions(phase, &source, planned?, a, &ro, progress);
    }
    run_one_target(phase, &source, None, a, &ro, progress)
}

/// One explicit target (`--host` or localhost). `models`, one per recipe,
/// replace the recipes' own models (a variables file, DESIGN §19.5).
fn run_one_target(
    phase: Phase,
    source: &Source,
    frozen: Option<Vec<FrozenExecution>>,
    a: &TargetArgs,
    ro: &RenderOptions,
    progress: &ProgressOptions,
) -> Result<u8, SinterError> {
    // Checked before `ssh -G` or anything else runs: exactly one model per
    // recipe, frozen for this very target, in recipe order.
    let mut models = match frozen {
        Some(f) => Some(models_for_one_target(f, source, one_target_name(&a.exec))?.into_iter()),
        None => None,
    };
    match source {
        Source::Recipe(u) => {
            // The established single-target path: one document, unchanged. One
            // execution, so one progress scope covers resolution (if any) and
            // the run; it ends before anything is rendered.
            let model = match models.as_mut() {
                Some(m) => m
                    .next()
                    .ok_or_else(|| model_mismatch("no model for the recipe"))?,
                None => u.model.clone(),
            };
            let model = match a.exec.skips() {
                Some(s) => s.filter(0, model),
                None => model,
            };
            let session = progress.begin(unit_info(phase, u));
            let names = summary::names(&model.resources);
            let mut host = None;
            let executed = single_target(a, Some(&session)).and_then(|target| {
                host = Some(target.name.clone());
                risk_gate(phase, a, &[(target.name.clone(), model.clone())])?;
                execute(phase, model, &target, a, None, session.sink(), None)
            });
            session.end(run_outcome_of(&executed));
            let text = ro.format == OutputFormat::Text;
            let host = host.unwrap_or_default();
            let outcome = match executed {
                Ok(o) => o,
                Err(e) => {
                    // A failed backup: say what was saved and what was not. Any
                    // other error leaves stdout empty, as it always did.
                    if text && !host.is_empty() && e.backup.is_some() {
                        let entry = summary::Entry::of_error(&host, &e);
                        println!();
                        print_summary(phase, &[entry], a, ro, false);
                    }
                    // An error with a code is for programs too.
                    if ro.format == OutputFormat::Json && e.code.is_some() {
                        let mut doc = execution_error_json(&e);
                        doc["mode"] = serde_json::json!(phase.name());
                        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
                    }
                    return Err(e);
                }
            };
            let extras = resolved_json(&a.recipe, &a.exec).is_some()
                || a.exec.uses_v1_vars()
                || a.exec.skips().is_some()
                || a.approval_setting.get().is_some()
                || !a.approvals_used.borrow().is_empty()
                || a.exec
                    .resolved
                    .vars_warnings
                    .get()
                    .is_some_and(|w| !w.is_empty());
            if a.junit {
                print_junit(
                    &[junit::Execution {
                        recipe: &u.label,
                        host: &host,
                        exit_code: Some(outcome.policy_exit_code(a.audit_strict)),
                        doc: &serde_json::json!({ "result": outcome.json(phase, a.audit_strict) }),
                    }],
                    a,
                );
            } else if extras && ro.format == OutputFormat::Json {
                let mut doc = outcome.json(phase, a.audit_strict);
                add_run_extras(&mut doc, &a.recipe, &a.exec);
                add_approval(&mut doc, a);
                println!("{}", serde_json::to_string_pretty(&doc).unwrap());
            } else {
                let head = Head::Host(&host);
                outcome.render(phase, ro, a.audit_strict, a.text_level, head)?;
                if let (Some(s), OutputFormat::Text) = (a.exec.skips(), ro.format) {
                    println!("{}", s.summary_line(phase.name(), ro.color));
                }
                if text {
                    let entry = outcome.entry(phase, &host, &names);
                    println!();
                    print_summary(phase, &[entry], a, ro, outcome.leaves_out_details());
                }
            }
            Ok(outcome.policy_exit_code(a.audit_strict))
        }
        Source::Bundle(b) => {
            // One explicit target (--host or localhost): every recipe of the
            // bundle, in order, on that target.
            let target = match &a.exec.host {
                None => single_target(a, None)?,
                Some(_) => {
                    let session = progress.begin(source_info(phase, source));
                    let resolved = single_target(a, Some(&session));
                    session.end(scope_outcome(&resolved));
                    resolved?
                }
            };
            let mut executions = Vec::with_capacity(b.recipes.len());
            let mut skipped: Option<BTreeMap<String, Vec<sinter::backup::SecretWrite>>> = None;
            for i in 0..b.recipes.len() {
                let model = match models.as_mut() {
                    Some(m) => Some(
                        m.next()
                            .ok_or_else(|| model_mismatch("no model for a recipe"))?,
                    ),
                    None => None,
                };
                if !a.exec.unit_runs(i) {
                    // Its secrets, as frozen for this host, still count for
                    // the backups of the recipes that run (MIG-BACKUP-SAFETY).
                    if let Some(m) = &model {
                        skipped
                            .get_or_insert_with(BTreeMap::new)
                            .entry(target.name.clone())
                            .or_default()
                            .extend(m.secret_writes.iter().cloned());
                    }
                    continue;
                }
                executions.push(Execution {
                    unit: i,
                    target: target.clone(),
                    model,
                });
            }
            let plan = ExecutionPlan {
                inventory: None,
                resolutions: Vec::new(),
                limit: None,
                executions,
                skipped_secrets: skipped.or_else(|| models.is_some().then(BTreeMap::new)),
            };
            run_executions(phase, source, plan, a, ro, progress)
        }
    }
}

/// The static gate of a run with a variables file (DESIGN §19.5), shared by
/// `plan`, `apply`, `audit` and `validate --vars-file`. Before `ssh -G` or any
/// contact with a host, in this order: every recipe is loaded unfrozen, the
/// inventory is loaded, the variables file is read, targets are resolved,
/// and every (recipe, host) execution is checked and frozen with its own
/// values. One problem anywhere is exit 2 with nothing contacted.
struct VarsGate {
    /// The recipes, each with its first execution's model: the static parts a
    /// display or report reads.
    source: Source,
    inventory: Option<Inventory>,
    /// Inventory mode: the recipes' target resolutions with `--limit` applied.
    /// Single mode: none.
    limited: Option<Limited>,
    /// One model per (recipe, host) execution, bound to the pair it was
    /// frozen for.
    frozen: Vec<FrozenExecution>,
}

/// What a run or `validate` with `--limit` and no variables file needs from
/// the static side: the recipes (those some host runs frozen with their own
/// values, the others only parsed and checked), the inventory and the
/// selection `--limit` made, in this order, before `ssh -G` or any contact
/// with a host.
struct LimitGate {
    source: Source,
    inventory: Inventory,
    limited: Limited,
}

/// The inventory `exec.inventory` names, read for a run. One the project file
/// named, rather than `--inventory`, is held to the rules of a detected one
/// (DESIGN §39.3, §40.1): no `known_hosts`, no relative `identity_files`. Every
/// read of `exec.inventory` for a run goes through here.
fn load_exec_inventory(path: &Path, exec: &ExecOpts) -> Result<Inventory, SinterError> {
    let inv = load_inventory(path)?;
    if exec.resolved.inventory_from_project {
        sinter::inventory_detect::check_project_inventory_fields(&inv)?;
    }
    Ok(inv)
}

/// The inventory of a run with a selector (DESIGN §39.3): `--inventory`, which
/// never falls back to anything, else the detected one. It is shown before the
/// hosts are evaluated, so a wrong file can be noticed whatever happens next:
/// in text output on stdout, and on stderr where stdout is one JSON document.
fn selector_inventory(
    recipe: &Path,
    exec: &ExecOpts,
    format: OutputFormat,
) -> Result<Inventory, SinterError> {
    let (inventory, how) = match &exec.inventory {
        Some(path) if exec.resolved.inventory_from_project => {
            (load_exec_inventory(path, exec)?, "project file")
        }
        Some(path) => (load_inventory(path)?, "--inventory"),
        // A recipe found by name, not given as a path, brings no place of its
        // own: only the current directory is looked at (DESIGN §40.3).
        None if exec.resolved.recipe_via != RecipeVia::Given => {
            (detect_inventory_here()?, "auto-detected")
        }
        None => (detect_inventory(recipe)?, "auto-detected"),
    };
    let line = format!(
        "inventory: {} ({how})",
        sanitize_line(&inventory.path.display().to_string())
    );
    match format {
        OutputFormat::Text if how != "auto-detected" && !exec.resolved.shows_setup() => {}
        OutputFormat::Text => println!("{line}"),
        OutputFormat::Json => eprintln!("{line}"),
    }
    Ok(inventory)
}

/// Resolve each recipe's `targets` in a run with `--limit` or a selector.
fn limit_resolutions(
    inventory: &Inventory,
    prepared: &sinter::bundle::PreparedSource,
    limit: &ParsedLimit,
) -> Result<Vec<Resolution>, SinterError> {
    let units = prepared
        .units
        .iter()
        .map(|u| (u.label.as_str(), u.item.targets()));
    if limit.is_selector() {
        let in_bundle = prepared.bundle.is_some();
        units
            .map(|(label, targets)| {
                resolve_with_selector(inventory, targets, label, limit, in_bundle)
            })
            .collect()
    } else {
        resolve_targets(inventory, units)
    }
}

fn limit_source(
    recipe: &Path,
    exec: &ExecOpts,
    limit: &ParsedLimit,
    format: OutputFormat,
) -> Result<LimitGate, SinterError> {
    let prepared = prepare_source_with_plugins(recipe, &plugin_ctx(exec))?;
    let inventory = if limit.is_selector() {
        selector_inventory(recipe, exec, format)?
    } else {
        let inv_path = exec
            .inventory
            .as_ref()
            .ok_or_else(|| model_mismatch("--limit without an inventory"))?;
        load_exec_inventory(inv_path, exec)?
    };
    let resolutions = limit_resolutions(&inventory, &prepared, limit)?;
    let limited = limited::limit(&inventory, resolutions, limit)?;
    // A recipe no host runs is not frozen (DESIGN §19.2); the others are, with
    // their own values, exactly as loading them without `--limit` would.
    let unrun = unrun_units(Some(&limited), prepared.units.len());
    let models = prepared
        .units
        .iter()
        .zip(&unrun)
        .map(|(u, unrun)| {
            if *unrun {
                u.item.check_structure().map(|()| None)
            } else {
                u.item.clone().freeze_default().map(Some)
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(LimitGate {
        source: prepared.into_source_partial(models),
        inventory,
        limited,
    })
}

/// Per recipe: no host runs it (`--limit` left every host of its `targets`
/// out). Without `--limit`, or without an inventory, every recipe runs.
fn unrun_units(limited: Option<&Limited>, units: usize) -> Vec<bool> {
    match limited {
        Some(l) if l.allowed().is_some() => l
            .resolutions()
            .iter()
            .map(|r| r.selected().count() == 0)
            .collect(),
        _ => vec![false; units],
    }
}

/// The files of a run, lowest precedence first: `--vars-file` and `vars_files`,
/// or with `recipe_vars` every file some recipe of the run was given, once.
fn vars_files_in_effect(exec: &ExecOpts) -> Vec<String> {
    match exec.resolved.recipe_vars_used.get() {
        Some(used) => {
            let mut out: Vec<String> = Vec::new();
            for f in used.iter().flat_map(|(_, files)| files) {
                let s = f.display().to_string();
                if !out.contains(&s) {
                    out.push(s);
                }
            }
            out
        }
        None => exec
            .vars_file
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
    }
}

/// Match the project file's `recipe_vars` to the recipes of this run (DESIGN
/// §40.5): a recipe by its label, as `--skip-recipe` names it (its full label,
/// or a file stem that one recipe of the run alone has; DESIGN §19.3), and two
/// recipes of one label, a shared stem, a nested bundle's label and two keys
/// naming one recipe are refused rather than guessed at.
/// Only the files of the recipes this run has are checked and read, each once;
/// a recipe that is not listed gets none. Every problem of every file is
/// reported at once, and no message carries a value.
fn recipe_vars_files(
    rv: &std::collections::BTreeMap<String, Vec<PathBuf>>,
    units: &[sinter::bundle::Loaded<sinter::model::Prepared>],
    exec: &ExecOpts,
    format: OutputFormat,
) -> Result<Vec<sinter::varsfile::VarsFile>, SinterError> {
    use sinter::bundle::{match_label, LabelMatch};
    use sinter::varsfile::{load_vars_file, merge_vars_files, Problems, VarsFile};
    // Per unit, the key of `recipe_vars` that names it.
    let labels: Vec<&str> = units.iter().map(|u| u.label.as_str()).collect();
    let mut key_of: Vec<Option<&String>> = vec![None; units.len()];
    for key in rv.keys() {
        let list = |hits: &[usize]| {
            hits.iter()
                .map(|i| labels[*i])
                .collect::<Vec<_>>()
                .join(", ")
        };
        let i = match match_label(&labels, key) {
            LabelMatch::None => continue,
            LabelMatch::Unit(i) => i,
            LabelMatch::SameLabel(hits) => {
                return Err(SinterError::schema(format!(
                    "recipe_vars: {} recipes of this run are named {key}; rename a file to tell them apart",
                    hits.len()
                )))
            }
            LabelMatch::SharedStem(hits) => {
                return Err(SinterError::schema(format!(
                    "recipe_vars: {key} is the file name of several recipes of this run; name each by its full label: {}",
                    list(&hits)
                )))
            }
            LabelMatch::Bundle(hits) => {
                return Err(SinterError::schema(format!(
                    "recipe_vars: {key} is a nested bundle of this run, which has no variables of its own; list the files under each of its recipes: {}",
                    list(&hits)
                )))
            }
            LabelMatch::UnitAndBundle(_) => {
                return Err(SinterError::schema(format!(
                    "recipe_vars: {key} is both a recipe and a nested bundle of this run; rename one of them"
                )))
            }
        };
        if let Some(other) = key_of[i] {
            return Err(SinterError::schema(format!(
                "recipe_vars: {other} and {key} both name recipe {}; keep one key",
                labels[i]
            )));
        }
        key_of[i] = Some(key);
    }
    let mut loaded: Vec<(PathBuf, VarsFile)> = Vec::new();
    let mut problems = Vec::new();
    for files in key_of.iter().flatten().filter_map(|k| rv.get(*k)) {
        for path in files {
            if loaded.iter().any(|(p, _)| p == path) {
                continue;
            }
            if let Err(e) = check_named_file(path) {
                problems.push(e.message);
                continue;
            }
            match load_vars_file(path) {
                Ok(f) => loaded.push((path.clone(), f)),
                Err(Problems(p)) => problems.extend(p),
            }
        }
    }
    if !problems.is_empty() {
        return Err(static_failure(Problems(problems)));
    }
    let mut used = Vec::with_capacity(units.len());
    let mut out = Vec::with_capacity(units.len());
    for (u, key) in units.iter().zip(&key_of) {
        let files = key.and_then(|k| rv.get(k)).cloned().unwrap_or_default();
        let parts: Vec<VarsFile> = files
            .iter()
            .filter_map(|p| loaded.iter().find(|(q, _)| q == p).map(|(_, f)| f.clone()))
            .collect();
        if parts.len() != files.len() {
            return Err(model_mismatch("a recipe's variables file was not read"));
        }
        out.push(merge_vars_files(parts).unwrap_or_else(VarsFile::empty));
        let line = if files.is_empty() {
            format!(
                "vars: none for recipe {} ({})",
                u.label,
                if key.is_some() {
                    "recipe_vars lists no file"
                } else {
                    "not listed in recipe_vars"
                }
            )
        } else {
            format!(
                "vars: recipe {}: {}",
                u.label,
                files
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        match format {
            OutputFormat::Text if !exec.resolved.shows_setup() => {}
            OutputFormat::Text => println!("{}", sanitize_line(&line)),
            OutputFormat::Json => eprintln!("{}", sanitize_line(&line)),
        }
        used.push((u.label.clone(), files));
    }
    let _ = exec.resolved.recipe_vars_used.set(used);
    Ok(out)
}

fn vars_gate(
    recipe: &Path,
    exec: &ExecOpts,
    vars_paths: &[PathBuf],
    limit: &ParsedLimit,
    format: OutputFormat,
) -> Result<VarsGate, SinterError> {
    use sinter::varsfile::{
        freeze_executions_per_recipe, freeze_executions_with, load_vars_file, merge_vars_files,
        Mode as VarsMode, Problems, Scope, UnknownVars, VarsFile,
    };
    let environment = exec.resolved.environment.as_deref();
    // `--var` first: its syntax needs nothing else (v1.18.0 V1).
    let cli_vars =
        sinter::varsresolve::parse_cli_vars(&exec.var).map_err(|p| static_failure(Problems(p)))?;
    if let Some(want) = &exec.expect_vars_digest {
        if !(want.len() == 64 && want.bytes().all(|b| b.is_ascii_hexdigit())) {
            return Err(SinterError::schema(
                "--expect-vars-digest takes the 64 hex digits of a resolved-variables digest",
            ));
        }
    }
    let mut prepared = prepare_source_with_plugins(recipe, &plugin_ctx(exec))?;
    let inventory = match &exec.inventory {
        _ if limit.is_selector() => Some(selector_inventory(recipe, exec, format)?),
        Some(p) => Some(load_exec_inventory(p, exec)?),
        None => None,
    };
    // The environment's files (v1.18.0 V1), lowest precedence first, marked
    // as environment files for the rule that no later file overrides them.
    let mut env_files: Vec<VarsFile> = Vec::new();
    {
        let mut unreadable = Vec::new();
        for path in &exec.resolved.environment_files {
            match load_vars_file(path) {
                Ok(mut f) => {
                    f.mark_environment();
                    env_files.push(f);
                }
                Err(Problems(p)) => unreadable.extend(p),
            }
        }
        if !unreadable.is_empty() {
            return Err(static_failure(Problems(unreadable)));
        }
    }
    let per_recipe = match &exec.resolved.recipe_vars {
        Some(rv) => Some(
            recipe_vars_files(rv, &prepared.units, exec, format)?
                .into_iter()
                .map(|own| {
                    if env_files.is_empty() {
                        return own;
                    }
                    let mut all = env_files.clone();
                    all.push(own);
                    let mut m = merge_vars_files(all).unwrap_or_else(VarsFile::empty);
                    m.environment_names_checked = true;
                    m
                })
                .collect::<Vec<_>>(),
        ),
        None => None,
    };
    let vars = match &per_recipe {
        Some(_) => None,
        None => {
            // Every file is read and checked, so all their problems are
            // reported at once.
            let mut files = env_files.clone();
            let mut unreadable = Vec::new();
            for path in vars_paths {
                match load_vars_file(path) {
                    Ok(f) => files.push(f),
                    Err(Problems(p)) => unreadable.extend(p),
                }
            }
            if !unreadable.is_empty() {
                return Err(static_failure(Problems(unreadable)));
            }
            // No file at all: only `--var` (or `--expect-vars-digest`).
            Some(merge_vars_files(files).unwrap_or_else(VarsFile::empty))
        }
    };
    // The checks that do not depend on a host (v1.18.0 V1): `--var` against
    // every recipe of the run, the reserved name of the environment, and with
    // `recipe_vars` the names of the environment files against every recipe.
    let mut problems: Vec<String> =
        sinter::varsresolve::cli_var_problems(&prepared.units, &cli_vars);
    // No file sets the reserved `environment`, with or without --env (OD-V9).
    let mut all_files: Vec<&VarsFile> = env_files.iter().collect();
    all_files.extend(vars.iter());
    all_files.extend(per_recipe.iter().flatten());
    for f in all_files {
        problems.extend(sinter::varsfile::reserved_problems(f));
    }
    if let Some(env) = environment {
        for u in prepared.units.iter_mut() {
            if let Err(e) = u.item.inject_environment(env) {
                problems.push(format!("environment_reserved: recipe {}: {e}", u.label));
            }
        }
    }
    let mut env_warnings = Vec::new();
    if let (Some(_), false) = (&per_recipe, env_files.is_empty()) {
        let env_only = merge_vars_files(env_files.clone()).unwrap_or_else(VarsFile::empty);
        let unknown = if exec.strict_vars || exec.resolved.strict_vars {
            UnknownVars::Error
        } else {
            UnknownVars::Warn
        };
        let elsewhere = match (unknown, exec.resolved.project.as_deref()) {
            (UnknownVars::Warn, Some(project)) => sinter::project::declared_elsewhere(project),
            _ => Default::default(),
        };
        problems.extend(sinter::varsfile::environment_name_problems(
            &prepared.units,
            &env_only,
            unknown,
            &elsewhere,
            &mut env_warnings,
        ));
    }
    if !problems.is_empty() {
        // Set-based, and at most MAX_REPORTED listed (AUDIT-V1 M-1).
        return Err(static_failure(Problems(sinter::varsfile::unique_capped(
            problems,
        ))));
    }
    // One map shared by every recipe's merged file (AUDIT-V1 L-5).
    let cli_map: std::sync::Arc<std::collections::BTreeMap<String, sinter::value::Value>> =
        std::sync::Arc::new(
            cli_vars
                .iter()
                .map(|c| (c.name.clone(), c.value.clone()))
                .collect(),
        );
    let mut vars = vars;
    let mut per_recipe = per_recipe;
    for f in vars.iter_mut().chain(per_recipe.iter_mut().flatten()) {
        f.command_line = cli_map.clone();
    }
    let (limited, pairs): (Option<Limited>, Vec<(usize, String)>) = match &inventory {
        Some(inv) => {
            let resolutions = limit_resolutions(inv, &prepared, limit)?;
            // Which hosts run is settled here, before any variable of a host
            // is resolved and long before `ssh -G`; `selected()` is what is
            // left after `--limit`.
            let limited = limited::limit(inv, resolutions, limit)?;
            let pairs = limited
                .resolutions()
                .iter()
                .enumerate()
                .flat_map(|(i, r)| r.selected().map(move |h| (i, h.to_string())))
                .collect();
            (Some(limited), pairs)
        }
        None => {
            let name = one_target_name(exec);
            let pairs = (0..prepared.units.len())
                .map(|i| (i, name.to_string()))
                .collect();
            (None, pairs)
        }
    };
    let mode = match &inventory {
        Some(inv) => VarsMode::Inventory(inv),
        None => VarsMode::Single,
    };
    // Without `--limit` every layer of the file is checked, as ever; with it,
    // only the layers of the hosts that run (DESIGN §19.5).
    let scope = if limit.given() {
        Scope::Selected
    } else {
        Scope::All
    };
    let unknown = if exec.strict_vars || exec.resolved.strict_vars {
        UnknownVars::Error
    } else {
        UnknownVars::Warn
    };
    let mut warnings = env_warnings;
    let elsewhere = match (&unknown, exec.resolved.project.as_deref()) {
        // With `recipe_vars` each file belongs to its recipe: no name in it is
        // another recipe's.
        (UnknownVars::Warn, Some(_)) if per_recipe.is_some() => Default::default(),
        (UnknownVars::Warn, Some(project)) => sinter::project::declared_elsewhere(project),
        _ => Default::default(),
    };
    let models = match (&vars, &per_recipe) {
        (Some(vars), _) => freeze_executions_with(
            &prepared.units,
            vars,
            &mode,
            &pairs,
            scope,
            unknown,
            &elsewhere,
            &mut warnings,
        ),
        (None, Some(files)) => freeze_executions_per_recipe(
            &prepared.units,
            files,
            &mode,
            &pairs,
            scope,
            unknown,
            &mut warnings,
        ),
        (None, None) => return Err(model_mismatch("a variables gate without its files")),
    }
    .map_err(static_failure)?;
    for w in &warnings {
        eprintln!(
            "{} {}",
            style::status("warning:", style::stderr_color()),
            sanitize_line(w)
        );
    }
    let _ = exec.resolved.vars_warnings.set(warnings);
    // From here on a model travels with the (recipe, host) it was frozen
    // for; it is only ever assigned by that key, never by position alone.
    #[allow(unused_mut)]
    let mut frozen = bind_models(pairs, models)?;
    #[cfg(test)]
    tests::tamper_frozen(&mut frozen);
    // v1.18.0 V1: the resolved variables of every execution and the run's
    // digest, from the very models that run; `--expect-vars-digest` is
    // checked here, before `ssh -G` or any contact.
    {
        use sinter::varsresolve::{provenance, resolved_vars_digest, run_digest, SensitiveValues};
        let mut executions = Vec::with_capacity(frozen.len());
        let mut names = std::collections::BTreeSet::new();
        for f in &frozen {
            let label = prepared
                .units
                .get(f.unit)
                .map(|u| u.label.clone())
                .ok_or_else(|| model_mismatch("a model belongs to no recipe of this run"))?;
            let digest = resolved_vars_digest(
                environment,
                &label,
                &f.host,
                &f.model,
                SensitiveValues::Omitted,
            );
            names.extend(f.model.vars.keys().cloned());
            executions.push((label, f.host.clone(), digest, provenance(&f.model)));
        }
        let list: Vec<(String, String, String)> = executions
            .iter()
            .map(|(r, h, d, _)| (r.clone(), h.clone(), d.clone()))
            .collect();
        let summary = VarsSummary {
            environment: environment.map(str::to_string),
            digest: run_digest(environment, &list),
            variables: names.len(),
            executions,
        };
        if exec.uses_v1_vars() {
            let line = sanitize_line(&summary.line());
            match format {
                OutputFormat::Text => println!("{line}"),
                OutputFormat::Json => eprintln!("{line}"),
            }
        }
        if let Some(want) = &exec.expect_vars_digest {
            if !want.eq_ignore_ascii_case(&summary.digest) {
                return Err(SinterError::schema(format!(
                    "vars_digest_mismatch: the resolved variables of this run (sha256:{}) are not the expected ones (sha256:{}); no host was contacted",
                    summary.digest,
                    want.to_ascii_lowercase()
                )));
            }
        }
        let _ = exec.resolved.vars_summary.set(summary);
    }
    // Display and reporting read only static parts of a recipe's model
    // (targets, backups, secret references): its first execution's serves.
    let mut first: Vec<Option<Model>> = vec![None; prepared.units.len()];
    for f in &frozen {
        match first.get_mut(f.unit) {
            Some(slot) => {
                slot.get_or_insert_with(|| f.model.clone());
            }
            None => return Err(model_mismatch("a model belongs to no recipe of this run")),
        }
    }
    // A recipe no host runs it on (`--limit` left every host of its `targets`
    // out) is not frozen: no variable of it is resolved, nothing is planned or
    // run. It was parsed when it was loaded and its structure is checked
    // below (what does not depend on a variable's value). It is listed as
    // skipped. Anything else without a model is an inconsistency.
    let unrun = unrun_units(limited.as_ref(), prepared.units.len());
    for ((slot, unrun), u) in first.iter().zip(&unrun).zip(&prepared.units) {
        if slot.is_none() != *unrun {
            return Err(model_mismatch(
                "a recipe's model does not match whether any host runs it",
            ));
        }
        if *unrun {
            u.item.check_structure()?;
        }
    }
    let source = prepared.into_source_partial(first);
    Ok(VarsGate {
        source,
        inventory,
        limited,
        frozen,
    })
}

/// A run with a variables file (DESIGN §19.5): the static gate, then the run
/// proceeds exactly as without a variables file.
fn run_phase_vars(
    phase: Phase,
    a: &TargetArgs,
    vars_paths: &[PathBuf],
    limit: &ParsedLimit,
    ro: &RenderOptions,
    progress: &ProgressOptions,
) -> Result<u8, SinterError> {
    let VarsGate {
        source,
        inventory,
        limited,
        frozen,
    } = vars_gate(&a.recipe, &a.exec, vars_paths, limit, ro.format)?;
    skip_gate(
        phase.name(),
        a.audit_strict,
        &a.exec,
        &source,
        Some(&frozen),
        ro.format,
    )?;
    mutation_gate(phase, &a.exec, &source, Some(&frozen))?;
    let Some(inv) = inventory else {
        return run_one_target(phase, &source, Some(frozen), a, ro, progress);
    };
    let limited =
        limited.ok_or_else(|| model_mismatch("an inventory run has no host selection"))?;
    let session = progress.begin(source_info(phase, &source));
    let planned = inventory_targets(&inv, limited, a, &session);
    session.end(scope_outcome(&planned));
    let mut plan = planned?;
    // An excluded recipe has no execution, so its models have no place; its
    // secrets, as frozen for each host, still count for the backups of the
    // recipes that run on that host (MIG-BACKUP-SAFETY).
    let mut skipped: BTreeMap<String, Vec<sinter::backup::SecretWrite>> = BTreeMap::new();
    for f in frozen.iter().filter(|f| !a.exec.unit_runs(f.unit)) {
        skipped
            .entry(f.host.clone())
            .or_default()
            .extend(f.model.secret_writes.iter().cloned());
    }
    plan.skipped_secrets = Some(skipped);
    let frozen: Vec<FrozenExecution> = frozen
        .into_iter()
        .filter(|f| a.exec.unit_runs(f.unit))
        .collect();
    // Checked in every build, before any execution connects.
    attach_models(&mut plan.executions, frozen, source.units())?;
    run_executions(phase, &source, plan, a, ro, progress)
}

/// A model frozen for one planned execution: recipe `unit` on host `host`.
struct FrozenExecution {
    unit: usize,
    host: String,
    model: Model,
}

/// Pair each frozen model with the (recipe, host) it was frozen for. The
/// static gate returns one model per planned pair; any other count is an
/// internal inconsistency and stops the run.
fn bind_models(
    pairs: Vec<(usize, String)>,
    models: Vec<Model>,
) -> Result<Vec<FrozenExecution>, SinterError> {
    if pairs.len() != models.len() {
        return Err(model_mismatch(&format!(
            "{} planned executions, {} frozen models",
            pairs.len(),
            models.len()
        )));
    }
    Ok(pairs
        .into_iter()
        .zip(models)
        .map(|((unit, host), model)| FrozenExecution { unit, host, model })
        .collect())
}

/// Give every planned execution the model frozen for its own recipe and
/// host. The counts must match and each position must name the same recipe
/// and host; otherwise nothing is assigned and the run stops (fail closed,
/// no host contacted). Recipe labels and host names only — never a value.
fn attach_models(
    executions: &mut [Execution],
    frozen: Vec<FrozenExecution>,
    units: &[RecipeUnit],
) -> Result<(), SinterError> {
    if executions.len() != frozen.len() {
        return Err(model_mismatch(&format!(
            "{} planned executions, {} frozen models",
            executions.len(),
            frozen.len()
        )));
    }
    for (i, (ex, f)) in executions.iter().zip(&frozen).enumerate() {
        if ex.unit != f.unit || ex.target.name != f.host {
            return Err(model_mismatch(&format!(
                "execution {} is {} @ {}, its model was frozen for {} @ {}",
                i + 1,
                unit_label(units, ex.unit),
                ex.target.name,
                unit_label(units, f.unit),
                f.host
            )));
        }
    }
    for (ex, f) in executions.iter_mut().zip(frozen) {
        ex.model = Some(f.model);
    }
    Ok(())
}

/// The models of a single-target run, one per recipe in order, each frozen
/// for `target` (the `--host` string or `localhost`).
fn models_for_one_target(
    frozen: Vec<FrozenExecution>,
    source: &Source,
    target: &str,
) -> Result<Vec<Model>, SinterError> {
    let units = source.units();
    if frozen.len() != units.len() {
        return Err(model_mismatch(&format!(
            "{} recipes on one target, {} frozen models",
            units.len(),
            frozen.len()
        )));
    }
    frozen
        .into_iter()
        .enumerate()
        .map(|(i, f)| {
            if f.unit != i || f.host != target {
                return Err(model_mismatch(&format!(
                    "execution {} is {} @ {}, its model was frozen for {} @ {}",
                    i + 1,
                    unit_label(units, i),
                    target,
                    unit_label(units, f.unit),
                    f.host
                )));
            }
            Ok(f.model)
        })
        .collect()
}

/// The name of the one explicit target: the `--host` string, or localhost.
fn one_target_name(exec: &ExecOpts) -> &str {
    exec.host.as_deref().unwrap_or("localhost")
}

fn unit_label(units: &[RecipeUnit], unit: usize) -> String {
    units
        .get(unit)
        .map(|u| u.label.clone())
        .unwrap_or_else(|| format!("recipe #{}", unit + 1))
}

/// An internal inconsistency between the planned executions and the frozen
/// models. Exit 2 like every static failure; nothing has run.
fn model_mismatch(detail: &str) -> SinterError {
    SinterError::schema(format!(
        "internal error: the planned executions do not match the frozen models ({detail}); no host was contacted"
    ))
}

/// Report every problem of a variables-file static gate on stderr (none
/// carries a value from the file) and fail the run before any contact.
fn static_failure(problems: sinter::varsfile::Problems) -> SinterError {
    for line in &problems.0 {
        eprintln!(
            "{} {}",
            style::status("sinter:", style::stderr_color()),
            sanitize_line(line)
        );
    }
    SinterError::schema(
        "variables: the static checks failed (problems listed above); no host was contacted",
    )
}

/// A connection target with its display identity.
#[derive(Clone)]
struct Target {
    name: String,
    spec: TargetSpec,
    /// The administrator declared a direct local connection (DESIGN §43.3).
    loopback: bool,
}

impl Target {
    fn describe(&self) -> String {
        match &self.spec.ssh {
            Some(s) => format!(
                "{}@{}:{}",
                sanitize_line(&s.user),
                sanitize_line(&s.host),
                s.port
            ),
            None => "local".to_string(),
        }
    }

    fn json(&self) -> serde_json::Value {
        match &self.spec.ssh {
            Some(s) => serde_json::json!({
                "name": self.name, "host": s.host, "port": s.port, "user": s.user,
            }),
            None => serde_json::json!({
                "name": self.name, "host": null, "port": null, "user": null,
            }),
        }
    }
}

/// The explicit target of a single-target invocation. `session` is the progress
/// scope when one exists: the `Resolve` stage covers the local `ssh -G`
/// evaluation (the only real wait here) and is absent with `--no-ssh-config`
/// and for localhost.
fn single_target(a: &TargetArgs, session: Option<&ProgressSession>) -> Result<Target, SinterError> {
    Ok(match &a.exec.host {
        None => Target {
            name: "localhost".to_string(),
            spec: TargetSpec { ssh: None },
            loopback: false,
        },
        Some(host) => {
            let req = TargetRequest {
                label: host.clone(),
                host: host.clone(),
                port: a.exec.port.or(a.exec.resolved.default_port),
                user: a.exec.user.clone().or(a.exec.resolved.default_user.clone()),
                known_hosts: a.exec.known_hosts.clone(),
                identity_files: a.exec.identity.clone(),
            };
            let use_ssh_config = !a.exec.no_ssh_config;
            let mut stage = session
                .filter(|_| use_ssh_config)
                .map(|s| s.resolve_stage(1));
            if let Some(stage) = stage.as_mut() {
                stage.host_started();
            }
            // On error `stage` is dropped here and ends `Failed`.
            let ssh = resolve_request(&req, use_ssh_config)?;
            if let Some(stage) = stage {
                stage.end();
            }
            Target {
                name: host.clone(),
                spec: TargetSpec { ssh: Some(ssh) },
                loopback: a.management_path.is_some(),
            }
        }
    })
}

/// Resolve one target through the precedence chain documented in
/// `sinter::sshconfig`: explicit CLI > inventory > ssh_config > default.
fn resolve_request(req: &TargetRequest, use_ssh_config: bool) -> Result<SshSpec, SinterError> {
    let view = if use_ssh_config {
        sinter::sshconfig::query_openssh(&req.host, req.user.as_deref(), req.port)?
    } else {
        None
    };
    let home = std::env::var_os("HOME").map(PathBuf::from);
    sinter::sshconfig::resolve(
        req,
        view.as_ref(),
        std::env::var("USER").ok(),
        home.as_deref(),
    )
}

/// One (recipe, target) pair to run.
struct Execution {
    unit: usize,
    target: Target,
    /// This execution's own model (a variables file, DESIGN §19.5); `None`
    /// runs the recipe's model.
    model: Option<Model>,
}

struct ExecutionPlan {
    inventory: Option<PathBuf>,
    /// Per recipe (same order as the source's units), inventory mode only,
    /// with `--limit` applied.
    resolutions: Vec<Resolution>,
    /// The items of `--limit`, as given and without repeats; `None` without
    /// `--limit`.
    limit: Option<Vec<String>>,
    executions: Vec<Execution>,
    /// With a variables file: per host, the secrets of the recipes left out
    /// with --skip-recipe, from the model frozen for that host
    /// (MIG-BACKUP-SAFETY). `None`: taken from the recipes' own models.
    skipped_secrets: Option<BTreeMap<String, Vec<sinter::backup::SecretWrite>>>,
}

/// Inventory mode, fail closed. Before anything connects:
///
/// * every recipe must declare `targets`, naming only inventory hosts and
///   groups, and select at least one host;
/// * every *selected* host is resolved (`ssh -G` included); hosts no recipe
///   selects, and hosts `--limit` leaves out, are never resolved or contacted;
/// * two selected hosts may not resolve to the same address and port.
///
/// Executions are recipe-major (bundle order), hosts in name order.
fn inventory_plan(
    source: &Source,
    a: &TargetArgs,
    inv_path: &Path,
    limit: &ParsedLimit,
    session: &ProgressSession,
) -> Result<ExecutionPlan, SinterError> {
    let inv = load_exec_inventory(inv_path, &a.exec)?;
    let resolutions = resolve_targets(
        &inv,
        source
            .units()
            .iter()
            .map(|u| (u.label.as_str(), u.model.targets.as_ref())),
    )?;
    let limited = limited::limit(&inv, resolutions, limit)?;
    inventory_targets(&inv, limited, a, session)
}

/// Resolve each recipe's `targets` (label, selector) against the inventory,
/// in order; the first failure stops.
fn resolve_targets<'a>(
    inv: &Inventory,
    recipes: impl Iterator<Item = (&'a str, Option<&'a sinter::document::TargetSelector>)>,
) -> Result<Vec<Resolution>, SinterError> {
    recipes
        .map(|(label, targets)| sinter::inventory::resolve(inv, targets, label))
        .collect()
}

/// Resolve every selected host (`ssh -G` included) and list the executions:
/// recipe-major, hosts in name order.
fn inventory_targets(
    inv: &Inventory,
    limited: Limited,
    a: &TargetArgs,
    session: &ProgressSession,
) -> Result<ExecutionPlan, SinterError> {
    // The option as the caller got it must agree with what was applied: a
    // `--limit` that was somehow not applied must not run on every host.
    if (a.exec.limit.is_some() || !a.selector.is_empty()) != limited.allowed().is_some() {
        return Err(limit_mismatch("--limit was not applied to the selection"));
    }
    let (resolutions, allowed, limit_items) = limited.into_parts();
    let mut targets: BTreeMap<String, Target> = BTreeMap::new();
    // `Resolve` stage: one item per distinct selected host, each of which costs
    // a local `ssh -G` evaluation. Absent when that evaluation is skipped.
    // An excluded recipe's hosts are not resolved unless another recipe needs them.
    let runs = |i: usize| a.exec.unit_runs(i);
    let distinct: BTreeSet<&str> = resolutions
        .iter()
        .enumerate()
        .filter(|(i, _)| runs(*i))
        .flat_map(|(_, r)| r.selected())
        .collect();
    let mut stage = (!a.exec.no_ssh_config && !distinct.is_empty())
        .then(|| session.resolve_stage(distinct.len()));
    for (_, r) in resolutions.iter().enumerate().filter(|(i, _)| runs(*i)) {
        for name in r.selected() {
            if targets.contains_key(name) {
                continue;
            }
            // Last check before `ssh -G` (which can run local commands through
            // an OpenSSH `Match exec`): the host is one `--limit` allows.
            if allowed.as_ref().is_some_and(|al| !al.contains(name)) {
                return Err(limit_mismatch(
                    "a host --limit leaves out was about to be resolved",
                ));
            }
            if let Some(stage) = stage.as_mut() {
                stage.host_started();
            }
            #[cfg(test)]
            tests::resolving(name);
            let h = &inv.hosts[name];
            let req = TargetRequest {
                label: name.to_string(),
                host: h.address.clone(),
                port: a.exec.port.or(h.port).or(a.exec.resolved.default_port),
                user: a.exec.user.clone().or(h.user.clone()).or(a
                    .exec
                    .resolved
                    .default_user
                    .clone()),
                known_hosts: a.exec.known_hosts.clone().or(h.known_hosts.clone()),
                identity_files: if a.exec.identity.is_empty() {
                    h.identity_files.clone()
                } else {
                    a.exec.identity.clone()
                },
            };
            let spec = resolve_request(&req, !a.exec.no_ssh_config).map_err(|e| SinterError {
                message: format!("host {}: {}", name, e.message),
                ..e
            })?;
            if let Some(other) = targets.values().find(|t| {
                t.spec
                    .ssh
                    .as_ref()
                    .is_some_and(|s| s.host == spec.host && s.port == spec.port)
            }) {
                return Err(SinterError::schema(format!(
                    "inventory hosts {} and {} resolve to the same address {}:{}",
                    other.name, name, spec.host, spec.port
                )));
            }
            targets.insert(
                name.to_string(),
                Target {
                    name: name.to_string(),
                    spec: TargetSpec { ssh: Some(spec) },
                    loopback: h.management_loopback,
                },
            );
        }
    }
    if let Some(stage) = stage {
        stage.end();
    }
    #[allow(unused_mut)]
    let mut executions = Vec::new();
    for (i, r) in resolutions.iter().enumerate().filter(|(i, _)| runs(*i)) {
        for name in r.selected() {
            executions.push(Execution {
                unit: i,
                target: targets[name].clone(),
                model: None,
            });
        }
    }
    #[cfg(test)]
    tests::tamper_executions(&mut executions);
    // Every execution is on a host its recipe's `targets` select and `--limit`
    // allows; nothing connects before this holds.
    for ex in &executions {
        let targeted = resolutions.get(ex.unit).is_some_and(|r| {
            r.hosts
                .iter()
                .any(|h| h.name == ex.target.name && h.targeted())
        });
        let allowed_here = allowed
            .as_ref()
            .is_none_or(|al| al.contains(&ex.target.name));
        if !targeted || !allowed_here {
            return Err(limit_mismatch(
                "an execution is on a host its recipe does not target or --limit leaves out",
            ));
        }
    }
    Ok(ExecutionPlan {
        inventory: Some(inv.path.clone()),
        resolutions,
        limit: limit_items,
        executions,
        skipped_secrets: None,
    })
}

/// An internal inconsistency between `--limit` and the hosts about to run.
/// Exit 2 like every static failure; no host has been resolved or contacted.
fn limit_mismatch(detail: &str) -> SinterError {
    SinterError::schema(format!(
        "internal error: the hosts selected by --limit do not match the hosts about to run ({detail}); no host was contacted"
    ))
}

/// The name of what narrowed the run: the output key holding its items, and the
/// value of `excluded_by`.
fn narrowing_key(selector: bool) -> &'static str {
    if selector {
        "selector"
    } else {
        "limit"
    }
}

/// The closing summary, at the detail level of the run, and in the normal
/// output of plan and apply one hint when details were left out.
fn print_summary(
    phase: Phase,
    entries: &[summary::Entry],
    a: &TargetArgs,
    ro: &RenderOptions,
    left_out: bool,
) {
    // Audit has levels of its own; its summary has none.
    let level = if phase == Phase::Audit {
        2
    } else {
        a.text_level
    };
    print!(
        "{}",
        summary::render_detail(phase.summary(), entries, ro.color, level)
    );
    if level == 0 && left_out {
        println!("details: -d, -dd");
    }
}

/// The normal output of plan and apply in place of [`print_resolution`]: the
/// recipes that run on no host, which nothing after it mentions.
fn print_unrun_recipes(source: &Source, plan: &ExecutionPlan, selector: bool, exec: &ExecOpts) {
    let narrowed_by = if selector { "the selector" } else { "--limit" };
    let mut any = false;
    for (i, (u, r)) in source.units().iter().zip(&plan.resolutions).enumerate() {
        // One the user left out is in the block of the partial run.
        if r.selected().count() > 0 || !exec.unit_runs(i) {
            continue;
        }
        let why = if u.unfrozen {
            format!("{narrowed_by} leaves no host for it")
        } else {
            "no inventory host matches its targets".to_string()
        };
        println!("recipe {} is not run: {why}", sanitize_line(&u.label));
        any = true;
    }
    if any {
        println!();
    }
}

fn print_resolution(
    source: &Source,
    plan: &ExecutionPlan,
    selector: bool,
    ro: &RenderOptions,
    exec: &ExecOpts,
) {
    let narrowed_by = if selector { "the selector" } else { "--limit" };
    if let Source::Bundle(b) = source {
        println!(
            "== bundle {} ({}) ==",
            sanitize_line(&b.name),
            sanitize_line(&b.path.display().to_string())
        );
    }
    if plan.inventory.is_some() {
        println!("== target resolution ==");
        if let Some(items) = &plan.limit {
            println!(
                "{}: {}",
                narrowing_key(selector),
                sanitize_line(&items.join(","))
            );
        }
        for (i, (u, r)) in source.units().iter().zip(&plan.resolutions).enumerate() {
            println!(
                "recipe {} ({})",
                sanitize_line(&u.label),
                sanitize_line(&u.path.display().to_string())
            );
            let no_targets = selector && u.model.targets.is_none();
            if no_targets {
                println!("  targets: none declared; running on the hosts the selector names");
            }
            let width = r.hosts.iter().map(|h| h.name.len()).max().unwrap_or(0);
            for h in &r.hosts {
                if h.selected() {
                    println!(
                        "  {:width$}  {}  {}",
                        h.name,
                        style::status("MATCH", ro.color),
                        h.reasons.join(", ")
                    );
                } else if h.excluded_by_limit() {
                    println!(
                        "  {:width$}  SKIP   excluded by {narrowed_by} (matched: {})",
                        h.name,
                        h.reasons.join(", ")
                    );
                } else if no_targets {
                    println!("  {:width$}  SKIP   not named by the selector", h.name);
                } else {
                    println!("  {:width$}  SKIP   no matching target", h.name);
                }
            }
            let selected = r.selected().count();
            let by_limit = if plan.limit.is_some() && !no_targets {
                format!(
                    " ({} by {narrowed_by})",
                    r.hosts.iter().filter(|h| h.excluded_by_limit()).count()
                )
            } else {
                String::new()
            };
            println!(
                "  selected {}, excluded {}{}",
                selected,
                r.hosts.len() - selected,
                by_limit
            );
            if u.unfrozen {
                println!(
                    "  {}   recipe not run: {narrowed_by} leaves no host for it",
                    style::status("SKIP", ro.color)
                );
            }
            if !exec.unit_runs(i) {
                println!(
                    "  {}   recipe not run",
                    style::status("SKIPPED_BY_USER", ro.color)
                );
            }
        }
    }
    let hosts = plan.resolutions.first().map(|r| r.hosts.len()).unwrap_or(1);
    println!(
        "executions: {} ({} recipe(s), {} host(s))",
        plan.executions.len(),
        source.units().len(),
        hosts
    );
    println!();
}

/// Every recipe of a bundle's expansion, in run order (DESIGN §19.3): its
/// label, its path relative to the top bundle's directory and the label of
/// the nested bundle it came from (`null` at the top level).
fn bundle_units_json(b: &sinter::bundle::Bundle) -> serde_json::Value {
    serde_json::json!(b
        .recipes
        .iter()
        .map(|u| serde_json::json!({
            "recipe": u.label,
            "path": u.rel_path,
            "bundle": sinter::bundle::label_bundle(&u.label),
        }))
        .collect::<Vec<_>>())
}

/// Backup run id for one execution: the invocation id, suffixed with the
/// recipe position and name when several recipes run, so each recipe gets
/// its own run directory on a host.
fn backup_id(run_id: &str, units: &[RecipeUnit], unit: usize) -> String {
    if units.len() == 1 {
        return run_id.to_string();
    }
    let label: String = units[unit]
        .label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    format!("{}-{:02}-{}", run_id, unit + 1, label)
}

struct ExecResult {
    unit: usize,
    target: Target,
    exit_code: Option<u8>,
    label: &'static str,
    json: serde_json::Value,
    /// Execution-level `backup` record (see [`backup_record`]).
    backup: serde_json::Value,
}

/// Execution-level `backup` record of the aggregate document. It is built
/// only from this execution's own report or error, so records of different
/// hosts and recipes can never mix, and it holds paths, statuses, kinds and
/// locations only — never content.
///
/// * `null` — the recipe declares no backup, or the phase is audit;
/// * `planned` — plan (nothing is copied);
/// * `completed` — apply copied every declared path;
/// * `failed` — apply's backup step failed (per-path `failed` / `not_run`);
/// * `not_started` — apply failed before the backup step (e.g. connection);
/// * `not_run` — the execution was not run (apply stopped earlier).
///
/// `model` is the model the execution runs (after `--skip-resource`): its
/// backups are the ones this run takes, and `backups_skipped` the declared
/// ones it leaves out (DESIGN §49.6).
fn backup_record(
    phase: Phase,
    model: &BackupView,
    outcome: Option<&Result<Outcome, SinterError>>,
) -> serde_json::Value {
    use sinter::backup::{planned, planned_in, with_skipped, BackupStatus};
    if phase == Phase::Audit || (model.backups.is_empty() && model.skipped.is_empty()) {
        return serde_json::Value::Null;
    }
    let not_run = || {
        let mut r = planned(&model.backups);
        for e in &mut r.entries {
            e.status = BackupStatus::NotRun;
        }
        r
    };
    let (status, report) = match outcome {
        None => ("not_run", not_run()),
        Some(Ok(Outcome::Run(r))) => match (&r.backup, phase) {
            (Some(b), Phase::Plan) => ("planned", b.clone()),
            (Some(b), _) => ("completed", b.clone()),
            (None, _) => return serde_json::Value::Null,
        },
        Some(Ok(Outcome::Audit(_))) => return serde_json::Value::Null,
        Some(Err(e)) => match (&e.backup, phase) {
            (Some(b), _) => ("failed", (**b).clone()),
            (None, Phase::Plan) => ("planned", planned_in(&model.backups, &model.stores, None)),
            (None, _) => ("not_started", not_run()),
        },
    };
    // The engine's own report already lists them; the reports built here do
    // not.
    let report = with_skipped(Some(report), &model.skipped).expect("a report was given");
    let mut v = sinter::output::backup_json(&report);
    v["status"] = serde_json::Value::from(status);
    v
}

/// The backup declaration of the model one execution runs.
struct BackupView {
    backups: Vec<String>,
    stores: BTreeMap<String, String>,
    skipped: Vec<String>,
}

impl BackupView {
    fn of(model: &Model) -> Self {
        BackupView {
            backups: model.backups.clone(),
            stores: model.backup_stores.clone(),
            skipped: model.backups_skipped.clone(),
        }
    }
}

/// Run an execution plan sequentially.
///
/// * plan and audit are read-only and attempt every execution.
/// * apply stops at the first execution that does not exit 0 (connection,
///   backup, apply failure or indeterminate result); every later execution
///   is reported as `not_run`.
/// * The exit code is the most severe execution exit code
///   (6 > 5 > 4 > 3 > 2 > 7 > 8 > 0); a partial failure is never exit 0.
fn run_executions(
    phase: Phase,
    source: &Source,
    plan: ExecutionPlan,
    a: &TargetArgs,
    ro: &RenderOptions,
    progress: &ProgressOptions,
) -> Result<u8, SinterError> {
    let text = ro.format == OutputFormat::Text;
    let selector = !a.selector.is_empty();
    let units = source.units();
    // A recipe no host runs was never frozen: nothing may run it.
    if plan
        .executions
        .iter()
        .any(|ex| units.get(ex.unit).is_none_or(|u| u.unfrozen))
    {
        return Err(limit_mismatch(
            "an execution names a recipe that no host was selected to run",
        ));
    }
    if text {
        if a.exec.resolved.shows_setup() {
            print_resolution(source, &plan, selector, ro, &a.exec);
        } else {
            print_unrun_recipes(source, &plan, selector, &a.exec);
        }
    }
    let mut left_out = false;
    // Connection-risk control (DESIGN §43.2, §43.4): every execution is
    // checked, and approvals are spent, before any host is contacted.
    let gate_models: Vec<(String, Model)> = plan
        .executions
        .iter()
        .map(|ex| {
            let m = ex
                .model
                .clone()
                .unwrap_or_else(|| units[ex.unit].model.clone());
            let mut m = match a.exec.skips() {
                Some(s) => s.filter(ex.unit, m),
                None => m,
            };
            m.use_backup_recipients(&a.exec.resolved.backup_recipients);
            (ex.target.name.clone(), m)
        })
        .collect();
    // A recipe left out with --skip-recipe has no execution, but an earlier
    // run may have written its secrets. With a variables file they come per
    // host from the model frozen for it; otherwise from the recipe's model,
    // for every host of the run.
    let skipped_all: Vec<sinter::backup::SecretWrite> = match &plan.skipped_secrets {
        Some(_) => Vec::new(),
        None => units
            .iter()
            .enumerate()
            .filter(|(i, u)| !u.unfrozen && !a.exec.unit_runs(*i))
            .flat_map(|(_, u)| u.model.secret_writes.iter().cloned())
            .collect(),
    };
    backup_secret_gate(
        phase,
        units,
        &plan.executions,
        &gate_models,
        &skipped_all,
        plan.skipped_secrets.as_ref(),
    )?;
    risk_gate(phase, a, &gate_models)?;
    if phase == Phase::Apply && a.require_target_tools {
        let checks: Vec<(usize, Target, Model)> = plan
            .executions
            .iter()
            .zip(&gate_models)
            .map(|(ex, (_, m))| (ex.unit, ex.target.clone(), m.clone()))
            .collect();
        target_tools_gate(a, units, &checks)?;
    }
    let run_id = sinter::backup::new_run_id();
    let mut results: Vec<ExecResult> = Vec::new();
    let mut entries: Vec<summary::Entry> = Vec::new();
    let mut stopped_by: Option<String> = None;
    // Plan of a bundle (DESIGN §49.1): what the earlier recipes planned for a
    // host is handed to the plan of the next recipe for that same host, so a
    // later recipe is not refused for something an earlier one creates. One
    // entry per host; nothing crosses hosts. Apply and audit carry nothing.
    let mut plan_carries: BTreeMap<String, sinter::engine::PlanCarry> = BTreeMap::new();
    for mut ex in plan.executions {
        let u = &units[ex.unit];
        let what = format!("{} @ {}", u.label, ex.target.name);
        let model = ex.model.take().unwrap_or_else(|| u.model.clone());
        let model = match a.exec.skips() {
            Some(s) => s.filter(ex.unit, model),
            None => model,
        };
        let backup_view = BackupView::of(&model);
        let names = summary::names(&model.resources);
        if let Some(culprit) = &stopped_by {
            entries.push(summary::Entry::not_run(&ex.target.name));
            results.push(ExecResult {
                unit: ex.unit,
                target: ex.target,
                exit_code: None,
                label: "not_run",
                json: serde_json::json!({ "reason": format!("apply stopped after {} failed", culprit) }),
                backup: backup_record(phase, &backup_view, None),
            });
            continue;
        }
        if text {
            println!("== {} ({}) ==", sanitize_line(&what), ex.target.describe());
        }
        let id = backup_id(&run_id, units, ex.unit);
        // One progress scope per executed (recipe, target) pair, ended before
        // anything of this execution is rendered. Executions that are not run
        // have no scope.
        let session = progress.begin(unit_info(phase, u));
        let carry_in = (phase == Phase::Plan).then(|| {
            (
                plan_carries
                    .get(&ex.target.name)
                    .cloned()
                    .unwrap_or_default(),
                u.label.clone(),
            )
        });
        let executed = execute(
            phase,
            model,
            &ex.target,
            a,
            Some(&id),
            session.sink(),
            carry_in.clone(),
        );
        #[cfg(test)]
        if let Ok(Outcome::Run(report)) = &executed {
            tests::RUN_RESULTS.with(|r| {
                r.borrow_mut().extend(report.resources.iter().map(|x| {
                    (
                        format!("{}@{}:{}", u.label, ex.target.name, x.id),
                        x.unknown,
                        format!(
                            "{} | {}",
                            x.reason.clone().unwrap_or_default(),
                            x.notes.join(" | ")
                        ),
                    )
                }))
            });
        }
        if let Some((prior, label)) = carry_in {
            let next = match &executed {
                // v1.18.0 W1 (OD-W2): a plan that recorded a `when` it could
                // not evaluate did not complete either: its apply stops at
                // that resource.
                Ok(Outcome::Run(report))
                    if report
                        .conditions
                        .values()
                        .any(|c| c.result == sinter::result::ConditionResult::Error) =>
                {
                    prior.after_incomplete_plan(&label)
                }
                Ok(Outcome::Run(report)) => report.plan_carry.clone().unwrap_or(prior),
                // What a recipe whose plan did not complete would change is
                // not known.
                _ => prior.after_incomplete_plan(&label),
            };
            plan_carries.insert(ex.target.name.clone(), next);
        }
        session.end(run_outcome_of(&executed));
        let backup = backup_record(phase, &backup_view, Some(&executed));
        entries.push(match &executed {
            Ok(o) => o.entry(phase, &ex.target.name, &names),
            Err(e) => summary::Entry::of_error(&ex.target.name, e),
        });
        let (code, label, json) = match executed {
            Ok(outcome) => {
                if text {
                    outcome.render(phase, ro, a.audit_strict, a.text_level, Head::Printed)?;
                    left_out |= outcome.leaves_out_details();
                }
                (
                    outcome.policy_exit_code(a.audit_strict),
                    outcome.label(),
                    serde_json::json!({ "result": outcome.json(phase, a.audit_strict) }),
                )
            }
            Err(e) => {
                eprintln!(
                    "{} [{}] {}",
                    style::status("sinter:", style::stderr_color()),
                    sanitize_line(&what),
                    sanitize_line(&e.message)
                );
                if text {
                    println!(
                        "{}: {}",
                        style::status("error", ro.color),
                        sanitize_line(&e.message)
                    );
                }
                (e.kind.exit_code() as u8, "error", execution_error_json(&e))
            }
        };
        if text {
            println!();
        }
        if stops_remaining(phase, code) {
            stopped_by = Some(what);
        }
        results.push(ExecResult {
            unit: ex.unit,
            target: ex.target,
            exit_code: Some(code),
            label,
            json,
            backup,
        });
    }

    let overall = results
        .iter()
        .filter_map(|r| r.exit_code)
        .max_by_key(|c| severity(*c))
        .unwrap_or(0);
    // The normal output of plan and apply names only the executions that did
    // not end well or were not run; the closing summary counts the hosts.
    let listed: Vec<&ExecResult> = results
        .iter()
        .filter(|r| a.exec.resolved.shows_setup() || r.exit_code != Some(0))
        .collect();
    let table = text && (!listed.is_empty() || a.exec.resolved.shows_setup());
    let tail = table || a.exec.skips().is_some();
    if table {
        println!("== executions ==");
        let rw = results
            .iter()
            .map(|r| units[r.unit].label.len())
            .max()
            .unwrap_or(0);
        let tw = results
            .iter()
            .map(|r| r.target.name.len())
            .max()
            .unwrap_or(0);
        for r in listed {
            println!(
                "{:rw$}  {:tw$}  {}  exit={}  {}",
                sanitize_line(&units[r.unit].label),
                sanitize_line(&r.target.name),
                style::status(r.label, ro.color),
                r.exit_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                r.target.describe(),
            );
        }
        let zero = results.iter().filter(|r| r.exit_code == Some(0)).count();
        let not_run = results.iter().filter(|r| r.exit_code.is_none()).count();
        println!(
            "executions: {} total, {} exit 0, {} non-zero, {} not run",
            results.len(),
            zero,
            results.len() - zero - not_run,
            not_run
        );
    }
    if text {
        if let Some(s) = a.exec.skips() {
            println!("{}", s.summary_line(phase.name(), ro.color));
        }
        if !entries.is_empty() {
            // Each execution already ended with an empty line.
            if tail {
                println!();
            }
            print_summary(phase, &entries, a, ro, left_out);
        }
    } else if a.junit {
        let executions: Vec<junit::Execution> = results
            .iter()
            .map(|r| junit::Execution {
                recipe: &units[r.unit].label,
                host: &r.target.name,
                exit_code: r.exit_code,
                doc: &r.json,
            })
            .collect();
        print_junit(&executions, a);
    } else {
        let executions: Vec<serde_json::Value> = results
            .iter()
            .map(|r| {
                let mut o = serde_json::json!({
                    "recipe": units[r.unit].label,
                    "target": r.target.json(),
                    "status": r.label,
                    "exit_code": r.exit_code,
                    "backup": r.backup,
                });
                if let (Some(obj), Some(extra)) = (o.as_object_mut(), r.json.as_object()) {
                    for (k, v) in extra {
                        obj.insert(k.clone(), v.clone());
                    }
                }
                o
            })
            .collect();
        let resolution: Option<Vec<serde_json::Value>> = plan.inventory.as_ref().map(|_| {
            units
                .iter()
                .zip(&plan.resolutions)
                .map(|(u, r)| {
                    let mut rec = serde_json::json!({
                        "recipe": u.label,
                        "path": u.path.display().to_string(),
                        "bundle": sinter::bundle::label_bundle(&u.label),
                        "hosts": r.hosts.iter().map(|h| {
                            let mut o = serde_json::json!({
                                "name": h.name,
                                "selected": h.selected(),
                                "reasons": h.reasons,
                            });
                            if h.excluded_by_limit() {
                                o["excluded_by"] = serde_json::json!(narrowing_key(selector));
                            }
                            o
                        }).collect::<Vec<_>>(),
                    });
                    if u.unfrozen {
                        rec["excluded_by"] = serde_json::json!(narrowing_key(selector));
                    }
                    if selector {
                        rec["targets_declared"] = serde_json::json!(u.model.targets.is_some());
                    }
                    rec
                })
                .collect()
        });
        let bundle = match source {
            Source::Bundle(b) => serde_json::json!({
                "name": b.name,
                "path": b.path.display().to_string(),
                "recipes": bundle_units_json(b),
            }),
            Source::Recipe(_) => serde_json::Value::Null,
        };
        let mut doc = serde_json::json!({
            "mode": phase.name(),
            "exit_code": overall,
            "bundle": bundle,
            "inventory": plan.inventory.as_ref().map(|p| p.display().to_string()),
            "resolution": resolution,
            "executions": executions,
        });
        if let Some(items) = &plan.limit {
            doc[narrowing_key(selector)] = serde_json::json!(items);
        }
        if selector {
            doc["inventory_source"] = serde_json::json!(inventory_source(&a.exec));
        }
        add_run_extras(&mut doc, &a.recipe, &a.exec);
        add_approval(&mut doc, a);
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
    }
    Ok(overall)
}

fn execute(
    phase: Phase,
    mut model: Model,
    target: &Target,
    a: &TargetArgs,
    backup_run_id: Option<&str>,
    progress: Arc<dyn ProgressSink>,
    plan_carry: Option<(sinter::engine::PlanCarry, String)>,
) -> Result<Outcome, SinterError> {
    model.use_backup_recipients(&a.exec.resolved.backup_recipients);
    let host = target.name.as_str();
    let loopback = target.loopback;
    let mut approval = a.risk_run.get().and_then(|m| m.get(host)).cloned();
    if approval.is_none() && phase == Phase::Apply {
        approval = own_approval(&model, target, a)?;
    }
    if let Some(rec) = &approval {
        a.approvals_used.borrow_mut().push(serde_json::json!({
            "host": host,
            "approval_id": rec["approval_id"],
            "setting": rec["approval_setting"],
        }));
    }
    let wants_store = phase != Phase::Audit && (a.approval_request.is_some() || approval.is_some());
    let target = target.spec.clone();
    let store = if wants_store {
        Some(sinter::risk::approval::Store::default_location()?)
    } else {
        None
    };
    let risk_ctx = |approval: Option<serde_json::Value>| sinter::risk::engine::RiskContext {
        host: host.to_string(),
        loopback_declared: loopback,
        approval,
        store: store.clone(),
        expect_host_key: None,
    };
    // Apply with an approval: a read-only plan of this host first; a
    // different content digest stops before any mutation (DESIGN §43.4).
    let mut replan_snapshot: Option<sinter::approval_snapshot::ApprovalSnapshot> = None;
    if phase == Phase::Apply {
        if let (Some(rec), Some(st)) = (&approval, &store) {
            let opts = RunOptions {
                mode: Mode::Plan,
                sudo: a.exec.sudo,
                target: target.clone(),
                verbose: false,
                fault: None,
                fake_target: test_fake_target(),
            };
            // The approval re-observation stays per resource (DESIGN §69).
            // SR1: the re-plan always reads boot.id and keeps its facts and
            // controller files for the apply below (design §11.8).
            let engine = match Engine::new_approval_replan(model.clone(), opts) {
                Ok(e) => e,
                Err(e) => {
                    // The approval was taken for this run: record why it
                    // could not be applied (nothing was changed).
                    if e.message.contains(sinter::approval_snapshot::HOST_UNPROVEN) {
                        st.ledger(
                            "mismatch",
                            serde_json::json!({"approval_id": rec["approval_id"], "host": host}),
                        )?;
                    }
                    return Err(e);
                }
            };
            let key = st.key()?;
            // v1.18.0 AB1: the re-plan makes the keyed applied digests with
            // the same function as the plan that wrote the request; they are
            // part of the content compared below (early stop).
            let engine = engine
                .with_observation_batching(false)
                .with_install_weak_deps(a.exec.install_weak_deps())
                .with_plan_package_simulation(true)
                .with_owed_handlers()
                .with_secrets(sinter::secret_source::process_secrets())
                .with_approval_binding(sinter::approved_plan::Binding::Keyed(
                    zeroize::Zeroizing::new(key.clone()),
                ))
                .with_accept_risk(accept_risk_flags(phase, a)?)
                .with_risk(risk_ctx(None));
            let log = engine.risk_log();
            let mut report = engine.run()?;
            replan_snapshot = report.approval_snapshot.take();
            let log = log.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let mut content =
                sinter::risk::engine::content_object(st, &key, host, &model, &report, &log);
            content["vars"] = approval_vars(a, &key, host, &model)?;
            let digest = sinter::risk::approval::sha256_hex(
                sinter::risk::approval::canonical(&content).as_bytes(),
            );
            let want = rec["content_digest"].as_str().unwrap_or("");
            if !sinter::risk::approval::same_digest(&digest, want) {
                st.ledger(
                    "mismatch",
                    serde_json::json!({"approval_id": rec["approval_id"], "host": host}),
                )?;
                return Err(SinterError::apply(format!(
                    "host {}: the re-observed plan differs from the approved plan (approval {}); nothing was changed",
                    host,
                    rec["approval_id"].as_str().unwrap_or("?")
                )));
            }
        }
    }
    #[cfg(test)]
    tests::EXECUTED_MODELS.with(|m| m.borrow_mut().push(model.clone()));
    // Audit uses Plan-mode construction: a read-only TargetFs, and run_audit
    // additionally refuses any engine that can produce a mutation permit, so
    // audit is mutation-free by construction twice over.
    let mode = if phase == Phase::Apply {
        Mode::Apply
    } else {
        Mode::Plan
    };
    let opts = RunOptions {
        mode,
        sudo: a.exec.sudo,
        target,
        verbose: a.verbose,
        fault: None,
        fake_target: test_fake_target(),
    };
    // Secrets are opened lazily: a recipe that names none never touches an
    // identity or the terminal.
    let request_model = if phase == Phase::Plan && a.approval_request.is_some() {
        Some(model.clone())
    } else {
        None
    };
    #[cfg(test)]
    if phase == Phase::Apply {
        tests::BETWEEN_REPLAN_AND_APPLY.with(|h| {
            if let Some(f) = h.borrow_mut().take() {
                f()
            }
        });
    }
    let lock_run_id = backup_run_id.map_or_else(sinter::backup::new_run_id, str::to_string);
    let lock = sinter::applylock::Request::new(lock_run_id.clone())
        .wait(a.host_lock_wait)
        .allow_unavailable(a.allow_no_host_lock);
    // SR1 (design §11.8): the apply of an approval runs only with the
    // re-plan's snapshot (same facts, same controller files, same host and
    // boot); nothing is collected or read again.
    let built = match (phase, &approval, replan_snapshot, &store) {
        // v1.18.0 AB1: and with the approved plan of the record, checked
        // before each resource with the same keyed functions.
        (Phase::Apply, Some(rec), Some(snap), Some(st)) => {
            sinter::approved_plan::ApprovedPlan::from_local_record(
                rec,
                zeroize::Zeroizing::new(st.key()?),
            )
            .and_then(|plan| {
                Engine::new_approved_apply_locked(model, opts, progress, snap, plan, lock)
            })
        }
        (Phase::Apply, Some(_), Some(_), None) => Err(SinterError::apply(
            "internal error: an approval without its store; nothing was changed",
        )),
        (Phase::Apply, Some(_), None, _) => Err(SinterError::apply(format!(
            "host {}: {}: the re-plan left no snapshot for the apply; nothing was changed",
            host,
            sinter::approval_snapshot::REQUIRED
        ))),
        // Re-audit N-01: an audit takes no backup, so it is built without
        // `backup.paths` and is never refused by the backup secret boundary.
        (Phase::Audit, ..) => Engine::new_with_progress(model.for_audit(), opts, progress),
        (Phase::Apply, None, ..) => Engine::new_locked(model, opts, progress, lock),
        _ => Engine::new_with_progress(model, opts, progress),
    };
    if let (Err(e), Some(rec), Some(st)) = (&built, &approval, &store) {
        if e.message.contains(sinter::approval_snapshot::HOST_CHANGED)
            || e.message.contains(sinter::approval_snapshot::HOST_UNPROVEN)
            || e.message.contains(sinter::approval_snapshot::MISMATCH)
            || e.message.starts_with(sinter::approved_plan::MISMATCH)
        {
            st.ledger(
                "mismatch",
                serde_json::json!({"approval_id": rec["approval_id"], "host": host}),
            )?;
        }
    }
    let mut engine = built?.with_secrets(sinter::secret_source::process_secrets());
    // v1.22.0 P2A-01: plan and apply only (audit refused it earlier).
    if phase != Phase::Audit {
        engine = engine.with_install_weak_deps(a.exec.install_weak_deps());
    }
    // v1.22.0 Phase 2-D: the terminal CLI's plan may run the read-only APT
    // install simulation (MCP, the tunnel and the operate runner do not).
    if phase == Phase::Plan {
        engine = engine.with_plan_package_simulation(true);
    }
    if phase != Phase::Apply {
        engine = engine.with_owed_handlers();
    }
    if phase == Phase::Apply {
        // The record on the host and the backup name the same run.
        engine = engine.with_backup_run_id(lock_run_id);
        for n in engine.host_lock_notes() {
            eprintln!("sinter: note: {}", sanitize_line(&n));
        }
    } else if let Some(id) = backup_run_id {
        engine = engine.with_backup_run_id(id.to_string());
    }
    engine = engine
        .with_backup_store(a.exec.backup_store())
        .with_backup_timestamp(a.exec.resolved.backup_timestamp)
        .with_backup_host(host.to_string());
    if let (Phase::Plan, Some((carry, label))) = (phase, plan_carry) {
        engine = engine.with_plan_carry(carry, label);
    }
    // v1.18.0 AB1: a plan that writes an approval request makes the keyed
    // applied digest of every resource it dispatches.
    if let (Phase::Plan, Some(_), Some(st)) = (phase, &a.approval_request, &store) {
        engine = engine.with_approval_binding(sinter::approved_plan::Binding::Keyed(
            zeroize::Zeroizing::new(st.key()?),
        ));
    }
    if phase != Phase::Audit {
        engine = engine.with_risk(risk_ctx(approval.clone()));
        // v1.22.0 (DESIGN §1.6): the only place a run's allowances are set.
        engine = engine.with_accept_risk(accept_risk_flags(phase, a)?);
    }
    // v1.22.0 P2D-F04.
    if phase == Phase::Apply {
        engine = engine.with_require_target_tools(a.require_target_tools);
    }
    // v1.22.0 P2C-F01: a program some resources need is missing on the
    // target. Said once on stderr before the run reaches its first resource
    // (a plan that stops at the refusal prints no report; an apply has not
    // changed anything yet). A report repeats it at its top, and in JSON as
    // `target_notices`.
    // P2D-F04: audit says it too, in its own words.
    let notices = match phase {
        Phase::Audit => engine.audit_target_notices(),
        _ => engine.target_notices().to_vec(),
    };
    if !a.own_request {
        for n in notices {
            eprintln!("sinter: note: {}", sanitize_line(&n.text()));
        }
    }
    let log = engine.risk_log();
    let outcome = match phase {
        Phase::Audit => Outcome::Audit(run_audit(engine)?),
        _ => {
            let run = engine.run();
            if let (Phase::Apply, Some(rec), Some(st)) = (phase, &approval, &store) {
                let event = match &run {
                    Ok(r) if r.status == sinter::engine::AggregateStatus::Success => "applied",
                    Ok(_) => "failed",
                    Err(e) if e.kind == ErrorKind::Indeterminate => "indeterminate",
                    Err(_) => "failed",
                };
                // v1.18.0 AB1: a refusal before a change is recorded with
                // what was changed before it and what was not run (ids
                // only), and said on stderr; the run is a failure.
                let mut entry =
                    serde_json::json!({"approval_id": rec["approval_id"], "host": host});
                if let Some(m) = run
                    .as_ref()
                    .ok()
                    .and_then(sinter::approved_plan::mismatch_summary)
                {
                    eprintln!("sinter: {}", approved_plan_mismatch_line(host, &m));
                    entry[sinter::approved_plan::MISMATCH] = m.clone();
                    if let Err(e) = st.ledger(
                        "mismatch",
                        serde_json::json!({"approval_id": rec["approval_id"], "host": host, "approved_plan_mismatch": m}),
                    ) {
                        eprintln!(
                            "sinter: warning: the approval ledger was not written: {}",
                            sanitize_line(&e.message)
                        );
                    }
                }
                // The run's own result wins: a ledger failure is reported,
                // never turned into an exit code that hides a change.
                if let Err(e) = st.ledger(event, entry) {
                    eprintln!(
                        "sinter: warning: the approval ledger was not written: {}",
                        sanitize_line(&e.message)
                    );
                }
            }
            let run = run?;
            for n in run.host_lock.iter().flat_map(|l| l.notes_after()) {
                eprintln!("sinter: warning: {}", sanitize_line(&n));
            }
            Outcome::Run(Box::new(run))
        }
    };
    #[cfg(test)]
    if let Outcome::Run(r) = &outcome {
        output_levels_tests::note_commands(&r.commands);
    }
    if let (Phase::Plan, Some(dir), Some(st), Outcome::Run(report), Some(model)) =
        (phase, &a.approval_request, &store, &outcome, &request_model)
    {
        let key = st.key()?;
        let log = log.lock().unwrap_or_else(|e| e.into_inner()).clone();
        // An apply asks for an approval of its own only when the run needs one:
        // an R resource, or a change that affects the management connection.
        if a.own_request && !log.records.iter().any(needs_approval) {
            return Ok(outcome);
        }
        let mut content = sinter::risk::engine::content_object(st, &key, host, model, report, &log);
        content["vars"] = approval_vars(a, &key, host, model)?;
        let summary: Vec<serde_json::Value> = log
            .records
            .iter()
            .map(|r| {
                serde_json::json!({
                    "id": r.id, "type": r.type_, "class": r.class.label(),
                    "dynamic": r.dynamic, "reason": r.reason,
                })
            })
            .collect();
        let mut request_summary = serde_json::json!({"risk": summary, "path": log.path});
        // v1.23.0: the risks this run accepts, so the approver sees them (ids
        // and rule names only); a request without any keeps its shape.
        if !report.allowances.is_empty() {
            request_summary["allowances"] = report
                .allowances
                .iter()
                .map(|x| serde_json::json!({"id": x.resource, "rule": x.rule.id()}))
                .collect();
        }
        let p = st.write_request(dir, host, content, request_summary)?;
        if !a.own_request {
            eprintln!("approval request written: {}", p.display());
        }
    }
    Ok(outcome)
}

/// Whether [`sinter::risk::rules::decide`] refuses this planned resource only
/// for want of an approval.
fn needs_approval(r: &sinter::risk::engine::RiskRecord) -> bool {
    r.enforced && (r.class == sinter::risk::RiskClass::R || r.dynamic == "affects")
}

/// Ids of the enforced R resources of a model, which no apply runs without an
/// approval, and whether there is any enforced resource that may need one. A
/// handler is left out: no approval covers one.
fn approval_needs(
    model: &Model,
) -> Result<(std::collections::BTreeSet<String>, bool), SinterError> {
    use sinter::risk::{Enforcement, RiskClass};
    let items: Vec<_> = sinter::risk::static_gate(model, None)?
        .into_iter()
        .filter(|i| i.enforcement == Enforcement::Enforced && i.class != RiskClass::N)
        .filter(|i| !i.id.starts_with("handler:"))
        .collect();
    let any = !items.is_empty();
    let always = items
        .into_iter()
        .filter(|i| i.class == RiskClass::R)
        .map(|i| i.id)
        .collect();
    Ok((always, any))
}

/// Approval mode `auto` (DESIGN §43.4): the approval this execution needs, made
/// the way a person makes one. The plan of `plan --approval-request` writes the
/// request, `Store::approve_by` checks and approves it and `Store::use_for_run`
/// spends it; the caller then re-plans, compares and applies as with
/// `--approval`. `None`: another mode, or nothing here needs an approval; the
/// apply goes on without one and its own checks decide.
fn own_approval(
    model: &Model,
    target: &Target,
    a: &TargetArgs,
) -> Result<Option<serde_json::Value>, SinterError> {
    let Some(eff) = a
        .approval_setting
        .get()
        .filter(|e| e.mode == sinter::approval_mode::Mode::Auto)
    else {
        return Ok(None);
    };
    let host = target.name.as_str();
    let (always, any) = approval_needs(model)?;
    // A recipe that no approval path accepts may still run when its changes do
    // not affect the connection, as in every other mode.
    if !any
        || (always.is_empty() && approval_path_check(host, model, "no approval was used").is_err())
    {
        return Ok(None);
    }
    let store = sinter::risk::approval::Store::default_location()?;
    let dir = store
        .root()
        .join(format!("request-{}", sinter::backup::new_run_id()));
    let plan = TargetArgs {
        recipe: a.recipe.clone(),
        selector: a.selector.clone(),
        exec: a.exec.clone(),
        verbose: false,
        format: a.format.clone(),
        format_given: a.format_given,
        audit_strict: false,
        detail: 0,
        full_detail: false,
        text_level: Default::default(),
        junit: false,
        approval_request: Some(dir.clone()),
        approvals: Vec::new(),
        management_path: a.management_path.clone(),
        accept_risk: a.accept_risk.clone(),
        require_target_tools: false,
        mode: None,
        host_lock_wait: 0,
        allow_no_host_lock: false,
        risk_run: Default::default(),
        approval_setting: Default::default(),
        approvals_used: Default::default(),
        own_request: true,
    };
    let planned = execute(
        Phase::Plan,
        model.clone(),
        target,
        &plan,
        None,
        Arc::new(sinter::progress::NoopSink),
        None,
    );
    match planned {
        Ok(_) => {}
        // Without an R resource the apply decides itself, as in every mode.
        Err(e) if always.is_empty() => {
            eprintln!(
                "sinter: note: host {}: no approval was made: {}",
                sanitize_line(host),
                sanitize_line(&e.message)
            );
            let _ = std::fs::remove_dir_all(&dir);
            return Ok(None);
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
    }
    let request = dir.join(format!("{host}.request.json"));
    if !request.exists() {
        return Ok(None);
    }
    let approver = std::env::var("USER").unwrap_or_else(|_| "unknown".into());
    let rec = store.approve_by(&request, 30 * 60, &approver, |_| Ok(Some(eff.clone())));
    // The record holds what was approved; the request itself has no reader left.
    let _ = std::fs::remove_dir_all(&dir);
    let rec = rec?;
    let id = rec["approval_id"].as_str().unwrap_or("").to_string();
    let used = store.use_for_run(&[id], &std::iter::once(host.to_string()).collect())?;
    Ok(used.into_values().next())
}

/// The `approval` object of an apply's JSON document: the mode, what named it
/// and the approvals used. Only when a mode was named for this run or an
/// approval could be needed, so other documents are unchanged.
fn add_approval(doc: &mut serde_json::Value, a: &TargetArgs) {
    let used = a.approvals_used.borrow();
    let mut v = match a.approval_setting.get() {
        Some(e) => e.json(),
        None if used.is_empty() => return,
        None => serde_json::json!({}),
    };
    v["approvals"] = serde_json::json!(*used);
    doc["approval"] = v;
}

/// The stderr line of an AB1 refusal (ids and counts only).
fn approved_plan_mismatch_line(host: &str, m: &serde_json::Value) -> String {
    let ids = |k: &str| -> String {
        let v: Vec<&str> = m[k]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        if v.is_empty() {
            "none".to_string()
        } else {
            v.join(", ")
        }
    };
    let who = m["resource"]
        .as_str()
        .map(|r| format!("resource {}", r))
        .or_else(|| m["handler"].as_str().map(|h| format!("handler {}", h)))
        .unwrap_or_default();
    sanitize_line(&format!(
        "host {}: {} ({}): {}: the apply stopped before changing it; changed before the stop: {}; not run: {}; {}",
        host,
        sinter::approved_plan::MISMATCH,
        m["category"].as_str().unwrap_or("?"),
        who,
        ids("changed"),
        ids("not_run"),
        sinter::approved_plan::next_step(m["category"].as_str().unwrap_or("")),
    ))
}

/// `sinter approve` (DESIGN §43.4): a terminal on stdin and stdout, the full
/// request shown, the content digest prefix typed by the approver.
fn operate_store(p: &Option<PathBuf>) -> PathBuf {
    p.clone()
        .unwrap_or_else(|| PathBuf::from(sinter::operate::DEFAULT_STORE))
}

fn tty_both() -> bool {
    // SAFETY: isatty has no preconditions.
    unsafe { libc::isatty(0) == 1 && libc::isatty(1) == 1 }
}

/// The number of leading hex digits of a digest an approver types.
const CONFIRM_DIGITS: usize = 16;

/// The line that names the confirmation value of `digest` (v1.19.0
/// V19-UX-05): its first 16 hex digits, labelled, on a line of their own so
/// that they can be compared and copied. Nothing is confirmed by showing it:
/// the approver still types it. Empty for a digest too short to have one
/// (that answer can never match).
fn confirmation_line(what: &str, digest: &str) -> String {
    match digest.get(..CONFIRM_DIGITS) {
        Some(prefix) => format!(
            "confirmation value: {} (the first {CONFIRM_DIGITS} hex digits of the {what} shown in full above)\n",
            sanitize_line(prefix)
        ),
        None => String::new(),
    }
}

/// Whether the approver's answer is the confirmation value of `digest`.
fn confirms(answer: &str, digest: &str) -> bool {
    digest
        .get(..CONFIRM_DIGITS)
        .is_some_and(|prefix| answer.trim() == prefix)
}

/// Ask for the first 16 hex digits of `digest` on the terminal.
fn confirm_digest(rendering: &str, digest: &str) -> Result<bool, SinterError> {
    print!("{}", rendering);
    print!("{}", confirmation_line("approval digest", digest));
    print!(
        "type the confirmation value (the first 16 hex digits of the approval digest) to sign: "
    );
    std::io::Write::flush(&mut std::io::stdout()).ok();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| SinterError::schema(format!("cannot read the answer: {}", e)))?;
    Ok(confirms(&line, digest))
}

/// `sinter approve --show/--sign/--cosign/--list` (ADR 0005 §4.2).
fn approve_tunnel(a: &ApproveArgs) -> Result<u8, SinterError> {
    use sinter::operate::approve as ap;
    let ctx = ap::open(&operate_store(&a.store))?;
    if a.list {
        for v in ap::list(&ctx)? {
            println!("{}", v);
        }
        return Ok(0);
    }
    if let Some(id) = &a.show {
        let p = ap::prepare(&ctx, id, a.expires)?;
        for w in &p.warnings {
            eprintln!("sinter: warning: {}", w);
        }
        print!("{}", p.rendering);
        print!("{}", confirmation_line("approval digest", &p.digest));
        println!("(shown only; nothing was signed)");
        return Ok(0);
    }
    if !tty_both() {
        return Err(SinterError::schema(
            "signing needs a terminal on stdin and stdout; approvals are never given by a pipe or a script",
        ));
    }
    let key = a.key.clone().expect("clap requires --key");
    if let Some(id) = &a.sign {
        let p = ap::prepare(&ctx, id, a.expires)?;
        for w in &p.warnings {
            eprintln!("sinter: warning: {}", w);
        }
        let d = ap::sign(&ctx, &p, &key, confirm_digest)?;
        println!("approved: {} (run id {})", d, &d[..32]);
        return Ok(0);
    }
    if let Some(d) = &a.cosign {
        ap::cosign(&ctx, d, &key, confirm_digest)?;
        println!("second signature added: {}", d);
        return Ok(0);
    }
    Err(SinterError::schema("nothing to do"))
}

fn runner_command(a: RunnerArgs) -> Result<u8, SinterError> {
    let store = operate_store(&a.store);
    if let Some(RunnerCommand::Init {
        approver,
        runner_user,
        mcp_user,
        runview_group,
        sinter,
        apply,
        profile,
    }) = a.command
    {
        use sinter::operate::init;
        let store = match &profile {
            Some(p) => {
                if !sinter::serve_profiles::name_is_wellformed(p) {
                    return Err(SinterError::schema(
                        "runner init: --profile must match ^[a-z][a-z0-9-]{0,31}$",
                    ));
                }
                let ps = PathBuf::from(init::profile_store(p));
                if a.store.as_ref().is_some_and(|s| *s != ps) {
                    return Err(SinterError::schema(
                        "runner init: with --profile the store is /var/lib/sinter-apply-<profile> (the template unit names it); omit --store",
                    ));
                }
                ps
            }
            None => store,
        };
        let n = init::InitNames {
            runner: runner_user,
            mcp: mcp_user,
            approver,
            runview: runview_group,
            store: store.display().to_string(),
            sinter,
            profile,
        };
        let id = sinter::operate::fsx::random_hex(16)?;
        let steps = init::steps(&n, &id);
        print!("{}", init::describe(&steps));
        if apply {
            init::apply(&steps)?;
            print!("{}", init::report(&n));
        } else {
            println!("(nothing changed; run with --apply as root on Linux to perform these steps)");
        }
        return Ok(0);
    }
    let r = sinter::operate::runner::Runner::open(&store)?;
    r.serve(a.poll, a.once)?;
    Ok(0)
}

fn runs_command(a: RunsArgs) -> Result<u8, SinterError> {
    use sinter::operate::{approve as ap, layout, runs};
    let store_path = operate_store(&a.store);
    match a.command {
        RunsCommand::Cancel {
            run_id,
            sign,
            key,
            expires,
            skip_handlers,
        } => {
            if !sign {
                return Err(SinterError::schema(
                    "a cancellation is always signed: use --sign (an unsigned cancel is not offered)",
                ));
            }
            if !tty_both() {
                return Err(SinterError::schema(
                    "signing needs a terminal on stdin and stdout",
                ));
            }
            let ctx = ap::open(&store_path)?;
            let nonce = ap::sign_cancel(&ctx, &run_id, &key, expires, skip_handlers, |text| {
                print!("{}", text);
                print!("type the run id to sign the cancellation: ");
                std::io::Write::flush(&mut std::io::stdout()).ok();
                let mut line = String::new();
                std::io::stdin()
                    .read_line(&mut line)
                    .map_err(|e| SinterError::schema(format!("cannot read the answer: {}", e)))?;
                Ok(line.trim() == run_id)
            })?;
            println!("cancellation signed: {}", nonce);
            Ok(0)
        }
        cmd => {
            let boot = ap::bootstrap_policy(&store_path)?;
            let acc = sinter::operate::accounts::Accounts::resolve(&boot.names())?;
            let store = layout::open(&store_path, &acc)?;
            let runs_dir = store.dir(layout::RUNS)?;
            match cmd {
                RunsCommand::List => {
                    let (list, unreadable) = runs::list_with_unreadable(&runs_dir, &acc)?;
                    for id in &unreadable {
                        println!("{} unknown (the run record cannot be read)", id);
                    }
                    for s in list {
                        println!(
                            "{} {} request={} targets={}",
                            s["run_id"].as_str().unwrap_or("?"),
                            s["state"].as_str().unwrap_or("?"),
                            s["request_id"].as_str().unwrap_or("-"),
                            s["targets"]
                        );
                    }
                    Ok(0)
                }
                RunsCommand::Show { run_id, full } => {
                    let (state, result) = runs::read_public(&runs_dir, &acc, &run_id)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&state).unwrap_or_default()
                    );
                    if full {
                        let d = runs_dir.open_dir(&run_id)?.open_dir("full")?;
                        let (b, _) = d.read("result.json", 8 * 1024 * 1024)?;
                        println!("{}", String::from_utf8_lossy(&b));
                    } else if let Some(r) = result {
                        println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
                    }
                    Ok(0)
                }
                RunsCommand::LedgerHead => {
                    let l = sinter::operate::ledger::Ledger::new(
                        store.dir(layout::LEDGER)?,
                        "runner.jsonl",
                        0o640,
                        None,
                    );
                    let (n, head) = l.verify()?;
                    println!("runner ledger: {} records, head sha256 {}", n, head);
                    Ok(0)
                }
                RunsCommand::Cancel { .. } => unreachable!(),
            }
        }
    }
}

fn approve_command(a: ApproveArgs) -> Result<u8, SinterError> {
    if a.show_mode {
        let eff =
            sinter::approval_mode::effective(a.mode.as_deref(), a.config.as_deref(), a.no_config)?;
        if a.config.is_none() && !a.no_config {
            note_unused_parent_project();
        }
        println!("{}", sanitize_line(&eff.line()));
        return Ok(0);
    }
    if a.request.is_none() {
        return approve_tunnel(&a);
    }
    if a.store.is_some() || a.key.is_some() {
        return Err(SinterError::schema(
            "--store and --key are for tunnel approvals (--show, --sign, --cosign, --list)",
        ));
    }
    let request = a.request.clone().expect("checked");
    let expires = a.expires.unwrap_or(30);
    if expires == 0 || expires > 1440 {
        return Err(SinterError::schema("--expires is 1 to 1440 minutes"));
    }
    // Before the request is shown.
    use sinter::approval_mode as am;
    let eff = am::effective(a.mode.as_deref(), a.config.as_deref(), a.no_config)?;
    if !tty_both() && eff.mode != am::Mode::Auto {
        return Err(SinterError::schema(format!(
            "sinter approve needs a terminal on stdin and stdout ({}); only the approval mode auto works without one, and no answer is read from a pipe or a script",
            eff.line()
        )));
    }
    if a.config.is_none() && !a.no_config {
        note_unused_parent_project();
    }
    println!("{}", sanitize_line(&eff.line()));
    let store = sinter::risk::approval::Store::default_location()?;
    let approver = std::env::var("USER").unwrap_or_else(|_| "unknown".into());
    let rec = store.approve_by(&request, expires * 60, &approver, |req| {
        let content = &req["content"];
        println!(
            "host: {}",
            sanitize_line(content["host"].as_str().unwrap_or("?"))
        );
        println!(
            "sinter: {}",
            sanitize_line(content["sinter_version"].as_str().unwrap_or("?"))
        );
        // `approve` checked the binding before asking (LOW-3 stage 1).
        let vars = &content["vars"];
        println!(
            "environment: {}",
            sanitize_line(vars["environment"].as_str().unwrap_or("(none)"))
        );
        match vars["variables"].as_u64().unwrap_or(0) {
            0 => println!("variables: none (bound as the empty set)"),
            n => println!(
                "variables: {} bound, keyed digest {}",
                n,
                sanitize_line(vars["digest"].as_str().unwrap_or("?"))
            ),
        }
        // v1.22.0 P2A-01: the command-line `--install-weak-deps` of the
        // planned run, only when it was given (its value is bound).
        if let Some(v) = content["install_weak_deps"]["command_line"].as_bool() {
            println!(
                "install weak deps: --install-weak-deps={v} (command line; DNF package installs only)"
            );
        }
        if let Some(rs) = content["resources"].as_array() {
            for r in rs {
                println!(
                    "  {} {} change={} class={} dynamic={}",
                    sanitize_line(r["id"].as_str().unwrap_or("?")),
                    sanitize_line(r["type"].as_str().unwrap_or("?")),
                    sanitize_line(r["change"].as_str().unwrap_or("?")),
                    sanitize_line(r["class"].as_str().unwrap_or("-")),
                    sanitize_line(r["dynamic"].as_str().unwrap_or("")),
                );
                if let Some(d) = r["desired"].as_object() {
                    for (k, v) in d {
                        println!(
                            "      {} = {}",
                            sanitize_line(k),
                            sanitize_line(v.as_str().unwrap_or("?"))
                        );
                    }
                }
                if let Some(steps) = r["steps"].as_array() {
                    for st in steps {
                        println!("      step: {}", sanitize_line(st.as_str().unwrap_or("?")));
                    }
                }
            }
        }
        if let Some(rs) = req["summary"]["risk"].as_array() {
            for r in rs {
                if let Some(why) = r["reason"].as_str() {
                    println!(
                        "  {}: {}",
                        sanitize_line(r["id"].as_str().unwrap_or("?")),
                        sanitize_line(why)
                    );
                }
            }
        }
        let digest = req["content_digest"].as_str().unwrap_or("");
        println!("content digest: {}", sanitize_line(digest));
        if let Some(rs) = req["summary"]["allowances"].as_array() {
            for r in rs {
                println!(
                    "accepted risk: {} {}",
                    sanitize_line(r["id"].as_str().unwrap_or("?")),
                    sanitize_line(r["rule"].as_str().unwrap_or("?"))
                );
            }
        }
        let mode = eff.mode.for_request(am::needs_code(req));
        if mode != eff.mode {
            println!(
                "this request can cut the management connection or accepts a risk: a code is needed"
            );
        }
        let mut code = String::new();
        match mode {
            am::Mode::Strict => {
                print!("{}", confirmation_line("content digest", digest));
                print!("type the confirmation value (the first 16 hex digits of the content digest) to approve: ");
            }
            am::Mode::Short => {
                code = am::short_code()?;
                print!("\n    approval code:  {code}\n\ntype the 4 characters of the approval code to approve: ");
            }
            am::Mode::Confirm => print!("approve this plan? [y/N]: "),
            am::Mode::Auto => {
                println!("approved without a question (approval mode auto)");
                return Ok(Some(eff.clone()));
            }
        }
        std::io::Write::flush(&mut std::io::stdout()).ok();
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .map_err(|e| SinterError::schema(format!("cannot read the answer: {}", e)))?;
        let yes = match mode {
            am::Mode::Short => am::code_matches(&line, &code),
            am::Mode::Confirm => am::is_yes(&line),
            _ => confirms(&line, digest),
        };
        // The mode that was really asked in, with what named the setting.
        Ok(yes.then_some(am::Effective {
            mode,
            source: eff.source.clone(),
        }))
    })?;
    println!("approved: {}", rec["approval_id"].as_str().unwrap_or("?"));
    Ok(0)
}

/// `sinter approvals list`.
/// `sinter discover` (DESIGN §46): exactly one host, a read-only engine,
/// the candidate and its provenance written as new 0600 files.
fn discover_command(a: DiscoverArgs) -> Result<u8, SinterError> {
    use sinter::discover::{self, DiscoverConfig, Profile};
    let profiles = match &a.profile {
        Some(p) => Profile::parse_list(p)?,
        None => Profile::all(),
    };
    if a.include_path.len() > discover::MAX_INCLUDE_PATHS {
        return Err(SinterError::schema(format!(
            "--include-path: at most {} paths",
            discover::MAX_INCLUDE_PATHS
        )));
    }
    let mut seen = BTreeSet::new();
    for p in &a.include_path {
        if !discover::valid_include_path(p) {
            return Err(SinterError::schema(format!(
                "--include-path {}: must be an absolute, normalized path of printable ASCII",
                sanitize_line(p)
            )));
        }
        if !seen.insert(p.clone()) {
            return Err(SinterError::schema(format!(
                "--include-path {}: given twice",
                p
            )));
        }
    }
    if !a.include_path.is_empty() && !profiles.contains(&Profile::Files) {
        return Err(SinterError::schema(
            "--include-path needs the files profile",
        ));
    }
    let secrets_mode = match a.secrets.as_str() {
        "preview" => Some(sinter::collect::SecretsMode::Preview),
        "encrypt" => Some(sinter::collect::SecretsMode::Encrypt),
        _ => None,
    };
    let secret_options = !a.include_secret.is_empty()
        || !a.exclude_secret.is_empty()
        || !a.include_password_hash.is_empty()
        || a.allow_private_keys
        || a.allow_host_keys
        || a.secret_purpose.is_some()
        || !a.recipient.is_empty()
        || a.recipients_file.is_some()
        || a.secrets_output.is_some();
    if secrets_mode.is_none() && secret_options {
        return Err(SinterError::schema(
            "discover: the secret options need --secrets preview or --secrets encrypt",
        ));
    }
    if secrets_mode.is_some() && a.secret_purpose.is_none() {
        return Err(SinterError::schema(
            "discover: --secrets preview|encrypt needs --secret-purpose restore|deploy",
        ));
    }
    let preview = secrets_mode == Some(sinter::collect::SecretsMode::Preview);
    if a.output.is_none() && a.secrets_output.is_none() && !preview {
        return Err(SinterError::schema(
            "discover: --output is required unless --secrets-output is given or with --secrets preview",
        ));
    }
    if preview
        && (a.secrets_output.is_some()
            || a.snapshot.is_some()
            || a.procedure.is_some()
            || a.inventory_candidate.is_some())
    {
        return Err(SinterError::schema(
            "discover: --secrets preview writes no artifact, snapshot, procedure or inventory candidate",
        ));
    }
    if let Some(p) = &a.inventory_candidate {
        discover::check_new_output(p, "--inventory-candidate")?;
    }
    if let Some(o) = &a.output {
        discover::check_outputs(o)?;
    }
    let selector = selector_of(&a.selector);
    if a.host.is_some() && (selector.is_some() || a.inventory.is_some()) {
        return Err(SinterError::schema(
            "discover: --host excludes a selector and --inventory: name exactly one host",
        ));
    }
    let (label, req) = match (&a.host, &selector) {
        (Some(h), None) => (
            // The label is never an address (DESIGN §46.4).
            "cli-host".to_string(),
            TargetRequest {
                label: h.clone(),
                host: h.clone(),
                port: a.port,
                user: a.user.clone(),
                known_hosts: a.known_hosts.clone(),
                identity_files: a.identity.clone(),
            },
        ),
        (None, Some(sel)) => {
            let inv = match &a.inventory {
                Some(p) => load_inventory(p)?,
                None => detect_inventory_here()?,
            };
            let limit = sinter::inventory::parse_selector(sel)?;
            let r =
                sinter::inventory::resolve_with_selector(&inv, None, "discover", &limit, false)?;
            let hosts: Vec<&str> = r.selected().collect();
            let [name] = hosts.as_slice() else {
                return Err(SinterError::schema(format!(
                    "discover needs exactly one host; the selector names {}",
                    hosts.len()
                )));
            };
            let h = &inv.hosts[*name];
            // The label is never an address: an inventory name that is an IP
            // address or equals the host's address is withheld.
            let label = discover::host_label(name, &h.address);
            (
                label,
                TargetRequest {
                    label: name.to_string(),
                    host: h.address.clone(),
                    port: a.port.or(h.port),
                    user: a.user.clone().or(h.user.clone()),
                    known_hosts: a.known_hosts.clone().or(h.known_hosts.clone()),
                    identity_files: if a.identity.is_empty() {
                        h.identity_files.clone()
                    } else {
                        a.identity.clone()
                    },
                },
            )
        }
        _ => {
            return Err(SinterError::schema(
                "discover needs exactly one host: --host H or a selector naming one inventory host",
            ))
        }
    };
    let collected_at = discover::rfc3339(sinter::risk::approval::now_secs());
    // Validate the whole secret selection before any contact (exit 2).
    let secrets = match secrets_mode {
        None => None,
        Some(mode) => {
            let purpose = match a.secret_purpose.as_deref() {
                Some("deploy") => sinter::collect_format::Purpose::Deploy,
                _ => sinter::collect_format::Purpose::Restore,
            };
            let recipients = sinter::secrets_cli::collection_recipients(
                &a.recipient,
                a.recipients_file.as_deref(),
            )?;
            let ccfg = sinter::collect::CollectConfig {
                mode,
                roots: a.include_secret.clone(),
                excludes: a.exclude_secret.clone(),
                users: a.include_password_hash.clone(),
                allow_private_keys: a.allow_private_keys,
                allow_host_keys: a.allow_host_keys,
                purpose,
                recipients,
                output: a.secrets_output.clone(),
                host_label: label.clone(),
                host_label_generic: label == "cli-host" || label == "inventory-host",
                created_at: collected_at.clone(),
            };
            // The allow-list path is fixed; no option or environment
            // variable moves it (design §9.4).
            let validated =
                sinter::collect::validate(&ccfg, &sinter::secrets_cli::AllowList::system())?;
            Some((ccfg, validated))
        }
    };
    let spec = resolve_request(&req, !a.no_ssh_config)?;
    // Only the values the operator stated, never ones resolved from the SSH
    // client configuration.
    let inventory_request = discover::inventory_candidate::HostRequest {
        address: req.host.clone(),
        port: req.port,
        user: req.user.clone(),
    };
    let cfg = DiscoverConfig {
        profiles,
        include_paths: a.include_path.clone(),
        host_label: label,
        collected_at,
    };
    // A plan-mode engine: its TargetFs can never produce a mutation permit.
    let opts = RunOptions {
        mode: Mode::Plan,
        sudo: a.sudo,
        target: TargetSpec { ssh: Some(spec) },
        verbose: false,
        fault: None,
        fake_target: test_fake_target(),
    };
    if secrets.is_some()
        || a.snapshot.is_some()
        || a.procedure.is_some()
        || a.inventory_candidate.is_some()
    {
        return discover_all_command(&a, opts, &cfg, secrets, inventory_request);
    }
    let Some(output) = a.output.as_deref() else {
        return Err(SinterError::schema("discover: --output is required"));
    };
    let (d, p) = discover::run(opts, &cfg, output)?;
    for u in &d.unsupported {
        eprintln!(
            "sinter: discover: unsupported {} {}: {}",
            u.kind,
            sanitize_line(&u.key),
            u.reason
        );
    }
    for w in &d.warnings {
        eprintln!("sinter: discover: warning: {}", sanitize_line(w));
    }
    println!(
        "discover: {} candidate resources written to {} (provenance {}); not applied, review before use",
        d.resources.len(),
        sanitize_line(&p.recipe.display().to_string()),
        sanitize_line(&p.provenance.display().to_string())
    );
    Ok(0)
}

/// `sinter discover` with an encrypted collection, a snapshot or a
/// procedure (v1.18.0 MIG-E2/E5). The confirmation reads `/dev/tty` only
/// (`TtyPrompter`); production has no other prompter.
fn discover_all_command(
    a: &DiscoverArgs,
    opts: RunOptions,
    cfg: &sinter::discover::DiscoverConfig,
    secrets: Option<(sinter::collect::CollectConfig, sinter::collect::Validated)>,
    inventory_request: sinter::discover::inventory_candidate::HostRequest,
) -> Result<u8, SinterError> {
    use sinter::discover;
    let mut tty = sinter::secrets_cli::TtyPrompter;
    if secrets.is_some() {
        sinter::collect::install_stop_handlers();
    }
    let req = secrets.map(|(c, v)| discover::SecretsRequest {
        cfg: c,
        validated: v,
        prompter: &mut tty,
    });
    let all = discover::run_all_with(
        opts,
        cfg,
        a.output.as_deref(),
        req,
        a.snapshot.as_deref(),
        a.procedure.as_deref(),
        discover::ExtraOutputs {
            inventory_candidate: a
                .inventory_candidate
                .as_deref()
                .map(|p| (p, inventory_request)),
        },
    )?;
    let mut exit = 0u8;
    if let Some(o) = &all.secrets {
        let failed: Vec<_> = o.notes.iter().filter(|n| n.failed).collect();
        if !failed.is_empty() {
            // Paths only on transient stderr (design §9.5).
            eprintln!("PARTIAL ARTIFACT: {} entries failed", failed.len());
            for n in &failed {
                eprintln!(
                    "sinter: discover: failed {}: {}",
                    sanitize_line(&n.what),
                    n.reason.as_str()
                );
            }
        }
        for n in o.notes.iter().filter(|n| !n.failed) {
            eprintln!(
                "sinter: discover: excluded {}: {}",
                sanitize_line(&n.what),
                n.reason.as_str()
            );
        }
        let counts = sinter::collect::excluded_counts(&o.notes);
        if !counts.is_empty() {
            let total: usize = counts.iter().map(|(_, c)| c).sum();
            let parts: Vec<String> = counts.iter().map(|(r, c)| format!("{r} {c}")).collect();
            eprintln!(
                "sinter: discover: excluded {} entries in all ({})",
                total,
                parts.join(", ")
            );
        }
        for l in &o.preview {
            println!(
                "preview: {} {} {} {} {}",
                l.kind,
                l.size,
                l.class.as_str(),
                l.decision,
                sanitize_line(&l.path)
            );
        }
        if !o.preview.is_empty() || o.artifact.is_none() {
            println!("preview: content checks run at collection; nothing was read or written");
        }
        if let Some(art) = &o.artifact {
            println!(
                "discover: encrypted artifact {} written (artifact id {}, ciphertext sha256 {})",
                sanitize_line(&art.path.display().to_string()),
                art.artifact_id,
                art.ciphertext_sha256
            );
            if let Some(e) = &art.sidecar_error {
                eprintln!("sinter: discover: warning: {}", sanitize_line(e));
            }
        }
        exit = exit.max(o.exit);
    }
    for u in &all.discovery.unsupported {
        eprintln!(
            "sinter: discover: unsupported {} {}: {}",
            u.kind,
            sanitize_line(&u.key),
            u.reason
        );
    }
    for w in &all.discovery.warnings {
        eprintln!("sinter: discover: warning: {}", sanitize_line(w));
    }
    if let Some(p) = &all.published {
        println!(
            "discover: {} candidate resources written to {} (provenance {}); not applied, review before use",
            all.discovery.resources.len(),
            sanitize_line(&p.recipe.display().to_string()),
            sanitize_line(&p.provenance.display().to_string())
        );
    }
    if let Some(p) = &all.snapshot {
        println!(
            "discover: snapshot written to {}",
            sanitize_line(&p.display().to_string())
        );
    }
    if let Some(p) = &all.procedure {
        println!(
            "discover: procedure written to {}",
            sanitize_line(&p.display().to_string())
        );
    }
    if let Some(p) = &all.inventory_candidate {
        println!(
            "discover: inventory candidate written to {}; not used automatically, review before use",
            sanitize_line(&p.display().to_string())
        );
    }
    Ok(exit)
}

fn approvals_command(a: ApprovalsArgs) -> Result<u8, SinterError> {
    match a.command {
        ApprovalsCommand::List => {
            let store = sinter::risk::approval::Store::default_location()?;
            let ledger = store.ledger_lines()?;
            for (rec, state) in store.list()? {
                let id = rec["approval_id"].as_str().unwrap_or("?");
                let finished = ledger.iter().any(|l| {
                    l["approval_id"] == id
                        && matches!(
                            l["event"].as_str(),
                            Some("applied" | "failed" | "indeterminate" | "mismatch")
                        )
                });
                let state = if state == "used" && !finished {
                    "used (interrupted: state unknown)"
                } else {
                    state
                };
                println!(
                    "{} host={} {}",
                    id,
                    sanitize_line(rec["host"].as_str().unwrap_or("?")),
                    state
                );
            }
            Ok(0)
        }
    }
}

/// What an approval binds of the variables (DESIGN §43.4, v1.18.0 LOW-3
/// stage 1): the environment and keyed digests of every variable of the
/// host's execution (recipe defaults, bundle `vars`, every variables and
/// environment file, `--var`; used or not) and of the files consulted, so
/// an approval made for one environment or one set of values never applies
/// another. Always bound, whatever options the run uses; an execution
/// without variables binds the empty set.
fn approval_vars(
    a: &TargetArgs,
    key: &[u8],
    host: &str,
    model: &Model,
) -> Result<serde_json::Value, SinterError> {
    let env = a.exec.resolved.environment.as_deref();
    sinter::varsresolve::approval_binding(
        key,
        env,
        host,
        &model.vars,
        &model.var_schemas,
        &model.absent_vars,
        &model.var_files,
    )
    .map_err(|e| {
        SinterError::schema(format!(
            "host {}: the variables cannot be bound to an approval: {}",
            host, e
        ))
    })
}

/// Design §11.7 on a local approval path: refuse (exit 2) a model that
/// references a volatile fact or a name that is not a fact, and (SR1, S2-4
/// and S2-11) a controller file an approval path cannot use: every template
/// body and `file` source of the model is read here, once, before any
/// contact (missing, not a regular file, over a limit, changed while read,
/// or a symbolic link refuses). The re-plan and the apply of this run then
/// use these very bytes. Nothing has been contacted.
fn approval_path_check(host: &str, model: &Model, untouched: &str) -> Result<(), SinterError> {
    let mut refused =
        sinter::facts::approval_path_refusals(model, sinter::facts::ApprovalPath::Local);
    refused.extend(model.controller_file_refusals());
    if refused.is_empty() {
        return Ok(());
    }
    Err(SinterError::schema(format!(
        "host {}: this recipe cannot be used with an approval yet: {}; {} and no host was contacted",
        host,
        refused.join("; "),
        untouched
    )))
}

/// v1.18.0 MIG-BACKUP-SAFETY: for each host, the declared backups of every
/// recipe it runs against the secrets every recipe it runs writes. In a
/// bundle an earlier recipe's backup runs before a later recipe's resources,
/// so on the next apply it would copy what the later recipe wrote. Refused
/// for plan and apply before any host is contacted (audit takes no backup).
/// Each recipe on its own is also checked by the engine. `skipped` holds the
/// secrets of recipes left out with --skip-recipe that count for every host;
/// `skipped_by_host` (a variables-file run) those frozen for each host.
fn backup_secret_gate(
    phase: Phase,
    units: &[RecipeUnit],
    executions: &[Execution],
    execs: &[(String, Model)],
    skipped: &[sinter::backup::SecretWrite],
    skipped_by_host: Option<&BTreeMap<String, Vec<sinter::backup::SecretWrite>>>,
) -> Result<(), SinterError> {
    if phase == Phase::Audit {
        return Ok(());
    }
    let mut by_host: BTreeMap<&str, Vec<(usize, &Model)>> = BTreeMap::new();
    for (ex, (host, model)) in executions.iter().zip(execs) {
        by_host
            .entry(host.as_str())
            .or_default()
            .push((ex.unit, model));
    }
    for (host, models) in by_host {
        let secrets: Vec<sinter::backup::SecretWrite> = models
            .iter()
            .flat_map(|(_, m)| m.secret_writes.iter().cloned())
            .chain(skipped.iter().cloned())
            .chain(
                skipped_by_host
                    .and_then(|m| m.get(host))
                    .into_iter()
                    .flatten()
                    .cloned(),
            )
            .collect();
        for (unit, m) in &models {
            let enc = m.backup_encryption();
            if let Some(msg) = sinter::backup::backup_conflict(&m.backups, &secrets, &enc) {
                let label = units.get(*unit).map_or("?", |u| u.label.as_str());
                return Err(SinterError::schema(format!(
                    "{} @ {}: {}; no host was contacted",
                    sanitize_line(label),
                    sanitize_line(host),
                    msg
                )));
            }
        }
    }
    Ok(())
}

/// v1.22.0 (DESIGN §1.6): the rules `--accept-risk` enables for this run.
/// A usage error (exit 2) for audit and for an unknown rule id.
fn accept_risk_flags(
    phase: Phase,
    a: &TargetArgs,
) -> Result<std::collections::BTreeSet<sinter::allowance::RiskRule>, SinterError> {
    if phase == Phase::Audit && !a.accept_risk.is_empty() {
        return Err(SinterError::schema(
            "--accept-risk is for plan and apply; audit only observes and never needs an \
             allowance",
        ));
    }
    sinter::allowance::parse_flags(&a.accept_risk)
}

/// v1.22.0 P2D-F04: `--require-target-tools` is for apply (exit 2 elsewhere).
fn require_target_tools_flag(phase: Phase, a: &TargetArgs) -> Result<(), SinterError> {
    if a.require_target_tools && phase != Phase::Apply {
        return Err(SinterError::schema(
            "--require-target-tools is for apply; plan and audit change nothing and say in a note \
             which program is missing on the target",
        ));
    }
    Ok(())
}

/// `--require-target-tools` of an apply with several executions: every host
/// is checked (read-only) before any of them is changed, so the run stops
/// before its first change and not only before that of the execution that
/// needs the program. An earlier recipe that is sure to install the package
/// on a host counts for the later recipes on that host. A host that cannot
/// be checked stops the run too. Each execution checks its own host again.
fn target_tools_gate(
    a: &TargetArgs,
    units: &[RecipeUnit],
    executions: &[(usize, Target, Model)],
) -> Result<(), SinterError> {
    let mut refusals = Vec::new();
    // Per host: whether it has nothing more to check.
    let mut settled: BTreeMap<String, bool> = BTreeMap::new();
    for (unit, target, model) in executions {
        if settled.get(&target.name).copied().unwrap_or(false) {
            continue;
        }
        let what = format!("{} @ {}", units[*unit].label, target.name);
        let opts = RunOptions {
            mode: Mode::Plan,
            sudo: a.exec.sudo,
            target: target.spec.clone(),
            verbose: false,
            fault: None,
            fake_target: test_fake_target(),
        };
        let mut engine = Engine::new(model.clone(), opts).map_err(|e| SinterError {
            message: format!(
                "--require-target-tools: [{}] the target could not be checked, so nothing was \
                 changed on any host: {}",
                what, e.message
            ),
            ..e
        })?;
        let r = engine.required_tools(false)?;
        // Once the program is there, or is sure to be installed by this
        // recipe, the later recipes on this host have it.
        settled.insert(target.name.clone(), engine.has_target_tools() || r.installs);
        if let Some(why) = r.refusal {
            refusals.push(format!("[{}] {}", what, why));
        }
    }
    if refusals.is_empty() {
        return Ok(());
    }
    Err(SinterError::connect(format!(
        "{}; no host was changed",
        refusals.join("; ")
    )))
}

/// Connection-risk control before any contact (DESIGN §43.2, §43.4): the
/// static gate for every execution, and, for apply, the approvals: each
/// checked (with the variables they bind), then all spent. Audit is not
/// gated (it never mutates).
fn risk_gate(phase: Phase, a: &TargetArgs, execs: &[(String, Model)]) -> Result<(), SinterError> {
    if phase == Phase::Audit {
        if a.approval_request.is_some() || !a.approvals.is_empty() {
            return Err(SinterError::schema(
                "--approval-request and --approval are for plan and apply",
            ));
        }
        return Ok(());
    }
    if phase == Phase::Plan && !a.approvals.is_empty() {
        return Err(SinterError::schema(
            "--approval is for apply; plan never needs an approval",
        ));
    }
    if phase == Phase::Apply && a.approval_request.is_some() {
        return Err(SinterError::schema("--approval-request is for plan"));
    }
    if a.management_path.is_some() && a.exec.host.is_none() {
        return Err(SinterError::schema(
            "--management-path needs --host (inventory hosts declare it with management_path: loopback)",
        ));
    }
    if a.risk_run.get().is_some() {
        return Ok(());
    }
    // Design §11.7 (F1 + F4): a plan that writes an approval request may not
    // use what an approval path does not accept yet. Before any contact.
    if phase == Phase::Plan && a.approval_request.is_some() {
        for (host, model) in execs {
            approval_path_check(host, model, "no approval request was written")?;
        }
    }
    let mut records: std::collections::BTreeMap<String, serde_json::Value> = Default::default();
    let store = if phase == Phase::Apply && !a.approvals.is_empty() {
        let st = sinter::risk::approval::Store::default_location()?;
        for id in &a.approvals {
            let rec = st.load(id)?;
            let h = rec["host"].as_str().unwrap_or("").to_string();
            if records.insert(h.clone(), rec).is_some() {
                return Err(SinterError::schema(format!(
                    "more than one approval for host {}",
                    h
                )));
            }
        }
        Some(st)
    } else {
        None
    };
    let open: Vec<_> = execs
        .iter()
        .filter(|(h, _)| !records.contains_key(h))
        .collect();
    let auto = phase == Phase::Apply && approval_setting(a, &open)?;
    for (host, model) in execs {
        // In the mode auto the apply gets its approval itself, later and per
        // execution ([`own_approval`]); everything else is refused here as ever.
        let own = auto && !records.contains_key(host);
        let approved: Option<std::collections::BTreeSet<String>> = if own {
            let (always, _) = approval_needs(model).map_err(|e| SinterError {
                message: format!("host {}: {}", host, e.message),
                ..e
            })?;
            if !always.is_empty() {
                approval_path_check(host, model, "no approval was used")?;
            }
            Some(always)
        } else if phase == Phase::Apply {
            Some(
                records
                    .get(host)
                    .and_then(|r| r["resources"].as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
            )
        } else {
            None
        };
        sinter::risk::static_gate(model, approved.as_ref()).map_err(|e| SinterError {
            message: format!("host {}: {}", host, e.message),
            ..e
        })?;
    }
    // Design §11.7: the same refusal for every host that runs with an
    // approval, before an approval is spent and before any contact.
    for (host, model) in execs {
        if records.contains_key(host) {
            approval_path_check(host, model, "no approval was used")?;
        }
    }
    // The approved variables are this run's (DESIGN §43.4): checked before an
    // approval is spent and before any host is contacted.
    if let Some(st) = &store {
        let key = st.key()?;
        for (host, model) in execs {
            // A host without an approval needs none (§43.2 decided that).
            let Some(rec) = records.get(host) else {
                continue;
            };
            let want = approval_vars(a, &key, host, model)?;
            // `load` checked the record's binding; this run's is built here.
            if want != rec["vars"] {
                return Err(SinterError::schema(format!(
                    "approval_vars_mismatch: host {}: the approval was made for other variables or another environment than this run resolves ({}); no host was contacted and no approval was used; a variable's source is bound too (a --var that repeats the recipe default is a different source than the default), so make a new plan with --approval-request and approve it again",
                    host,
                    sinter::varsresolve::binding_mismatch(
                        &rec["vars"],
                        &want,
                        &model
                            .vars
                            .values()
                            .filter(|v| v.sensitive)
                            .map(|v| v.name.clone())
                            .collect()
                    )
                )));
            }
        }
    }
    let used = match store {
        Some(st) => {
            let hosts: std::collections::BTreeSet<String> =
                execs.iter().map(|(h, _)| h.clone()).collect();
            st.use_for_run(&a.approvals, &hosts)?
        }
        None => Default::default(),
    };
    let _ = a.risk_run.set(used);
    Ok(())
}

/// Settle the approval mode of an apply before any host is contacted, and say
/// it in one line of text output (JSON has it as a field). Asked for only when it
/// matters: `--mode` or the project file names one, or a resource may need an
/// approval that was not given; `open` are the executions without one.
/// Returns whether it is `auto`.
fn approval_setting(a: &TargetArgs, open: &[&(String, Model)]) -> Result<bool, SinterError> {
    use sinter::approval_mode::{effective, Mode, Source};
    let in_project = a
        .exec
        .resolved
        .project
        .as_ref()
        .is_some_and(|p| p.approval_mode.is_some());
    let needed = open
        .iter()
        // What the gate refuses anyway is refused by the gate, not here.
        .any(|(_, m)| approval_needs(m).is_ok_and(|(_, any)| any));
    if a.mode.is_none() && !in_project && !needed {
        return Ok(false);
    }
    let eff = effective(
        a.mode.as_deref(),
        a.exec.config.as_deref(),
        a.exec.no_config,
    )?;
    let auto = eff.mode == Mode::Auto;
    // Quiet only for what nobody chose for this run: the default, and a setting
    // of the user's own that lets nothing pass.
    let shown = auto || matches!(eff.source, Source::CommandLine | Source::Project(_));
    if shown && a.format == "text" {
        println!("{}", sanitize_line(&eff.line()));
    }
    let _ = a.approval_setting.set(eff);
    Ok(auto)
}

/// The CLI never runs against a scripted target; unit tests of this file do.
#[cfg(not(test))]
fn test_fake_target() -> Option<sinter::executor::FakeTarget> {
    None
}

#[cfg(test)]
fn test_fake_target() -> Option<sinter::executor::FakeTarget> {
    tests::FAKE_TARGETS.with(|f| f.borrow_mut().pop_front())
}

/// Apply fail-fast rule: during apply, any execution that does not exit 0
/// (validation 2, connection/capability 3, plan 4, apply or backup failure
/// 5, indeterminate 6) stops the sequence; every later execution is
/// reported `not_run` and never contacted. plan and audit never stop.
fn stops_remaining(phase: Phase, code: u8) -> bool {
    phase == Phase::Apply && code != 0
}

/// Rank execution exit codes for the aggregate: indeterminate first, then
/// apply failure, plan failure, connection, validation, drift, success.
fn severity(code: u8) -> u8 {
    match code {
        6 => 7,
        5 => 6,
        4 => 5,
        3 => 4,
        2 => 3,
        7 => 2,
        8 => 1,
        0 => 0,
        _ => 1,
    }
}

fn kind_label(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::Schema => "schema",
        ErrorKind::Connect => "connect",
        ErrorKind::Plan => "plan",
        ErrorKind::Apply => "apply",
        ErrorKind::Indeterminate => "indeterminate",
        ErrorKind::Unknown => "unknown",
    }
}

/// The error of one execution in JSON documents.
fn execution_error_json(e: &SinterError) -> serde_json::Value {
    let mut v =
        serde_json::json!({ "error": { "kind": kind_label(e.kind), "message": e.message } });
    if let Some(c) = e.code {
        v["error"]["code"] = serde_json::json!(c);
    }
    v
}

/// The one document of `audit --format junit`.
fn print_junit(executions: &[junit::Execution], a: &TargetArgs) {
    let excluded = a.exec.skips().map(|s| s.summary_line("audit", false));
    print!(
        "{}",
        junit::render(executions, a.audit_strict, excluded.as_deref())
    );
}

fn parse_format(s: &str) -> Result<OutputFormat, SinterError> {
    match s {
        "text" => Ok(OutputFormat::Text),
        "json" => Ok(OutputFormat::Json),
        other => Err(SinterError::schema(format!(
            "unsupported output format: {} (expected text or json)",
            other
        ))),
    }
}

fn io_error(e: std::io::Error) -> SinterError {
    SinterError::apply(format!("output error: {}", e))
}

fn aggregate_label(status: sinter::engine::AggregateStatus) -> &'static str {
    use sinter::engine::AggregateStatus::*;
    match status {
        Success => "success",
        PlanError => "plan_error",
        ApplyFailed => "apply_failed",
        Indeterminate => "indeterminate",
    }
}

fn report_status_code(status: &sinter::engine::AggregateStatus) -> u8 {
    use sinter::engine::AggregateStatus::*;
    match status {
        Success => 0,
        PlanError => ErrorKind::Plan.exit_code() as u8,
        ApplyFailed => ErrorKind::Apply.exit_code() as u8,
        Indeterminate => ErrorKind::Indeterminate.exit_code() as u8,
    }
}

#[cfg(test)]
mod output_levels_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_confirmation_value_is_labelled_and_still_typed() {
        let d = "0123456789abcdef".to_string() + &"f".repeat(48);
        let line = confirmation_line("content digest", &d);
        assert_eq!(
            line,
            "confirmation value: 0123456789abcdef (the first 16 hex digits of the content digest shown in full above)\n"
        );
        // Showing it confirms nothing: only the exact 16 digits do.
        assert!(confirms("0123456789abcdef\n", &d));
        assert!(confirms("  0123456789abcdef  ", &d));
        for wrong in ["", "0123456789abcde", "0123456789ABCDEF", &d, "yes"] {
            assert!(!confirms(wrong, &d), "{wrong:?}");
        }
        // A digest too short to have a confirmation value can never match.
        assert_eq!(confirmation_line("content digest", "abc"), "");
        assert!(!confirms("abc", "abc"));
        assert!(!confirms("", ""));
    }

    #[test]
    fn an_explicit_format_is_noted_so_that_a_project_default_yields() {
        use clap::{CommandFactory, FromArgMatches};
        let given = |argv: &[&str]| -> bool {
            let m = Cli::command().try_get_matches_from(argv).unwrap();
            let mut cli = Cli::from_arg_matches(&m).unwrap();
            mark_given(&mut cli, &m);
            match cli.command {
                Command::Validate(a) => a.format_given,
                Command::Plan(a) | Command::Apply(a) => a.format_given,
                Command::Audit(a) => a.target.format_given,
                Command::Vars(VarsArgs {
                    command: VarsCommand::Explain(a),
                }) => a.format_given,
                _ => panic!("{argv:?}"),
            }
        };
        for phase in ["validate", "plan", "apply", "audit"] {
            assert!(!given(&["sinter", phase, "r.yaml"]), "{phase}");
            assert!(
                given(&["sinter", phase, "r.yaml", "--format", "text"]),
                "{phase}"
            );
            assert!(
                given(&["sinter", phase, "r.yaml", "--format=json"]),
                "{phase}"
            );
        }
        assert!(!given(&["sinter", "vars", "explain", "r.yaml"]));
        assert!(given(&[
            "sinter", "vars", "explain", "r.yaml", "--format", "text"
        ]));
    }

    #[test]
    fn strict_audit_policy_preserves_status_and_prioritizes_errors_and_drift() {
        use sinter::audit::{AuditResourceResult, AuditResourceStatus as S, AuditSummary};
        for (statuses, default, strict) in [
            (vec![S::Compliant], 0, 0),
            (vec![S::NotAuditable], 0, 8),
            (vec![S::NotAuditable, S::NotAuditable], 0, 8),
            (vec![S::NotApplicable], 0, 0),
            (vec![S::Drift, S::NotAuditable], 7, 7),
            (vec![S::Error, S::NotAuditable], 6, 6),
            (vec![S::Error, S::Drift, S::NotAuditable], 6, 6),
        ] {
            let resources: Vec<_> = statuses
                .iter()
                .enumerate()
                .map(|(i, status)| AuditResourceResult {
                    id: format!("r{i}"),
                    type_: "command".into(),
                    origin: "test".into(),
                    status: *status,
                    sensitive: false,
                    details: vec![],
                    loop_index: None,
                    reason: None,
                    name: None,
                    seen: None,
                    want: None,
                })
                .collect();
            let summary = AuditSummary::from_results(&resources);
            let outcome = Outcome::Audit(AuditReport {
                target_notices: Vec::new(),
                checks: Vec::new(),
                resources,
                summary,
                commands: vec![],
                facts: None,
            });
            assert_eq!(outcome.policy_exit_code(false), default);
            assert_eq!(outcome.policy_exit_code(true), strict);
            let json = outcome.json(Phase::Audit, false);
            assert_eq!(json["summary"]["not_auditable"], summary.not_auditable);
            if let Outcome::Audit(ref report) = outcome {
                assert_eq!(json, audit_report_json(report));
            }
            let strict_json = outcome.json(Phase::Audit, true);
            assert_eq!(strict_json["audit_policy"]["mode"], "strict");
            assert_eq!(strict_json["audit_policy"]["effective_exit_code"], strict);
        }
        assert!(
            severity(6) > severity(7) && severity(7) > severity(8) && severity(8) > severity(0)
        );
    }

    #[test]
    fn detail_has_two_levels_in_audit_plan_and_apply() {
        for (given, want) in [
            (&[][..], 0),
            (&["--detail"], 1),
            (&["-d"], 1),
            (&["--full-detail"], 2),
            (&["-dd"], 2),
            (&["-d", "-d"], 2),
            (&["--detail", "--detail"], 2),
            (&["-ddd"], 2),
            // The fuller one wins, in either order.
            (&["--detail", "--full-detail"], 2),
            (&["--full-detail", "-d"], 2),
        ] {
            for command in ["audit", "plan", "apply"] {
                let mut line = vec!["sinter", command, "r.yaml"];
                line.extend(given);
                let a = match Cli::try_parse_from(&line).unwrap().command {
                    Command::Audit(a) => a.target,
                    Command::Plan(a) | Command::Apply(a) => a,
                    _ => panic!("{line:?}"),
                };
                assert_eq!(a.level(), want, "{line:?}");
            }
        }
        for o in ["--detail", "-d", "-dd", "--full-detail"] {
            assert!(Cli::try_parse_from(["sinter", "validate", "r.yaml", o]).is_err());
        }
    }

    #[test]
    fn audit_policy_is_audit_only_and_rejects_invalid_modes() {
        assert!(Cli::try_parse_from([
            "sinter",
            "audit",
            "recipe.yaml",
            "--audit-policy",
            "strict"
        ])
        .is_ok());
        for command in ["plan", "apply", "validate"] {
            assert!(Cli::try_parse_from([
                "sinter",
                command,
                "recipe.yaml",
                "--audit-policy",
                "strict"
            ])
            .is_err());
        }
        assert!(Cli::try_parse_from([
            "sinter",
            "audit",
            "recipe.yaml",
            "--audit-policy",
            "scoped"
        ])
        .is_err());
    }

    thread_local! {
        /// Test hook (SR1): run between the re-plan and the apply engine of
        /// an approval path, once.
        pub(super) static BETWEEN_REPLAN_AND_APPLY: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            std::cell::RefCell::new(None);
        /// Scripted targets for [`execute`], one per execution, in order
        /// (compiled in tests only).
        pub(super) static FAKE_TARGETS: std::cell::RefCell<std::collections::VecDeque<sinter::executor::FakeTarget>> =
            const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
        /// `recipe@host:id`, whether it is unknown, and its reason and notes,
        /// for every resource result of a plan or apply (tests only).
        pub(super) static RUN_RESULTS: std::cell::RefCell<Vec<(String, bool, String)>> =
            const { std::cell::RefCell::new(Vec::new()) };
        /// Every model [`execute`] received, in order (compiled in tests only).
        pub(super) static EXECUTED_MODELS: std::cell::RefCell<Vec<Model>> =
            const { std::cell::RefCell::new(Vec::new()) };
        /// Corrupts the frozen models of a variables-file run right after
        /// they are bound, to prove a mismatch stops the run (tests only).
        static TAMPER: std::cell::Cell<Option<Tamper>> =
            const { std::cell::Cell::new(None) };
    }

    /// Corrupts a run's frozen models (may add or remove some, so a `Vec`).
    type Tamper = fn(&mut Vec<FrozenExecution>);

    /// Corrupts an inventory run's executions (may add or remove some).
    type ExecTamper = fn(&mut Vec<Execution>);

    thread_local! {
        /// Corrupts the executions of an inventory run right before they are
        /// checked against `--limit`, to prove the check stops the run
        /// (tests only).
        static EXEC_TAMPER: std::cell::Cell<Option<ExecTamper>> =
            const { std::cell::Cell::new(None) };
        /// Every host whose SSH configuration was about to be evaluated
        /// (`ssh -G` runs right after), in order (tests only).
        pub(super) static RESOLVING: std::cell::RefCell<Vec<String>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    pub(super) fn resolving(host: &str) {
        RESOLVING.with(|r| r.borrow_mut().push(host.to_string()));
    }

    pub(super) fn tamper_executions(executions: &mut Vec<Execution>) {
        if let Some(f) = EXEC_TAMPER.with(std::cell::Cell::get) {
            f(executions);
        }
    }

    pub(super) fn tamper_frozen(frozen: &mut Vec<FrozenExecution>) {
        if let Some(f) = TAMPER.with(std::cell::Cell::get) {
            f(frozen);
        }
    }

    // -----------------------------------------------------------------------
    // WP-PROGRESS S3: the real `run_phase_with` wiring, driven in-process.
    //
    // Each execution runs against a scripted target (`FAKE_TARGETS`); the
    // consumer records every session's stream. What a session streams is the
    // contract here; what reaches stdout/stderr is proven by the binary-level
    // tests in `tests/progress_cli_output.rs`.
    // -----------------------------------------------------------------------

    use sinter::executor::FakeTarget;
    use sinter::progress::{validate_stream, ProgressEvent, Stage};
    use sinter::progress_session::{ProgressConsumer, ProgressMode};
    use std::sync::Mutex;

    type Stream = Arc<Mutex<Vec<ProgressEvent>>>;

    struct Rec(Stream);

    impl ProgressConsumer for Rec {
        fn consume(&mut self, event: &ProgressEvent) {
            self.0.lock().unwrap().push(event.clone());
        }
    }

    struct Wiring {
        streams: Arc<Mutex<Vec<Stream>>>,
        infos: Arc<Mutex<Vec<SessionInfo>>>,
        opts: ProgressOptions,
    }

    fn wiring(mode: ProgressMode) -> Wiring {
        let streams: Arc<Mutex<Vec<Stream>>> = Arc::default();
        let infos: Arc<Mutex<Vec<SessionInfo>>> = Arc::default();
        let (s, i) = (streams.clone(), infos.clone());
        let opts = ProgressOptions::new(mode).with_consumer_factory(Arc::new(move |info| {
            i.lock().unwrap().push(*info);
            let stream: Stream = Arc::default();
            s.lock().unwrap().push(stream.clone());
            Box::new(Rec(stream))
        }));
        Wiring {
            streams,
            infos,
            opts,
        }
    }

    impl Wiring {
        fn streams(&self) -> Vec<Vec<String>> {
            self.streams
                .lock()
                .unwrap()
                .iter()
                .map(|s| {
                    let ev = s.lock().unwrap().clone();
                    validate_stream(&ev).unwrap_or_else(|e| panic!("{e}: {ev:#?}"));
                    shape(&ev)
                })
                .collect()
        }
    }

    fn shape(events: &[ProgressEvent]) -> Vec<String> {
        events
            .iter()
            .map(|e| match e {
                ProgressEvent::RunStarted { command } => format!("run start {command:?}"),
                ProgressEvent::RunEnded { outcome } => format!("run end {outcome:?}"),
                ProgressEvent::StageStarted { stage, total } => {
                    format!("{} start {total:?}", stage.label())
                }
                ProgressEvent::Progress { stage, done, .. } if *stage == Stage::Resolve => {
                    format!("resolve item {done}")
                }
                ProgressEvent::Progress { .. } => "item".to_string(),
                ProgressEvent::StageEnded {
                    stage,
                    outcome,
                    done,
                } => format!("{} end {outcome:?} {done}", stage.label()),
                _ => "other".to_string(),
            })
            .collect()
    }

    fn target_args(phase: Phase, argv: &[&str]) -> TargetArgs {
        let mut full = vec!["sinter", phase.name()];
        full.extend_from_slice(argv);
        match Cli::try_parse_from(full).unwrap().command {
            Command::Plan(a) | Command::Apply(a) => a,
            Command::Audit(mut a) => {
                a.settle();
                a.target
            }
            _ => unreachable!(),
        }
    }

    fn base() -> FakeTarget {
        FakeTarget::ubuntu2404()
            .with_fake_fs()
            .with_fs_dir("/etc/perf")
    }

    /// Run the real wiring. `targets` are consumed one per execution.
    fn drive(
        phase: Phase,
        argv: &[&str],
        w: &Wiring,
        targets: Vec<FakeTarget>,
    ) -> Result<u8, SinterError> {
        let a = target_args(phase, argv);
        let format = parse_format(&a.format).unwrap();
        FAKE_TARGETS.with(|f| *f.borrow_mut() = targets.into());
        let r = run_phase_with(phase, &a, format, &w.opts);
        FAKE_TARGETS.with(|f| f.borrow_mut().clear());
        r
    }

    #[test]
    fn strict_audit_wiring_keeps_default_and_never_dispatches_command() {
        let dir = fixture();
        let recipe = write(&dir, "command.yaml", "version: 1\nresources:\n  - id: c\n    type: command\n    with:\n      program: /usr/bin/synthetic-audit-sentinel\n");
        let w = wiring(ProgressMode::Disabled);
        assert_eq!(
            drive(
                Phase::Audit,
                &[&recipe, "--format", "json"],
                &w,
                vec![base()]
            )
            .unwrap(),
            0
        );
        assert_eq!(
            drive(
                Phase::Audit,
                &[&recipe, "--format", "json", "--audit-policy", "strict"],
                &w,
                vec![base()]
            )
            .unwrap(),
            8
        );
    }

    // ---- Plan and audit of a bundle on a host nothing is applied to yet
    // (DESIGN §49.1, §49.2) -------------------------------------------------

    const PG_PACKAGE: &str = "version: 1\nresources:\n  - id: server\n    type: package\n    with:\n      name: postgresql-server\n      state: present\n      creates_accounts:\n        users: [postgres]\n        groups: [postgres]\n";
    const PG_PACKAGE_PLAIN: &str = "version: 1\nresources:\n  - id: server\n    type: package\n    with:\n      name: postgresql-server\n      state: present\n";
    const PG_DIRECTORY: &str = "version: 1\nresources:\n  - id: conf_d\n    type: directory\n    with:\n      path: /var/lib/pgsql/data/conf.d\n      owner: postgres\n      group: postgres\n      mode: \"0700\"\n";
    const PG_CONFIG: &str = "version: 1\nresources:\n  - id: site\n    type: file\n    with:\n      path: /var/lib/pgsql/data/conf.d/90-site.conf\n      content: \"shared_buffers = 256MB\\n\"\n      owner: postgres\n      group: postgres\n      mode: \"0600\"\n";
    const PG_SERVICE: &str = "version: 1\nresources:\n  - id: db\n    type: service\n    with:\n      name: postgresql\n      state: running\n      enabled: true\n";

    /// `recipe@host:id`, unknown, reason and notes (see `RUN_RESULTS`).
    type ResultRow = (String, bool, String);

    fn fresh_el9() -> FakeTarget {
        FakeTarget::rocky9().with_fake_fs().as_root()
    }

    fn pg_bundle(dir: &tempfile::TempDir, package: &str) -> String {
        write(dir, "03_package.yaml", package);
        write(dir, "04_directory.yaml", PG_DIRECTORY);
        write(dir, "05_config.yaml", PG_CONFIG);
        write(dir, "07_service.yaml", PG_SERVICE);
        write(
            dir,
            "site.yaml",
            "version: 1\nrecipes: [03_package.yaml, 04_directory.yaml, 05_config.yaml, 07_service.yaml]\n",
        )
    }

    fn drive_results(
        phase: Phase,
        argv: &[&str],
        targets: Vec<FakeTarget>,
    ) -> (Result<u8, SinterError>, Vec<ResultRow>) {
        RUN_RESULTS.with(|r| r.borrow_mut().clear());
        let w = wiring(ProgressMode::Disabled);
        let code = drive(phase, argv, &w, targets);
        (code, RUN_RESULTS.with(|r| r.borrow_mut().split_off(0)))
    }

    fn result<'a>(rows: &'a [ResultRow], key: &str) -> &'a ResultRow {
        rows.iter()
            .find(|r| r.0 == key)
            .unwrap_or_else(|| panic!("no result {key} in {rows:?}"))
    }

    #[test]
    fn a_bundle_plans_on_a_fresh_host_what_its_earlier_recipes_create() {
        let dir = fixture();
        let bundle = pg_bundle(&dir, PG_PACKAGE);
        let (code, rows) = drive_results(
            Phase::Plan,
            &[&bundle, "--format", "json"],
            vec![fresh_el9(), fresh_el9(), fresh_el9(), fresh_el9()],
        );
        assert_eq!(code.unwrap(), 0, "{rows:?}");
        // The package is a plain planned change; everything after it is
        // decided at apply, and says which earlier resource it waits for.
        assert!(!result(&rows, "03_package@localhost:server").1);
        let d = result(&rows, "04_directory@localhost:conf_d");
        assert!(d.1, "{d:?}");
        assert!(d.2.contains("server (recipe 03_package)"), "{d:?}");
        let f = result(&rows, "05_config@localhost:site");
        assert!(f.1, "{f:?}");
        let s = result(&rows, "07_service@localhost:db");
        assert!(s.1, "{s:?}");
        assert!(
            s.2.contains("server (recipe 03_package) is planned to be installed first"),
            "{s:?}"
        );
    }

    /// The same bundle when the accounts exist already (RC 3, acceptance
    /// v116-pg-plan): nothing is deferred for an account, so the directory
    /// and the file below the package's data directory are decided changes
    /// whose parent path check waits for apply (a note, not unknown). The
    /// unit still waits for the package.
    #[test]
    fn with_existing_accounts_only_the_parent_check_waits_for_the_package() {
        let dir = fixture();
        let bundle = pg_bundle(&dir, PG_PACKAGE);
        let host = || {
            fresh_el9().with_group("postgres", 26).with_user(
                "postgres",
                26,
                26,
                "/var/lib/pgsql",
                "/bin/bash",
            )
        };
        let (code, rows) = drive_results(
            Phase::Plan,
            &[&bundle, "--format", "json"],
            vec![host(), host(), host(), host()],
        );
        assert_eq!(code.unwrap(), 0, "{rows:?}");
        for id in ["04_directory@localhost:conf_d", "05_config@localhost:site"] {
            let r = result(&rows, id);
            assert!(!r.1, "{r:?}");
            assert!(r.2.contains("parent path check deferred to apply"), "{r:?}");
        }
        assert!(result(&rows, "07_service@localhost:db").1);
    }

    #[test]
    fn without_creates_accounts_a_package_created_account_is_still_a_plan_error() {
        // DESIGN §14: an account is never guessed from a package. The error
        // names the two supported ways.
        let dir = fixture();
        let bundle = pg_bundle(&dir, PG_PACKAGE_PLAIN);
        RUN_RESULTS.with(|r| r.borrow_mut().clear());
        let (code, _) = drive_results(
            Phase::Plan,
            &[&bundle, "--format", "json"],
            vec![fresh_el9(), fresh_el9(), fresh_el9(), fresh_el9()],
        );
        assert_eq!(code.unwrap(), 4);
    }

    #[test]
    fn a_later_recipe_alone_is_not_deferred() {
        // Nothing is carried into a recipe that is planned on its own.
        let dir = fixture();
        pg_bundle(&dir, PG_PACKAGE);
        for recipe in ["04_directory.yaml", "07_service.yaml"] {
            let path = dir.path().join(recipe).to_string_lossy().into_owned();
            let (code, _) =
                drive_results(Phase::Plan, &[&path, "--format", "json"], vec![fresh_el9()]);
            let code = match code {
                Ok(c) => c,
                Err(e) => e.kind.exit_code() as u8,
            };
            assert_eq!(code, 4, "{recipe}");
        }
    }

    #[test]
    fn an_installed_package_defers_nothing() {
        // The package is already installed, so apply will not create the
        // account or the unit: what is missing stays a plan error.
        let dir = fixture();
        let bundle = pg_bundle(&dir, PG_PACKAGE);
        let installed = || fresh_el9().with_package("postgresql-server");
        let (code, rows) = drive_results(
            Phase::Plan,
            &[&bundle, "--format", "json"],
            vec![installed(), installed(), installed(), installed()],
        );
        assert_eq!(code.unwrap(), 4, "{rows:?}");
    }

    #[test]
    fn what_one_host_plans_is_not_carried_to_another_host() {
        let dir = fixture();
        let kh = write(&dir, "known_hosts", "");
        let inv = write(
            &dir,
            "hosts.yaml",
            &format!(
                "hosts:\n  db01:\n    address: 127.0.0.1\n    port: 20101\n    user: root\n    known_hosts: {kh}\n  db02:\n    address: 127.0.0.1\n    port: 20102\n    user: root\n    known_hosts: {kh}\ngroups:\n  db:\n    hosts: [db01, db02]\n"
            ),
        );
        let targets = "targets:\n  groups: [db]\n";
        let with_targets =
            |body: &str| body.replacen("version: 1\n", &format!("version: 1\n{targets}"), 1);
        write(&dir, "03_package.yaml", &with_targets(PG_PACKAGE));
        write(&dir, "04_directory.yaml", &with_targets(PG_DIRECTORY));
        let bundle = write(
            &dir,
            "site.yaml",
            "version: 1\nrecipes: [03_package.yaml, 04_directory.yaml]\n",
        );
        // Recipe-major, host-minor: db01 is fresh, db02 already has the
        // package (so nothing on db02 creates the account).
        let installed = || fresh_el9().with_package("postgresql-server");
        let (code, rows) = drive_results(
            Phase::Plan,
            &[
                &bundle,
                "--inventory",
                &inv,
                "--no-ssh-config",
                "--format",
                "json",
            ],
            vec![fresh_el9(), installed(), fresh_el9(), installed()],
        );
        assert_eq!(code.unwrap(), 4, "{rows:?}");
        assert!(result(&rows, "04_directory@db01:conf_d").1);
        assert!(
            !rows
                .iter()
                .any(|r| r.0 == "04_directory@db02:conf_d" && r.1),
            "{rows:?}"
        );
    }

    #[test]
    fn a_recipe_whose_plan_did_not_complete_makes_later_paths_unknown_and_the_run_fail() {
        let dir = fixture();
        // The first recipe names an account nothing creates: its plan fails.
        write(&dir, "01_broken.yaml", "version: 1\nresources:\n  - id: d\n    type: directory\n    with:\n      path: /etc/perf\n      owner: nobody-synthetic\n");
        write(&dir, "02_file.yaml", "version: 1\nresources:\n  - id: f\n    type: file\n    with:\n      path: /srv/synthetic/app/a.conf\n      content: x\n");
        let bundle = write(
            &dir,
            "site.yaml",
            "version: 1\nrecipes: [01_broken.yaml, 02_file.yaml]\n",
        );
        let (code, rows) = drive_results(
            Phase::Plan,
            &[&bundle, "--format", "json"],
            vec![fresh_el9().with_fs_dir("/etc/perf"), fresh_el9()],
        );
        assert_eq!(code.unwrap(), 4);
        let f = result(&rows, "02_file@localhost:f");
        assert!(
            f.2.contains("recipe 01_broken (its plan did not complete"),
            "{f:?}"
        );
    }

    /// MIG-BACKUP-SAFETY (PRE-02, RR-MIG-09): an earlier recipe's backup
    /// that covers a file a later recipe of the same host writes as a secret
    /// is refused in plan and apply before any host is contacted, also when
    /// the secret recipe is skipped (an earlier run may have written it). A
    /// backup that leaves the secret out runs as before.
    #[test]
    fn a_bundle_backup_covering_a_later_recipes_secret_is_refused_before_contact() {
        let dir = fixture();
        write(&dir, "01_backup.yaml", "version: 1\nbackup:\n  paths: [/etc/perf]\nresources:\n  - id: a\n    type: file\n    with:\n      path: /etc/perf/a.conf\n      content: x\n");
        write(&dir, "02_secret.yaml", "version: 1\nresources:\n  - id: k\n    type: file\n    sensitive: true\n    with:\n      path: /etc/perf/k\n      content: sinter-canary-bundle-BS05\n      mode: \"0600\"\n");
        write(&dir, "03_other.yaml", "version: 1\nbackup:\n  paths: [/etc/perf/a.conf]\nresources:\n  - id: b\n    type: file\n    with:\n      path: /etc/perf/b.conf\n      content: y\n");
        let bundle = write(
            &dir,
            "site.yaml",
            "version: 1\nrecipes: [01_backup.yaml, 02_secret.yaml]\n",
        );
        let w = wiring(ProgressMode::Disabled);
        for phase in [Phase::Plan, Phase::Apply] {
            for extra in [&[][..], &["--skip-recipe", "02_secret"][..]] {
                let mut argv = vec![bundle.as_str(), "--format", "json"];
                argv.extend_from_slice(extra);
                let a = target_args(phase, &argv);
                let format = parse_format(&a.format).unwrap();
                FAKE_TARGETS.with(|f| *f.borrow_mut() = vec![base(), base()].into());
                let r = run_phase_with(phase, &a, format, &w.opts);
                let left = FAKE_TARGETS.with(|f| f.borrow_mut().drain(..).count());
                let e = r.expect_err("refused");
                assert!(
                    e.message.contains("backup_covers_secret")
                        && e.message.contains("01_backup @ localhost")
                        && e.message.contains("resource k ")
                        && e.message.contains("no host was contacted"),
                    "{:?} {:?}: {}",
                    phase,
                    extra,
                    e.message
                );
                assert!(!e.message.contains("/etc/perf/k") && !e.message.contains("sinter-canary"));
                assert_eq!(left, 2, "{phase:?} {extra:?}: a host was contacted");
            }
        }
        // A backup of a sibling file only: planned as before.
        let ok = write(
            &dir,
            "ok.yaml",
            "version: 1\nrecipes: [02_secret.yaml, 03_other.yaml]\n",
        );
        let (code, rows) = drive_results(
            Phase::Plan,
            &[&ok, "--format", "json"],
            vec![base(), base()],
        );
        assert_eq!(code.unwrap(), 0, "{rows:?}");
    }

    #[test]
    fn the_parents_a_directory_creates_are_carried_to_the_next_recipe() {
        let dir = fixture();
        write(&dir, "01_dir.yaml", "version: 1\nresources:\n  - id: d\n    type: directory\n    with:\n      path: /srv/synthetic/app/data\n      parents: true\n");
        write(&dir, "02_file.yaml", "version: 1\nresources:\n  - id: f\n    type: file\n    with:\n      path: /srv/synthetic/app/app.conf\n      content: x\n");
        let bundle = write(
            &dir,
            "site.yaml",
            "version: 1\nrecipes: [01_dir.yaml, 02_file.yaml]\n",
        );
        let host = || fresh_el9().with_fs_dir("/srv");
        let (code, rows) = drive_results(
            Phase::Plan,
            &[&bundle, "--format", "json"],
            vec![host(), host()],
        );
        assert_eq!(code.unwrap(), 0, "{rows:?}");
        let f = result(&rows, "02_file@localhost:f");
        assert!(f.2.contains("d (recipe 01_dir)"), "{f:?}");
    }

    /// DESIGN §29 / §49.1 (v1.16.0 RC 3, acceptance v116-bundle-nested): a
    /// file whose parent directory an earlier recipe plans to create is a
    /// planned change whose content is decided (the file is absent, the
    /// declared content is known); only the parent path check waits for
    /// apply. That is a change with a note, not `unknown`. `unknown` is kept
    /// for a resource plan could not observe or decide (a refused
    /// observation, an account or unit still to be created, an opaque
    /// earlier change).
    #[test]
    fn a_file_below_a_directory_an_earlier_recipe_creates_is_a_known_change_with_a_note() {
        let dir = fixture();
        write(&dir, "01_dir.yaml", "version: 1\nresources:\n  - id: d\n    type: directory\n    with:\n      path: /srv/nest\n");
        write(&dir, "02_file.yaml", "version: 1\nresources:\n  - id: f\n    type: file\n    with:\n      path: /srv/nest/a.conf\n      content: x\n");
        write(&dir, "03_file.yaml", "version: 1\nresources:\n  - id: g\n    type: file\n    with:\n      path: /srv/nest/b.conf\n      content: y\n");
        let bundle = write(
            &dir,
            "site.yaml",
            "version: 1\nrecipes: [01_dir.yaml, 02_file.yaml, 03_file.yaml]\n",
        );
        let host = || fresh_el9().with_fs_dir("/srv");
        let (code, rows) = drive_results(
            Phase::Plan,
            &[&bundle, "--format", "json"],
            vec![host(), host(), host()],
        );
        assert_eq!(code.unwrap(), 0, "{rows:?}");
        let d = result(&rows, "01_dir@localhost:d");
        assert!(!d.1, "{d:?}");
        for id in ["02_file@localhost:f", "03_file@localhost:g"] {
            let f = result(&rows, id);
            assert!(!f.1, "a decided change is not unknown: {f:?}");
            assert!(f.2.contains("parent path check deferred to apply"), "{f:?}");
            assert!(f.2.contains("d (recipe 01_dir)"), "{f:?}");
        }
    }

    #[test]
    fn a_package_that_was_not_observed_defers_no_unit_in_a_later_recipe() {
        // The package's `when` cannot be decided in plan: it was not
        // observed, so a unit that is not found stays a plan error.
        let dir = fixture();
        write(&dir, "01_pkg.yaml", "version: 1\nresources:\n  - id: probe\n    type: command\n    with:\n      program: /usr/bin/true\n      register: probe\n      changed_when: \"false\"\n  - id: server\n    type: package\n    depends_on: [probe]\n    when: \"registers.probe.exit_code == 0\"\n    with: { name: postgresql-server, state: present }\n");
        write(&dir, "02_svc.yaml", PG_SERVICE);
        let bundle = write(
            &dir,
            "site.yaml",
            "version: 1\nrecipes: [01_pkg.yaml, 02_svc.yaml]\n",
        );
        let (code, rows) = drive_results(
            Phase::Plan,
            &[&bundle, "--format", "json"],
            vec![fresh_el9(), fresh_el9()],
        );
        assert_eq!(code.unwrap(), 4, "{rows:?}");
    }

    #[test]
    fn a_unit_file_an_earlier_recipe_writes_defers_the_service_of_a_later_one() {
        let dir = fixture();
        write(&dir, "01_unit.yaml", "version: 1\nresources:\n  - id: unit\n    type: file\n    with:\n      path: /etc/systemd/system/synthetic-app.service\n      content: \"[Service]\\nExecStart=/usr/bin/true\\n\"\n");
        write(&dir, "02_svc.yaml", "version: 1\nresources:\n  - id: app\n    type: service\n    with:\n      name: synthetic-app\n      state: running\n");
        let bundle = write(
            &dir,
            "site.yaml",
            "version: 1\nrecipes: [01_unit.yaml, 02_svc.yaml]\n",
        );
        let host = || {
            fresh_el9()
                .with_fs_dir("/etc")
                .with_fs_dir("/etc/systemd")
                .with_fs_dir("/etc/systemd/system")
        };
        let (code, rows) = drive_results(
            Phase::Plan,
            &[&bundle, "--format", "json"],
            vec![host(), host()],
        );
        assert_eq!(code.unwrap(), 0, "{rows:?}");
        let s = result(&rows, "02_svc@localhost:app");
        assert!(
            s.1 && s
                .2
                .contains("recipe 01_unit plans managed systemd input changes"),
            "{s:?}"
        );
        // Alone, the service is refused: its unit does not exist.
        let alone = dir
            .path()
            .join("02_svc.yaml")
            .to_string_lossy()
            .into_owned();
        let (code, _) = drive_results(Phase::Plan, &[&alone, "--format", "json"], vec![host()]);
        assert_eq!(code.unwrap_or_else(|e| e.kind.exit_code() as u8), 4);
    }

    #[test]
    fn a_skipped_recipe_carries_nothing() {
        // The package recipe is excluded: nothing plans to create the
        // account or the unit, so the later recipes are refused as on a
        // host where the bundle's first part was never meant to run.
        let dir = fixture();
        let bundle = pg_bundle(&dir, PG_PACKAGE);
        let (code, rows) = drive_results(
            Phase::Plan,
            &[&bundle, "--format", "json", "--skip-recipe", "03_package"],
            vec![fresh_el9(), fresh_el9(), fresh_el9()],
        );
        assert_eq!(code.unwrap(), 4, "{rows:?}");
        assert!(!rows.iter().any(|r| r.1), "{rows:?}");
    }

    #[test]
    fn audit_of_a_bundle_on_a_fresh_host_is_drift_and_changes_nothing() {
        let dir = fixture();
        let bundle = pg_bundle(&dir, PG_PACKAGE);
        let w = wiring(ProgressMode::Disabled);
        let code = drive(
            Phase::Audit,
            &[&bundle, "--format", "json"],
            &w,
            vec![fresh_el9(), fresh_el9(), fresh_el9(), fresh_el9()],
        );
        // Not applied is drift (7), never "could not audit" (6).
        assert_eq!(code.unwrap(), 7);
    }

    /// The shipped PostgreSQL bundle (repository -> module -> package ->
    /// initdb -> directory -> config -> service) on a host where nothing of
    /// it exists: the whole bundle plans, the audit is drift, and neither
    /// dispatches a change.
    #[test]
    fn the_postgresql_example_bundle_plans_and_audits_on_a_fresh_host() {
        let bundle = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("examples/bundles/postgresql-pgdg17/bundle.yaml")
            .to_string_lossy()
            .into_owned();
        let fresh = || {
            let mut t = FakeTarget::rocky9()
                .with_fake_fs()
                .as_root()
                .with_fs_dir("/etc")
                .with_fs_dir("/etc/pki")
                .with_fs_dir("/etc/pki/rpm-gpg")
                .with_fs_dir("/etc/yum.repos.d")
                .with_fs_dir("/etc/dnf")
                .with_fs_dir("/etc/dnf/modules.d")
                .with_fs_dir("/usr")
                .with_fs_dir("/usr/bin");
            t.fs.as_mut()
                .unwrap()
                .put_symlink("/usr/bin/dnf", "dnf-3", 0, 0);
            t
        };
        let hosts = || (0..7).map(|_| fresh()).collect::<Vec<_>>();
        let (code, rows) = drive_results(
            Phase::Plan,
            &[&bundle, "--sudo", "--format", "json"],
            hosts(),
        );
        assert_eq!(code.unwrap(), 0, "{rows:?}");
        assert_eq!(rows.len(), 10, "{rows:?}");
        // The first three recipes are plain planned changes on the host as it is.
        for id in [
            "01_repository@localhost:pgdg_key",
            "01_repository@localhost:pgdg_common",
            "02_module@localhost:pg_module_off",
            "03_package@localhost:pg_pkg",
        ] {
            assert!(!result(&rows, id).1, "{id}: {:?}", result(&rows, id));
        }
        // What needs the package's account, the cluster directory or the
        // unit is decided at apply.
        for id in [
            "05_directory@localhost:pg_confd",
            "06_config@localhost:pg_conf",
            "06_config@localhost:pg_hba",
            "07_service@localhost:pg_service",
        ] {
            assert!(result(&rows, id).1, "{id}: {:?}", result(&rows, id));
        }
        let w = wiring(ProgressMode::Disabled);
        let code = drive(
            Phase::Audit,
            &[&bundle, "--sudo", "--format", "json"],
            &w,
            hosts(),
        );
        assert_eq!(code.unwrap(), 7);
    }

    /// A fresh Rocky 9 host for the shipped `site` example: what the
    /// PostgreSQL bundle needs, plus the OS base's sysctl directory.
    fn fresh_site_host() -> FakeTarget {
        let mut t = FakeTarget::rocky9()
            .with_fake_fs()
            .as_root()
            .with_sysctl(&[("vm.swappiness", "60")])
            .with_fs_dir("/etc")
            .with_fs_dir("/etc/sysctl.d")
            .with_fs_dir("/etc/pki")
            .with_fs_dir("/etc/pki/rpm-gpg")
            .with_fs_dir("/etc/yum.repos.d")
            .with_fs_dir("/etc/dnf")
            .with_fs_dir("/etc/dnf/modules.d")
            .with_fs_dir("/usr")
            .with_fs_dir("/usr/bin")
            .with_fs_dir("/var")
            .with_fs_dir("/var/lib");
        t.fs.as_mut()
            .unwrap()
            .put_symlink("/usr/bin/dnf", "dnf-3", 0, 0);
        t
    }

    fn site_example() -> String {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("examples/bundles/site/bundle.yaml")
            .to_string_lossy()
            .into_owned()
    }

    /// The shipped nested bundle (an OS base sub-bundle, the PostgreSQL
    /// bundle, a last recipe of its own) is one flat run: plan carries what
    /// one sub-bundle creates into the next and into the top bundle's own
    /// recipe, the audit of a fresh host is drift, and apply runs the
    /// recipes in the expanded order.
    #[test]
    fn a_nested_bundle_plans_audits_and_applies_as_one_flat_bundle() {
        let bundle = site_example();
        let hosts = || (0..10).map(|_| fresh_site_host()).collect::<Vec<_>>();
        let (code, rows) = drive_results(
            Phase::Plan,
            &[&bundle, "--sudo", "--format", "json"],
            hosts(),
        );
        assert_eq!(code.unwrap(), 0, "{rows:?}");
        let order: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
        assert_eq!(
            order,
            [
                "os/10_sysctl@localhost:swappiness",
                "os/20_motd@localhost:motd",
                "postgresql-pgdg17/01_repository@localhost:pgdg_key",
                "postgresql-pgdg17/01_repository@localhost:pgdg_common",
                "postgresql-pgdg17/01_repository@localhost:pgdg17",
                "postgresql-pgdg17/02_module@localhost:pg_module_off",
                "postgresql-pgdg17/03_package@localhost:pg_pkg",
                "postgresql-pgdg17/04_initdb@localhost:pg_initdb",
                "postgresql-pgdg17/05_directory@localhost:pg_confd",
                "postgresql-pgdg17/06_config@localhost:pg_conf",
                "postgresql-pgdg17/06_config@localhost:pg_hba",
                "postgresql-pgdg17/07_service@localhost:pg_service",
                "90_backup@localhost:pg_backup_dir",
            ]
        );
        for id in [
            "os/10_sysctl@localhost:swappiness",
            "os/20_motd@localhost:motd",
            "postgresql-pgdg17/03_package@localhost:pg_pkg",
        ] {
            assert!(!result(&rows, id).1, "{id}: {:?}", result(&rows, id));
        }
        // Inside the PostgreSQL sub-bundle, as when it runs alone ...
        let d = result(&rows, "postgresql-pgdg17/05_directory@localhost:pg_confd");
        assert!(d.1, "{d:?}");
        // ... and across its boundary: the top bundle's last recipe needs
        // the account the sub-bundle's package creates.
        let b = result(&rows, "90_backup@localhost:pg_backup_dir");
        assert!(b.1, "{b:?}");
        assert!(b.2.contains("recipe postgresql-pgdg17/03_package"), "{b:?}");
        let w = wiring(ProgressMode::Disabled);
        let code = drive(
            Phase::Audit,
            &[&bundle, "--sudo", "--format", "json"],
            &w,
            hosts(),
        );
        assert_eq!(code.unwrap(), 7);
        // Apply: every recipe in the expanded order (each fresh fake host
        // stands for the same host; what a recipe needs that an earlier one
        // creates is not there, so only the order is asserted).
        let (_, rows) = drive_results(
            Phase::Apply,
            &[&bundle, "--sudo", "--format", "json"],
            hosts(),
        );
        let recipes: Vec<&str> =
            rows.iter()
                .map(|r| r.0.split('@').next().unwrap())
                .fold(Vec::new(), |mut v, l| {
                    if v.last() != Some(&l) {
                        v.push(l);
                    }
                    v
                });
        assert_eq!(recipes.first().copied(), Some("os/10_sysctl"), "{rows:?}");
        assert_eq!(recipes.get(1).copied(), Some("os/20_motd"), "{rows:?}");
        assert_eq!(
            recipes.get(2).copied(),
            Some("postgresql-pgdg17/01_repository"),
            "{rows:?}"
        );
    }

    // ---- Declared backups in a partial run of a bundle (DESIGN §49.6) -----

    const BK_WEB: &str = "version: 1\ntargets:\n  groups: [web]\nbackup:\n  paths: [/etc/perf/a, /etc/perf/b]\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/perf/a, content: a }\n  - id: b\n    type: file\n    with: { path: /etc/perf/b, content: b }\n";
    const BK_APP: &str = "version: 1\ntargets:\n  groups: [web]\nbackup:\n  paths: [/etc/perf/c, /etc/perf/d]\nresources:\n  - id: c\n    type: file\n    with: { path: /etc/perf/c, content: c }\n  - id: d\n    type: file\n    with: { path: /etc/perf/d, content: d }\n";

    /// A root host with the default backup store's parents.
    fn bk_host() -> FakeTarget {
        FakeTarget::rocky9()
            .with_fake_fs()
            .as_root()
            .with_fs_dir("/etc")
            .with_fs_dir("/etc/perf")
            .with_fs_dir("/var")
            .with_fs_dir("/var/lib")
    }

    #[test]
    fn each_recipe_and_host_of_a_bundle_takes_only_the_backups_its_run_needs() {
        let dir = fixture();
        let inv = inventory(&dir);
        write(&dir, "web.yaml", BK_WEB);
        write(&dir, "app.yaml", BK_APP);
        let bundle = write(
            &dir,
            "site.yaml",
            "version: 1\nrecipes: [web.yaml, app.yaml]\n",
        );
        for phase in [Phase::Plan, Phase::Apply] {
            EXECUTED_MODELS.with(|m| m.borrow_mut().clear());
            let w = wiring(ProgressMode::Disabled);
            let code = drive(
                phase,
                &[
                    &bundle,
                    "--inventory",
                    &inv,
                    "--no-ssh-config",
                    "--format",
                    "json",
                    "--sudo",
                    "--skip-resource",
                    "web/b",
                    "--skip-resource",
                    "app/c",
                ],
                &w,
                vec![bk_host(), bk_host(), bk_host(), bk_host()],
            );
            assert_eq!(code.unwrap(), 0, "{phase:?}");
            let seen: Vec<(Vec<String>, Vec<String>)> = EXECUTED_MODELS.with(|m| {
                m.borrow()
                    .iter()
                    .map(|m| (m.backups.clone(), m.backups_skipped.clone()))
                    .collect()
            });
            // web on web01 and web02, then app on web01 and web02: the same
            // choice for both hosts of a recipe, a different one per recipe.
            let web = (
                vec!["/etc/perf/a".to_string()],
                vec!["/etc/perf/b".to_string()],
            );
            let app = (
                vec!["/etc/perf/d".to_string()],
                vec!["/etc/perf/c".to_string()],
            );
            assert_eq!(seen, [web.clone(), web, app.clone(), app], "{phase:?}");
        }
    }

    #[test]
    fn a_skipped_recipe_of_a_bundle_takes_no_backup_and_the_other_takes_all_of_its_own() {
        let dir = fixture();
        let inv = inventory(&dir);
        write(&dir, "web.yaml", BK_WEB);
        write(&dir, "app.yaml", BK_APP);
        let bundle = write(
            &dir,
            "site.yaml",
            "version: 1\nrecipes: [web.yaml, app.yaml]\n",
        );
        EXECUTED_MODELS.with(|m| m.borrow_mut().clear());
        let w = wiring(ProgressMode::Disabled);
        let code = drive(
            Phase::Apply,
            &[
                &bundle,
                "--inventory",
                &inv,
                "--no-ssh-config",
                "--format",
                "json",
                "--sudo",
                "--skip-recipe",
                "web",
            ],
            &w,
            vec![bk_host(), bk_host()],
        );
        assert_eq!(code.unwrap(), 0);
        let seen: Vec<(Vec<String>, Vec<String>)> = EXECUTED_MODELS.with(|m| {
            m.borrow()
                .iter()
                .map(|m| (m.backups.clone(), m.backups_skipped.clone()))
                .collect()
        });
        // Only app ran, on both hosts, with both of its backups.
        let app = (
            vec!["/etc/perf/c".to_string(), "/etc/perf/d".to_string()],
            Vec::new(),
        );
        assert_eq!(seen, [app.clone(), app]);
    }

    #[test]
    fn the_backup_record_of_an_execution_lists_taken_and_skipped_paths() {
        let mut m = Model::unfrozen_stub(None);
        m.backups = vec!["/etc/perf/a".into()];
        m.backups_skipped = vec!["/etc/perf/b".into()];
        let view = BackupView::of(&m);
        // An execution that was not run: the path it would back up is
        // not_run, the one the partial run leaves out is skipped.
        let v = backup_record(Phase::Apply, &view, None);
        let entries = v["entries"].as_array().unwrap();
        assert_eq!(entries[0]["status"], "not_run");
        assert!(entries[0].get("reason").is_none());
        assert_eq!(entries[1]["path"], "/etc/perf/b");
        assert_eq!(entries[1]["status"], "skipped");
        assert_eq!(entries[1]["reason"], "SKIPPED_BY_USER");
        // Audit reports no backup at all.
        assert!(backup_record(Phase::Audit, &view, None).is_null());
        // Nothing declared, nothing skipped: no backup object.
        let none = BackupView::of(&Model::unfrozen_stub(None));
        assert!(backup_record(Phase::Apply, &none, None).is_null());
    }

    #[test]
    fn strict_audit_multi_host_aggregates_policy_failure() {
        let dir = fixture();
        let inv = inventory(&dir);
        let recipe = write(&dir, "multi.yaml", "version: 1\ntargets:\n  groups: [web]\nresources:\n  - id: c\n    type: command\n    with:\n      program: /usr/bin/synthetic-audit-sentinel\n");
        let w = wiring(ProgressMode::Disabled);
        assert_eq!(
            drive(
                Phase::Audit,
                &[
                    &recipe,
                    "--inventory",
                    &inv,
                    "--no-ssh-config",
                    "--format",
                    "json",
                    "--audit-policy",
                    "strict"
                ],
                &w,
                vec![base(), base()]
            )
            .unwrap(),
            8
        );
    }

    // ---- v1.22.0 P2D-F04: --require-target-tools --------------------------

    const TT_ATTR: &str = "version: 1\nresources:\n  - id: tools\n    type: package\n    with: { name: attr, state: present }\n";
    const TT_FILE: &str = "version: 1\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/perf/a, content: x }\n";

    fn no_getfattr() -> FakeTarget {
        let mut t = base();
        t.executables.remove("/usr/bin/getfattr");
        t
    }

    /// The exit code, the results and how many scripted targets were left.
    fn tt_apply(
        argv: &[&str],
        targets: Vec<FakeTarget>,
    ) -> (Result<u8, SinterError>, Vec<ResultRow>, usize) {
        RUN_RESULTS.with(|r| r.borrow_mut().clear());
        FAKE_TARGETS.with(|f| *f.borrow_mut() = targets.into());
        let a = target_args(Phase::Apply, argv);
        let w = wiring(ProgressMode::Disabled);
        let format = parse_format(&a.format).unwrap();
        let r = run_phase_with(Phase::Apply, &a, format, &w.opts);
        let left = FAKE_TARGETS.with(|f| f.borrow_mut().drain(..).count());
        (r, RUN_RESULTS.with(|r| r.borrow_mut().split_off(0)), left)
    }

    #[test]
    fn require_target_tools_stops_a_single_target_with_exit_3() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", TT_FILE);
        let (e, rows, _) = tt_apply(&[&r, "--require-target-tools"], vec![no_getfattr()]);
        let e = e.expect_err("stopped");
        assert_eq!(e.kind.exit_code(), 3);
        assert!(
            e.message.starts_with("--require-target-tools: ")
                && e.message.contains("nothing was changed"),
            "{}",
            e.message
        );
        assert!(rows.is_empty());
        // Without the flag: the resource is refused at apply (exit 5).
        let (code, _, _) = tt_apply(&[&r], vec![no_getfattr()]);
        assert_eq!(code.map_err(|e| e.message), Ok(5));
        // With the program there the flag changes nothing.
        let (code, _, _) = tt_apply(&[&r, "--require-target-tools"], vec![base()]);
        assert_eq!(code.map_err(|e| e.message), Ok(0));
    }

    /// Every host is checked before any is changed: the first host is fine
    /// and still gets nothing when the second lacks the program.
    #[test]
    fn require_target_tools_checks_every_host_before_the_first_change() {
        let dir = fixture();
        let r = write(
            &dir,
            "r.yaml",
            &TT_FILE.replace("resources:", "targets:\n  groups: [web]\nresources:"),
        );
        let inv = limit_inventory(&dir);
        let argv = [
            r.as_str(),
            "--hosts",
            &inv,
            "--no-ssh-config",
            "--require-target-tools",
        ];
        let (e, rows, left) = tt_apply(&argv, vec![base(), no_getfattr(), base(), no_getfattr()]);
        let e = e.expect_err("stopped");
        assert_eq!(e.kind.exit_code(), 3);
        assert!(e.message.contains("web02"), "{}", e.message);
        assert!(!e.message.contains("web01"), "{}", e.message);
        assert!(
            e.message.ends_with("; no host was changed"),
            "{}",
            e.message
        );
        assert!(rows.is_empty(), "{rows:?}");
        assert_eq!(left, 2, "no execution started");
        // Both fine: checked, then run.
        let (code, rows, left) = tt_apply(&argv, vec![base(), base(), base(), base()]);
        assert_eq!(code.map_err(|e| e.message), Ok(0));
        assert_eq!((rows.len(), left), (2, 0));
    }

    /// A bundle whose first recipe installs the package on the host: the
    /// flag accepts it, and the second recipe finds the program.
    #[test]
    fn require_target_tools_counts_an_earlier_recipe_of_the_bundle() {
        let dir = fixture();
        write(&dir, "base.yaml", TT_ATTR);
        write(&dir, "app.yaml", TT_FILE);
        let good = write(
            &dir,
            "g.yaml",
            "version: 1\nrecipes: [base.yaml, app.yaml]\n",
        );
        let bad = write(
            &dir,
            "b.yaml",
            "version: 1\nrecipes: [app.yaml, base.yaml]\n",
        );
        // One connection to check, then one per recipe.
        let (code, rows, left) = tt_apply(
            &[&good, "--require-target-tools"],
            vec![no_getfattr(), no_getfattr(), base()],
        );
        assert_eq!(code.map_err(|e| e.message), Ok(0));
        assert_eq!((rows.len(), left), (2, 0));
        let (e, rows, _) = tt_apply(
            &[&bad, "--require-target-tools"],
            vec![no_getfattr(), no_getfattr(), no_getfattr(), no_getfattr()],
        );
        assert_eq!(e.expect_err("stopped").kind.exit_code(), 3);
        assert!(rows.is_empty());
    }

    /// v1.22.0 Phase 3-A: with `--approval` every approval of the run is
    /// spent before a target is looked at, so a stop for a missing program
    /// uses them all up although nothing was changed. One target: the
    /// read-only re-plan of the approval finds it first (exit 4). Several
    /// executions: the flag does (exit 3).
    #[test]
    fn require_target_tools_stops_after_the_approvals_are_spent() {
        let fx = ApprovalFx::new();
        let r = fx.write("r.yaml", TT_FILE);
        let (id, _) = fx.plan_and_approve(&[&r]);
        assert_eq!(fx.state_of(&id), "unused");
        let argv = [r.as_str(), "--approval", &id, "--require-target-tools"];
        let run = fx.run_on(Phase::Apply, &argv, vec![no_getfattr(), no_getfattr()]);
        let e = run.result.expect_err("stopped");
        assert_eq!(e.kind.exit_code(), 4, "{}", e.message);
        assert!(
            e.message.contains("the target has no /usr/bin/getfattr"),
            "{}",
            e.message
        );
        assert_eq!(e.mutation, sinter::error::MutationState::None);
        assert_eq!(run.untouched_targets, 1, "no apply was started");
        assert_eq!(fx.state_of(&id), "used");
        // The program is there now: the spent approval still does not apply.
        let again = fx.run_on(Phase::Apply, &argv, vec![base(), base()]);
        let e = again.result.expect_err("spent");
        assert_eq!(e.kind.exit_code(), 2, "{}", e.message);
        assert_eq!(again.untouched_targets, 2, "{}", e.message);
        // A new plan and approval do.
        let (id, _) = fx.plan_and_approve(&[&r]);
        let argv = [r.as_str(), "--approval", &id, "--require-target-tools"];
        let run = fx.run_on(Phase::Apply, &argv, vec![base(), base()]);
        assert_eq!(run.result.map_err(|e| e.message), Ok(0));

        // Two hosts: only web02 lacks the program, both approvals are spent.
        let r = fx.write(
            "g.yaml",
            &TT_FILE.replace("resources:", "targets:\n  groups: [web]\nresources:"),
        );
        let inv = limit_inventory(&fx.dir);
        let reqs = fx.state.path().join("two");
        let reqs_s = reqs.display().to_string();
        let hosts = [r.as_str(), "--hosts", &inv, "--no-ssh-config"];
        let mut plan = hosts.to_vec();
        plan.extend_from_slice(&["--approval-request", &reqs_s]);
        let run = fx.run(Phase::Plan, &plan, 2);
        assert_eq!(run.result.map_err(|e| e.message), Ok(0));
        let ids: Vec<String> = ["web01", "web02"]
            .iter()
            .map(|h| {
                let p = reqs.join(format!("{h}.request.json"));
                let rec = fx.store().approve(&p, 600, "test", |_| Ok(true)).unwrap();
                rec["approval_id"].as_str().unwrap().to_string()
            })
            .collect();
        let mut apply = hosts.to_vec();
        apply.extend_from_slice(&["--require-target-tools"]);
        for id in &ids {
            apply.extend_from_slice(&["--approval", id]);
        }
        let run = fx.run_on(
            Phase::Apply,
            &apply,
            vec![base(), no_getfattr(), base(), no_getfattr()],
        );
        let e = run.result.expect_err("stopped");
        assert_eq!(e.kind.exit_code(), 3, "{}", e.message);
        assert!(e.message.contains("--require-target-tools: "));
        assert!(e.message.ends_with("no host was changed"), "{}", e.message);
        assert_eq!(run.untouched_targets, 2, "no execution started");
        for id in &ids {
            assert_eq!(fx.state_of(id), "used");
        }
    }

    /// A plan of the bundle defers the second recipe's file.
    #[test]
    fn a_bundle_plan_defers_what_follows_the_recipe_that_installs_attr() {
        let dir = fixture();
        write(&dir, "base.yaml", TT_ATTR);
        write(&dir, "app.yaml", TT_FILE);
        let b = write(
            &dir,
            "g.yaml",
            "version: 1\nrecipes: [base.yaml, app.yaml]\n",
        );
        let (code, rows) = drive_results(Phase::Plan, &[&b], vec![no_getfattr(), no_getfattr()]);
        assert_eq!(code.map_err(|e| e.message), Ok(0));
        let f = rows.iter().find(|r| r.0.ends_with(":f")).unwrap();
        assert!(f.1, "{f:?}");
        assert!(f.2.contains("package resource tools (recipe "), "{f:?}");
    }

    #[test]
    fn strict_audit_never_dispatches_command_or_handler() {
        let dir = fixture();
        let recipe = write(&dir, "boundary.yaml", "version: 1\nresources:\n  - id: c\n    type: command\n    with:\n      program: /usr/bin/synthetic-command-sentinel\n  - id: f\n    type: file\n    with:\n      path: /etc/perf/a\n      content: x\n    notify: [h]\nhandlers:\n  - id: h\n    type: command\n    with:\n      program: /usr/bin/synthetic-handler-sentinel\n");
        let source = load_source(std::path::Path::new(&recipe)).unwrap();
        let a = target_args(Phase::Audit, &[&recipe, "--audit-policy", "strict"]);
        FAKE_TARGETS.with(|f| {
            f.borrow_mut()
                .push_back(base().with_fs_file("/etc/perf/a", "x"))
        });
        let outcome = execute(
            Phase::Audit,
            source.units()[0].model.clone(),
            &Target {
                name: "localhost".to_string(),
                spec: TargetSpec { ssh: None },
                loopback: false,
            },
            &a,
            None,
            Arc::new(sinter::progress::NoopSink),
            None,
        )
        .unwrap();
        FAKE_TARGETS.with(|f| f.borrow_mut().clear());
        assert_eq!(outcome.policy_exit_code(true), 8);
        if let Outcome::Audit(report) = outcome {
            assert!(!report
                .commands
                .iter()
                .any(|c| c.program.contains("synthetic-command-sentinel")
                    || c.program.contains("synthetic-handler-sentinel")));
        } else {
            panic!("expected audit report");
        }
    }

    // This child uses only the in-process FakeTarget; the parent compares the
    // actual CLI wiring's stdout, stderr and exit status in a fresh process.
    #[test]
    fn audit_policy_capture_child() {
        let Ok(recipe) = std::env::var("SINTER_POLICY_TEST_RECIPE") else {
            return;
        };
        let mode = std::env::var("SINTER_POLICY_TEST_MODE").unwrap();
        let format = std::env::var("SINTER_POLICY_TEST_FORMAT").unwrap();
        let mut args = vec![recipe.as_str(), "--format", format.as_str()];
        if mode != "implicit" {
            args.extend(["--audit-policy", mode.as_str()]);
        }
        let w = wiring(ProgressMode::Disabled);
        let inventory_path = std::env::var("SINTER_POLICY_TEST_INVENTORY").ok();
        let targets = if let Some(ref inv) = inventory_path {
            args.extend(["--inventory", inv.as_str(), "--no-ssh-config"]);
            vec![base(), base()]
        } else {
            vec![base()]
        };
        let result = drive(Phase::Audit, &args, &w, targets).unwrap();
        std::process::exit(i32::from(result));
    }

    #[test]
    fn audit_policy_default_and_strict_output_contract() {
        let dir = fixture();
        let recipe = write(&dir, "policy.yaml", "version: 1\nresources:\n  - id: c\n    type: command\n    with:\n      program: /usr/bin/synthetic-audit-sentinel\n");
        let run = |mode: &str, format: &str| {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::audit_policy_capture_child",
                    "--nocapture",
                ])
                .env("SINTER_POLICY_TEST_RECIPE", &recipe)
                .env("SINTER_POLICY_TEST_MODE", mode)
                .env("SINTER_POLICY_TEST_FORMAT", format)
                .env_remove("SINTER_POLICY_TEST_INVENTORY")
                .output()
                .unwrap()
        };
        for format in ["text", "json"] {
            let implicit = run("implicit", format);
            let explicit = run("default", format);
            let strict = run("strict", format);
            assert_eq!(implicit.status.code(), Some(0));
            assert_eq!(explicit.status.code(), Some(0));
            assert_eq!(strict.status.code(), Some(8));
            assert_eq!(implicit.stdout, explicit.stdout);
            assert_eq!(implicit.stderr, explicit.stderr);
            assert_eq!(implicit.stderr, strict.stderr);
            let output = String::from_utf8(strict.stdout).unwrap();
            if format == "json" {
                let value: serde_json::Value =
                    serde_json::from_str(&output[output.find('{').unwrap()..]).unwrap();
                assert_eq!(value["status"], "no_drift");
                assert_eq!(value["resources"][0]["status"], "not_auditable");
                assert_eq!(value["summary"]["not_auditable"], 1);
                assert_eq!(value["audit_policy"]["effective_exit_code"], 8);
            } else {
                assert!(output.contains("NOT_AUDITABLE c [command]"));
                assert!(output.contains("audit policy: strict; 1 not_auditable; exit 8"));
            }
        }
    }

    #[test]
    fn strict_audit_bundle_and_multi_host_keep_priority() {
        let dir = fixture();
        let one = "version: 1\nresources:\n  - id: c\n    type: command\n    with:\n      program: /usr/bin/synthetic-audit-sentinel\n";
        write(&dir, "one.yaml", one);
        write(&dir, "two.yaml", one);
        let bundle = write(
            &dir,
            "bundle.yaml",
            "version: 1\nrecipes: [one.yaml, two.yaml]\n",
        );
        let w = wiring(ProgressMode::Disabled);
        assert_eq!(
            drive(
                Phase::Audit,
                &[&bundle, "--format", "json", "--audit-policy", "strict"],
                &w,
                vec![base(), base()]
            )
            .unwrap(),
            8
        );
        let inv = inventory(&dir);
        let recipe = write(&dir, "multi-status.yaml", "version: 1\ntargets:\n  groups: [web]\nresources:\n  - id: c\n    type: command\n    with:\n      program: /usr/bin/synthetic-audit-sentinel\n  - id: p\n    type: package\n    with:\n      name: jq\n      state: present\n");
        let args = [
            &recipe[..],
            "--inventory",
            &inv,
            "--no-ssh-config",
            "--format",
            "json",
            "--audit-policy",
            "strict",
        ];
        assert_eq!(
            drive(
                Phase::Audit,
                &args,
                &w,
                vec![base().with_package("jq"), base()]
            )
            .unwrap(),
            7
        );
        let mut bad = base();
        bad.query_completion = Some(sinter::executor::Completion::Exited(2));
        assert_eq!(
            drive(
                Phase::Audit,
                &args,
                &w,
                vec![base().with_package("jq"), bad]
            )
            .unwrap(),
            6
        );
    }

    /// Two hosts as JUnit XML: one suite each, only the document on stdout,
    /// and the exit code of the other formats.
    #[test]
    fn audit_junit_multi_host_is_one_document_with_the_same_exit_code() {
        let dir = fixture();
        let recipe = write(&dir, "multi.yaml", "version: 1\ntargets:\n  groups: [web]\nresources:\n  - id: c\n    type: command\n    with:\n      program: /usr/bin/synthetic-audit-sentinel\n");
        let inv = inventory(&dir);
        for (mode, code, tag) in [("default", 0, "skipped"), ("strict", 8, "failure")] {
            let run = |format: &str| {
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "tests::audit_policy_capture_child",
                        "--nocapture",
                    ])
                    .env("SINTER_POLICY_TEST_RECIPE", &recipe)
                    .env("SINTER_POLICY_TEST_MODE", mode)
                    .env("SINTER_POLICY_TEST_FORMAT", format)
                    .env("SINTER_POLICY_TEST_INVENTORY", &inv)
                    .output()
                    .unwrap()
            };
            let (x, j) = (run("junit"), run("json"));
            assert_eq!(x.status.code(), Some(code));
            assert_eq!(j.status.code(), Some(code));
            assert_eq!(x.stderr, j.stderr);
            let out = String::from_utf8(x.stdout).unwrap();
            // The test harness writes its own line before the document.
            let doc = &out[out.find("<?xml").unwrap()..];
            assert!(doc.ends_with("</testsuites>\n"), "{doc}");
            assert_eq!(doc.matches("<testsuite ").count(), 2);
            assert_eq!(doc.matches(&format!("<{tag} ")).count(), 2, "{doc}");
            assert!(doc.contains(&format!(
                "<property name=\"sinter.exit_code\" value=\"{code}\"/>"
            )));
        }
    }

    #[test]
    fn strict_audit_multi_host_text_reports_policy_failures() {
        let dir = fixture();
        let recipe = write(&dir, "multi-text.yaml", "version: 1\ntargets:\n  groups: [web]\nresources:\n  - id: c\n    type: command\n    with:\n      program: /usr/bin/synthetic-audit-sentinel\n");
        let inv = inventory(&dir);
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::audit_policy_capture_child",
                "--nocapture",
            ])
            .env("SINTER_POLICY_TEST_RECIPE", &recipe)
            .env("SINTER_POLICY_TEST_MODE", "strict")
            .env("SINTER_POLICY_TEST_FORMAT", "text")
            .env("SINTER_POLICY_TEST_INVENTORY", &inv)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(8));
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            stdout
                .matches("audit policy: strict; 1 not_auditable; exit 8")
                .count(),
            2
        );
        assert!(stdout.contains("executions: 2 total, 0 exit 0, 2 non-zero, 0 not run"));
        assert!(out.stderr.is_empty());
    }

    #[test]
    fn audit_policy_plan_apply_are_unaffected_on_fake_target() {
        let dir = fixture();
        let recipe = write(&dir, "unchanged.yaml", "version: 1\nresources:\n  - id: f\n    type: file\n    with:\n      path: /etc/perf/a\n      content: x\n");
        let w = wiring(ProgressMode::Disabled);
        for phase in [Phase::Plan, Phase::Apply] {
            let args = target_args(phase, &[&recipe, "--format", "json"]);
            assert!(!args.audit_strict);
            assert_eq!(
                drive(
                    phase,
                    &[&recipe, "--format", "json"],
                    &w,
                    vec![base().with_fs_file("/etc/perf/a", "x")]
                )
                .unwrap(),
                0
            );
        }
    }

    const RECIPE: &str = "version: 1\nresources:\n  - id: a\n    type: file\n    with:\n      path: /etc/perf/a\n      content: x\n";
    /// Needs the package backend, so a target without one fails at connect.
    const PKG_RECIPE: &str = "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: jq\n      state: present\n";
    const WEB_RECIPE: &str = "version: 1\ntargets:\n  groups: [web]\nresources:\n  - id: p\n    type: package\n    with:\n      name: jq\n      state: present\n";

    #[test]
    fn risk_options_are_checked_before_contact() {
        let dir = fixture();
        let recipe = write(&dir, "r.yaml", "version: 1\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/x, content: y }\n");
        let model = load_source(std::path::Path::new(&recipe)).unwrap().units()[0]
            .model
            .clone();
        let execs = vec![("localhost".to_string(), model)];
        let cases: &[(Phase, &[&str], &str)] = &[
            (
                Phase::Plan,
                &["--approval", "0123456789abcdef0123456789abcdef"],
                "--approval is for apply",
            ),
            (
                Phase::Apply,
                &["--approval-request", "/nonexistent"],
                "--approval-request is for plan",
            ),
            (
                Phase::Audit,
                &["--approval-request", "/nonexistent"],
                "are for plan and apply",
            ),
            (
                Phase::Plan,
                &["--management-path", "loopback"],
                "needs --host",
            ),
        ];
        for (phase, extra, want) in cases {
            let mut argv = vec![recipe.as_str()];
            argv.extend_from_slice(extra);
            let a = target_args(*phase, &argv);
            let e = risk_gate(*phase, &a, &execs).unwrap_err();
            assert!(e.message.contains(want), "{want}: {}", e.message);
        }
        // An approval id that does not exist is refused before anything
        // runs; no fake target is consumed (nothing was contacted).
        let _xdg = XDG_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let state = fixture();
        std::env::set_var("XDG_STATE_HOME", state.path());
        let a = target_args(
            Phase::Apply,
            &[
                recipe.as_str(),
                "--approval",
                "0123456789abcdef0123456789abcdef",
            ],
        );
        FAKE_TARGETS.with(|f| f.borrow_mut().clear());
        FAKE_TARGETS.with(|f| f.borrow_mut().push_back(base()));
        assert!(risk_gate(Phase::Apply, &a, &execs)
            .unwrap_err()
            .message
            .contains("no approval"));
        assert_eq!(
            FAKE_TARGETS.with(|f| f.borrow().len()),
            1,
            "nothing was contacted"
        );
        FAKE_TARGETS.with(|f| f.borrow_mut().clear());
        std::env::remove_var("XDG_STATE_HOME");
    }

    /// Serializes the tests that point `XDG_STATE_HOME` (the approval
    /// store) at their own directory.
    static XDG_STATE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// v1.18.0 V1 + LOW-3 stage 1 (DESIGN §43.4): every approval binds the
    /// environment and the resolved variables, whatever options the plan ran
    /// with; `apply --approval` with other values (also ones no diff shows)
    /// is refused before contact and before the approval is spent.
    #[test]
    fn approval_binds_the_resolved_variables_before_contact() {
        let _xdg = XDG_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = fixture();
        let model_of = |v: &str| {
            let r = write(
                &dir,
                &format!("r-{v}.yaml"),
                &format!(
                    "version: 1
vars:
  unused: {{ value: {v} }}
resources:
  - id: f
    type: file
    with: {{ path: /etc/x, content: y }}
"
                ),
            );
            load_source(std::path::Path::new(&r)).unwrap().units()[0]
                .model
                .clone()
        };
        let (ma, mb) = (model_of("a"), model_of("b"));
        let state = fixture();
        std::env::set_var("XDG_STATE_HOME", state.path());
        let st = sinter::risk::approval::Store::default_location().unwrap();
        let key = st.key().unwrap();
        let approve_with = |vars: serde_json::Value| {
            let content = serde_json::json!({"host": "localhost", "inputs_schema": sinter::facts::INPUTS_SCHEMA, "resources": [], "vars": vars, "plan_schema": sinter::approved_plan::PLAN_SCHEMA, "plan": [], "handlers_pending": []});
            let reqdir = state
                .path()
                .join(format!("req-{}", sinter::backup::new_run_id()));
            let p = st
                .write_request(&reqdir, "localhost", content, serde_json::json!({}))
                .unwrap();
            let rec = st.approve(&p, 600, "test", |_| Ok(true)).unwrap();
            rec["approval_id"].as_str().unwrap().to_string()
        };
        let plain = |id: &str| target_args(Phase::Apply, &["r-a.yaml", "--approval", id]);
        let probe = plain("0123456789abcdef0123456789abcdef");
        // Bound without any V1 option (LOW-3 stage 1: always).
        let bound = approval_vars(&probe, &key, "localhost", &ma).unwrap();
        assert_eq!(bound["environment"], serde_json::Value::Null);
        assert_eq!(bound["variables"], 1);
        assert_eq!(bound["named"][0]["name"], "unused");
        // Approved for `a`; the run resolves `b` (no diff shows it).
        let id = approve_with(bound.clone());
        FAKE_TARGETS.with(|f| f.borrow_mut().clear());
        FAKE_TARGETS.with(|f| f.borrow_mut().push_back(base()));
        let e = risk_gate(
            Phase::Apply,
            &plain(&id),
            &[("localhost".to_string(), mb.clone())],
        )
        .unwrap_err();
        assert!(
            e.message.contains("approval_vars_mismatch")
                && e.message.contains("variables differ: unused"),
            "{}",
            e.message
        );
        assert!(!e.message.contains("\"a\"") && !e.message.contains("\"b\""));
        assert_eq!(FAKE_TARGETS.with(|f| f.borrow().len()), 1, "no contact");
        // Not spent: the matching run still uses it.
        risk_gate(
            Phase::Apply,
            &plain(&id),
            &[("localhost".to_string(), ma.clone())],
        )
        .unwrap();
        // Made with `--var`, used by a run without it (same value, another
        // layer) and the other way round: both refused.
        let with_var = |id: &str| {
            target_args(
                Phase::Apply,
                &["r-a.yaml", "--approval", id, "--var", "unused=\"a\""],
            )
        };
        let mut mv = ma.clone();
        mv.vars.get_mut("unused").unwrap().source = Some(sinter::varsresolve::VarSource {
            layer: sinter::varsresolve::LAYER_COMMAND_LINE.to_string(),
            ..Default::default()
        });
        let by_var = approval_vars(&with_var("0"), &key, "localhost", &mv).unwrap();
        let id = approve_with(by_var.clone());
        let e = risk_gate(
            Phase::Apply,
            &plain(&id),
            &[("localhost".to_string(), ma.clone())],
        )
        .unwrap_err();
        assert!(
            e.message.contains("approval_vars_mismatch"),
            "{}",
            e.message
        );
        let id = approve_with(bound);
        let e = risk_gate(
            Phase::Apply,
            &with_var(&id),
            &[("localhost".to_string(), mv)],
        )
        .unwrap_err();
        assert!(
            e.message.contains("approval_vars_mismatch"),
            "{}",
            e.message
        );
        FAKE_TARGETS.with(|f| f.borrow_mut().clear());
        std::env::remove_var("XDG_STATE_HOME");
    }

    // -----------------------------------------------------------------------
    // v1.18.0 LOW-3 stage 1: plan --approval-request, approve and
    // apply --approval through the real wiring, for every way a variable
    // gets its value, with and without the V1 options.
    // -----------------------------------------------------------------------

    /// `p` decides the path (the §0 example of the LOW-3 study: both paths
    /// are absent, so the plan of either is the same); `unused` is used by
    /// nothing.
    const LOW3_RECIPE: &str = "version: 1\nvars:\n  p: { value: a }\n  unused: { value: u }\nresources:\n  - id: f\n    type: file\n    with: { path: \"/etc/perf/{{ vars.p }}.conf\", content: \"x\\n\" }\n";
    /// v1.18.0 V2: a typed variable with a default and an optional one.
    const V2_RECIPE: &str = "version: 1\nvars:\n  p: { value: a }\n  port: { type: int, min: 1, max: 65535, value: 8080 }\n  sub: { type: string, format: name, optional: true }\nresources:\n  - id: f\n    type: file\n    with: { path: \"/etc/perf/{{ vars.p }}.conf\", content: \"{{ vars.sub ?? 'none' }}:{{ vars.port }}\\n\" }\n";
    const LOW3_CANARY: &str = "LOW3_CANARY_VALUE_DO_NOT_PRINT_7c41";
    const LOW3_SECRET: &str = "LOW3_SECRET_CANARY_DO_NOT_PRINT_9e02";

    /// A store of its own (`XDG_STATE_HOME`), held for the whole test.
    struct ApprovalFx {
        dir: tempfile::TempDir,
        state: tempfile::TempDir,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl Drop for ApprovalFx {
        fn drop(&mut self) {
            FAKE_TARGETS.with(|f| f.borrow_mut().clear());
            std::env::remove_var("XDG_STATE_HOME");
        }
    }

    impl ApprovalFx {
        fn new() -> Self {
            let lock = XDG_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let state = fixture();
            std::env::set_var("XDG_STATE_HOME", state.path());
            ApprovalFx {
                dir: fixture(),
                state,
                _lock: lock,
            }
        }

        fn store(&self) -> sinter::risk::approval::Store {
            sinter::risk::approval::Store::default_location().unwrap()
        }

        fn write(&self, name: &str, body: &str) -> String {
            let p = self.dir.path().join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, body).unwrap();
            p.display().to_string()
        }

        /// One run with `targets` scripted targets; the project file is
        /// applied as the CLI does when `--config` is given.
        fn run(&self, phase: Phase, argv: &[&str], targets: usize) -> VarsRun {
            self.run_on(phase, argv, (0..targets).map(|_| base()).collect())
        }

        /// [`ApprovalFx::run`] with the scripted targets given (one per
        /// execution: an `apply --approval` takes its re-plan's, then its
        /// apply's).
        fn run_on(&self, phase: Phase, argv: &[&str], scripted: Vec<FakeTarget>) -> VarsRun {
            let targets = scripted.len();
            let mut a = target_args(phase, argv);
            if argv.contains(&"--config") {
                match apply_project(Some(phase), &a.recipe, None, &a.exec) {
                    Ok((recipe, _, exec)) => {
                        a.recipe = recipe;
                        a.exec = exec;
                    }
                    Err(e) => {
                        return VarsRun {
                            resolving: Vec::new(),
                            result: Err(e),
                            untouched_targets: targets,
                            models: Vec::new(),
                        }
                    }
                }
            }
            let format = parse_format(&a.format).unwrap();
            let w = wiring(ProgressMode::Disabled);
            FAKE_TARGETS.with(|f| *f.borrow_mut() = scripted.into());
            EXECUTED_MODELS.with(|m| m.borrow_mut().clear());
            RESOLVING.with(|r| r.borrow_mut().clear());
            let result = run_phase_with(phase, &a, format, &w.opts);
            let untouched_targets = FAKE_TARGETS.with(|f| f.borrow_mut().drain(..).count());
            let models = EXECUTED_MODELS.with(|m| std::mem::take(&mut *m.borrow_mut()));
            let resolving = RESOLVING.with(|r| std::mem::take(&mut *r.borrow_mut()));
            VarsRun {
                resolving,
                result,
                untouched_targets,
                models,
            }
        }

        /// Plan with `--approval-request`, then approve the request (one
        /// host). Returns the approval id and the request's path.
        fn plan_and_approve(&self, argv: &[&str]) -> (String, std::path::PathBuf) {
            let reqdir = self
                .state
                .path()
                .join(format!("req-{}", sinter::backup::new_run_id()));
            let reqdir_s = reqdir.display().to_string();
            let mut a = argv.to_vec();
            a.extend_from_slice(&["--approval-request", &reqdir_s]);
            let run = self.run(Phase::Plan, &a, 1);
            assert!(run.result.is_ok(), "plan: {:?}", run.result.err());
            let mut reqs: Vec<_> = std::fs::read_dir(&reqdir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            assert_eq!(reqs.len(), 1, "{reqs:?}");
            let p = reqs.remove(0);
            let rec = self.store().approve(&p, 600, "test", |_| Ok(true)).unwrap();
            (rec["approval_id"].as_str().unwrap().to_string(), p)
        }

        fn state_of(&self, id: &str) -> String {
            self.store()
                .list()
                .unwrap()
                .into_iter()
                .find(|(r, _)| r["approval_id"] == id)
                .map(|(_, s)| s.to_string())
                .unwrap_or_default()
        }

        /// Every file of the store and the request, as text.
        fn store_text(&self) -> String {
            fn walk(p: &std::path::Path, out: &mut String) {
                if p.is_dir() {
                    for e in std::fs::read_dir(p).unwrap() {
                        walk(&e.unwrap().path(), out);
                    }
                } else if let Ok(t) = std::fs::read(p) {
                    out.push_str(&String::from_utf8_lossy(&t));
                }
            }
            let mut s = String::new();
            walk(self.state.path(), &mut s);
            s
        }
    }

    /// One supply path: files written first, the plan's arguments, the
    /// files changed after approval, the apply's arguments, and what the
    /// refusal must name.
    struct Low3Case {
        name: &'static str,
        files: Vec<(&'static str, String)>,
        plan: Vec<&'static str>,
        change: Vec<(&'static str, String)>,
        apply: Vec<&'static str>,
        want: &'static str,
        /// An inventory run (`--env` binds one): one execution on web01.
        inventory: bool,
    }

    fn low3_cases() -> Vec<Low3Case> {
        let r = || ("r.yaml", LOW3_RECIPE.to_string());
        let r2 = || ("r.yaml", V2_RECIPE.to_string());
        let vars = |body: &str| ("v.yaml", format!("version: 1\nvars:\n{body}"));
        let env_recipe =
            LOW3_RECIPE.replace("version: 1\n", "version: 1\ntargets:\n  groups: [web]\n");
        let env_project = "version: 1\nrecipe_paths: [.]\nallow_implicit_apply: true\nenvironments:\n  names: [dev, prod]\n  bind:\n    dev: { inventory: ./hosts1.yaml }\n    prod: { inventory: ./hosts1.yaml }\n".to_string();
        let hosts1 = "hosts:\n  web01:\n    address: 127.0.0.1\n    port: 20101\n    user: u\ngroups:\n  web:\n    hosts: [web01]\n".to_string();
        vec![
            Low3Case {
                name: "recipe default, no V1 option",
                files: vec![r()],
                plan: vec!["r.yaml"],
                change: vec![("r.yaml", LOW3_RECIPE.replace("value: a", "value: b"))],
                apply: vec!["r.yaml"],
                want: "variables differ: p",
                inventory: false,
            },
            Low3Case {
                name: "an unused variable's default, no V1 option",
                files: vec![r()],
                plan: vec!["r.yaml"],
                change: vec![("r.yaml", LOW3_RECIPE.replace("value: u", "value: w"))],
                apply: vec!["r.yaml"],
                want: "variables differ: unused",
                inventory: false,
            },
            Low3Case {
                name: "--vars-file, no V1 option (post-expansion path change)",
                files: vec![r(), vars("  p: a\n")],
                plan: vec!["r.yaml", "--vars-file", "v.yaml"],
                change: vec![vars("  p: b\n")],
                apply: vec!["r.yaml", "--vars-file", "v.yaml"],
                want: "variables differ: p",
                inventory: false,
            },
            Low3Case {
                name: "--vars-file, a comment only (provenance, OD-L3-4)",
                files: vec![r(), vars("  p: a\n")],
                plan: vec!["r.yaml", "--vars-file", "v.yaml"],
                change: vec![vars("  p: a\n# edited\n")],
                apply: vec!["r.yaml", "--vars-file", "v.yaml"],
                want: "files consulted differ",
                inventory: false,
            },
            Low3Case {
                name: "--vars-file, a variable no resource uses",
                files: vec![r(), vars(&format!("  unused: {LOW3_CANARY}\n"))],
                plan: vec!["r.yaml", "--vars-file", "v.yaml"],
                change: vec![vars(&format!("  unused: {LOW3_CANARY}x\n"))],
                apply: vec!["r.yaml", "--vars-file", "v.yaml"],
                want: "variables differ: unused",
                inventory: false,
            },
            Low3Case {
                name: "--vars-file added at apply, no variable it sets",
                files: vec![r(), ("e.yaml", "version: 1\n".to_string())],
                plan: vec!["r.yaml"],
                change: vec![],
                apply: vec!["r.yaml", "--vars-file", "e.yaml"],
                want: "files consulted differ",
                inventory: false,
            },
            Low3Case {
                name: "--var (V1 option)",
                files: vec![r()],
                plan: vec!["r.yaml", "--var", "p=\"a\""],
                change: vec![],
                apply: vec!["r.yaml", "--var", "p=\"b\""],
                want: "variables differ: p",
                inventory: false,
            },
            Low3Case {
                name: "--var at plan only",
                files: vec![r()],
                plan: vec!["r.yaml", "--var", "p=\"a\""],
                change: vec![],
                apply: vec!["r.yaml"],
                want: "variables differ: p",
                inventory: false,
            },
            Low3Case {
                name: "--var at apply only (same value, another layer)",
                files: vec![r()],
                plan: vec!["r.yaml"],
                change: vec![],
                apply: vec!["r.yaml", "--var", "p=\"a\""],
                want: "variables differ: p",
                inventory: false,
            },
            Low3Case {
                name: "bundle vars, no V1 option",
                files: vec![
                    r(),
                    ("site.yaml", "version: 1\nname: site\nvars:\n  p: a\nrecipes: [r.yaml]\n".to_string()),
                ],
                plan: vec!["site.yaml"],
                change: vec![("site.yaml", "version: 1\nname: site\nvars:\n  p: b\nrecipes: [r.yaml]\n".to_string())],
                apply: vec!["site.yaml"],
                want: "variables differ: p",
                inventory: false,
            },
            Low3Case {
                name: "a sensitive default (not named)",
                files: vec![(
                    "r.yaml",
                    LOW3_RECIPE.replace(
                        "  unused: { value: u }\n",
                        &format!("  unused: {{ value: u }}\n  db_token_low3: {{ value: {LOW3_SECRET}, sensitive: true }}\n"),
                    ),
                )],
                plan: vec!["r.yaml"],
                change: vec![(
                    "r.yaml",
                    LOW3_RECIPE.replace(
                        "  unused: { value: u }\n",
                        &format!("  unused: {{ value: u }}\n  db_token_low3: {{ value: {LOW3_SECRET}2, sensitive: true }}\n"),
                    ),
                )],
                apply: vec!["r.yaml"],
                want: "a sensitive variable differs (not named)",
                inventory: false,
            },
            Low3Case {
                name: "project vars_files, no V1 option",
                files: vec![
                    r(),
                    ("pv.yaml", "version: 1\nvars:\n  p: a\n".to_string()),
                    ("sinter.yaml", "version: 1\nvars_files: [./pv.yaml]\n".to_string()),
                ],
                plan: vec!["r.yaml", "--config", "sinter.yaml"],
                change: vec![("pv.yaml", "version: 1\nvars:\n  p: b\n".to_string())],
                apply: vec!["r.yaml", "--config", "sinter.yaml"],
                want: "variables differ: p",
                inventory: false,
            },
            Low3Case {
                name: "project recipe_vars, no V1 option",
                files: vec![
                    r(),
                    ("rv.yaml", "version: 1\nvars:\n  p: a\n".to_string()),
                    ("sinter.yaml", "version: 1\nrecipe_vars:\n  r: [./rv.yaml]\n".to_string()),
                ],
                plan: vec!["r.yaml", "--config", "sinter.yaml"],
                change: vec![("rv.yaml", "version: 1\nvars:\n  p: b\n".to_string())],
                apply: vec!["r.yaml", "--config", "sinter.yaml"],
                want: "variables differ: p",
                inventory: false,
            },
            Low3Case {
                name: "--env, the environment file changed",
                files: vec![
                    ("r.yaml", env_recipe.clone()),
                    ("sinter.yaml", env_project.clone()),
                    ("hosts1.yaml", hosts1.clone()),
                    ("known_hosts", String::new()),
                    ("environments/dev.yml", "version: 1\nvars:\n  p: a\n".to_string()),
                    ("environments/prod.yml", "version: 1\nvars:\n  p: a\n".to_string()),
                ],
                plan: vec!["r.yaml", "--config", "sinter.yaml", "--env", "dev", "--no-ssh-config"],
                change: vec![("environments/dev.yml", "version: 1\nvars:\n  p: b\n".to_string())],
                apply: vec!["r.yaml", "--config", "sinter.yaml", "--env", "dev", "--no-ssh-config"],
                want: "variables differ: p",
                inventory: true,
            },
            Low3Case {
                name: "--env, another environment with the same values",
                files: vec![
                    ("r.yaml", env_recipe),
                    ("sinter.yaml", env_project),
                    ("hosts1.yaml", hosts1),
                    ("known_hosts", String::new()),
                    ("environments/dev.yml", "version: 1\nvars:\n  p: a\n".to_string()),
                    ("environments/prod.yml", "version: 1\nvars:\n  p: a\n".to_string()),
                ],
                plan: vec!["r.yaml", "--config", "sinter.yaml", "--env", "dev", "--no-ssh-config"],
                change: vec![],
                apply: vec!["r.yaml", "--config", "sinter.yaml", "--env", "prod", "--no-ssh-config"],
                want: "the environment differs (approved: dev, this run: prod)",
                inventory: true,
            },
            // v1.18.0 V2 (design §6.8): an Absent optional variable is bound
            // explicitly (I-1), the schema is bound with the value (I-4),
            // and an equal value from another layer is another provenance
            // (I-2, OD-L3-4).
            Low3Case {
                name: "V2 an Absent optional variable given after approval",
                files: vec![r2()],
                plan: vec!["r.yaml"],
                change: vec![],
                apply: vec!["r.yaml", "--var", "sub=web"],
                want: "variables differ: sub",
                inventory: false,
            },
            Low3Case {
                name: "V2 the schema narrowed, the value unchanged",
                files: vec![r2()],
                plan: vec!["r.yaml"],
                change: vec![("r.yaml", V2_RECIPE.replace("max: 65535", "max: 65534"))],
                apply: vec!["r.yaml"],
                want: "variables differ: port",
                inventory: false,
            },
            Low3Case {
                name: "V2 a typed default replaced by an equal --var",
                files: vec![r2()],
                plan: vec!["r.yaml"],
                change: vec![],
                apply: vec!["r.yaml", "--var", "port=8080"],
                want: "variables differ: port",
                inventory: false,
            },
        ]
    }

    /// Study §7 / Owner §4.4: each supply path changed after approval is
    /// refused before any contact (no scripted target consumed, no model
    /// executed) and without spending the approval; with the original
    /// inputs restored the same approval then applies.
    #[test]
    fn low3_every_supply_path_is_bound_before_contact() {
        for case in low3_cases() {
            let fx = ApprovalFx::new();
            let abs = |argv: &[&'static str]| -> Vec<String> {
                argv.iter()
                    .map(|a| {
                        if a.ends_with(".yaml") {
                            fx.dir.path().join(a).display().to_string()
                        } else {
                            a.to_string()
                        }
                    })
                    .collect()
            };
            for (n, body) in &case.files {
                fx.write(n, body);
            }
            let plan = abs(&case.plan);
            let plan: Vec<&str> = plan.iter().map(String::as_str).collect();
            let (id, request) = fx.plan_and_approve(&plan);
            // The request and the record always bind the variables.
            let req: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&request).unwrap()).unwrap();
            assert_eq!(req["schema"], sinter::risk::approval::REQUEST_SCHEMA);
            assert_eq!(
                req["content"]["vars"]["schema"],
                sinter::varsresolve::APPROVAL_BINDING_SCHEMA,
                "{}",
                case.name
            );
            for (n, body) in &case.change {
                fx.write(n, body);
            }
            let mut apply = abs(&case.apply);
            apply.extend(["--approval".to_string(), id.clone()]);
            let apply: Vec<&str> = apply.iter().map(String::as_str).collect();
            // Two targets per execution: the re-plan and the apply.
            let run = fx.run(Phase::Apply, &apply, 2);
            let e = run.result.expect_err(case.name);
            assert!(
                e.message.contains("approval_vars_mismatch") && e.message.contains(case.want),
                "{}: {}",
                case.name,
                e.message
            );
            assert!(e
                .message
                .contains("no host was contacted and no approval was used"));
            assert!(!e.message.contains(LOW3_CANARY) && !e.message.contains(LOW3_SECRET));
            assert!(!e.message.contains("db_token_low3"), "{}", e.message);
            assert_eq!(run.untouched_targets, 2, "{}: contacted", case.name);
            assert!(run.models.is_empty(), "{}: executed", case.name);
            if !case.inventory {
                assert!(run.resolving.is_empty(), "{}", case.name);
            }
            assert_eq!(fx.state_of(&id), "unused", "{}", case.name);
            // Restored: the same approval applies (and is spent).
            for (n, body) in &case.files {
                fx.write(n, body);
            }
            let mut again = abs(&case.plan);
            again.extend(["--approval".to_string(), id.clone()]);
            let again: Vec<&str> = again.iter().map(String::as_str).collect();
            let run = fx.run(Phase::Apply, &again, 2);
            assert_eq!(
                run.result.as_ref().map_err(|e| e.message.clone()),
                Ok(&0),
                "{}",
                case.name
            );
            assert_eq!(fx.state_of(&id), "used", "{}", case.name);
            let text = fx.store_text();
            assert!(
                !text.contains(LOW3_CANARY) && !text.contains(LOW3_SECRET),
                "{}",
                case.name
            );
        }
    }

    /// An execution without variables binds the empty set explicitly
    /// (never omitted), and no secret or value reaches the request, the
    /// record, the ledger, a refusal or the provenance (canaries).
    #[test]
    fn low3_no_variables_is_bound_and_canaries_stay_out() {
        {
            let fx = ApprovalFx::new();
            let r = fx.write("r.yaml", RECIPE);
            let (_, request) = fx.plan_and_approve(&[&r]);
            let req: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&request).unwrap()).unwrap();
            let vars = &req["content"]["vars"];
            assert_eq!(vars["variables"], 0);
            assert_eq!(vars["named"], serde_json::json!([]));
            assert!(sinter::varsresolve::check_approval_binding(vars).is_ok());
        }
        let fx = ApprovalFx::new();
        let r = fx.write(
            "r.yaml",
            &LOW3_RECIPE.replace(
                "  unused: { value: u }\n",
                &format!("  unused: {{ value: u }}\n  db_token_low3: {{ value: {LOW3_SECRET}, sensitive: true }}\n"),
            ),
        );
        let v = fx.write(
            "v.yaml",
            &format!("version: 1\nvars:\n  unused: {LOW3_CANARY}\n"),
        );
        let (id, _) = fx.plan_and_approve(&[&r, "--vars-file", &v, "--var", "p=\"a\""]);
        let text = fx.store_text();
        assert!(!text.contains(LOW3_CANARY) && !text.contains(LOW3_SECRET));
        assert!(
            !text.contains("db_token_low3"),
            "a sensitive name is not listed"
        );
        // No unkeyed digest of a value either (what a reader could guess).
        for value in [LOW3_CANARY, LOW3_SECRET] {
            let typed =
                sinter::canonical::canonical_value(&sinter::value::Value::Str(value.to_string()))
                    .unwrap();
            for d in [
                sinter::risk::approval::sha256_hex(typed.as_bytes()),
                sinter::risk::approval::sha256_hex(value.as_bytes()),
            ] {
                assert!(!text.contains(&d));
            }
        }
        std::fs::write(&v, format!("version: 1\nvars:\n  unused: {LOW3_CANARY}2\n")).unwrap();
        let run = fx.run(
            Phase::Apply,
            &[&r, "--vars-file", &v, "--var", "p=\"a\"", "--approval", &id],
            2,
        );
        let e = run.result.unwrap_err();
        assert!(
            e.message.contains("approval_vars_mismatch"),
            "{}",
            e.message
        );
        assert!(!e.message.contains(LOW3_CANARY) && !e.message.contains(LOW3_SECRET));
        let text = fx.store_text();
        assert!(!text.contains(LOW3_CANARY) && !text.contains(LOW3_SECRET));
        // The provenance of the models that ran names layers and files only.
        let run = fx.run(Phase::Plan, &[&r, "--vars-file", &v, "--var", "p=\"a\""], 1);
        assert!(run.result.is_ok(), "{:?}", run.result.err());
        assert_eq!(run.models.len(), 1);
        let prov = serde_json::to_string(&sinter::varsresolve::provenance(&run.models[0])).unwrap();
        assert!(
            prov.contains("v.yaml") && prov.contains("command line"),
            "{prov}"
        );
        assert!(
            !prov.contains(LOW3_CANARY) && !prov.contains(LOW3_SECRET),
            "{prov}"
        );
    }

    #[test]
    fn approve_needs_a_terminal() {
        let e = approve_command(ApproveArgs {
            mode: Some("confirm".into()),
            show_mode: false,
            config: None,
            no_config: true,
            request: Some(std::path::PathBuf::from("/nonexistent")),
            expires: Some(30),
            show: None,
            sign: None,
            cosign: None,
            list: false,
            key: None,
            store: None,
        })
        .unwrap_err();
        assert!(e.message.contains("needs a terminal"), "{}", e.message);
    }

    #[test]
    fn tunnel_approval_options_are_separate_from_local_approval() {
        // --key and --store belong to tunnel approvals only.
        let e = approve_command(ApproveArgs {
            mode: Some("confirm".into()),
            show_mode: false,
            config: None,
            no_config: true,
            request: Some(std::path::PathBuf::from("/nonexistent")),
            expires: None,
            show: None,
            sign: None,
            cosign: None,
            list: false,
            key: Some(std::path::PathBuf::from("/nonexistent")),
            store: None,
        })
        .unwrap_err();
        assert!(e.message.contains("tunnel approvals"), "{}", e.message);
        // The cancellation is always signed.
        let e = runs_command(RunsArgs {
            command: RunsCommand::Cancel {
                run_id: "0".repeat(32),
                sign: false,
                key: std::path::PathBuf::from("/nonexistent"),
                expires: 10,
                skip_handlers: false,
            },
            store: None,
        })
        .unwrap_err();
        assert!(e.message.contains("always signed"), "{}", e.message);
    }

    #[test]
    fn operate_cli_parses() {
        use clap::Parser;
        assert!(Cli::try_parse_from(["sinter", "mcp", "--profile", "operate"]).is_err());
        assert!(Cli::try_parse_from([
            "sinter",
            "mcp",
            "--profile",
            "write",
            "--targets-file",
            "/x"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "sinter",
            "mcp",
            "--profile",
            "operate",
            "--targets-file",
            "/x"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["sinter", "mcp", "--store", "/x"]).is_err());
        assert!(Cli::try_parse_from(["sinter", "approve", "--sign", "ab"]).is_err());
        assert!(Cli::try_parse_from(["sinter", "approve", "--sign", "ab", "--key", "/k"]).is_ok());
        assert!(Cli::try_parse_from([
            "sinter", "approve", "--show", "ab", "--sign", "ab", "--key", "/k"
        ])
        .is_err());
        assert!(Cli::try_parse_from(["sinter", "runner", "init", "--approver", "owner"]).is_ok());
        assert!(Cli::try_parse_from(["sinter", "runs", "ledger-head"]).is_ok());
    }

    fn fixture() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    fn write(dir: &tempfile::TempDir, name: &str, body: &str) -> String {
        let p = dir.path().join(name);
        std::fs::write(&p, body).unwrap();
        p.display().to_string()
    }

    fn inventory(dir: &tempfile::TempDir) -> String {
        let kh = write(dir, "known_hosts", "");
        write(
            dir,
            "hosts.yaml",
            &format!(
                "hosts:\n  web01:\n    address: 127.0.0.1\n    port: 20101\n    user: u\n    known_hosts: {kh}\n  web02:\n    address: 127.0.0.1\n    port: 20102\n    user: u\n    known_hosts: {kh}\ngroups:\n  web:\n    hosts: [web01, web02]\n"
            ),
        )
    }

    fn web_recipe(dir: &tempfile::TempDir, name: &str) -> String {
        write(dir, name, WEB_RECIPE)
    }

    #[test]
    fn single_recipe_is_one_valid_run_covering_connect_and_resources() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", RECIPE);
        let w = wiring(ProgressMode::Tty);
        let code = drive(Phase::Plan, &[&r, "--format", "json"], &w, vec![base()]).unwrap();
        assert_eq!(code, 0);
        let streams = w.streams();
        assert_eq!(streams.len(), 1);
        assert_eq!(
            streams[0],
            [
                "run start Plan",
                "connect start None",
                "connect end Completed 0",
                "resources start Some(1)",
                "item",
                "resources end Completed 1",
                "run end Completed"
            ]
        );
        assert_eq!(
            w.infos.lock().unwrap().as_slice(),
            &[SessionInfo {
                kind: RunKind::Plan,
                references_secrets: false
            }]
        );
    }

    #[test]
    fn each_command_reports_its_own_run_kind() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", RECIPE);
        for (phase, want) in [
            (Phase::Plan, "run start Plan"),
            (Phase::Apply, "run start Apply"),
            (Phase::Audit, "run start Audit"),
        ] {
            let w = wiring(ProgressMode::Tty);
            let _ = drive(phase, &[&r, "--format", "json"], &w, vec![base()]);
            assert_eq!(w.streams()[0][0], want);
        }
    }

    #[test]
    fn audit_drift_completes_the_run() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", RECIPE);
        let w = wiring(ProgressMode::Tty);
        // /etc/perf/a is absent: drift, exit 7, which is a finding not a failure.
        let code = drive(Phase::Audit, &[&r, "--format", "json"], &w, vec![base()]).unwrap();
        assert_eq!(code, 7);
        assert_eq!(w.streams()[0].last().unwrap(), "run end Completed");
    }

    /// Owner #72 (design §10.1): audit of one `selinux_relabel`-marked file
    /// (or directory) resource on a scripted target. Returns the audit
    /// report so each judgement case can assert status, drift details and
    /// the commands audit dispatched.
    fn audit_selinux_report(body: &str, target: FakeTarget) -> sinter::audit::AuditReport {
        let dir = fixture();
        let r = write(&dir, "r.yaml", body);
        let source = load_source(std::path::Path::new(&r)).unwrap();
        let a = target_args(Phase::Audit, &[&r]);
        FAKE_TARGETS.with(|f| f.borrow_mut().push_back(target));
        let outcome = execute(
            Phase::Audit,
            source.units()[0].model.clone(),
            &Target {
                name: "localhost".to_string(),
                spec: TargetSpec { ssh: None },
                loopback: false,
            },
            &a,
            None,
            Arc::new(sinter::progress::NoopSink),
            None,
        )
        .unwrap();
        FAKE_TARGETS.with(|f| f.borrow_mut().clear());
        match outcome {
            Outcome::Audit(report) => report,
            _ => panic!("expected an audit report"),
        }
    }

    fn marked_file_recipe(marked: bool) -> String {
        let mark = if marked {
            "      selinux_relabel: true\n"
        } else {
            ""
        };
        format!(
            "version: 1\nresources:\n  - id: f\n    type: file\n    with:\n      path: /etc/perf/a\n      content: x\n{mark}"
        )
    }

    fn rocky_selinux_target() -> FakeTarget {
        FakeTarget::rocky9()
            .with_fake_fs()
            .with_fs_dir("/etc/perf")
            .with_fs_file("/etc/perf/a", "x")
            .with_selinux("Enforcing")
            .with_policy_label("/etc/perf/a", "system_u:object_r:var_t:s0")
    }

    /// Owner #72 §7.1/§7.3: the audit judgements for a marked file, on a
    /// scripted (FakeTarget) target only - never a real Linux result.
    #[test]
    fn audit_selinux_label_judgements() {
        use sinter::audit::AuditResourceStatus as S;
        let body = marked_file_recipe(true);

        // Match under the type-only contract: the user differs
        // (unconfined_u vs the policy's system_u) but the type agrees.
        let t = rocky_selinux_target()
            .with_selinux_label("/etc/perf/a", "unconfined_u:object_r:var_t:s0");
        let rep = audit_selinux_report(&body, t);
        let f = &rep.resources[0];
        assert_eq!(f.status, S::Compliant, "{:?}", f.reason);
        assert!(
            f.reason
                .as_deref()
                .unwrap_or("")
                .contains("SELinux type var_t matches"),
            "{:?}",
            f.reason
        );
        assert_eq!(rep.summary.drifted, 0);
        assert!(
            rep.commands
                .iter()
                .all(|c| !c.program.contains("restorecon")
                    && !c.program.contains("chcon")
                    && !c.program.contains("semanage")),
            "audit dispatched a changing command"
        );

        // Type mismatch: Drift with a selinux_type detail (never no_drift).
        let t = rocky_selinux_target().with_selinux_label(
            "/etc/perf/a",
            "unconfined_u:object_r:httpd_sys_content_t:s0",
        );
        let rep = audit_selinux_report(&body, t);
        let f = &rep.resources[0];
        assert_eq!(f.status, S::Drift, "{:?}", f.reason);
        assert_eq!(rep.summary.drifted, 1);
        let d = f
            .details
            .iter()
            .find(|d| d.dimension == "selinux_type")
            .expect("a selinux_type drift detail");
        assert_eq!(d.observed, "httpd_sys_content_t");
        assert_eq!(d.desired, "var_t");

        // Local policy respected: the policy default is the custom type and
        // the file carries it - a match even though it differs from var_t.
        let t = rocky_selinux_target()
            .with_policy_label("/etc/perf/a", "system_u:object_r:myapp_t:s0")
            .with_selinux_label("/etc/perf/a", "system_u:object_r:myapp_t:s0");
        let rep = audit_selinux_report(&body, t);
        assert_eq!(rep.resources[0].status, S::Compliant);

        // Customizable policy default still compares: a var_t file where
        // the (customizable) default is httpd_sys_content_t is drift.
        let t = rocky_selinux_target()
            .with_policy_label("/etc/perf/a", "system_u:object_r:httpd_sys_content_t:s0")
            .with_selinux_label("/etc/perf/a", "system_u:object_r:var_t:s0");
        let rep = audit_selinux_report(&body, t);
        assert_eq!(rep.resources[0].status, S::Drift);

        // No current label, and no policy default: observation failures are
        // Error, never Compliant.
        let rep = audit_selinux_report(&body, rocky_selinux_target());
        assert_eq!(
            rep.resources[0].status,
            S::Error,
            "{:?}",
            rep.resources[0].reason
        );
        let t = FakeTarget::rocky9()
            .with_fake_fs()
            .with_fs_dir("/etc/perf")
            .with_fs_file("/etc/perf/a", "x")
            .with_selinux("Enforcing")
            .with_selinux_label("/etc/perf/a", "unconfined_u:object_r:var_t:s0");
        let rep = audit_selinux_report(&body, t);
        assert_eq!(
            rep.resources[0].status,
            S::Error,
            "{:?}",
            rep.resources[0].reason
        );

        // Unparsable current label (garbage xattr value): Error.
        let mut t = rocky_selinux_target();
        t.fs.as_mut().unwrap().xattrs.insert(
            "/etc/perf/a".to_string(),
            [("security.selinux".to_string(), "not-base64!!".to_string())]
                .into_iter()
                .collect(),
        );
        let rep = audit_selinux_report(&body, t);
        assert_eq!(
            rep.resources[0].status,
            S::Error,
            "{:?}",
            rep.resources[0].reason
        );

        // Observation tool unavailable (getfattr removed): Error.
        let mut t = rocky_selinux_target()
            .with_selinux_label("/etc/perf/a", "unconfined_u:object_r:var_t:s0");
        t.executables.remove("/usr/bin/getfattr");
        let rep = audit_selinux_report(&body, t);
        assert_eq!(
            rep.resources[0].status,
            S::Error,
            "{:?}",
            rep.resources[0].reason
        );

        // Disabled SELinux (EL facts): Owner #73 (a) - the facet does not
        // apply, but a compliant resource stays Compliant with a note.
        let t = rocky_selinux_target()
            .with_selinux("Disabled")
            .with_selinux_label(
                "/etc/perf/a",
                "unconfined_u:object_r:httpd_sys_content_t:s0",
            );
        let rep = audit_selinux_report(&body, t);
        assert_eq!(
            rep.resources[0].status,
            S::Compliant,
            "{:?}",
            rep.resources[0].reason
        );
        assert!(
            rep.resources[0]
                .reason
                .as_deref()
                .unwrap_or("")
                .contains("does not apply"),
            "{:?}",
            rep.resources[0].reason
        );
        assert_eq!(rep.summary.drifted, 0);
        assert_eq!(rep.summary.not_applicable, 0);

        // Disabled + content drift: the drift is preserved (the facet
        // note never masks other facets).
        let t = FakeTarget::rocky9()
            .with_fake_fs()
            .with_fs_dir("/etc/perf")
            .with_fs_file("/etc/perf/a", "y")
            .with_selinux("Disabled")
            .with_policy_label("/etc/perf/a", "system_u:object_r:var_t:s0")
            .with_selinux_label(
                "/etc/perf/a",
                "unconfined_u:object_r:httpd_sys_content_t:s0",
            );
        let rep = audit_selinux_report(&body, t);
        assert_eq!(
            rep.resources[0].status,
            S::Drift,
            "{:?}",
            rep.resources[0].reason
        );
        assert!(rep.resources[0]
            .details
            .iter()
            .any(|d| d.dimension == "content"));

        // Disabled + metadata (mode) drift: preserved as Drift.
        let mode_body = "version: 1\nresources:\n  - id: f\n    type: file\n    with:\n      path: /etc/perf/a\n      content: x\n      mode: \"0600\"\n      selinux_relabel: true\n";
        let t = rocky_selinux_target()
            .with_selinux("Disabled")
            .with_selinux_label(
                "/etc/perf/a",
                "unconfined_u:object_r:httpd_sys_content_t:s0",
            );
        let rep = audit_selinux_report(mode_body, t);
        assert_eq!(
            rep.resources[0].status,
            S::Drift,
            "{:?}",
            rep.resources[0].reason
        );
        assert!(rep.resources[0]
            .details
            .iter()
            .any(|d| d.dimension == "mode"));

        // Unknown mode (EL facts, garbled getenforce answer): Error.
        let t = rocky_selinux_target()
            .with_selinux("BogusMode")
            .with_selinux_label("/etc/perf/a", "unconfined_u:object_r:var_t:s0");
        let rep = audit_selinux_report(&body, t);
        assert_eq!(
            rep.resources[0].status,
            S::Error,
            "{:?}",
            rep.resources[0].reason
        );

        // Non-EL target (Ubuntu facts): the facet does not apply even
        // with probes scripted (family check first), and Owner #73 (a)
        // keeps the compliant verdict with the note.
        let t = base()
            .with_selinux("Enforcing")
            .with_policy_label("/etc/perf/a", "system_u:object_r:var_t:s0")
            .with_fs_file("/etc/perf/a", "x")
            .with_selinux_label(
                "/etc/perf/a",
                "unconfined_u:object_r:httpd_sys_content_t:s0",
            );
        let rep = audit_selinux_report(&body, t);
        assert_eq!(
            rep.resources[0].status,
            S::Compliant,
            "{:?}",
            rep.resources[0].reason
        );
        assert!(
            rep.resources[0]
                .reason
                .as_deref()
                .unwrap_or("")
                .contains("does not apply"),
            "{:?}",
            rep.resources[0].reason
        );

        // Unmarked resource: the drifted label is not compared at all.
        let t = rocky_selinux_target().with_selinux_label(
            "/etc/perf/a",
            "unconfined_u:object_r:httpd_sys_content_t:s0",
        );
        let rep = audit_selinux_report(&marked_file_recipe(false), t);
        assert_eq!(rep.resources[0].status, S::Compliant);

        // A marked file whose path is now a symlink: the existing
        // wrong-kind drift stands and no label facet runs on the link.
        let mut t = rocky_selinux_target();
        t.fs.as_mut()
            .unwrap()
            .put_symlink("/etc/perf/a", "/elsewhere", 0, 0);
        let rep = audit_selinux_report(&body, t);
        assert_eq!(rep.resources[0].status, S::Drift);
        assert!(rep.resources[0]
            .details
            .iter()
            .all(|d| d.dimension != "selinux_type"));
    }

    /// Owner #72 §7.1/§7.3: a marked directory is compared the same way.
    #[test]
    fn audit_selinux_label_directory_judgement() {
        use sinter::audit::AuditResourceStatus as S;
        let body = "version: 1\nresources:\n  - id: d\n    type: directory\n    with:\n      path: /etc/perf\n      selinux_relabel: true\n";
        let t = FakeTarget::rocky9()
            .with_fake_fs()
            .with_fs_dir("/etc/perf")
            .with_selinux("Enforcing")
            .with_policy_label("/etc/perf", "system_u:object_r:var_t:s0")
            .with_selinux_label("/etc/perf", "system_u:object_r:httpd_sys_content_t:s0");
        let rep = audit_selinux_report(body, t);
        assert_eq!(
            rep.resources[0].status,
            S::Drift,
            "{:?}",
            rep.resources[0].reason
        );
        assert!(rep.resources[0]
            .details
            .iter()
            .any(|d| d.dimension == "selinux_type"));
    }

    /// Owner #73 (MEDIUM-02): apply a marked file plus its generated-style
    /// relabel command on a scripted target; returns the run report.
    fn apply_selinux_report(body: &str, target: FakeTarget) -> sinter::engine::RunReport {
        let dir = fixture();
        let r = write(&dir, "r.yaml", body);
        let source = load_source(std::path::Path::new(&r)).unwrap();
        let a = target_args(Phase::Apply, &[&r]);
        FAKE_TARGETS.with(|f| f.borrow_mut().push_back(target));
        let outcome = execute(
            Phase::Apply,
            source.units()[0].model.clone(),
            &Target {
                name: "localhost".to_string(),
                spec: TargetSpec { ssh: None },
                loopback: false,
            },
            &a,
            None,
            Arc::new(sinter::progress::NoopSink),
            None,
        )
        .unwrap();
        FAKE_TARGETS.with(|f| f.borrow_mut().clear());
        match outcome {
            Outcome::Run(report) => *report,
            _ => panic!("expected a run report"),
        }
    }

    fn relabel_apply_body(command_extra: &str, args: &str) -> String {
        format!(
            "version: 1\nresources:\n  - id: f\n    type: file\n    with:\n      path: /etc/perf/a\n      content: x\n      selinux_relabel: true\n  - id: relabel_0\n    type: command\n    depends_on: [f]\n{command_extra}    with:\n      program: \"/usr/sbin/restorecon\"\n      args: {args}\n      changed_when: 'result.stdout != \"\"'\n"
        )
    }

    fn relabel_target() -> FakeTarget {
        FakeTarget::rocky9()
            .with_fake_fs()
            .with_fs_dir("/etc/perf")
            .with_fs_file("/etc/perf/a", "x")
            .with_selinux("Enforcing")
            .with_policy_label("/etc/perf/a", "system_u:object_r:var_t:s0")
            .with_restorecon()
    }

    fn relabel_result(rep: &sinter::engine::RunReport) -> &sinter::result::ResourceResult {
        rep.resources
            .iter()
            .find(|r| r.id == "relabel_0")
            .expect("relabel_0 result")
    }

    /// Owner #73 §4.4: post-relabel confirmation on a scripted target.
    #[test]
    fn relabel_apply_confirms_the_policy_type_was_reached() {
        use sinter::engine::AggregateStatus;
        use sinter::result::{Change, Execution};
        let scoped = "[\"-v\", \"--\", \"/etc/perf/a\"]";

        // Success: drifted label is relabeled to the policy default.
        let t = relabel_target().with_selinux_label(
            "/etc/perf/a",
            "unconfined_u:object_r:httpd_sys_content_t:s0",
        );
        let rep = apply_selinux_report(&relabel_apply_body("", scoped), t);
        assert_eq!(relabel_result(&rep).execution, Execution::Succeeded);
        assert_eq!(relabel_result(&rep).change, Change::Changed);
        assert_eq!(rep.status, AggregateStatus::Success);

        // Already at the default (user differs only): idempotent success,
        // no change reported.
        let t =
            relabel_target().with_selinux_label("/etc/perf/a", "unconfined_u:object_r:var_t:s0");
        let rep = apply_selinux_report(&relabel_apply_body("", scoped), t);
        assert_eq!(relabel_result(&rep).execution, Execution::Succeeded);
        assert_eq!(relabel_result(&rep).change, Change::None);
        assert_eq!(rep.status, AggregateStatus::Success);

        // restorecon rc != 0: failed (existing path).
        let t = relabel_target().with_restorecon_exit(1).with_selinux_label(
            "/etc/perf/a",
            "unconfined_u:object_r:httpd_sys_content_t:s0",
        );
        let rep = apply_selinux_report(&relabel_apply_body("", scoped), t);
        assert_eq!(relabel_result(&rep).execution, Execution::Failed);
        assert_ne!(rep.status, AggregateStatus::Success);

        // restorecon rc 0 but nothing relabeled: confirmation fails.
        let t = relabel_target().with_restorecon_noop().with_selinux_label(
            "/etc/perf/a",
            "unconfined_u:object_r:httpd_sys_content_t:s0",
        );
        let rep = apply_selinux_report(&relabel_apply_body("", scoped), t);
        assert_eq!(
            relabel_result(&rep).execution,
            Execution::Failed,
            "{:?}",
            relabel_result(&rep).reason
        );
        assert!(
            relabel_result(&rep)
                .reason
                .as_deref()
                .unwrap_or("")
                .contains("policy default"),
            "{:?}",
            relabel_result(&rep).reason
        );
        assert_ne!(rep.status, AggregateStatus::Success);

        // Policy default unobservable (no scripted matchpathcon label):
        // confirmation cannot pass, so the resource fails.
        let t = FakeTarget::rocky9()
            .with_fake_fs()
            .with_fs_dir("/etc/perf")
            .with_fs_file("/etc/perf/a", "x")
            .with_selinux("Enforcing")
            .with_restorecon()
            .with_selinux_label("/etc/perf/a", "unconfined_u:object_r:var_t:s0");
        let rep = apply_selinux_report(&relabel_apply_body("", scoped), t);
        assert_eq!(
            relabel_result(&rep).execution,
            Execution::Failed,
            "{:?}",
            relabel_result(&rep).reason
        );

        // Local policy default respected: the scripted default is a
        // custom type and relabel reaches it.
        let t = relabel_target()
            .with_policy_label("/etc/perf/a", "system_u:object_r:myapp_t:s0")
            .with_selinux_label("/etc/perf/a", "unconfined_u:object_r:var_t:s0");
        let rep = apply_selinux_report(&relabel_apply_body("", scoped), t);
        assert_eq!(
            relabel_result(&rep).execution,
            Execution::Succeeded,
            "{:?}",
            relabel_result(&rep).reason
        );
        assert_eq!(rep.status, AggregateStatus::Success);

        // Legacy recursive form: confirmation still applies to the marked
        // resources under its root (noop restorecon must fail).
        let legacy = "[\"-R\", \"-v\", \"--\", \"/etc/perf\"]";
        let t = relabel_target().with_restorecon_noop().with_selinux_label(
            "/etc/perf/a",
            "unconfined_u:object_r:httpd_sys_content_t:s0",
        );
        let rep = apply_selinux_report(&relabel_apply_body("", legacy), t);
        assert_eq!(
            relabel_result(&rep).execution,
            Execution::Failed,
            "{:?}",
            relabel_result(&rep).reason
        );

        // Sensitive command: the failure reason is redacted (no path/type).
        let t = relabel_target().with_restorecon_noop().with_selinux_label(
            "/etc/perf/a",
            "unconfined_u:object_r:httpd_sys_content_t:s0",
        );
        let rep = apply_selinux_report(&relabel_apply_body("    sensitive: true\n", scoped), t);
        assert_eq!(relabel_result(&rep).execution, Execution::Failed);
        let reason = relabel_result(&rep).reason.clone().unwrap_or_default();
        assert!(reason.contains("redacted"), "{reason}");
        assert!(!reason.contains("/etc/perf/a"), "{reason}");
    }

    /// Owner #72 §7.2: the marking field is a literal bool on file/directory
    /// only (a computed string, or the field on a link, is a schema refusal).
    #[test]
    fn selinux_relabel_marking_is_a_literal_bool_on_file_and_directory() {
        let dir = fixture();
        let bad = write(
            &dir,
            "bad.yaml",
            "version: 1\nresources:\n  - id: f\n    type: file\n    with:\n      path: /etc/perf/a\n      content: x\n      selinux_relabel: \"yes\"\n",
        );
        let e = load_source(std::path::Path::new(&bad)).unwrap_err();
        assert!(
            e.message.contains("selinux_relabel must be true or false"),
            "{}",
            e.message
        );
        let bad_link = write(
            &dir,
            "bad-link.yaml",
            "version: 1\nresources:\n  - id: l\n    type: link\n    with:\n      path: /etc/perf/l\n      target: /etc/perf/a\n      selinux_relabel: true\n",
        );
        let e = load_source(std::path::Path::new(&bad_link)).unwrap_err();
        assert!(e.message.contains("selinux_relabel"), "{}", e.message);
    }

    #[test]
    fn a_connect_failure_ends_the_run_and_returns_the_unchanged_error() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", PKG_RECIPE);
        let w = wiring(ProgressMode::Tty);
        let err = drive(
            Phase::Apply,
            &[&r, "--format", "json"],
            &w,
            vec![FakeTarget::unsupported()],
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Connect);
        assert_eq!(
            w.streams(),
            vec![vec![
                "run start Apply".to_string(),
                "connect start None".into(),
                "connect end Failed 0".into(),
                "run end Failed".into()
            ]]
        );
    }

    #[test]
    fn a_disabled_mode_builds_no_session_at_all() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", RECIPE);
        let inv = inventory(&dir);
        let q = web_recipe(&dir, "web.yaml");
        let w = wiring(ProgressMode::Disabled);
        drive(Phase::Plan, &[&r, "--format", "json"], &w, vec![base()]).unwrap();
        drive(
            Phase::Plan,
            &[&q, "--hosts", &inv, "--no-ssh-config", "--format", "json"],
            &w,
            vec![base(), base()],
        )
        .unwrap();
        assert!(w.infos.lock().unwrap().is_empty());
        assert!(w.streams().is_empty());
    }

    #[test]
    fn json_never_enables_progress_whatever_the_terminal() {
        assert_eq!(mode_from_environment(true), ProgressMode::Disabled);
    }

    #[test]
    fn single_host_resolution_is_a_stage_of_the_run() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", RECIPE);
        let w = wiring(ProgressMode::Tty);
        // `ssh -G 127.0.0.1` really runs; the engine uses the scripted target.
        let code = drive(
            Phase::Plan,
            &[&r, "--host", "127.0.0.1", "--port", "1", "--format", "json"],
            &w,
            vec![base()],
        )
        .unwrap();
        assert_eq!(code, 0);
        let s = w.streams();
        assert_eq!(s.len(), 1);
        assert_eq!(
            s[0][..5],
            [
                "run start Plan",
                "resolve start Some(1)",
                "resolve item 0",
                "resolve end Completed 1",
                "connect start None"
            ]
        );
        assert_eq!(s[0].last().unwrap(), "run end Completed");
    }

    #[test]
    fn without_ssh_config_there_is_no_resolve_stage() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", RECIPE);
        let w = wiring(ProgressMode::Tty);
        drive(
            Phase::Plan,
            &[
                &r,
                "--host",
                "127.0.0.1",
                "--port",
                "1",
                "--no-ssh-config",
                "--format",
                "json",
            ],
            &w,
            vec![base()],
        )
        .unwrap();
        assert_eq!(
            w.streams()[0][..2],
            ["run start Plan", "connect start None"]
        );
    }

    #[test]
    fn a_resolve_failure_ends_the_run() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", RECIPE);
        // Rejected before `ssh` is spawned: a deterministic resolve failure.
        let w = wiring(ProgressMode::Tty);
        let err = drive(
            Phase::Plan,
            &[&r, "--host=-bad", "--format", "json"],
            &w,
            vec![],
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Schema);
        assert_eq!(
            w.streams(),
            vec![vec![
                "run start Plan".to_string(),
                "resolve start Some(1)".into(),
                "resolve item 0".into(),
                "resolve end Failed 1".into(),
                "run end Failed".into()
            ]]
        );
        // The same failure without the OpenSSH evaluation has no stage but
        // still ends the run that began.
        let w = wiring(ProgressMode::Tty);
        let err = drive(
            Phase::Plan,
            &[&r, "--host=-bad", "--no-ssh-config", "--format", "json"],
            &w,
            vec![],
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Schema);
        assert_eq!(
            w.streams(),
            vec![vec!["run start Plan".to_string(), "run end Failed".into()]]
        );
    }

    #[test]
    fn inventory_runs_have_a_resolution_scope_then_one_scope_per_execution() {
        let dir = fixture();
        let inv = inventory(&dir);
        let q = web_recipe(&dir, "web.yaml");
        let w = wiring(ProgressMode::Tty);
        let code = drive(
            Phase::Plan,
            &[&q, "--hosts", &inv, "--format", "json"],
            &w,
            vec![base(), base()],
        )
        .unwrap();
        assert_eq!(code, 0);
        let s = w.streams();
        assert_eq!(s.len(), 3, "resolution + two executions: {s:#?}");
        assert_eq!(
            s[0],
            [
                "run start Plan",
                "resolve start Some(2)",
                "resolve item 0",
                "resolve item 1",
                "resolve end Completed 2",
                "run end Completed"
            ]
        );
        for exec in &s[1..] {
            assert_eq!(exec[0], "run start Plan");
            assert_eq!(exec[1], "connect start None");
            assert_eq!(exec.last().unwrap(), "run end Completed");
            assert_eq!(exec.iter().filter(|e| e.starts_with("run ")).count(), 2);
        }
    }

    #[test]
    fn without_ssh_config_the_resolution_scope_has_no_stage() {
        let dir = fixture();
        let inv = inventory(&dir);
        let q = web_recipe(&dir, "web.yaml");
        let w = wiring(ProgressMode::Tty);
        drive(
            Phase::Plan,
            &[&q, "--hosts", &inv, "--no-ssh-config", "--format", "json"],
            &w,
            vec![base(), base()],
        )
        .unwrap();
        assert_eq!(w.streams()[0], ["run start Plan", "run end Completed"]);
    }

    #[test]
    fn a_failing_execution_does_not_disturb_the_others_in_plan() {
        let dir = fixture();
        let inv = inventory(&dir);
        let q = web_recipe(&dir, "web.yaml");
        let w = wiring(ProgressMode::Tty);
        // web01 succeeds, web02 cannot connect; plan attempts both.
        let code = drive(
            Phase::Plan,
            &[&q, "--hosts", &inv, "--no-ssh-config", "--format", "json"],
            &w,
            vec![base(), FakeTarget::unsupported()],
        )
        .unwrap();
        assert_eq!(code, 3, "the most severe execution code");
        let s = w.streams();
        assert_eq!(s.len(), 3);
        assert_eq!(s[1].last().unwrap(), "run end Completed");
        assert_eq!(
            s[2],
            [
                "run start Plan",
                "connect start None",
                "connect end Failed 0",
                "run end Failed"
            ]
        );
    }

    #[test]
    fn apply_that_stops_gives_the_unrun_executions_no_session() {
        let dir = fixture();
        let inv = inventory(&dir);
        let q = web_recipe(&dir, "web.yaml");
        let w = wiring(ProgressMode::Tty);
        let code = drive(
            Phase::Apply,
            &[&q, "--hosts", &inv, "--no-ssh-config", "--format", "json"],
            &w,
            vec![FakeTarget::unsupported(), base()],
        )
        .unwrap();
        assert_eq!(code, 3);
        // resolution + web01 only: web02 was never run, so it has no scope.
        assert_eq!(w.streams().len(), 2);
        assert_eq!(w.infos.lock().unwrap().len(), 2);
    }

    #[test]
    fn an_inventory_failure_ends_the_resolution_scope() {
        let dir = fixture();
        let q = web_recipe(&dir, "web.yaml");
        let missing = dir.path().join("nope.yaml").display().to_string();
        let w = wiring(ProgressMode::Tty);
        let err = drive(
            Phase::Plan,
            &[&q, "--hosts", &missing, "--format", "json"],
            &w,
            vec![],
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Schema);
        assert_eq!(
            w.streams(),
            vec![vec!["run start Plan".to_string(), "run end Failed".into()]]
        );
    }

    #[test]
    fn a_bundle_on_localhost_has_one_scope_per_recipe_and_no_resolution_scope() {
        let dir = fixture();
        write(&dir, "a.yaml", RECIPE);
        write(&dir, "b.yaml", RECIPE);
        let b = write(
            &dir,
            "stack.yaml",
            "version: 1\nname: stack\nrecipes: [a.yaml, b.yaml]\n",
        );
        let w = wiring(ProgressMode::Tty);
        let code = drive(
            Phase::Plan,
            &[&b, "--format", "json"],
            &w,
            vec![base(), base()],
        )
        .unwrap();
        assert_eq!(code, 0);
        let s = w.streams();
        assert_eq!(s.len(), 2);
        for exec in &s {
            assert_eq!(exec[0], "run start Plan");
            assert_eq!(exec.last().unwrap(), "run end Completed");
        }
    }

    #[test]
    fn a_secret_reference_is_reported_to_the_consumer_and_stays_out_of_every_stream() {
        let dir = fixture();
        std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
        let id = sinter::secrets::generate_identity();
        let ct = sinter::secrets::encrypt_to_recipients(
            b"MAIN-CANARY-SECRET-PLAINTEXT",
            std::slice::from_ref(&id.recipient),
        )
        .unwrap();
        std::fs::write(dir.path().join("secrets/MAINCANARYREF.age"), ct).unwrap();
        let r = write(
            &dir,
            "r.yaml",
            "version: 1\nresources:\n  - id: acct\n    type: user\n    with:\n      name: app\n      password_hash: { secret: secrets/MAINCANARYREF.age }\n",
        );
        let w = wiring(ProgressMode::Tty);
        // Fails at target resolution, before the engine exists: the secret is
        // never opened (a test must not reach for a real identity or a tty).
        let _ = drive(
            Phase::Plan,
            &[&r, "--host=-bad", "--no-ssh-config", "--format", "json"],
            &w,
            vec![],
        );
        assert_eq!(
            w.infos.lock().unwrap().as_slice(),
            &[SessionInfo {
                kind: RunKind::Plan,
                references_secrets: true
            }]
        );
        let all = format!("{:?}", w.streams());
        for canary in ["MAINCANARYREF", "MAIN-CANARY-SECRET-PLAINTEXT", "secrets/"] {
            assert!(!all.contains(canary), "{canary} in {all}");
        }
    }

    /// v1.19.0 C (M-03 R2): the exit code of a `groups_absent` apply whose
    /// removal failed (5) or did not complete (6), through the real wiring;
    /// the re-observation never turns a failure into success.
    #[test]
    fn groups_absent_failures_keep_their_exit_codes() {
        let dir = fixture();
        let r = write(
            &dir,
            "r.yaml",
            "version: 1\nresources:\n  - id: u\n    type: user\n    with:\n      name: app\n      groups_absent: [ga, gb]\n",
        );
        let host = || {
            FakeTarget::ubuntu2404()
                .with_fake_fs()
                .with_executable("/usr/bin/gpasswd")
                .with_group("ga", 30)
                .with_group("gb", 31)
                .with_user("app", 990, 990, "/h", "/bin/sh")
                .with_membership("ga", "app")
                .with_membership("gb", "app")
        };
        let ok = host();
        let w = wiring(ProgressMode::Disabled);
        assert_eq!(
            drive(Phase::Apply, &[&r, "--format", "json"], &w, vec![ok]).unwrap(),
            0
        );
        let mut failed = host();
        failed.accounts.fail_nth.insert("gpasswd".into(), 2);
        assert_eq!(
            drive(Phase::Apply, &[&r, "--format", "json"], &w, vec![failed]).unwrap(),
            5
        );
        let mut noeffect = host();
        noeffect.accounts.forced.insert(
            "gpasswd".into(),
            sinter::executor::Output {
                completion: sinter::executor::Completion::Exited(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            },
        );
        assert_eq!(
            drive(Phase::Apply, &[&r, "--format", "json"], &w, vec![noeffect]).unwrap(),
            5
        );
        let mut indet = host();
        indet.accounts.forced.insert(
            "gpasswd".into(),
            sinter::executor::Output {
                completion: sinter::executor::Completion::Indeterminate {
                    started: true,
                    reason: "connection lost".into(),
                },
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            },
        );
        assert_eq!(
            drive(Phase::Apply, &[&r, "--format", "json"], &w, vec![indet]).unwrap(),
            6
        );
    }

    #[test]
    fn apply_stops_on_every_non_zero_exit_code() {
        for code in [2u8, 3, 4, 5, 6, 7] {
            assert!(stops_remaining(Phase::Apply, code), "apply, exit {code}");
        }
        assert!(!stops_remaining(Phase::Apply, 0));
    }

    /// v1.25.0: every recipe of a bundle takes the lock of the host for itself
    /// and finds it free after the one before; a host in use is exit code 3
    /// and does not touch the other hosts.
    #[test]
    fn each_recipe_of_a_bundle_applies_under_its_own_lock() {
        let dir = fixture();
        for n in ["a", "b"] {
            write(&dir, &format!("{n}.yaml"), &format!("version: 1\nresources:\n  - id: {n}\n    type: file\n    with:\n      path: /etc/perf/{n}\n      content: x\n"));
        }
        let site = write(&dir, "site.yaml", "version: 1\nrecipes: [a.yaml, b.yaml]\n");
        let w = wiring(ProgressMode::Disabled);
        let t = base();
        let two = || vec![t.clone(), t.clone()];
        assert_eq!(drive(Phase::Plan, &[&site], &w, two()).unwrap(), 0);
        assert_eq!(t.host_lock.state().taken, 0);
        assert_eq!(drive(Phase::Apply, &[&site], &w, two()).unwrap(), 0);
        assert_eq!(t.host_lock.state().taken, 2);
        assert_eq!(t.host_lock.state().holder, None);
        t.host_lock.state().holder = Some("run-x".into());
        let e = drive(Phase::Apply, &[&site], &w, two());
        let code = e.unwrap_or_else(|e| e.kind.exit_code() as u8);
        assert_eq!(code, 3);
        assert_eq!(t.host_lock.state().taken, 2, "neither recipe went on");
        let other = base();
        let both = vec![other.clone(), other.clone()];
        assert_eq!(drive(Phase::Apply, &[&site], &w, both).unwrap(), 0);
        assert_eq!(other.host_lock.state().taken, 2);
    }

    #[test]
    fn read_only_phases_never_stop() {
        for code in [0u8, 2, 3, 4, 5, 6, 7] {
            assert!(!stops_remaining(Phase::Plan, code), "plan, exit {code}");
            assert!(!stops_remaining(Phase::Audit, code), "audit, exit {code}");
        }
    }

    #[test]
    fn aggregate_exit_code_is_the_most_severe() {
        let worst = |codes: &[u8]| codes.iter().copied().max_by_key(|c| severity(*c)).unwrap();
        assert_eq!(worst(&[0, 7, 3]), 3);
        assert_eq!(worst(&[4, 5]), 5);
        assert_eq!(worst(&[5, 6, 0]), 6);
        assert_eq!(worst(&[0, 7]), 7);
        assert_eq!(worst(&[2, 7]), 2);
        assert_eq!(worst(&[0, 0]), 0);
    }
    // -----------------------------------------------------------------------
    // WP-PROGRESS S4: the TTY renderer through the real `run_phase_with`
    // wiring, drawing on a memory surface. What reaches a real terminal is
    // proven by the binary-level pty tests in `tests/progress_tty.rs`.
    // -----------------------------------------------------------------------

    use sinter::progress_plain::plain_consumer_factory;
    use sinter::progress_tty::{consumer_factory, Surface};

    /// The wire contract of the transient line, restated here on purpose: an
    /// independent oracle for the renderer's own constant.
    const CLEAR: &str = "\r\x1b[2K";
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone, Default)]
    struct Screen {
        bytes: Arc<Mutex<Vec<u8>>>,
        /// Surfaces created (a renderer was started).
        made: Arc<AtomicUsize>,
        /// Sessions begun, and how many of them reported a secret reference.
        sessions: Arc<AtomicUsize>,
        secret_sessions: Arc<AtomicUsize>,
    }

    struct ScreenSurface(Screen);

    impl Surface for ScreenSurface {
        fn write_frame(&mut self, bytes: &[u8]) -> std::io::Result<()> {
            self.0.bytes.lock().unwrap().extend_from_slice(bytes);
            Ok(())
        }
        fn columns(&mut self) -> Option<usize> {
            Some(80)
        }
    }

    impl Screen {
        fn options_for(&self, mode: ProgressMode) -> ProgressOptions {
            let screen = self.clone();
            let inner = consumer_factory({
                let screen = self.clone();
                Arc::new(move || {
                    screen.made.fetch_add(1, Ordering::SeqCst);
                    Box::new(ScreenSurface(screen.clone()))
                })
            });
            ProgressOptions::new(mode).with_consumer_factory(Arc::new(move |info| {
                screen.sessions.fetch_add(1, Ordering::SeqCst);
                if info.references_secrets {
                    screen.secret_sessions.fetch_add(1, Ordering::SeqCst);
                }
                inner(info)
            }))
        }

        fn options(&self) -> ProgressOptions {
            self.options_for(ProgressMode::Tty)
        }

        /// The S5 plain renderer on the same memory surface, counting sessions
        /// and secret-bearing sessions the same way.
        fn plain_options(&self) -> ProgressOptions {
            let screen = self.clone();
            let inner = plain_consumer_factory({
                let screen = self.clone();
                Arc::new(move || {
                    screen.made.fetch_add(1, Ordering::SeqCst);
                    Box::new(ScreenSurface(screen.clone()))
                })
            });
            ProgressOptions::new(ProgressMode::Plain).with_consumer_factory(Arc::new(move |info| {
                screen.sessions.fetch_add(1, Ordering::SeqCst);
                if info.references_secrets {
                    screen.secret_sessions.fetch_add(1, Ordering::SeqCst);
                }
                inner(info)
            }))
        }

        fn text(&self) -> String {
            String::from_utf8(self.bytes.lock().unwrap().clone()).unwrap()
        }

        fn sessions(&self) -> usize {
            self.sessions.load(Ordering::SeqCst)
        }

        fn secret_sessions(&self) -> usize {
            self.secret_sessions.load(Ordering::SeqCst)
        }

        fn surfaces(&self) -> usize {
            self.made.load(Ordering::SeqCst)
        }
    }

    fn drive_with(
        phase: Phase,
        argv: &[&str],
        opts: &ProgressOptions,
        targets: Vec<FakeTarget>,
    ) -> Result<u8, SinterError> {
        let a = target_args(phase, argv);
        let format = parse_format(&a.format).unwrap();
        FAKE_TARGETS.with(|f| *f.borrow_mut() = targets.into());
        let r = run_phase_with(phase, &a, format, opts);
        FAKE_TARGETS.with(|f| f.borrow_mut().clear());
        r
    }

    /// Every frame between clears is one printable line.
    fn assert_only_clean_frames(text: &str) {
        let rest = text.replace(CLEAR, "");
        assert!(
            rest.bytes().all(|b| (0x20..=0x7e).contains(&b)),
            "unexpected bytes: {text:?}"
        );
    }

    const SECRET_RECIPE: &str = "version: 1\nresources:\n  - id: acct\n    type: user\n    with:\n      name: app\n      password_hash: { secret: secrets/S4CANARYREF.age }\n";

    /// A secret-referencing recipe whose secret file exists, so that the model
    /// loads and the run reaches its progress scope (never a prompt: no test
    /// below gets as far as opening the secret).
    fn secret_recipe(dir: &tempfile::TempDir, name: &str) -> String {
        std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
        let id = sinter::secrets::generate_identity();
        let ct = sinter::secrets::encrypt_to_recipients(
            b"S4-CANARY-PLAINTEXT",
            std::slice::from_ref(&id.recipient),
        )
        .unwrap();
        std::fs::write(dir.path().join("secrets/S4CANARYREF.age"), ct).unwrap();
        write(dir, name, SECRET_RECIPE)
    }

    #[test]
    fn an_eligible_run_draws_a_transient_line_and_leaves_the_terminal_clean() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", RECIPE);
        for phase in [Phase::Plan, Phase::Apply, Phase::Audit] {
            let screen = Screen::default();
            let _ = drive_with(phase, &[&r], &screen.options(), vec![base()]).unwrap();
            let text = screen.text();
            assert!(text.starts_with(&format!("{CLEAR}connect")), "{text:?}");
            assert!(text.ends_with(CLEAR), "{text:?}");
            assert_only_clean_frames(&text);
            assert_eq!(screen.surfaces(), 1);
        }
    }

    #[test]
    fn the_line_is_erased_on_every_failure_path() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", PKG_RECIPE);
        // connect failure
        let screen = Screen::default();
        let err = drive_with(
            Phase::Apply,
            &[&r],
            &screen.options(),
            vec![FakeTarget::unsupported()],
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Connect);
        assert!(screen.text().ends_with(CLEAR), "{:?}", screen.text());
        assert_only_clean_frames(&screen.text());
        // resolve failure, before any engine
        let screen = Screen::default();
        let err = drive_with(
            Phase::Plan,
            &[&r, "--host=-bad", "--no-ssh-config"],
            &screen.options(),
            vec![],
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Schema);
        assert_eq!(screen.text(), "", "no stage ever started, nothing drawn");
    }

    #[test]
    fn a_secret_bearing_recipe_never_draws_on_a_terminal() {
        let dir = fixture();
        let r = secret_recipe(&dir, "r.yaml");
        let pkg = write(&dir, "p.yaml", PKG_RECIPE);
        let screen = Screen::default();
        // Target resolution fails (one scope, the recipe is loaded).
        let err = drive_with(
            Phase::Plan,
            &[&r, "--host=-bad", "--no-ssh-config"],
            &screen.options(),
            vec![],
        )
        .unwrap_err();
        assert!(err.message.contains("-bad"), "{}", err.message);
        // The run fails in every command (one scope each).
        for phase in [Phase::Plan, Phase::Apply, Phase::Audit] {
            // Ends before the secret could be opened (a password hash needs
            // sudo): a test never reaches a prompt. Error or report, either way.
            let result = drive_with(
                phase,
                &[&r],
                &screen.options(),
                vec![FakeTarget::unsupported()],
            );
            if let Err(err) = result {
                assert!(!err.message.contains("S4-CANARY"), "{}", err.message);
            }
        }
        assert_eq!(screen.sessions(), 4, "every run reached its progress scope");
        assert_eq!(
            screen.secret_sessions(),
            4,
            "and reported the secret reference"
        );
        assert_eq!(screen.surfaces(), 0, "no renderer was even started");
        assert_eq!(screen.text(), "", "not one byte, not even a clear");
        // A secret-free recipe on the same options does draw (control).
        let _ = drive_with(
            Phase::Plan,
            &[&pkg],
            &screen.options(),
            vec![FakeTarget::unsupported()],
        );
        let text = screen.text();
        assert_eq!(screen.surfaces(), 1, "only the control run built a surface");
        assert!(text.contains("connect"), "{text:?}");
        for forbidden in ["S4CANARYREF", "S4-CANARY", "acct", "secrets/", "password"] {
            assert!(!text.contains(forbidden), "{forbidden} in {text:?}");
        }
    }

    #[test]
    fn a_bundle_with_one_secret_recipe_suppresses_its_resolution_scope() {
        let dir = fixture();
        secret_recipe(&dir, "secret.yaml");
        write(&dir, "plain.yaml", WEB_RECIPE);
        let bundle = write(
            &dir,
            "bundle.yaml",
            "version: 1\nrecipes:\n  - secret.yaml\n  - plain.yaml\n",
        );
        let screen = Screen::default();
        // `--host` makes a resolution scope over the whole bundle; it fails.
        let err = drive_with(
            Phase::Plan,
            &[&bundle, "--host=-bad", "--no-ssh-config"],
            &screen.options(),
            vec![],
        )
        .unwrap_err();
        // The bundle loaded: the failure is the host argument, not the file.
        assert!(err.message.contains("-bad"), "{}", err.message);
        assert_eq!(screen.sessions(), 1);
        assert_eq!(
            screen.secret_sessions(),
            1,
            "one secret recipe makes the whole resolution scope secret-bearing"
        );
        assert_eq!(screen.surfaces(), 0);
        assert_eq!(screen.text(), "");
    }

    #[test]
    fn multiple_executions_leave_one_clean_line_each_and_no_accumulation() {
        let dir = fixture();
        let inv = inventory(&dir);
        let q = web_recipe(&dir, "web.yaml");
        let screen = Screen::default();
        let code = drive_with(
            Phase::Plan,
            &[&q, "--hosts", &inv, "--no-ssh-config"],
            &screen.options(),
            vec![base(), base()],
        )
        .unwrap();
        assert_eq!(code, 0);
        let text = screen.text();
        // Resolution scope is empty (no ssh -G), then two execution scopes, each
        // its own consumer: every draw is followed by its clear before the next
        // scope starts.
        assert_eq!(screen.surfaces(), 3);
        assert_only_clean_frames(&text);
        let draws = text.matches(&format!("{CLEAR}connect")).count();
        assert_eq!(draws, 2, "{text:?}");
        assert!(text.ends_with(CLEAR));
        // Strip every frame: nothing is left.
        let mut left = String::new();
        for seg in text.split(CLEAR) {
            if seg.starts_with("connect") || seg.is_empty() || seg.starts_with("plan") {
                continue;
            }
            left.push_str(seg);
        }
        assert_eq!(left, "");
    }

    #[test]
    fn json_and_disabled_modes_never_reach_the_renderer() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", RECIPE);
        let screen = Screen::default();
        let off = screen.options_for(ProgressMode::Disabled);
        let _ = drive_with(Phase::Plan, &[&r], &off, vec![base()]).unwrap();
        assert_eq!(screen.sessions(), 0);
        assert_eq!(screen.surfaces(), 0);
        assert_eq!(screen.text(), "");
        assert_eq!(mode_from_environment(true), ProgressMode::Disabled);
    }
    // -----------------------------------------------------------------------
    // WP-PROGRESS S5: the plain renderer through the real `run_phase_with`
    // wiring (`ProgressMode::Plain`), on a memory surface. The environment
    // switch and the bytes a real process writes are covered by
    // `tests/progress_plain_output.rs`.
    // -----------------------------------------------------------------------

    /// What the plain renderer wrote, as lines; every one is a bounded ASCII
    /// `progress:` line (no escape, no carriage return, no `sinter:`).
    fn plain_lines(screen: &Screen) -> Vec<String> {
        let text = screen.text();
        assert!(
            text.is_empty() || text.ends_with('\n'),
            "output must be whole lines: {text:?}"
        );
        assert!(
            text.bytes()
                .all(|b| (0x20..=0x7e).contains(&b) || b == b'\n'),
            "unexpected bytes: {text:?}"
        );
        text.lines()
            .map(|l| {
                assert!(l.starts_with("progress: "), "{l:?}");
                l.to_string()
            })
            .collect()
    }

    /// The line with the elapsed time cut off (it varies from run to run).
    fn without_time(line: &str) -> &str {
        line.rsplit_once(" (").map_or(line, |(head, _)| head)
    }

    #[test]
    fn a_plain_run_prints_bounded_lines_for_every_command() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", RECIPE);
        for (phase, word) in [
            (Phase::Plan, "plan"),
            (Phase::Apply, "apply"),
            (Phase::Audit, "audit"),
        ] {
            let screen = Screen::default();
            let _ = drive_with(phase, &[&r], &screen.plain_options(), vec![base()]).unwrap();
            let lines = plain_lines(&screen);
            let shaped: Vec<&str> = lines.iter().map(|l| without_time(l)).collect();
            assert_eq!(
                shaped.first().copied(),
                Some(&*format!("progress: run: {word} started"))
            );
            assert_eq!(
                shaped.last().copied(),
                Some(&*format!("progress: run: {word} completed")),
                "{lines:?}"
            );
            assert!(shaped.contains(&"progress: connect: start"), "{lines:?}");
            assert!(shaped.contains(&"progress: connect: done"), "{lines:?}");
            assert!(
                lines.len() <= 20,
                "bounded by stages, not by resources: {lines:?}"
            );
            assert_eq!(screen.surfaces(), 1);
        }
    }

    #[test]
    fn plain_progress_reports_every_failure_with_a_word_and_never_a_message() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", PKG_RECIPE);
        // connect failure
        let screen = Screen::default();
        let err = drive_with(
            Phase::Apply,
            &[&r],
            &screen.plain_options(),
            vec![FakeTarget::unsupported()],
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Connect);
        let lines = plain_lines(&screen);
        let shaped: Vec<&str> = lines.iter().map(|l| without_time(l)).collect();
        assert_eq!(
            shaped,
            [
                "progress: run: apply started",
                "progress: connect: start",
                "progress: connect: failed",
                "progress: run: apply failed",
            ]
        );
        for l in &lines {
            assert!(!l.contains(&err.message), "no error text in progress: {l}");
        }
        // resolution failure, before any engine: only the run's own two lines
        let screen = Screen::default();
        let err = drive_with(
            Phase::Plan,
            &[&r, "--host=-bad", "--no-ssh-config"],
            &screen.plain_options(),
            vec![],
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Schema);
        let lines = plain_lines(&screen);
        let shaped: Vec<&str> = lines.iter().map(|l| without_time(l)).collect();
        assert_eq!(
            shaped,
            ["progress: run: plan started", "progress: run: plan failed"]
        );
    }

    #[test]
    fn a_secret_bearing_recipe_prints_no_plain_progress_either() {
        let dir = fixture();
        let r = secret_recipe(&dir, "r.yaml");
        let pkg = write(&dir, "p.yaml", PKG_RECIPE);
        let screen = Screen::default();
        let err = drive_with(
            Phase::Plan,
            &[&r, "--host=-bad", "--no-ssh-config"],
            &screen.plain_options(),
            vec![],
        )
        .unwrap_err();
        assert!(err.message.contains("-bad"), "{}", err.message);
        for phase in [Phase::Plan, Phase::Apply, Phase::Audit] {
            let _ = drive_with(
                phase,
                &[&r],
                &screen.plain_options(),
                vec![FakeTarget::unsupported()],
            );
        }
        assert_eq!(screen.sessions(), 4);
        assert_eq!(screen.secret_sessions(), 4);
        assert_eq!(screen.surfaces(), 0, "no surface, so no descriptor either");
        assert_eq!(screen.text(), "", "not one byte");
        // Control: the same options do write for a secret-free recipe.
        let _ = drive_with(
            Phase::Plan,
            &[&pkg],
            &screen.plain_options(),
            vec![FakeTarget::unsupported()],
        );
        let text = screen.text();
        assert_eq!(screen.surfaces(), 1);
        assert!(text.contains("progress: connect: start"), "{text:?}");
        for forbidden in ["S4CANARYREF", "S4-CANARY", "acct", "secrets/", "password"] {
            assert!(!text.contains(forbidden), "{forbidden} in {text:?}");
        }
    }

    #[test]
    fn plain_multiple_executions_are_delimited_run_by_run() {
        let dir = fixture();
        let inv = inventory(&dir);
        let q = web_recipe(&dir, "web.yaml");
        let screen = Screen::default();
        let code = drive_with(
            Phase::Plan,
            &[&q, "--hosts", &inv, "--no-ssh-config"],
            &screen.plain_options(),
            vec![base(), base()],
        )
        .unwrap();
        assert_eq!(code, 0);
        let lines = plain_lines(&screen);
        let shaped: Vec<&str> = lines.iter().map(|l| without_time(l)).collect();
        // A resolution scope (no `ssh -G`, so no stage), then one scope per host.
        assert_eq!(screen.surfaces(), 3);
        let starts = shaped
            .iter()
            .filter(|l| **l == "progress: run: plan started")
            .count();
        let ends = shaped
            .iter()
            .filter(|l| **l == "progress: run: plan completed")
            .count();
        assert_eq!((starts, ends), (3, 3), "{lines:?}");
        // Strictly sequential: each started run ends before the next starts.
        let mut open = 0i32;
        for l in &shaped {
            match *l {
                "progress: run: plan started" => {
                    open += 1;
                    assert_eq!(open, 1, "runs overlap: {lines:?}");
                }
                "progress: run: plan completed" => open -= 1,
                _ => assert_eq!(open, 1, "a line outside any run: {l}"),
            }
        }
    }

    #[test]
    fn json_stays_silent_whatever_mode_a_plain_request_would_pick() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", RECIPE);
        let screen = Screen::default();
        // The decision, not the renderer, keeps JSON silent: a `Disabled` mode
        // never builds a consumer even though the plain factory is installed.
        let opts = ProgressOptions::new(ProgressMode::Disabled).with_consumer_factory(
            plain_consumer_factory(Arc::new({
                let screen = screen.clone();
                move || Box::new(ScreenSurface(screen.clone()))
            })),
        );
        let _ = drive_with(Phase::Plan, &[&r, "--format", "json"], &opts, vec![base()]).unwrap();
        assert_eq!(screen.text(), "");
        assert_eq!(
            sinter::progress_session::decide_mode(&sinter::progress_session::ModeInputs {
                json: true,
                stderr_is_tty: false,
                term_is_dumb: false,
                plain_requested: true,
            }),
            ProgressMode::Disabled
        );
    }

    // -----------------------------------------------------------------------
    // WP-VARS (DESIGN §19.5): the real wiring with a variables file.
    // -----------------------------------------------------------------------

    const CANARY: &str = "SINTER_VARS_CANARY_DO_NOT_PRINT_20261019";

    /// A recipe whose static path and content come from variables.
    const VARS_RECIPE: &str = "version: 1\ntargets:\n  groups: [web]\nvars:\n  name: { value: CHANGE_ME }\n  port: { value: 80 }\nresources:\n  - id: a\n    type: file\n    with:\n      path: \"/etc/perf/{{ vars.name }}\"\n      content: \"port {{ vars.port }}\\n\"\n";

    struct VarsRun {
        /// Hosts whose SSH configuration was about to be evaluated.
        resolving: Vec<String>,
        result: Result<u8, SinterError>,
        /// Scripted targets nobody consumed (each execution consumes one).
        untouched_targets: usize,
        models: Vec<Model>,
    }

    fn drive_vars(phase: Phase, argv: &[&str], targets: usize) -> VarsRun {
        let a = target_args(phase, argv);
        let format = parse_format(&a.format).unwrap();
        let w = wiring(ProgressMode::Disabled);
        FAKE_TARGETS.with(|f| *f.borrow_mut() = (0..targets).map(|_| base()).collect());
        EXECUTED_MODELS.with(|m| m.borrow_mut().clear());
        RESOLVING.with(|r| r.borrow_mut().clear());
        let result = run_phase_with(phase, &a, format, &w.opts);
        let untouched_targets = FAKE_TARGETS.with(|f| f.borrow_mut().drain(..).count());
        let models = EXECUTED_MODELS.with(|m| std::mem::take(&mut *m.borrow_mut()));
        let resolving = RESOLVING.with(|r| std::mem::take(&mut *r.borrow_mut()));
        VarsRun {
            resolving,
            result,
            untouched_targets,
            models,
        }
    }

    fn paths(models: &[Model]) -> Vec<String> {
        models
            .iter()
            .map(|m| m.resources[0].path.clone().unwrap())
            .collect()
    }

    #[test]
    fn every_inventory_host_runs_its_own_model() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", VARS_RECIPE);
        let inv = inventory(&dir);
        let v = write(
            &dir,
            "v.yaml",
            "version: 1\ngroups:\n  web: { port: 8081 }\nhosts:\n  web01: { name: one }\n  web02: { name: two, port: 9 }\n",
        );
        let mut seen = Vec::new();
        for phase in [Phase::Plan, Phase::Audit, Phase::Apply] {
            let run = drive_vars(
                phase,
                &[
                    &r,
                    "--hosts",
                    &inv,
                    "--vars-file",
                    &v,
                    "--no-ssh-config",
                    "--format",
                    "json",
                ],
                2,
            );
            assert!(run.result.is_ok(), "{phase:?}: {:?}", run.result.err());
            assert_eq!(run.untouched_targets, 0);
            assert_eq!(paths(&run.models), ["/etc/perf/one", "/etc/perf/two"]);
            assert_eq!(
                run.models[0].vars["port"].value,
                sinter::value::Value::Int(8081)
            );
            assert_eq!(
                run.models[1].vars["port"].value,
                sinter::value::Value::Int(9)
            );
            // Host A's value never reaches host B's model (the engine's
            // variables are built from it).
            assert_eq!(
                run.models[1].vars["name"].value,
                sinter::value::Value::Str("two".into())
            );
            seen.push(format!("{:?}", run.models));
        }
        // plan, audit and apply evaluate each host identically.
        assert!(seen.windows(2).all(|w| w[0] == w[1]));
    }

    #[test]
    fn without_a_variables_file_the_recipe_model_runs_unchanged() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", &VARS_RECIPE.replace("CHANGE_ME", "fixed"));
        let inv = inventory(&dir);
        let run = drive_vars(
            Phase::Plan,
            &[&r, "--hosts", &inv, "--no-ssh-config", "--format", "json"],
            2,
        );
        assert!(run.result.is_ok());
        let established = format!("{:?}", sinter::model::load_model(Path::new(&r)).unwrap());
        assert_eq!(run.models.len(), 2);
        for m in &run.models {
            assert_eq!(format!("{m:?}"), established);
        }
    }

    #[test]
    fn a_static_failure_on_one_host_contacts_no_host_in_any_phase() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", VARS_RECIPE);
        let inv = inventory(&dir);
        let cases = [
            // unparsable file
            ("bad.yaml", format!("version: 1\nhosts: {{ web01: {{ name: \"{CANARY}\n")),
            // schema
            ("schema.yaml", "version: 2\n".to_string()),
            // override problem
            ("unknown.yaml", "version: 1\nvars: { NAME: 1 }\nhosts: { web01: { name: a }, web02: { name: b } }\n".to_string()),
            // one host's freeze fails (relative path), the other is fine
            ("one.yaml", format!("version: 1\nhosts:\n  web01: {{ name: ok }}\n  web02: {{ name: \"../{CANARY}\" }}\n")),
        ];
        let rel = write(
            &dir,
            "rel.yaml",
            "version: 1\ntargets:\n  groups: [web]\nvars:\n  dir: { value: CHANGE_ME }\nresources:\n  - id: a\n    type: file\n    with: { path: \"{{ vars.dir }}/a\", content: x }\n",
        );
        let cases: Vec<(&str, String, &str)> = cases
            .into_iter()
            .map(|(n, b)| (n, b, r.as_str()))
            // a default that only fails where nothing overrides it
            .chain([(
                "partial.yaml",
                "version: 1\nhosts:\n  web01: { dir: /etc/perf }\n".to_string(),
                rel.as_str(),
            )])
            .collect();
        for (name, body, r) in cases {
            let v = write(&dir, name, &body);
            for phase in [Phase::Plan, Phase::Audit, Phase::Apply] {
                let run = drive_vars(
                    phase,
                    &[
                        r,
                        "--hosts",
                        &inv,
                        "--vars-file",
                        &v,
                        "--no-ssh-config",
                        "--format",
                        "json",
                    ],
                    2,
                );
                let e = run.result.expect_err(name);
                assert_eq!(e.kind, ErrorKind::Schema, "{name}");
                assert!(!e.message.contains(CANARY), "{name}");
                assert_eq!(
                    run.untouched_targets, 2,
                    "{name} {phase:?}: a target was contacted"
                );
                assert!(run.models.is_empty(), "{name} {phase:?}");
            }
        }
    }

    #[test]
    fn single_target_and_bundles_take_the_host_layer() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", VARS_RECIPE);
        write(
            &dir,
            "r2.yaml",
            "version: 1\nvars:\n  port: { value: 1 }\nresources:\n  - id: b\n    type: file\n    with: { path: /etc/perf/b, content: \"{{ vars.port }}\" }\n",
        );
        let bundle = write(&dir, "b.yaml", "version: 1\nrecipes: [r.yaml, r2.yaml]\n");
        let v = write(
            &dir,
            "v.yaml",
            "version: 1\nvars: { port: 7 }\nhosts:\n  localhost: { name: local }\n  srv1: { name: remote }\n",
        );
        // Local target: hosts.localhost.
        let run = drive_vars(Phase::Plan, &[&r, "--vars-file", &v, "--format", "json"], 1);
        assert!(run.result.is_ok(), "{:?}", run.result.err());
        assert_eq!(paths(&run.models), ["/etc/perf/local"]);
        // --host: hosts.<that string>.
        let run = drive_vars(
            Phase::Plan,
            &[
                &r,
                "--host",
                "srv1",
                "--no-ssh-config",
                "--vars-file",
                &v,
                "--format",
                "json",
            ],
            1,
        );
        assert_eq!(paths(&run.models), ["/etc/perf/remote"]);
        // A bundle on one target: every recipe gets the host's values.
        let run = drive_vars(
            Phase::Plan,
            &[&bundle, "--vars-file", &v, "--format", "json"],
            2,
        );
        assert!(run.result.is_ok(), "{:?}", run.result.err());
        assert_eq!(paths(&run.models), ["/etc/perf/local", "/etc/perf/b"]);
        for m in &run.models {
            assert_eq!(m.vars["port"].value, sinter::value::Value::Int(7));
        }
        // A freeze failure on the local target starts no executor.
        let bad = write(
            &dir,
            "bad.yaml",
            "version: 1\nhosts: { localhost: { name: \"../x\" } }\n",
        );
        let run = drive_vars(
            Phase::Apply,
            &[&r, "--vars-file", &bad, "--format", "json"],
            1,
        );
        assert_eq!(run.result.unwrap_err().kind, ErrorKind::Schema);
        assert_eq!(run.untouched_targets, 1);
        assert!(run.models.is_empty());
        // Group values need an inventory: refused before anything runs.
        let g = write(
            &dir,
            "g.yaml",
            "version: 1\ngroups: { web: { port: 1 } }\nhosts: { localhost: { name: x } }\n",
        );
        let run = drive_vars(
            Phase::Apply,
            &[&r, "--vars-file", &g, "--format", "json"],
            1,
        );
        assert!(run.result.is_err());
        assert_eq!(run.untouched_targets, 1);
        assert!(run.models.is_empty());
    }

    #[test]
    fn apply_stays_fail_fast_with_a_variables_file() {
        let dir = fixture();
        // The first scripted target is unsupported: its execution fails at
        // connect.
        let r = write(
            &dir,
            "r.yaml",
            "version: 1\ntargets:\n  groups: [web]\nvars:\n  pkg: { value: jq }\nresources:\n  - id: p\n    type: package\n    with: { name: \"{{ vars.pkg }}\", state: present }\n",
        );
        let inv = inventory(&dir);
        let v = write(
            &dir,
            "v.yaml",
            "version: 1\nhosts: { web01: { pkg: curl }, web02: { pkg: git } }\n",
        );
        let a = target_args(
            Phase::Apply,
            &[
                &r,
                "--hosts",
                &inv,
                "--vars-file",
                &v,
                "--no-ssh-config",
                "--format",
                "json",
            ],
        );
        let w = wiring(ProgressMode::Disabled);
        FAKE_TARGETS.with(|f| *f.borrow_mut() = vec![FakeTarget::unsupported(), base()].into());
        EXECUTED_MODELS.with(|m| m.borrow_mut().clear());
        let code = run_phase_with(Phase::Apply, &a, OutputFormat::Json, &w.opts).unwrap();
        let left = FAKE_TARGETS.with(|f| f.borrow_mut().drain(..).count());
        let models = EXECUTED_MODELS.with(|m| std::mem::take(&mut *m.borrow_mut()));
        assert_ne!(code, 0);
        // web02 was never contacted: it is reported not_run.
        assert_eq!(left, 1);
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].resources[0].package_name.as_deref(), Some("curl"));
    }

    // -----------------------------------------------------------------------
    // `--limit` (DESIGN §19.2): the real wiring, driven in-process.
    // -----------------------------------------------------------------------

    /// `VARS_RECIPE` plus a sensitive variable.
    fn limit_recipe() -> String {
        VARS_RECIPE.replace(
            "port: { value: 80 }\n",
            "port: { value: 80 }\n  tok: { value: s, sensitive: true }\n",
        )
    }

    /// web01, web02 (group web), db01 (group db) and ops = [web01, db01].
    fn limit_inventory(dir: &tempfile::TempDir) -> String {
        let kh = write(dir, "known_hosts", "");
        let host = |port: u16| {
            format!(
                "    address: 127.0.0.1\n    port: {port}\n    user: u\n    known_hosts: {kh}\n"
            )
        };
        write(
            dir,
            "limit-hosts.yaml",
            &format!(
                "hosts:\n  web01:\n{}  web02:\n{}  db01:\n{}groups:\n  web:\n    hosts: [web01, web02]\n  db:\n    hosts: [db01]\n  ops:\n    hosts: [web01, db01]\n",
                host(20101),
                host(20102),
                host(20103)
            ),
        )
    }

    const LIMIT_VARS: &str = "version: 1\nhosts:\n  web01: { name: one }\n  web02: { name: two }\n";

    fn drive_limit(
        phase: Phase,
        recipe: &str,
        inv: &str,
        vars: &str,
        limit: Option<&str>,
        targets: usize,
    ) -> VarsRun {
        let mut argv = vec![
            recipe,
            "--hosts",
            inv,
            "--vars-file",
            vars,
            "--no-ssh-config",
            "--format",
            "json",
        ];
        if let Some(l) = limit {
            argv.extend(["--limit", l]);
        }
        drive_vars(phase, &argv, targets)
    }

    #[test]
    fn limit_runs_only_the_named_hosts_in_every_phase() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", VARS_RECIPE);
        let inv = limit_inventory(&dir);
        let v = write(&dir, "v.yaml", LIMIT_VARS);
        let cases: &[(&str, &[&str])] = &[
            ("web01", &["/etc/perf/one"]),
            ("host:web02", &["/etc/perf/two"]),
            ("web01,web02", &["/etc/perf/one", "/etc/perf/two"]),
            ("web02,web01", &["/etc/perf/one", "/etc/perf/two"]),
            ("web", &["/etc/perf/one", "/etc/perf/two"]),
            ("group:web", &["/etc/perf/one", "/etc/perf/two"]),
            ("web0*", &["/etc/perf/one", "/etc/perf/two"]),
            ("*", &["/etc/perf/one", "/etc/perf/two"]),
            ("?eb02", &["/etc/perf/two"]),
            ("web01,web01,host:web01", &["/etc/perf/one"]),
        ];
        for (limit, want) in cases {
            let mut seen = Vec::new();
            for phase in [Phase::Plan, Phase::Audit, Phase::Apply] {
                // One spare target: it must stay unused.
                let run = drive_limit(phase, &r, &inv, &v, Some(limit), want.len() + 1);
                assert!(
                    run.result.is_ok(),
                    "{limit} {phase:?}: {:?}",
                    run.result.err()
                );
                assert_eq!(run.untouched_targets, 1, "{limit} {phase:?}");
                assert_eq!(paths(&run.models), *want, "{limit} {phase:?}");
                // Only the hosts that run had their SSH configuration read.
                assert_eq!(run.resolving.len(), want.len(), "{limit} {phase:?}");
                seen.push(format!("{:?}", run.models));
            }
            // plan, audit and apply agree on the hosts and their values.
            assert!(seen.windows(2).all(|w| w[0] == w[1]), "{limit}");
        }
    }

    #[test]
    fn without_limit_every_targeted_host_still_runs() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", VARS_RECIPE);
        let inv = limit_inventory(&dir);
        let v = write(&dir, "v.yaml", LIMIT_VARS);
        for phase in [Phase::Plan, Phase::Audit, Phase::Apply] {
            let run = drive_limit(phase, &r, &inv, &v, None, 2);
            assert!(run.result.is_ok());
            assert_eq!(run.untouched_targets, 0);
            assert_eq!(paths(&run.models), ["/etc/perf/one", "/etc/perf/two"]);
        }
        // `--limit` naming every targeted host is the same as no `--limit`.
        let all = drive_limit(Phase::Plan, &r, &inv, &v, Some("web"), 2);
        let none = drive_limit(Phase::Plan, &r, &inv, &v, None, 2);
        assert_eq!(format!("{:?}", all.models), format!("{:?}", none.models));
    }

    #[test]
    fn limit_scopes_host_specific_variable_checks_to_the_selected_hosts() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", &limit_recipe());
        let inv = limit_inventory(&dir);
        // (vars-file body, `--limit web01` passes?, passes without `--limit`?)
        let cases: &[(&str, bool, bool)] = &[
            // an unselected host's or group's own values
            (
                "hosts: { web01: { name: a }, db01: { port: x } }",
                true,
                false,
            ),
            (
                "hosts: { web01: { name: a }, web02: { port: x } }",
                true,
                false,
            ),
            (
                "hosts: { web01: { name: a } }\ngroups: { db: { port: x } }",
                true,
                false,
            ),
            (
                "hosts: { web01: { name: a }, db01: { NAME: 1 } }",
                true,
                false,
            ),
            // the selected host's own values and its groups' values
            ("hosts: { web01: { name: a, port: x } }", false, false),
            (
                "hosts: { web01: { name: a } }\ngroups: { web: { port: x } }",
                false,
                false,
            ),
            (
                "hosts: { web01: { name: a } }\ngroups: { ops: { port: x } }",
                false,
                false,
            ),
            // the common layer
            (
                "vars: { port: x }\nhosts: { web01: { name: a } }",
                false,
                false,
            ),
            (
                "vars: { NAME: 1 }\nhosts: { web01: { name: a } }",
                false,
                false,
            ),
            // structure is global
            (
                "hosts: { web01: { name: a }, ghost: { name: b } }",
                false,
                false,
            ),
            (
                "hosts: { web01: { name: a } }\ngroups: { nosuch: { port: 1 } }",
                false,
                false,
            ),
            // sensitive overrides are refused in every layer (D-16)
            (
                "hosts: { web01: { name: a }, db01: { tok: t } }",
                false,
                false,
            ),
            (
                "hosts: { web01: { name: a } }\ngroups: { db: { tok: t } }",
                false,
                false,
            ),
            (
                "vars: { tok: t }\nhosts: { web01: { name: a } }",
                false,
                false,
            ),
            ("hosts: { web01: { name: a, tok: t } }", false, false),
            // group conflicts: only where a selected host is affected
            (
                "hosts: { web01: { name: a } }\ngroups: { web: { port: 1 }, ops: { port: 2 } }",
                false,
                false,
            ),
        ];
        for (body, limited_ok, plain_ok) in cases {
            let v = write(&dir, "v.yaml", &format!("version: 1\n{body}\n"));
            for phase in [Phase::Plan, Phase::Audit, Phase::Apply] {
                // web02 is not selected; supply targets for what may run.
                let limited = drive_limit(phase, &r, &inv, &v, Some("web01"), 2);
                assert_eq!(
                    limited.result.is_ok(),
                    *limited_ok,
                    "{body} {phase:?} limit"
                );
                if *limited_ok {
                    assert_eq!(limited.models.len(), 1, "{body}");
                    assert_eq!(limited.untouched_targets, 1, "{body}");
                } else {
                    let e = limited.result.unwrap_err();
                    assert_eq!(e.kind, ErrorKind::Schema, "{body}");
                    assert_eq!(limited.untouched_targets, 2, "{body}: contacted");
                    assert!(limited.models.is_empty(), "{body}");
                }
                let plain = drive_limit(phase, &r, &inv, &v, None, 2);
                assert_eq!(plain.result.is_ok(), *plain_ok, "{body} {phase:?} plain");
                if !*plain_ok {
                    assert_eq!(plain.untouched_targets, 2, "{body}: contacted");
                }
            }
        }
    }

    #[test]
    fn a_group_conflict_only_matters_where_a_selected_host_is_affected() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", &limit_recipe());
        let inv = limit_inventory(&dir);
        // web01 is in web and ops: the two disagree. web02 is only in web.
        let v = write(
            &dir,
            "v.yaml",
            "version: 1\nhosts: { web01: { name: a }, web02: { name: b } }\ngroups: { web: { port: 1 }, ops: { port: 2 } }\n",
        );
        let on_web02 = drive_limit(Phase::Plan, &r, &inv, &v, Some("web02"), 1);
        assert!(on_web02.result.is_ok(), "{:?}", on_web02.result.err());
        assert_eq!(paths(&on_web02.models), ["/etc/perf/b"]);
        let on_web01 = drive_limit(Phase::Plan, &r, &inv, &v, Some("web01"), 1);
        assert_eq!(on_web01.result.unwrap_err().kind, ErrorKind::Schema);
        assert_eq!(on_web01.untouched_targets, 1);
        // The host's own value resolves the conflict.
        let v = write(
            &dir,
            "v2.yaml",
            "version: 1\nhosts: { web01: { name: a, port: 3 } }\ngroups: { web: { port: 1 }, ops: { port: 2 } }\n",
        );
        let ok = drive_limit(Phase::Plan, &r, &inv, &v, Some("web01"), 1);
        assert!(ok.result.is_ok(), "{:?}", ok.result.err());
    }

    #[test]
    fn a_limit_that_cannot_be_resolved_runs_nothing() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", VARS_RECIPE);
        let inv = limit_inventory(&dir);
        let v = write(&dir, "v.yaml", LIMIT_VARS);
        for limit in [
            "nosuch",
            "host:web",
            "group:web01",
            "zz*",
            "web01,nosuch",
            // db01 exists, but the recipe targets group web only
            "db01",
            "db",
            "web01,db01",
            "",
            "web01,",
            "!web01",
            "web01 web02",
            "group:web*",
        ] {
            for phase in [Phase::Plan, Phase::Audit, Phase::Apply] {
                let run = drive_limit(phase, &r, &inv, &v, Some(limit), 3);
                let e = run.result.expect_err(limit);
                assert_eq!(e.kind, ErrorKind::Schema, "{limit}");
                assert!(e.message.contains("--limit"), "{limit}: {}", e.message);
                assert_eq!(run.untouched_targets, 3, "{limit}: a host was contacted");
                assert!(run.models.is_empty(), "{limit}");
            }
        }
    }

    #[test]
    fn limit_needs_an_inventory_and_excludes_host() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", RECIPE);
        let inv = limit_inventory(&dir);
        for (argv, what) in [
            (vec![r.as_str(), "--limit", "web01"], "no inventory"),
            (
                vec![r.as_str(), "--host", "h", "--limit", "web01"],
                "--host without inventory",
            ),
            (
                vec![
                    r.as_str(),
                    "--host",
                    "h",
                    "--hosts",
                    inv.as_str(),
                    "--limit",
                    "web01",
                ],
                "--host with inventory",
            ),
        ] {
            for phase in [Phase::Plan, Phase::Audit, Phase::Apply] {
                let run = drive_vars(phase, &argv, 2);
                let e = run.result.expect_err(what);
                assert_eq!(e.kind, ErrorKind::Schema, "{what}");
                assert_eq!(run.untouched_targets, 2, "{what}");
            }
        }
    }

    #[test]
    fn two_limit_options_are_refused_by_the_parser() {
        let argv = [
            "sinter", "plan", "r.yaml", "--hosts", "h.yaml", "--limit", "a", "--limit", "b",
        ];
        assert!(Cli::try_parse_from(argv).is_err());
    }

    /// Hooks that corrupt the outcome of `--limit` stop the run before any
    /// host is resolved or contacted (the structural guards of DESIGN §19.2).
    #[test]
    fn a_limit_that_was_not_applied_is_stopped_before_anything_is_contacted() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", VARS_RECIPE);
        let inv = limit_inventory(&dir);
        let v = write(&dir, "v.yaml", LIMIT_VARS);
        for tamper in [
            limited::tests::Tamper::DropMarks,
            limited::tests::Tamper::ForgetAllowed,
        ] {
            for phase in [Phase::Plan, Phase::Audit, Phase::Apply] {
                limited::tests::set(tamper);
                let run = drive_limit(phase, &r, &inv, &v, Some("web01"), 2);
                limited::tests::set(limited::tests::Tamper::None);
                let e = run.result.expect_err("tampered");
                assert!(e.message.contains("internal error"), "{}", e.message);
                assert!(e.message.contains("no host was contacted"), "{}", e.message);
                assert_eq!(run.untouched_targets, 2, "a host was contacted");
                assert!(run.models.is_empty());
                // web01 is allowed and may be reached before the guard trips;
                // web02 must never be.
                assert!(
                    run.resolving.iter().all(|h| h == "web01"),
                    "{phase:?}: ssh -G would have run for {:?}",
                    run.resolving
                );
            }
        }
        // The same wiring, untampered, runs one host.
        let ok = drive_limit(Phase::Plan, &r, &inv, &v, Some("web01"), 2);
        assert!(ok.result.is_ok());
        assert_eq!(ok.untouched_targets, 1);
    }

    fn add_excluded_host(executions: &mut Vec<Execution>) {
        executions.push(Execution {
            unit: executions[0].unit,
            target: Target {
                loopback: false,
                name: "web02".to_string(),
                spec: executions[0].target.spec.clone(),
            },
            model: None,
        });
    }

    fn add_untargeted_host(executions: &mut Vec<Execution>) {
        executions.push(Execution {
            unit: executions[0].unit,
            target: Target {
                loopback: false,
                name: "db01".to_string(),
                spec: executions[0].target.spec.clone(),
            },
            model: None,
        });
    }

    #[test]
    fn an_execution_on_a_host_limit_leaves_out_is_stopped_before_anything_connects() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", VARS_RECIPE);
        let inv = limit_inventory(&dir);
        let v = write(&dir, "v.yaml", LIMIT_VARS);
        for (limit, tamper) in [
            // web02 is targeted but left out by --limit
            (Some("web01"), add_excluded_host as fn(&mut Vec<Execution>)),
            // db01 is not targeted by the recipe, with or without --limit
            (Some("web01"), add_untargeted_host),
            (None, add_untargeted_host),
        ] {
            // With a variables file the binding check would also notice an
            // extra execution; without one only the `--limit` check does.
            for with_vars in [true, false] {
                for phase in [Phase::Plan, Phase::Audit, Phase::Apply] {
                    let mut argv = vec![r.as_str(), "--hosts", &inv, "--no-ssh-config"];
                    if with_vars {
                        argv.extend(["--vars-file", &v]);
                    }
                    if let Some(l) = limit {
                        argv.extend(["--limit", l]);
                    }
                    EXEC_TAMPER.with(|t| t.set(Some(tamper)));
                    let run = drive_vars(phase, &argv, 3);
                    EXEC_TAMPER.with(|t| t.set(None));
                    let ctx = format!("{limit:?} vars={with_vars} {phase:?}");
                    let e = run.result.expect_err(&ctx);
                    assert!(e.message.contains("internal error"), "{ctx}: {}", e.message);
                    assert!(e.message.contains("--limit"), "{ctx}: {}", e.message);
                    assert!(e.message.contains("no host was contacted"), "{ctx}");
                    assert_eq!(run.untouched_targets, 3, "{ctx}: a host was contacted");
                    assert!(run.models.is_empty(), "{ctx}");
                }
            }
        }
    }

    #[test]
    fn a_bundle_runs_each_recipe_on_the_hosts_it_targets_within_the_limit() {
        let dir = fixture();
        write(&dir, "web.yaml", VARS_RECIPE);
        write(
            &dir,
            "db.yaml",
            &VARS_RECIPE
                .replace("groups: [web]", "groups: [db]")
                .replace("/etc/perf/", "/etc/perf/db-"),
        );
        let bundle = write(&dir, "b.yaml", "version: 1\nrecipes: [web.yaml, db.yaml]\n");
        let inv = limit_inventory(&dir);
        let v = write(
            &dir,
            "v.yaml",
            "version: 1\nhosts:\n  web01: { name: one }\n  web02: { name: two }\n  db01: { name: three }\n",
        );
        // web01 is reached by the first recipe only; the second recipe has no
        // selected execution and is shown with its defaults.
        let run = drive_limit(Phase::Plan, &bundle, &inv, &v, Some("web01"), 2);
        assert!(run.result.is_ok(), "{:?}", run.result.err());
        assert_eq!(run.untouched_targets, 1);
        assert_eq!(paths(&run.models), ["/etc/perf/one"]);
        // Every item must reach some recipe: db01 is the second recipe's.
        let both = drive_limit(Phase::Plan, &bundle, &inv, &v, Some("web01,db01"), 2);
        assert!(both.result.is_ok(), "{:?}", both.result.err());
        assert_eq!(paths(&both.models), ["/etc/perf/one", "/etc/perf/db-three"]);
        // Without --limit all three run.
        let all = drive_limit(Phase::Plan, &bundle, &inv, &v, None, 3);
        assert!(all.result.is_ok());
        assert_eq!(all.models.len(), 3);
    }

    /// A recipe for group `db` whose own default cannot be frozen.
    const PLACEHOLDER_DB: &str = "version: 1\ntargets:\n  groups: [db]\nvars:\n  root: { value: CHANGE_ME }\nresources:\n  - id: d\n    type: file\n    with: { path: \"{{ vars.root }}/db\", content: y }\n";

    #[test]
    fn a_recipe_no_host_runs_is_never_frozen_resolved_or_run() {
        let dir = fixture();
        write(&dir, "web.yaml", VARS_RECIPE);
        write(&dir, "db.yaml", PLACEHOLDER_DB);
        let bundle = write(&dir, "b.yaml", "version: 1\nrecipes: [web.yaml, db.yaml]\n");
        let inv = limit_inventory(&dir);
        let nothing = write(&dir, "n.yaml", "version: 1\n");
        let common = write(&dir, "c.yaml", "version: 1\nvars: { root: /common }\n");
        for vars in [&nothing, &common] {
            for phase in [Phase::Plan, Phase::Audit, Phase::Apply] {
                let run = drive_limit(phase, &bundle, &inv, vars, Some("web01"), 2);
                assert!(run.result.is_ok(), "{phase:?}: {:?}", run.result.err());
                // Only web01, for the web recipe: one model, one `ssh -G`.
                assert_eq!(run.models.len(), 1, "{phase:?}");
                assert_eq!(run.resolving, ["web01"], "{phase:?}");
                assert_eq!(run.untouched_targets, 1, "{phase:?}");
            }
        }
        // Without --limit db01 needs `root`: nothing supplies it -> exit 2.
        let run = drive_limit(Phase::Plan, &bundle, &inv, &nothing, None, 3);
        assert!(run.result.is_err());
        assert_eq!(run.untouched_targets, 3);
        // With --limit selecting the db recipe, it is frozen and must hold.
        let run = drive_limit(Phase::Plan, &bundle, &inv, &nothing, Some("db01"), 2);
        assert!(run.result.is_err());
        assert!(run.resolving.is_empty());
        assert_eq!(run.untouched_targets, 2);
    }

    fn drop_every_model_of_the_first_recipe(f: &mut Vec<FrozenExecution>) {
        f.retain(|e| e.unit != 0);
    }

    #[test]
    fn a_recipe_without_a_model_that_some_host_runs_stops_the_run() {
        let dir = fixture();
        write(&dir, "web.yaml", VARS_RECIPE);
        write(&dir, "db.yaml", &PLACEHOLDER_DB.replace("CHANGE_ME", "/ok"));
        let bundle = write(&dir, "b.yaml", "version: 1\nrecipes: [web.yaml, db.yaml]\n");
        let inv = limit_inventory(&dir);
        let v = write(&dir, "v.yaml", LIMIT_VARS);
        // The web recipe runs on web01, but its models are lost.
        TAMPER.with(|t| t.set(Some(drop_every_model_of_the_first_recipe)));
        let run = drive_limit(Phase::Plan, &bundle, &inv, &v, Some("web01"), 2);
        TAMPER.with(|t| t.set(None));
        assert!(run.result.is_err());
        assert_eq!(run.untouched_targets, 2, "a host was contacted");
        assert!(run.resolving.is_empty());
    }

    #[test]
    fn an_execution_of_an_unfrozen_recipe_is_refused() {
        let dir = fixture();
        write(&dir, "web.yaml", VARS_RECIPE);
        write(&dir, "db.yaml", PLACEHOLDER_DB);
        let bundle = write(&dir, "b.yaml", "version: 1\nrecipes: [web.yaml, db.yaml]\n");
        let prepared = sinter::bundle::prepare_source(Path::new(&bundle)).unwrap();
        let web = prepared.units[0].item.clone().freeze_default().unwrap();
        let source = prepared.into_source_partial(vec![Some(web), None]);
        assert!(!source.units()[0].unfrozen && source.units()[1].unfrozen);
        // The stub carries the targets and nothing else.
        let stub = &source.units()[1].model;
        assert!(stub.resources.is_empty() && stub.vars.is_empty());
        assert_eq!(stub.targets.as_ref().unwrap().groups, ["db"]);
        let a = target_args(Phase::Plan, &[&bundle]);
        let w = wiring(ProgressMode::Disabled);
        let ro = RenderOptions {
            verbose: false,
            format: OutputFormat::Json,
            color: false,
        };
        let target = Target {
            loopback: false,
            name: "web01".to_string(),
            spec: TargetSpec { ssh: None },
        };
        for unit in [1usize, 7] {
            let plan = ExecutionPlan {
                inventory: None,
                resolutions: Vec::new(),
                limit: None,
                executions: vec![Execution {
                    unit,
                    target: target.clone(),
                    model: None,
                }],
                skipped_secrets: None,
            };
            FAKE_TARGETS.with(|f| *f.borrow_mut() = vec![base()].into());
            let r = run_executions(Phase::Plan, &source, plan, &a, &ro, &w.opts);
            let left = FAKE_TARGETS.with(|f| f.borrow_mut().drain(..).count());
            let e = r.expect_err("an unfrozen recipe must not run");
            assert!(e.message.contains("no host was contacted"), "{}", e.message);
            assert_eq!(left, 1, "a target was consumed");
        }
    }

    // -----------------------------------------------------------------------
    // WP-VARS A-1: models are bound to (recipe, host) and checked in every
    // build before anything connects.
    // -----------------------------------------------------------------------

    /// A model whose variable `tag` identifies it.
    fn tagged(tag: &str) -> Model {
        let dir = fixture();
        let p = write(
            &dir,
            "t.yaml",
            &format!("version: 1\nvars:\n  tag: {{ value: {tag} }}\nresources: []\n"),
        );
        sinter::model::load_model(Path::new(&p)).unwrap()
    }

    fn tag_of(m: &Model) -> String {
        match &m.vars["tag"].value {
            sinter::value::Value::Str(s) => s.clone(),
            v => panic!("{v:?}"),
        }
    }

    fn planned(list: &[(usize, &str)]) -> Vec<Execution> {
        list.iter()
            .map(|(unit, host)| Execution {
                unit: *unit,
                target: Target {
                    loopback: false,
                    name: host.to_string(),
                    spec: TargetSpec { ssh: None },
                },
                model: None,
            })
            .collect()
    }

    fn frozen(list: &[(usize, &str)]) -> Vec<FrozenExecution> {
        list.iter()
            .map(|(unit, host)| FrozenExecution {
                unit: *unit,
                host: host.to_string(),
                model: tagged(&format!("u{unit}-{host}")),
            })
            .collect()
    }

    fn units(n: usize) -> Vec<RecipeUnit> {
        (0..n)
            .map(|i| RecipeUnit {
                label: format!("r{i}"),
                path: PathBuf::from(format!("r{i}.yaml")),
                rel_path: format!("r{i}.yaml"),
                model: tagged("display"),
                unfrozen: false,
            })
            .collect()
    }

    /// Labels of nested bundles hold `/`, which a run directory name does
    /// not: two labels that read the same once sanitised still get two run
    /// directories, since the recipe's position is part of the name.
    #[test]
    fn two_labels_that_sanitise_alike_get_two_backup_run_directories() {
        let mut u = units(3);
        u[0].label = "pg/03_package".into();
        u[1].label = "pg_03_package".into();
        u[2].label = "os/net/10_hosts".into();
        let ids: Vec<String> = (0..3).map(|i| backup_id("run1", &u, i)).collect();
        assert_eq!(
            ids,
            [
                "run1-01-pg_03_package",
                "run1-02-pg_03_package",
                "run1-03-os_net_10_hosts"
            ]
        );
        // One recipe alone keeps the plain run id, as before.
        assert_eq!(backup_id("run1", &u[..1], 0), "run1");
    }

    const PLAN: &[(usize, &str)] = &[(0, "web01"), (0, "web02"), (1, "web01"), (1, "web02")];

    #[test]
    fn matching_models_are_attached_to_their_own_execution() {
        let mut ex = planned(PLAN);
        attach_models(&mut ex, frozen(PLAN), &units(2)).unwrap();
        let got: Vec<String> = ex
            .iter()
            .map(|e| tag_of(e.model.as_ref().unwrap()))
            .collect();
        assert_eq!(got, ["u0-web01", "u0-web02", "u1-web01", "u1-web02"]);
    }

    #[test]
    fn any_mismatch_attaches_nothing_and_fails_closed() {
        let cases: Vec<(&str, Vec<(usize, &str)>)> = vec![
            ("too few models", PLAN[..3].to_vec()),
            ("too many models", [PLAN, &[(1, "web03")]].concat()),
            (
                "other recipe",
                vec![(0, "web01"), (0, "web02"), (0, "web01"), (1, "web02")],
            ),
            (
                "other host",
                vec![(0, "web01"), (0, "web03"), (1, "web01"), (1, "web02")],
            ),
            (
                "swapped order",
                vec![(0, "web02"), (0, "web01"), (1, "web01"), (1, "web02")],
            ),
            (
                "recipe out of range",
                vec![(0, "web01"), (0, "web02"), (1, "web01"), (7, "web02")],
            ),
        ];
        for (what, list) in cases {
            let mut ex = planned(PLAN);
            let e = attach_models(&mut ex, frozen(&list), &units(2)).expect_err(what);
            assert_eq!(e.kind, ErrorKind::Schema, "{what}");
            assert!(
                e.message.starts_with(
                    "internal error: the planned executions do not match the frozen models"
                ),
                "{what}: {}",
                e.message
            );
            assert!(e.message.ends_with("no host was contacted"), "{what}");
            assert!(
                ex.iter().all(|e| e.model.is_none()),
                "{what}: a model was attached"
            );
        }
        // The plan itself shorter than the models is the same failure.
        let mut ex = planned(&PLAN[..3]);
        assert!(attach_models(&mut ex, frozen(PLAN), &units(2)).is_err());
        assert!(ex.iter().all(|e| e.model.is_none()));
    }

    #[test]
    fn binding_requires_one_model_per_planned_pair() {
        let pairs = |n: usize| (0..n).map(|i| (0, format!("h{i}"))).collect::<Vec<_>>();
        let models = |n: usize| (0..n).map(|i| tagged(&format!("m{i}"))).collect::<Vec<_>>();
        assert!(bind_models(pairs(2), models(1)).is_err());
        assert!(bind_models(pairs(1), models(2)).is_err());
        let b = bind_models(pairs(2), models(2)).unwrap();
        assert_eq!(
            (b[1].unit, b[1].host.as_str(), tag_of(&b[1].model).as_str()),
            (0, "h1", "m1")
        );
    }

    #[test]
    fn one_target_models_must_name_that_target_in_recipe_order() {
        let dir = fixture();
        let a = write(&dir, "a.yaml", "version: 1\nresources: []\n");
        write(&dir, "b.yaml", "version: 1\nresources: []\n");
        let bundle = write(&dir, "x.yaml", "version: 1\nrecipes: [a.yaml, b.yaml]\n");
        let source = load_source(Path::new(&bundle)).unwrap();
        let ok = models_for_one_target(frozen(&[(0, "srv"), (1, "srv")]), &source, "srv").unwrap();
        assert_eq!(
            ok.iter().map(tag_of).collect::<Vec<_>>(),
            ["u0-srv", "u1-srv"]
        );
        for (what, list) in [
            ("too few", vec![(0, "srv")]),
            ("too many", vec![(0, "srv"), (1, "srv"), (1, "srv")]),
            ("other host", vec![(0, "srv"), (1, "localhost")]),
            ("swapped", vec![(1, "srv"), (0, "srv")]),
        ] {
            assert!(
                models_for_one_target(frozen(&list), &source, "srv").is_err(),
                "{what}"
            );
        }
        let single = load_source(Path::new(&a)).unwrap();
        assert!(models_for_one_target(frozen(&[(0, "other")]), &single, "localhost").is_err());
    }

    fn drop_last(f: &mut Vec<FrozenExecution>) {
        f.pop();
    }
    fn duplicate_last(f: &mut Vec<FrozenExecution>) {
        let last = f.last().unwrap();
        let copy = FrozenExecution {
            unit: last.unit,
            host: last.host.clone(),
            model: last.model.clone(),
        };
        f.push(copy);
    }
    #[allow(clippy::ptr_arg)] // a `Tamper`
    fn swap_first_two(f: &mut Vec<FrozenExecution>) {
        f.swap(0, 1);
    }
    #[allow(clippy::ptr_arg)] // a `Tamper`
    fn other_host(f: &mut Vec<FrozenExecution>) {
        f[0].host = "elsewhere".into();
    }
    /// Recipe 0 <-> 1 on the last model: another recipe of a bundle, or no
    /// recipe of a plain run.
    #[allow(clippy::ptr_arg)] // a `Tamper`
    fn other_recipe(f: &mut Vec<FrozenExecution>) {
        let last = f.len() - 1;
        f[last].unit = 1 - f[last].unit.min(1);
    }
    #[allow(clippy::ptr_arg)] // a `Tamper`
    fn no_recipe(f: &mut Vec<FrozenExecution>) {
        f[0].unit = 99;
    }

    /// A run whose frozen models are corrupted by `tamper`.
    fn drive_tampered(phase: Phase, argv: &[&str], targets: usize, tamper: Tamper) -> VarsRun {
        TAMPER.with(|t| t.set(Some(tamper)));
        let run = drive_vars(phase, argv, targets);
        TAMPER.with(|t| t.set(None));
        run
    }

    const TAMPERS: &[(&str, Tamper)] = &[
        ("drop last", drop_last),
        ("duplicate last", duplicate_last),
        ("swap first two", swap_first_two),
        ("other host", other_host),
        ("other recipe", other_recipe),
        ("no recipe", no_recipe),
    ];

    #[test]
    fn a_mismatch_in_any_mode_and_phase_runs_nothing() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", VARS_RECIPE);
        let r2 = write(
            &dir,
            "r2.yaml",
            &VARS_RECIPE
                .replace("id: a", "id: b")
                .replace("/etc/perf/", "/etc/perf/b-"),
        );
        let _ = r2;
        let bundle = write(&dir, "b.yaml", "version: 1\nrecipes: [r.yaml, r2.yaml]\n");
        let inv = inventory(&dir);
        let vi = write(
            &dir,
            "vi.yaml",
            "version: 1\nhosts:\n  web01: { name: one }\n  web02: { name: two }\n",
        );
        let vs = write(
            &dir,
            "vs.yaml",
            "version: 1\nhosts:\n  web01: { name: one }\n  localhost: { name: here }\n",
        );
        // (source, mode arguments, executions)
        let runs: Vec<(&str, Vec<&str>, usize, &String)> = vec![
            (r.as_str(), vec!["--hosts", &inv, "--no-ssh-config"], 2, &vi),
            (
                bundle.as_str(),
                vec!["--hosts", &inv, "--no-ssh-config"],
                4,
                &vi,
            ),
            (r.as_str(), vec![], 1, &vs),
            (bundle.as_str(), vec![], 2, &vs),
            (
                bundle.as_str(),
                vec!["--host", "web01", "--no-ssh-config"],
                2,
                &vs,
            ),
        ];
        for (src, mode, n, v) in &runs {
            for (what, tamper) in TAMPERS {
                if *what == "swap first two" && *n < 2 {
                    continue; // one execution has no order to swap
                }
                for phase in [Phase::Plan, Phase::Audit, Phase::Apply] {
                    let mut argv = vec![*src, "--vars-file", v.as_str(), "--format", "json"];
                    argv.extend(mode.iter().copied());
                    let run = drive_tampered(phase, &argv, *n, *tamper);
                    let ctx = format!("{src} {mode:?} {what} {phase:?}");
                    let e = run.result.expect_err(&ctx);
                    assert_eq!(e.kind, ErrorKind::Schema, "{ctx}");
                    assert!(
                        e.message.starts_with("internal error:"),
                        "{ctx}: {}",
                        e.message
                    );
                    assert_eq!(run.untouched_targets, *n, "{ctx}: a target was contacted");
                    assert!(run.models.is_empty(), "{ctx}: something ran");
                }
            }
            // Untampered, the same run executes every execution.
            let mut argv = vec![*src, "--vars-file", v.as_str(), "--format", "json"];
            argv.extend(mode.iter().copied());
            let run = drive_vars(Phase::Plan, &argv, *n);
            assert!(run.result.is_ok(), "{src} {mode:?}: {:?}", run.result.err());
            assert_eq!(run.untouched_targets, 0);
            assert_eq!(run.models.len(), *n);
        }
    }

    #[allow(clippy::ptr_arg)] // a `Tamper`
    fn drop_all(f: &mut Vec<FrozenExecution>) {
        f.clear();
    }

    /// `validate --vars-file` goes through the same gate, including its
    /// check that every recipe has a model bound to the pair it was frozen
    /// for: an inconsistency is an internal error (exit 2) and nothing is
    /// reported.
    #[test]
    fn validate_with_a_variables_file_stops_on_an_inconsistent_gate() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", VARS_RECIPE);
        let inv = inventory(&dir);
        let v = write(
            &dir,
            "v.yaml",
            "version: 1\nhosts:\n  web01: { name: one }\n  web02: { name: two }\n",
        );
        let a = match Cli::try_parse_from([
            "sinter",
            "validate",
            &r,
            "--vars-file",
            &v,
            "--hosts",
            &inv,
        ])
        .unwrap()
        .command
        {
            Command::Validate(a) => a,
            _ => unreachable!(),
        };
        assert!(validate(&a).is_ok(), "untampered");
        for (what, tamper) in [("no recipe", no_recipe as Tamper), ("drop all", drop_all)] {
            TAMPER.with(|t| t.set(Some(tamper)));
            let result = validate(&a);
            TAMPER.with(|t| t.set(None));
            let e = result.expect_err(what);
            assert_eq!(e.kind, ErrorKind::Schema, "{what}");
            assert!(
                e.message.starts_with("internal error:"),
                "{what}: {}",
                e.message
            );
        }
    }

    #[test]
    fn bundles_on_several_hosts_run_each_recipe_with_its_hosts_values() {
        let dir = fixture();
        write(&dir, "r.yaml", VARS_RECIPE);
        write(
            &dir,
            "r2.yaml",
            &VARS_RECIPE
                .replace("id: a", "id: b")
                .replace("/etc/perf/", "/etc/perf/b-"),
        );
        let bundle = write(&dir, "b.yaml", "version: 1\nrecipes: [r.yaml, r2.yaml]\n");
        let inv = inventory(&dir);
        let v = write(
            &dir,
            "v.yaml",
            "version: 1\nhosts:\n  web01: { name: one, port: 1 }\n  web02: { name: two, port: 2 }\n",
        );
        for phase in [Phase::Plan, Phase::Audit, Phase::Apply] {
            let run = drive_vars(
                phase,
                &[
                    &bundle,
                    "--hosts",
                    &inv,
                    "--vars-file",
                    &v,
                    "--no-ssh-config",
                    "--format",
                    "json",
                ],
                4,
            );
            assert!(run.result.is_ok(), "{phase:?}: {:?}", run.result.err());
            assert_eq!(
                paths(&run.models),
                [
                    "/etc/perf/one",
                    "/etc/perf/two",
                    "/etc/perf/b-one",
                    "/etc/perf/b-two"
                ],
                "{phase:?}"
            );
            let ports: Vec<_> = run
                .models
                .iter()
                .map(|m| m.vars["port"].value.clone())
                .collect();
            use sinter::value::Value::Int;
            assert_eq!(ports, [Int(1), Int(2), Int(1), Int(2)], "{phase:?}");
        }
    }

    /// Evidence of the build the mismatch tests ran in: they hold with debug
    /// assertions on and off (`cargo test --release`).
    #[test]
    fn mismatch_checks_do_not_depend_on_debug_assertions() {
        eprintln!("A-1 build: debug_assertions={}", cfg!(debug_assertions));
        let mut ex = planned(PLAN);
        assert!(attach_models(&mut ex, frozen(&PLAN[..3]), &units(2)).is_err());
        assert!(ex.iter().all(|e| e.model.is_none()));
    }

    // -----------------------------------------------------------------------
    // FR-072 / FR-074: the selector and the short options (DESIGN §39).
    // -----------------------------------------------------------------------

    #[test]
    fn the_cli_definition_has_no_conflict_in_any_subcommand() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn short_options_parse_exactly_like_the_long_ones() {
        for (cmd_is_validate, phase) in [
            (true, "validate"),
            (false, "plan"),
            (false, "apply"),
            (false, "audit"),
        ] {
            let exec = |argv: &[&str]| {
                let mut full = vec!["sinter", phase, "r.yaml"];
                full.extend_from_slice(argv);
                match Cli::try_parse_from(full).unwrap().command {
                    Command::Validate(a) => {
                        assert!(cmd_is_validate);
                        format!("{:?}", a.exec)
                    }
                    Command::Plan(a) | Command::Apply(a) => format!("{:?}", a.exec),
                    Command::Audit(a) => format!("{:?}", a.target.exec),
                    _ => unreachable!(),
                }
            };
            assert_eq!(exec(&["-H", "h"]), exec(&["--host", "h"]));
            assert_eq!(exec(&["-p", "2222"]), exec(&["--port", "2222"]));
            assert_eq!(exec(&["-u", "root"]), exec(&["--user", "root"]));
            assert_eq!(
                exec(&["-i", "/k/a", "-i", "/k/b"]),
                exec(&["--identity", "/k/a", "--identity", "/k/b"])
            );
            assert_eq!(
                exec(&["--hosts", "i.yaml"]),
                exec(&["--inventory", "i.yaml"])
            );
            // Long-only by decision (D-5).
            for no in ["-s", "-f", "-l", "-I", "-U", "-P"] {
                assert!(
                    Cli::try_parse_from(["sinter", phase, "r.yaml", no, "x"]).is_err(),
                    "{phase} {no}"
                );
            }
        }
        // `secrets decrypt -i` and `encrypt -f` keep their own meaning.
        assert!(Cli::try_parse_from(["sinter", "secrets", "decrypt", "f", "-i", "k"]).is_ok());
        assert!(Cli::try_parse_from(["sinter", "secrets", "encrypt", "f", "-f"]).is_ok());
        // `secrets keygen`: -o / --passphrase / -y, no --force, -y excludes the others.
        for ok in [
            &["-o", "k"][..],
            &["--passphrase", "-o", "k"],
            &["-y", "k"],
            &["-y", "-"],
            &[],
        ] {
            let mut v = vec!["sinter", "secrets", "keygen"];
            v.extend_from_slice(ok);
            assert!(Cli::try_parse_from(&v).is_ok(), "{v:?}");
        }
        for bad in [
            &["-o", "k", "-f"][..],
            &["-o", "k", "--force"],
            &["-y", "k", "-o", "x"],
            &["-y", "k", "--passphrase"],
        ] {
            let mut v = vec!["sinter", "secrets", "keygen"];
            v.extend_from_slice(bad);
            assert!(Cli::try_parse_from(&v).is_err(), "{v:?}");
        }
    }

    #[test]
    fn selectors_only_on_the_four_commands() {
        for phase in ["validate", "plan", "apply", "audit"] {
            assert!(Cli::try_parse_from(["sinter", phase, "r.yaml", "web01"]).is_ok());
            assert!(Cli::try_parse_from(["sinter", phase, "r.yaml", "web01", "web02"]).is_ok());
            assert!(Cli::try_parse_from(["sinter", phase, "r.yaml", "web01", "group:db"]).is_ok());
            assert!(Cli::try_parse_from(["sinter", phase, "r.yaml", "-web"]).is_err());
        }
        assert!(Cli::try_parse_from(["sinter", "mcp", "web01"]).is_err());
    }

    /// The key files a selector run would use for its first host.
    fn selected_keys(argv: &[&str]) -> Vec<PathBuf> {
        let a = target_args(Phase::Plan, argv);
        let limit = limit_option(&a.exec, selector_of(&a.selector).as_deref()).unwrap();
        let gate = limit_source(&a.recipe, &a.exec, &limit, OutputFormat::Json).unwrap();
        let w = wiring(ProgressMode::Disabled);
        let session = w.opts.begin(source_info(Phase::Plan, &gate.source));
        let plan = inventory_targets(&gate.inventory, gate.limited, &a, &session).unwrap();
        session.end(RunOutcome::Completed);
        let ssh = plan.executions[0].target.spec.ssh.clone().unwrap();
        ssh.identity_files
    }

    #[test]
    fn the_key_precedence_is_the_same_with_a_selector() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", RECIPE);
        let inv = write(
            &dir,
            "inv.yaml",
            "hosts:\n  own:\n    address: 127.0.0.1\n    user: u\n    identity_files: [/k/inventory]\n  plain:\n    address: 127.0.0.2\n    user: u\n",
        );
        let common = ["--inventory", inv.as_str(), "--no-ssh-config"];
        let with = |selector: &str, more: &[&str]| {
            let mut argv = vec![r.as_str(), selector];
            argv.extend_from_slice(&common);
            argv.extend_from_slice(more);
            selected_keys(&argv)
        };
        let p = |v: &[&str]| v.iter().map(PathBuf::from).collect::<Vec<_>>();
        // --identity replaces the inventory's list, whole, in both spellings.
        assert_eq!(with("own", &["-i", "/k/cli"]), p(&["/k/cli"]));
        assert_eq!(with("own", &["--identity", "/k/cli"]), p(&["/k/cli"]));
        // The inventory's list applies to its own host, and to no other.
        assert_eq!(with("own", &[]), p(&["/k/inventory"]));
        // A host with none stays empty, which means the standard keys
        // (`SshSpec::identity_files`); ssh_config comes between them and is
        // covered by `sshconfig`'s own precedence tests.
        assert!(with("plain", &[]).is_empty());
    }

    #[test]
    fn a_selector_is_a_limit_that_the_run_cannot_forget() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", WEB_RECIPE);
        let inv = inventory(&dir);
        let a = target_args(Phase::Plan, &[&r, "web01", "--inventory", &inv]);
        let unlimited = {
            let prepared = prepare_source_with_plugins(&a.recipe, &plugin_ctx(&a.exec)).unwrap();
            let inventory = load_inventory(Path::new(&inv)).unwrap();
            let rs = limit_resolutions(&inventory, &prepared, &ParsedLimit::default()).unwrap();
            limited::limit(&inventory, rs, &ParsedLimit::default()).unwrap()
        };
        let w = wiring(ProgressMode::Disabled);
        let inventory = load_inventory(Path::new(&inv)).unwrap();
        let session = w.opts.begin(SessionInfo {
            kind: RunKind::Plan,
            references_secrets: false,
        });
        RESOLVING.with(|h| h.borrow_mut().clear());
        let e = inventory_targets(&inventory, unlimited, &a, &session)
            .err()
            .expect("a selector that was not applied stops the run");
        session.end(RunOutcome::Completed);
        assert!(e.message.contains("no host was contacted"), "{}", e.message);
        assert!(RESOLVING.with(|h| h.borrow().is_empty()));
    }

    // ------------------------------------------------------------------
    // DESIGN §40.8: what runs is the filtered model, on every path to a run.

    fn executed_ids(phase: Phase, argv: &[&str], targets: Vec<FakeTarget>) -> Vec<Vec<String>> {
        let w = wiring(ProgressMode::Disabled);
        EXECUTED_MODELS.with(|m| m.borrow_mut().clear());
        drive(phase, argv, &w, targets).unwrap();
        EXECUTED_MODELS.with(|m| {
            m.borrow()
                .iter()
                .map(|model| model.resources.iter().map(|r| r.id.clone()).collect())
                .collect()
        })
    }

    const TWO: &str = "version: 1\nvars:\n  root: { value: /etc/perf }\nresources:\n  - id: a\n    type: file\n    with: { path: \"{{ vars.root }}/a\", content: x }\n  - id: b\n    type: file\n    with: { path: \"{{ vars.root }}/b\", content: x }\n";

    #[test]
    fn an_exclusion_reaches_the_engine_on_a_single_target() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", TWO);
        let ids = executed_ids(
            Phase::Plan,
            &[&r, "--skip-resource", "b", "--format", "json"],
            vec![base()],
        );
        assert_eq!(ids, [["a"]]);
    }

    #[test]
    fn an_exclusion_reaches_the_engine_with_a_variables_file() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", TWO);
        let v = write(&dir, "v.yaml", "version: 1\nvars: { root: /etc/perf }\n");
        let ids = executed_ids(
            Phase::Plan,
            &[
                &r,
                "--vars-file",
                &v,
                "--skip-resource",
                "a",
                "--format",
                "json",
            ],
            vec![base()],
        );
        assert_eq!(ids, [["b"]]);
    }

    #[test]
    fn an_excluded_recipe_of_a_bundle_is_not_run_on_a_single_target() {
        let dir = fixture();
        write(&dir, "one.yaml", TWO);
        write(
            &dir,
            "two.yaml",
            &TWO.replace("/a", "/c")
                .replace("/b", "/d")
                .replace("id: a", "id: c")
                .replace("id: b", "id: d"),
        );
        let b = write(
            &dir,
            "b.yaml",
            "version: 1\nrecipes: [one.yaml, two.yaml]\n",
        );
        let ids = executed_ids(
            Phase::Plan,
            &[&b, "--skip-recipe", "two", "--format", "json"],
            vec![base()],
        );
        assert_eq!(ids, [["a", "b"]]);
        // With a variables file as well: the frozen model of the excluded recipe
        // is dropped, and the others still match their executions.
        let v = write(&dir, "v.yaml", "version: 1\nvars: { root: /etc/perf }\n");
        let ids = executed_ids(
            Phase::Plan,
            &[
                &b,
                "--vars-file",
                &v,
                "--skip-recipe",
                "one",
                "--format",
                "json",
            ],
            vec![base()],
        );
        assert_eq!(ids, [["c", "d"]]);
    }

    #[test]
    fn a_refused_exclusion_runs_nothing() {
        let dir = fixture();
        let r = write(&dir, "r.yaml", TWO);
        let w = wiring(ProgressMode::Disabled);
        EXECUTED_MODELS.with(|m| m.borrow_mut().clear());
        for argv in [
            vec![r.as_str(), "--skip-resource", "nope"],
            vec![r.as_str(), "--skip-resource", "a", "--skip-resource", "b"],
            vec![r.as_str(), "--skip-recipe", "r"],
        ] {
            let e = drive(Phase::Apply, &argv, &w, vec![base()]).unwrap_err();
            assert_eq!(e.kind, ErrorKind::Schema, "{}", e.message);
        }
        assert!(EXECUTED_MODELS.with(|m| m.borrow().is_empty()));
    }

    #[test]
    fn a_named_store_reaches_the_engine() {
        let dir = fixture();
        let r = write(
            &dir,
            "r.yaml",
            "version: 1\nbackup:\n  paths: [/etc/perf/old]\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/perf/a, content: x }\n",
        );
        let w = wiring(ProgressMode::Disabled);
        let mut t = base();
        let fs = t.fs.as_mut().unwrap();
        fs.mkdir_node("/var", 0o755, 0, 0);
        fs.mkdir_node("/var/backups", 0o755, 0, 0);
        let project = write(
            &dir,
            "p.yaml",
            "version: 1\nbackup: { directory: /var/backups/x }\n",
        );
        // Absent as a file on purpose: the store is what this test is about. Below an
        // existing, trusted parent the named store is made and the run goes on, while
        // the default store's parents do not exist on this target.
        let mut a = target_args(
            Phase::Apply,
            &[&r, "--config", &project, "--format", "json"],
        );
        let (_, _, exec) = apply_project(Some(Phase::Apply), &a.recipe, None, &a.exec).unwrap();
        a.exec = exec;
        FAKE_TARGETS.with(|f| *f.borrow_mut() = vec![t].into());
        let code = run_phase_with(Phase::Apply, &a, OutputFormat::Json, &w.opts);
        FAKE_TARGETS.with(|f| f.borrow_mut().clear());
        assert_eq!(code.unwrap(), 0);
    }

    // -----------------------------------------------------------------------
    // v1.18.0 F1 + F4 (design §11.7) on the local approval path: a fact F1
    // adds is refused by `plan --approval-request` and `apply --approval`
    // before any contact; the request and the record bind the per-resource
    // `inputs_digest` (inputs schema). `sinter approve` and the store's
    // refusals of older or unbound requests and records: src/risk/tests.rs.
    // -----------------------------------------------------------------------

    const F1_LEGACY: &str = "version: 1\nresources:\n  - id: f\n    type: file\n    when: facts.os.family == \"debian\"\n    with: { path: /etc/perf/f1.conf, content: \"{{ facts.hostname }}\\n\" }\n";
    const F1_NEW: &str = "version: 1\nresources:\n  - id: f\n    type: file\n    when: facts.boot.id != \"\"\n    with: { path: /etc/perf/f1.conf, content: \"x\\n\" }\n";
    const F1_VOLATILE: &str = "version: 1\nresources:\n  - id: f\n    type: file\n    with: { path: /etc/perf/f1.conf, content: \"{{ facts.uptime_seconds }}\\n\" }\n";
    const F1_VOLATILE_WHEN: &str = "version: 1\nresources:\n  - id: f\n    type: file\n    when: facts.uptime_seconds > 0\n    with: { path: /etc/perf/f1.conf, content: \"x\\n\" }\n";
    const F1_UNKNOWN: &str = "version: 1\nresources:\n  - id: f\n    type: file\n    when: facts.nope == 1\n    with: { path: /etc/perf/f1.conf, content: \"x\\n\" }\n";

    #[test]
    fn f1f4_local_approval_binds_inputs_and_refuses_new_facts_before_contact() {
        let fx = ApprovalFx::new();
        let r = fx.write("r.yaml", F1_LEGACY);
        let (id, request) = fx.plan_and_approve(&[&r]);
        let req: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&request).unwrap()).unwrap();
        let c = &req["content"];
        assert_eq!(c["inputs_schema"], sinter::facts::INPUTS_SCHEMA);
        assert_eq!(
            c["resources"][0]["fact_refs"],
            serde_json::json!(["hostname", "os.family"])
        );
        let d = c["resources"][0]["inputs_digest"].as_str().unwrap();
        assert_eq!(d.len(), 64);
        assert!(d
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        let rec = fx.store().load(&id).unwrap();
        assert_eq!(rec["inputs_schema"], sinter::facts::INPUTS_SCHEMA);
        assert!(fx.store_text().contains(d), "the record keeps the digest");

        // plan --approval-request: refused, nothing written, no contact.
        // SR1: the facts F1 adds are accepted on the local path (the request
        // binds what each resource read and the apply reuses the re-plan's
        // snapshot); volatile facts (anywhere) and names that are not facts
        // stay refused.
        for (body, want) in [
            (
                F1_VOLATILE,
                "refused_volatile_fact: f: facts.uptime_seconds",
            ),
            (
                F1_VOLATILE_WHEN,
                "refused_volatile_fact: f: facts.uptime_seconds",
            ),
            (F1_UNKNOWN, "refused_unknown_fact: f: facts.nope"),
        ] {
            let n = fx.write("n.yaml", body);
            let reqdir = fx.state.path().join("req-f1");
            let reqdir_s = reqdir.display().to_string();
            let run = fx.run(Phase::Plan, &[&n, "--approval-request", &reqdir_s], 1);
            let e = run.result.expect_err(want);
            assert_eq!(e.kind.exit_code(), 2, "{}", e.message);
            assert!(e.message.contains(want), "{}", e.message);
            assert!(
                e.message
                    .contains("no approval request was written and no host was contacted"),
                "{}",
                e.message
            );
            assert_eq!(run.untouched_targets, 1, "contacted");
            assert!(!reqdir.exists() || std::fs::read_dir(&reqdir).unwrap().next().is_none());
        }
        // Plain plan (not an approval path) is not refused.
        let n = fx.write("n.yaml", F1_VOLATILE);
        let run = fx.run(Phase::Plan, &[&n], 1);
        assert!(
            run.result.is_ok(),
            "{:?}",
            run.result.err().map(|e| e.message)
        );

        // apply --approval of a recipe changed to read a volatile fact:
        // refused before the approval is used and before any contact.
        fx.write("r.yaml", F1_VOLATILE_WHEN);
        let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
        let e = run.result.expect_err("apply with a volatile fact");
        assert!(
            e.message
                .contains("refused_volatile_fact: f: facts.uptime_seconds"),
            "{}",
            e.message
        );
        assert!(e
            .message
            .contains("no approval was used and no host was contacted"));
        assert_eq!(run.untouched_targets, 2, "contacted");
        assert_eq!(fx.state_of(&id), "unused");
        // Restored: the approval applies (and is spent).
        fx.write("r.yaml", F1_LEGACY);
        let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
        assert_eq!(run.result.as_ref().map_err(|e| e.message.clone()), Ok(&0));
        assert_eq!(fx.state_of(&id), "used");

        // SR1: a recipe reading a fact F1 adds is approved and applied.
        let r2 = fx.write("r2.yaml", F1_NEW);
        let (id2, _) = fx.plan_and_approve(&[&r2]);
        let run = fx.run(Phase::Apply, &[&r2, "--approval", &id2], 2);
        assert_eq!(run.result.as_ref().map_err(|e| e.message.clone()), Ok(&0));
        assert_eq!(fx.state_of(&id2), "used");
    }

    // -----------------------------------------------------------------------
    // v1.18.0 F3 (Owner instruction 2026-12-06 #2 §4.3 option B): a recipe
    // that declares probes is refused by `plan --approval-request` and by
    // `apply --approval` before any contact (`refused_until_approved_plan_
    // binding`); plain plan and apply use probes.
    // -----------------------------------------------------------------------

    const F3_PROBE_WHEN: &str = "version: 1\nprobes:\n  d:\n    type: directory\n    path: /etc/perf\nresources:\n  - id: f\n    type: file\n    when: probes.d.kind == \"directory\"\n    with: { path: /etc/perf/f1.conf, content: \"x\\n\" }\n";
    const F3_PROBE_UNUSED: &str = "version: 1\nprobes:\n  d:\n    type: directory\n    path: /etc/perf\nresources:\n  - id: f\n    type: file\n    when: facts.os.family == \"debian\"\n    with: { path: /etc/perf/f1.conf, content: \"{{ facts.hostname }}\\n\" }\n";

    #[test]
    fn f3_local_approval_paths_refuse_probes_before_contact() {
        let fx = ApprovalFx::new();
        for body in [F3_PROBE_WHEN, F3_PROBE_UNUSED] {
            let n = fx.write("n.yaml", body);
            let reqdir = fx.state.path().join("req-f3");
            let reqdir_s = reqdir.display().to_string();
            let run = fx.run(Phase::Plan, &[&n, "--approval-request", &reqdir_s], 1);
            let e = run.result.expect_err("approval request with probes");
            assert_eq!(e.kind.exit_code(), 2, "{}", e.message);
            assert!(
                e.message.contains(
                    "refused_until_approved_plan_binding: probes: this recipe declares probes (d)"
                ),
                "{}",
                e.message
            );
            assert!(e
                .message
                .contains("no approval request was written and no host was contacted"));
            assert_eq!(run.untouched_targets, 1, "contacted");
            assert!(!reqdir.exists() || std::fs::read_dir(&reqdir).unwrap().next().is_none());
            // Plain plan is not an approval path: probes are used.
            let run = fx.run(Phase::Plan, &[&n], 1);
            assert!(
                run.result.is_ok(),
                "{:?}",
                run.result.err().map(|e| e.message)
            );
        }
        // An approval made for the recipe without probes; the recipe then
        // declares a probe: apply --approval refuses before using it.
        let r = fx.write("r.yaml", F1_LEGACY);
        let (id, _) = fx.plan_and_approve(&[&r]);
        fx.write("r.yaml", F3_PROBE_UNUSED);
        let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
        let e = run.result.expect_err("apply --approval with probes");
        assert!(
            e.message
                .contains("refused_until_approved_plan_binding: probes"),
            "{}",
            e.message
        );
        assert!(e
            .message
            .contains("no approval was used and no host was contacted"));
        assert_eq!(run.untouched_targets, 2, "contacted");
        assert_eq!(fx.state_of(&id), "unused");
        // Restored: the approval still applies (consumption unchanged).
        fx.write("r.yaml", F1_LEGACY);
        let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
        assert_eq!(run.result.as_ref().map_err(|e| e.message.clone()), Ok(&0));
        assert_eq!(fx.state_of(&id), "used");
    }

    // -----------------------------------------------------------------------
    // v1.18.0 W1 (design §12.4, Owner instruction 2026-12-06 #4 §3.5): a
    // recipe that reads `resources.<id>.*` or lists an `allow_skipped`
    // dependency is refused by `plan --approval-request` and `apply
    // --approval` before any contact, like F3 probes; a plan with an error
    // (OD-W2) writes no request. Plain plan and apply use them.
    // -----------------------------------------------------------------------

    const W1_CHANGED: &str = "version: 1\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/perf/a.conf, content: \"x\\n\" }\n  - id: f\n    type: file\n    depends_on: [a]\n    when: resources.a.changed\n    with: { path: /etc/perf/f1.conf, content: \"x\\n\" }\n";
    const W1_ALLOW: &str = "version: 1\nresources:\n  - id: a\n    type: file\n    when: facts.os.family == \"redhat\"\n    with: { path: /etc/perf/a.conf, content: \"x\\n\" }\n  - id: f\n    type: file\n    depends_on: [{ id: a, allow_skipped: true }]\n    with: { path: /etc/perf/f1.conf, content: \"x\\n\" }\n";
    /// W1 in a template body (`syntax: 2`, control tag): `t.tmpl`.
    const W1_TEMPLATE: &str = "version: 1\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/perf/a.conf, content: \"x\\n\" }\n  - id: f\n    type: template\n    depends_on: [a]\n    with: { path: /etc/perf/f1.conf, source: t.tmpl, syntax: 2 }\n";
    /// W1 with a variable (LOW-3) and a probe (F3) in the same `when`.
    const W1_MIXED: &str = "version: 1\nvars:\n  on: { value: true }\nprobes:\n  d: { type: directory, path: /etc/perf }\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/perf/a.conf, content: \"x\\n\" }\n  - id: f\n    type: file\n    depends_on: [a]\n    when: vars.on && probes.d.kind == \"directory\" && resources.a.changed\n    with: { path: /etc/perf/f1.conf, content: \"x\\n\" }\n";
    /// A `when` that fails at run time (index out of range): OD-W2.
    const W1_PLAN_ERROR: &str = "version: 1\nvars:\n  l: { value: [1] }\nresources:\n  - id: f\n    type: file\n    when: vars.l[3] == 1\n    with: { path: /etc/perf/f1.conf, content: \"x\\n\" }\n  - id: g\n    type: file\n    with: { path: /etc/perf/g.conf, content: \"x\\n\" }\n";

    #[test]
    fn w1_local_approval_paths_refuse_resource_results_before_contact() {
        let fx = ApprovalFx::new();
        fx.write("t.tmpl", "{% if resources.a.changed %}on{% endif %}\n");
        for (body, want) in [
            (
                W1_CHANGED,
                "refused_until_approved_plan_binding: f: it reads resources.{a}.*",
            ),
            (
                W1_ALLOW,
                "refused_until_approved_plan_binding: f: depends_on lists a with allow_skipped",
            ),
            (
                W1_TEMPLATE,
                "refused_until_approved_plan_binding: f: it reads resources.{a}.*",
            ),
            (
                W1_MIXED,
                "refused_until_approved_plan_binding: f: it reads resources.{a}.*",
            ),
        ] {
            let n = fx.write("n.yaml", body);
            let reqdir = fx.state.path().join("req-w1");
            let reqdir_s = reqdir.display().to_string();
            let mut argv = vec![n.as_str(), "--approval-request", &reqdir_s];
            if body == W1_MIXED {
                argv.extend(["--var", "on=true"]);
            }
            let run = fx.run(Phase::Plan, &argv, 1);
            let e = run.result.expect_err("approval request with W1 values");
            assert_eq!(e.kind.exit_code(), 2, "{}", e.message);
            assert!(e.message.contains(want), "{}", e.message);
            assert!(e
                .message
                .contains("no approval request was written and no host was contacted"));
            assert_eq!(run.untouched_targets, 1, "contacted");
            assert!(!reqdir.exists() || std::fs::read_dir(&reqdir).unwrap().next().is_none());
            if body == W1_MIXED {
                // F3 and W1 are both named (one shared rule).
                assert!(
                    e.message
                        .contains("refused_until_approved_plan_binding: probes"),
                    "{}",
                    e.message
                );
            }
            // Plain plan is not an approval path.
            let run = fx.run(Phase::Plan, &argv[..1], 1);
            assert!(
                run.result.is_ok(),
                "{:?}",
                run.result.err().map(|e| e.message)
            );
        }
        // An approval made for a recipe without W1 values; the recipe then
        // reads a resource result: apply --approval refuses before using it.
        let r = fx.write("r.yaml", F1_LEGACY);
        let (id, _) = fx.plan_and_approve(&[&r]);
        // W1_TEMPLATE: a resource result in a template body (`t.tmpl`,
        // audit W1 L-4).
        for body in [W1_CHANGED, W1_ALLOW, W1_TEMPLATE] {
            fx.write("r.yaml", body);
            let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
            let e = run.result.expect_err("apply --approval with W1 values");
            assert!(
                e.message.contains("refused_until_approved_plan_binding: f"),
                "{}",
                e.message
            );
            assert!(e
                .message
                .contains("no approval was used and no host was contacted"));
            assert_eq!(run.untouched_targets, 2, "contacted");
            assert_eq!(fx.state_of(&id), "unused");
        }
        // Restored: the approval still applies (consumption unchanged).
        fx.write("r.yaml", F1_LEGACY);
        let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
        assert_eq!(run.result.as_ref().map_err(|e| e.message.clone()), Ok(&0));
        assert_eq!(fx.state_of(&id), "used");
    }

    /// v1.22.0 P2A-01, OD-W2/OD-W4: `--install-weak-deps` takes exactly
    /// `true` or `false` (`=value` or a separate word), on plan and apply;
    /// validate, audit and vars explain refuse it explicitly (exit 2) before
    /// reading anything, never ignore it.
    #[test]
    fn p2a01_install_weak_deps_is_for_plan_and_apply_only() {
        for phase in [Phase::Plan, Phase::Apply] {
            for (argv, want) in [
                (vec!["r.yaml", "--install-weak-deps=false"], Some(false)),
                (vec!["r.yaml", "--install-weak-deps", "true"], Some(true)),
                (vec!["r.yaml"], None),
            ] {
                assert_eq!(target_args(phase, &argv).exec.install_weak_deps(), want);
            }
            for bad in ["yes", "no", "1", "0", "True", "FALSE", ""] {
                let flag = format!("--install-weak-deps={bad}");
                assert!(
                    Cli::try_parse_from(["sinter", phase.name(), "r.yaml", flag.as_str()]).is_err(),
                    "{bad}"
                );
            }
        }
        for argv in [
            vec![
                "sinter",
                "validate",
                "missing.yaml",
                "--install-weak-deps=false",
            ],
            vec![
                "sinter",
                "audit",
                "missing.yaml",
                "--install-weak-deps",
                "true",
            ],
            vec![
                "sinter",
                "vars",
                "explain",
                "missing.yaml",
                "--install-weak-deps=true",
            ],
        ] {
            let e = run(Cli::try_parse_from(argv.clone()).unwrap()).expect_err("refused");
            assert_eq!(e.kind, ErrorKind::Schema, "{argv:?}");
            assert_eq!(e.kind.exit_code(), 2);
            assert!(
                e.message
                    .contains("--install-weak-deps is for plan and apply")
                    && e.message.contains("refused rather than ignored"),
                "{argv:?}: {}",
                e.message
            );
            // Refused before the recipe is read (it does not exist).
            assert!(!e.message.contains("missing.yaml"), "{}", e.message);
        }
    }

    /// v1.22.0 P2A-01 design §6: a plan with `--approval-request` records
    /// `--install-weak-deps` in the request (the approver sees it); the apply
    /// with the same value applies; with another value, or without it, its
    /// read-only re-plan differs and it stops before any change. Applied on
    /// an APT target too: the binding does not depend on the backend.
    #[test]
    fn p2a01_an_approval_binds_install_weak_deps() {
        const R: &str = "version: 1\nresources:\n  - id: p\n    type: package\n    with: { name: nano, state: present }\n";
        let fx = ApprovalFx::new();
        let r = fx.write("r.yaml", R);
        for (planned, applied) in [
            (
                "--install-weak-deps=false",
                Some("--install-weak-deps=true"),
            ),
            ("--install-weak-deps=true", None),
        ] {
            let (id, req) = fx.plan_and_approve(&[&r, planned]);
            let doc: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&req).unwrap()).unwrap();
            assert_eq!(
                doc["content"]["install_weak_deps"],
                serde_json::json!({"command_line": planned.ends_with("true")}),
                "{doc}"
            );
            let mut argv = vec![r.as_str(), "--approval", id.as_str()];
            argv.extend(applied);
            let run = fx.run(Phase::Apply, &argv, 2);
            let e = run.result.as_ref().expect_err("another value refused");
            assert!(
                e.message
                    .contains("the re-observed plan differs from the approved plan")
                    && e.message.contains("nothing was changed"),
                "{}",
                e.message
            );
            assert_eq!(run.untouched_targets, 1, "the apply did not run");
        }
        // The same value: applies.
        let (id, _) = fx.plan_and_approve(&[&r, "--install-weak-deps=false"]);
        let run = fx.run(
            Phase::Apply,
            &[&r, "--approval", &id, "--install-weak-deps=false"],
            2,
        );
        assert_eq!(run.result.as_ref().map_err(|e| e.message.clone()), Ok(&0));
        assert_eq!(fx.state_of(&id), "used");
        // Without the option, the request carries no such key (unchanged).
        let (_, req) = fx.plan_and_approve(&[&r]);
        let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(&req).unwrap()).unwrap();
        assert!(doc["content"].get("install_weak_deps").is_none());
    }

    #[test]
    fn w1_a_plan_with_an_error_writes_no_approval_request() {
        let fx = ApprovalFx::new();
        let n = fx.write("n.yaml", W1_PLAN_ERROR);
        // Plain plan: the error is recorded, the other resource is planned,
        // exit 4 (OD-W2).
        let run = fx.run(Phase::Plan, &[&n], 1);
        assert_eq!(run.result.as_ref().map_err(|e| e.message.clone()), Ok(&4));
        // With --approval-request: no request is written.
        let reqdir = fx.state.path().join("req-w1e");
        let reqdir_s = reqdir.display().to_string();
        let run = fx.run(Phase::Plan, &[&n, "--approval-request", &reqdir_s], 1);
        let e = run
            .result
            .as_ref()
            .expect_err("a request of a plan with an error");
        assert!(
            e.message.contains("approval_unusable: f: plan_failed")
                && e.message.contains("no approval request was written"),
            "{}",
            e.message
        );
        assert!(!reqdir.exists() || std::fs::read_dir(&reqdir).unwrap().next().is_none());
        // An approval for the recipe whose `when` works; the `when` is then
        // changed to fail: the re-plan of apply --approval has an error, so
        // it differs from the approved plan and nothing is changed.
        let r = fx.write("r.yaml", &W1_PLAN_ERROR.replace("vars.l[3]", "vars.l[0]"));
        let (id, _) = fx.plan_and_approve(&[&r]);
        fx.write("r.yaml", W1_PLAN_ERROR);
        let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
        let e = run
            .result
            .as_ref()
            .expect_err("apply --approval of a failing plan");
        assert!(
            e.message
                .contains("the re-observed plan differs from the approved plan")
                && e.message.contains("nothing was changed"),
            "{}",
            e.message
        );
        // The re-plan contacted the host; the apply did not run.
        assert_eq!(run.untouched_targets, 1);
    }

    /// v1.20.0 S2 and S3: a `mode` from an item or a variable and a
    /// dependency on a loop are bound to an approval by what they resolved
    /// to: changing the item, the variable or the loop afterwards refuses
    /// the approval, and the recipe as approved applies.
    #[test]
    fn v1200_resolved_modes_and_loop_dependencies_are_bound_to_the_approval() {
        const OK: &str = "version: 1\nvars:\n  m: { value: \"0640\" }\nresources:\n  - id: d\n    type: directory\n    with: { path: \"/etc/perf/{{ item.n }}\", mode: \"{{ item.m }}\" }\n    loop: [{ n: a, m: \"0755\" }, { n: b, m: \"0700\" }]\n  - id: f\n    type: file\n    depends_on: [d]\n    with: { path: /etc/perf/f1.conf, content: \"x\\n\", mode: \"{{ vars.m }}\" }\n";
        let fx = ApprovalFx::new();
        let r = fx.write("r.yaml", OK);
        for (from, to) in [
            ("m: \"0700\"", "m: \"0750\""),
            ("value: \"0640\"", "value: \"0644\""),
            ("mode: \"{{ vars.m }}\"", "mode: \"0640\""),
            (
                "{ n: b, m: \"0700\" }",
                "{ n: b, m: \"0700\" }, { n: c, m: \"0700\" }",
            ),
            ("depends_on: [d]", "depends_on: [\"d[0]\"]"),
        ] {
            assert!(OK.contains(from), "{from}");
            fx.write("r.yaml", OK);
            let (id, _) = fx.plan_and_approve(&[&r]);
            fx.write("r.yaml", &OK.replace(from, to));
            let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
            let e = run.result.expect_err("a changed recipe");
            // A changed variable is refused before contact (its value is
            // bound by name), the others by the re-plan.
            assert!(
                e.message.contains("nothing was changed")
                    || e.message.contains("approval_vars_mismatch")
                        && e.message.contains("no host was contacted"),
                "{to}: {}",
                e.message
            );
            // At most the re-plan ran.
            assert!(run.untouched_targets >= 1, "{to}");
        }
        fx.write("r.yaml", OK);
        let (id, _) = fx.plan_and_approve(&[&r]);
        let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
        assert_eq!(run.result.as_ref().map_err(|e| e.message.clone()), Ok(&0));
        assert_eq!(fx.state_of(&id), "used");
        // An allowed skip stays refused on this path, also through a loop.
        let n = fx.write(
            "n.yaml",
            &OK.replace(
                "depends_on: [d]",
                "depends_on: [{ id: d, allow_skipped: true }]",
            ),
        );
        let reqdir = fx.state.path().join("req-s3");
        let run = fx.run(
            Phase::Plan,
            &[&n, "--approval-request", &reqdir.display().to_string()],
            1,
        );
        let e = run.result.expect_err("allow_skipped on an approval path");
        assert!(
            e.message
                .contains("refused_until_approved_plan_binding: f: depends_on lists d[0]"),
            "{}",
            e.message
        );
        assert_eq!(run.untouched_targets, 1, "contacted");
    }

    // -----------------------------------------------------------------------
    // v1.18.0 R1 (design §13.7, Owner instruction 2026-12-06 #4 §3.5): a
    // resource that reads `registers.<name>.*` (any producer type, any
    // place) is refused by `plan --approval-request` and `apply --approval`
    // before any contact, like W1 values; old OD-R2 is revoked. Plain plan
    // and apply use them.
    // -----------------------------------------------------------------------

    const R1_WHEN: &str = "version: 1\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/perf/a.conf, content: \"x\\n\", register: ra }\n  - id: f\n    type: file\n    depends_on: [a]\n    when: registers.ra.observed.kind == \"absent\"\n    with: { path: /etc/perf/f1.conf, content: \"x\\n\" }\n";
    const R1_WITH: &str = "version: 1\nresources:\n  - id: a\n    type: directory\n    with: { path: /etc/perf/d, register: ra }\n  - id: f\n    type: file\n    depends_on: [a]\n    with: { path: /etc/perf/f1.conf, content: \"{{ registers.ra.status }}\\n\" }\n";
    /// A register in a template body (`syntax: 2`, control tag): `r.tmpl`.
    const R1_TEMPLATE: &str = "version: 1\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/perf/a.conf, content: \"x\\n\", register: ra }\n  - id: f\n    type: template\n    depends_on: [a]\n    with: { path: /etc/perf/f1.conf, source: r.tmpl, syntax: 2 }\n";
    /// A command register (refused here too, before the old unknown rule).
    const R1_COMMAND: &str = "version: 1\nresources:\n  - id: a\n    type: command\n    with: { program: /usr/bin/true, register: ra }\n  - id: f\n    type: file\n    depends_on: [a]\n    when: registers.ra.exit_code == 0\n    with: { path: /etc/perf/f1.conf, content: \"x\\n\" }\n";
    /// A register with a resource result (W1) and a probe (F3) in one `when`.
    const R1_MIXED: &str = "version: 1\nprobes:\n  d: { type: directory, path: /etc/perf }\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/perf/a.conf, content: \"x\\n\", register: ra }\n  - id: f\n    type: file\n    depends_on: [a]\n    when: probes.d.kind == \"directory\" && resources.a.changed && registers.ra.changed\n    with: { path: /etc/perf/f1.conf, content: \"x\\n\" }\n";

    #[test]
    fn r1_local_approval_paths_refuse_registers_before_contact() {
        let fx = ApprovalFx::new();
        fx.write("r.tmpl", "{% if registers.ra.changed %}on{% endif %}\n");
        let want = "refused_until_approved_plan_binding: f: it reads registers.{ra}.*";
        for body in [R1_WHEN, R1_WITH, R1_TEMPLATE, R1_COMMAND, R1_MIXED] {
            let n = fx.write("n.yaml", body);
            let reqdir = fx.state.path().join("req-r1");
            let reqdir_s = reqdir.display().to_string();
            let argv = vec![n.as_str(), "--approval-request", &reqdir_s];
            let run = fx.run(Phase::Plan, &argv, 1);
            let e = run.result.expect_err("approval request with registers");
            assert_eq!(e.kind.exit_code(), 2, "{}", e.message);
            assert!(e.message.contains(want), "{}", e.message);
            assert!(e
                .message
                .contains("no approval request was written and no host was contacted"));
            assert_eq!(run.untouched_targets, 1, "contacted");
            assert!(!reqdir.exists() || std::fs::read_dir(&reqdir).unwrap().next().is_none());
            if body == R1_MIXED {
                for also in [
                    "refused_until_approved_plan_binding: probes",
                    "refused_until_approved_plan_binding: f: it reads resources.{a}.*",
                ] {
                    assert!(e.message.contains(also), "{also}: {}", e.message);
                }
            }
            // Plain plan is not an approval path.
            let run = fx.run(Phase::Plan, &argv[..1], 1);
            assert!(
                run.result.is_ok(),
                "{:?}",
                run.result.err().map(|e| e.message)
            );
        }
        // An approval made for a recipe without registers; the recipe then
        // reads one: apply --approval refuses before using it.
        let r = fx.write("r.yaml", F1_LEGACY);
        let (id, _) = fx.plan_and_approve(&[&r]);
        for body in [R1_WHEN, R1_WITH, R1_TEMPLATE, R1_COMMAND] {
            fx.write("r.yaml", body);
            let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
            let e = run.result.expect_err("apply --approval with registers");
            assert!(e.message.contains(want), "{}", e.message);
            assert!(e
                .message
                .contains("no approval was used and no host was contacted"));
            assert_eq!(run.untouched_targets, 2, "contacted");
            assert_eq!(fx.state_of(&id), "unused");
        }
        // Restored: the approval still applies (consumption unchanged).
        fx.write("r.yaml", F1_LEGACY);
        let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
        assert_eq!(run.result.as_ref().map_err(|e| e.message.clone()), Ok(&0));
        assert_eq!(fx.state_of(&id), "used");
    }

    // -----------------------------------------------------------------------
    // v1.18.0 SR1 (design §11.8, low3 §3.2 S2-4, S2-5, S2-6, S2-11) on the
    // local approval path: the apply uses the re-plan's snapshot, stops on
    // another boot or hostname, and controller files an approval path cannot
    // use are refused before the approval is used and before any contact.
    // Engine-level detail: tests/sr1_snapshot.rs.
    // -----------------------------------------------------------------------

    const SR1_RECIPE: &str = "version: 1\nresources:\n  - id: t\n    type: template\n    with:\n      path: /etc/perf/t.conf\n      source: t.tmpl\n      vars:\n        port: 8080\n  - id: b\n    type: file\n    with: { path: /etc/perf/b.bin, source: b.bin }\n";

    fn sr1_fx() -> (ApprovalFx, String) {
        let fx = ApprovalFx::new();
        fx.write("t.tmpl", "port={{ template.port }}\n");
        fx.write("b.bin", "blob\n");
        let r = fx.write("r.yaml", SR1_RECIPE);
        (fx, r)
    }

    fn ledger_events(fx: &ApprovalFx, id: &str) -> Vec<String> {
        fx.store()
            .ledger_lines()
            .unwrap()
            .into_iter()
            .filter(|l| l["approval_id"] == id)
            .map(|l| l["event"].as_str().unwrap_or("").to_string())
            .collect()
    }

    #[test]
    fn sr1_cli_the_apply_never_reads_the_controller_files_again() {
        let (fx, r) = sr1_fx();
        let (id, _) = fx.plan_and_approve(&[&r]);
        // After the re-plan compared the plan with the approval, and before
        // the apply: the template becomes invalid, the source a dangling
        // symbolic link. Read again, either would fail the apply.
        let dir = fx.dir.path().to_path_buf();
        let ran = std::rc::Rc::new(std::cell::Cell::new(false));
        let flag = ran.clone();
        BETWEEN_REPLAN_AND_APPLY.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                std::fs::write(dir.join("t.tmpl"), "{% include \"x\" %}\n").unwrap();
                std::fs::remove_file(dir.join("b.bin")).unwrap();
                std::os::unix::fs::symlink(dir.join("nowhere"), dir.join("b.bin")).unwrap();
                flag.set(true);
            }))
        });
        let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
        BETWEEN_REPLAN_AND_APPLY.with(|h| h.borrow_mut().take());
        assert!(ran.get(), "the hook ran");
        assert_eq!(run.result.as_ref().map_err(|e| e.message.clone()), Ok(&0));
        assert_eq!(run.untouched_targets, 0);
        assert_eq!(fx.state_of(&id), "used");
        assert_eq!(
            ledger_events(&fx, &id).last().map(String::as_str),
            Some("applied")
        );
    }

    #[test]
    fn sr1_cli_another_boot_or_hostname_stops_the_apply() {
        use sinter::executor::{Completion, Output};
        use sinter::facts::FactQuery;
        let other_boot = || {
            base().with_fact_answers([(
                FactQuery::BootId,
                Output {
                    completion: Completion::Exited(0),
                    stdout: b"11111111-2222-4333-8444-555555555555\n".to_vec(),
                    stderr: Vec::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                },
            )])
        };
        let other_host = || {
            let mut t = base();
            t.hostname = "elsewhere.test".to_string();
            t
        };
        for (name, apply_target, want) in [
            (
                "boot",
                other_boot(),
                "snapshot_host_changed: the target rebooted",
            ),
            (
                "hostname",
                other_host(),
                "snapshot_host_changed: the target's hostname differs",
            ),
            (
                "unreadable",
                base().without_boot_id(),
                "snapshot_host_unproven",
            ),
        ] {
            let (fx, r) = sr1_fx();
            let (id, _) = fx.plan_and_approve(&[&r]);
            let run = fx.run_on(
                Phase::Apply,
                &[&r, "--approval", &id],
                vec![base(), apply_target],
            );
            let e = run.result.expect_err(name);
            assert!(e.message.contains(want), "{}: {}", name, e.message);
            assert!(
                e.message.contains("nothing was changed"),
                "{}: {}",
                name,
                e.message
            );
            assert_eq!(e.mutation, sinter::error::MutationState::None, "{name}");
            assert_eq!(fx.state_of(&id), "used", "{name}");
            assert_eq!(
                ledger_events(&fx, &id).last().map(String::as_str),
                Some("mismatch"),
                "{name}"
            );
            // The approval is spent: a second apply is refused before any
            // contact.
            let again = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
            assert!(again.result.is_err(), "{name}: reused");
            assert_eq!(again.untouched_targets, 2, "{name}");
        }
        // The re-plan itself cannot read boot.id: refused before the plan is
        // compared, recorded, nothing applied.
        let (fx, r) = sr1_fx();
        let (id, _) = fx.plan_and_approve(&[&r]);
        let run = fx.run_on(
            Phase::Apply,
            &[&r, "--approval", &id],
            vec![base().without_boot_id(), base()],
        );
        let e = run.result.expect_err("unproven re-plan");
        assert!(
            e.message.starts_with("snapshot_host_unproven"),
            "{}",
            e.message
        );
        assert_eq!(
            run.untouched_targets, 1,
            "the apply's target was not contacted"
        );
        assert_eq!(fx.state_of(&id), "used");
        assert_eq!(
            ledger_events(&fx, &id).last().map(String::as_str),
            Some("mismatch")
        );
    }

    #[test]
    fn sr1_cli_controller_files_an_approval_cannot_use_are_refused_before_contact() {
        // A symbolic link or a file over the limit: refused by
        // `plan --approval-request` and by `apply --approval` before the
        // approval is used and before any contact; never truncated, no path.
        let (fx, r) = sr1_fx();
        let (id, _) = fx.plan_and_approve(&[&r]);
        let real = fx.write("real.bin", "blob\n");
        let big = vec![b'q'; sinter::ctlfile::MAX_FILE_BYTES + 1];
        for (name, make, want) in [
            (
                "symlink",
                Box::new(|p: &std::path::Path| {
                    std::fs::remove_file(p).unwrap();
                    std::os::unix::fs::symlink(&real, p).unwrap();
                }) as Box<dyn Fn(&std::path::Path)>,
                "refused_controller_file: b: the source file it is a symbolic link",
            ),
            (
                "over the limit",
                Box::new(|p: &std::path::Path| std::fs::write(p, &big).unwrap()),
                "refused_controller_file: b: the source file larger than the 16777216 byte limit",
            ),
        ] {
            let b = fx.dir.path().join("b.bin");
            make(&b);
            let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
            let e = run.result.expect_err(name);
            assert!(e.message.contains(want), "{}: {}", name, e.message);
            assert!(
                !e.message.contains(&fx.dir.path().display().to_string()),
                "{}",
                e.message
            );
            assert_eq!(run.untouched_targets, 2, "{name}: contacted");
            assert_eq!(fx.state_of(&id), "unused", "{name}");
            let reqdir = fx.state.path().join("req-sr1");
            let reqdir_s = reqdir.display().to_string();
            let run = fx.run(Phase::Plan, &[&r, "--approval-request", &reqdir_s], 1);
            let e = run.result.expect_err(name);
            assert!(e.message.contains(want), "{}: {}", name, e.message);
            assert_eq!(run.untouched_targets, 1, "{name}: contacted");
            assert!(!reqdir.exists() || std::fs::read_dir(&reqdir).unwrap().next().is_none());
            std::fs::remove_file(&b).unwrap();
            std::fs::write(&b, "blob\n").unwrap();
        }
        // Restored: the approval applies.
        let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
        assert_eq!(run.result.as_ref().map_err(|e| e.message.clone()), Ok(&0));
    }

    // -----------------------------------------------------------------------
    // v1.18.0 AB1 through the real CLI wiring (plan --approval-request,
    // approve, apply --approval). These use only the harness that existed
    // before AB1, so they also run against the code before it (6b06b6e),
    // where they fail: there the approval did not bind the bytes of a
    // sensitive, large or non-UTF-8 controller input (only a diff of its
    // length), and the apply was never checked against the approved plan.
    // -----------------------------------------------------------------------

    /// S2-1, S2-4, S2-10: a controller input changed after the approval, of
    /// the same length (a sensitive template body, a file source over
    /// 256 KiB, a non-UTF-8 source): the re-plan's applied digest differs,
    /// so the apply stops before any change.
    #[test]
    fn ab1_cli_controller_bytes_changed_after_approval_are_refused() {
        let big = |c: u8| {
            let mut v = vec![b'x'; 300 * 1024];
            v[1000] = c;
            v
        };
        type Case = (&'static str, &'static str, &'static str, Vec<u8>, Vec<u8>);
        let cases: Vec<Case> = vec![
            (
                "sensitive template",
                "version: 1\nresources:\n  - id: t\n    type: template\n    sensitive: true\n    with:\n      path: /etc/perf/t.conf\n      source: t.in\n",
                "t.in",
                b"token=AAAA\n".to_vec(),
                b"token=BBBB\n".to_vec(),
            ),
            (
                "large source",
                "version: 1\nresources:\n  - id: t\n    type: file\n    with: { path: /etc/perf/t.bin, source: t.in }\n",
                "t.in",
                big(b'a'),
                big(b'b'),
            ),
            (
                "non-UTF-8 source",
                "version: 1\nresources:\n  - id: t\n    type: file\n    with: { path: /etc/perf/t.bin, source: t.in }\n",
                "t.in",
                vec![0xff, 0xfe, b'a'],
                vec![0xff, 0xfe, b'b'],
            ),
        ];
        for (name, recipe, input, before, after) in cases {
            let fx = ApprovalFx::new();
            std::fs::write(fx.dir.path().join(input), &before).unwrap();
            let r = fx.write("r.yaml", recipe);
            let (id, _) = fx.plan_and_approve(&[&r]);
            std::fs::write(fx.dir.path().join(input), &after).unwrap();
            let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
            let e = run.result.expect_err(name);
            assert!(
                e.message.contains("differs from the approved plan"),
                "{}: {}",
                name,
                e.message
            );
            assert!(
                e.message.contains("nothing was changed"),
                "{}: {}",
                name,
                e.message
            );
            assert_eq!(
                run.untouched_targets, 1,
                "{name}: the apply's target untouched"
            );
            assert_eq!(
                ledger_events(&fx, &id).last().map(String::as_str),
                Some("mismatch"),
                "{name}"
            );
            assert!(!fx.store_text().contains("BBBB"), "{name}: no value stored");
        }
    }

    /// S2-3, S2-8, Owner §6.4 (several resources, a mismatch in the middle,
    /// an external change): approved with `b` already as desired (no
    /// change), the apply's host has another `b`. `a` is applied, `b` is
    /// refused before any change of it (no change was approved for it), `c`
    /// is not run; the ledger and the outcome say which is which and the run
    /// is not a success.
    #[test]
    fn ab1_cli_a_mismatch_in_the_middle_keeps_completed_and_unrun_apart() {
        let fx = ApprovalFx::new();
        let r = fx.write(
            "r.yaml",
            "version: 1\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/perf/a, content: \"a\\n\" }\n  - id: b\n    type: file\n    with: { path: /etc/perf/b, content: \"b\\n\" }\n  - id: c\n    type: file\n    with: { path: /etc/perf/c, content: \"c\\n\" }\n",
        );
        let with_b = |body: &str| base().with_fs_file("/etc/perf/b", body);
        // The plan of the request: b as desired.
        let reqdir = fx.state.path().join("req-ab1");
        let reqdir_s = reqdir.display().to_string();
        let plan = fx.run_on(
            Phase::Plan,
            &[&r, "--approval-request", &reqdir_s],
            vec![with_b("b\n")],
        );
        assert!(plan.result.is_ok(), "{:?}", plan.result.err());
        let p = std::fs::read_dir(&reqdir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let rec = fx.store().approve(&p, 600, "test", |_| Ok(true)).unwrap();
        let id = rec["approval_id"].as_str().unwrap().to_string();
        // The re-plan sees the approved state; the apply's host changed b.
        let run = fx.run_on(
            Phase::Apply,
            &[&r, "--approval", &id],
            vec![with_b("b\n"), with_b("changed elsewhere\n")],
        );
        assert!(
            !matches!(run.result, Ok(0)),
            "a refused resource is never a success: {:?}",
            run.result.as_ref().map_err(|e| e.message.clone())
        );
        let lines: Vec<serde_json::Value> = fx
            .store()
            .ledger_lines()
            .unwrap()
            .into_iter()
            .filter(|l| l["approval_id"] == id.as_str())
            .collect();
        let events: Vec<&str> = lines.iter().filter_map(|l| l["event"].as_str()).collect();
        assert!(events.contains(&"mismatch"), "{events:?}");
        assert_eq!(events.last(), Some(&"failed"), "{events:?}");
        let m = lines
            .iter()
            .find(|l| l["event"] == "mismatch")
            .map(|l| l["approved_plan_mismatch"].clone())
            .unwrap();
        assert_eq!(m["resource"], "b", "{m}");
        assert_eq!(m["category"], "no_change_approved", "{m}");
        assert_eq!(m["changed"], serde_json::json!(["a"]), "{m}");
        assert_eq!(m["not_run"], serde_json::json!(["b", "c"]), "{m}");
        assert!(!m.to_string().contains("changed elsewhere"), "{m}");
        assert_eq!(fx.state_of(&id), "used");
        // The approval is spent: refused before any contact.
        let again = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
        assert!(again.result.is_err());
        assert_eq!(again.untouched_targets, 2);
    }

    /// AB1-M1 (independent audit AUDIT-AB1-STAGE2): a resource no approval
    /// can let run (a `command` that would run is unknown in every plan) is
    /// refused when the request would be written: no request, so nothing
    /// can be approved, consumed or applied (the audit's reproduction: a
    /// file, then a command). The message does not ask to approve again.
    /// A command whose `creates` guard already holds is known (it does
    /// nothing) and stays approvable.
    #[test]
    fn ab1_m1_a_resource_no_approval_can_run_is_refused_before_the_request_is_written() {
        let fx = ApprovalFx::new();
        let r = fx.write(
            "r.yaml",
            "version: 1\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/perf/a, content: \"a\\n\" }\n  - id: c\n    type: command\n    with:\n      program: /usr/bin/true\n",
        );
        let reqdir = fx.state.path().join("req-m1");
        let reqdir_s = reqdir.display().to_string();
        let plan = fx.run(Phase::Plan, &[&r, "--approval-request", &reqdir_s], 1);
        let m = match plan.result {
            Ok(code) => panic!("a request for an unknown command was accepted (exit {code})"),
            Err(e) => e.message,
        };
        assert!(
            m.contains("approval_unusable: c: unknown_at_approval")
                && m.contains("approving it again will not help")
                && m.contains("no approval request was written")
                && !m.contains("re-plan and approve again"),
            "{m}"
        );
        let written = std::fs::read_dir(&reqdir).map(|d| d.count()).unwrap_or(0);
        assert_eq!(written, 0, "no request file is written");
        assert!(fx.store().ledger_lines().unwrap().is_empty());

        // A command whose guard already holds is known in the plan.
        let g = fx.write(
            "g.yaml",
            "version: 1\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/perf/a, content: \"a\\n\" }\n  - id: c\n    type: command\n    with:\n      program: /usr/bin/true\n      creates: /etc/perf/done\n",
        );
        let reqdir = fx.state.path().join("req-m1-guard");
        let reqdir_s = reqdir.display().to_string();
        let guarded = fx.run_on(
            Phase::Plan,
            &[&g, "--approval-request", &reqdir_s],
            vec![base().with_fs_file("/etc/perf/done", "")],
        );
        assert!(guarded.result.is_ok(), "{:?}", guarded.result.err());
        assert_eq!(std::fs::read_dir(&reqdir).unwrap().count(), 1);

        // A command whose `when` is false is never dispatched, so it does
        // not make the request unusable (RECHECK-AB1-STAGE2 RAB1-L1).
        let w = fx.write(
            "w.yaml",
            "version: 1\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/perf/a, content: \"a\\n\" }\n  - id: c\n    type: command\n    when: \"false\"\n    with:\n      program: /usr/bin/true\n",
        );
        let reqdir = fx.state.path().join("req-m1-when-false");
        let reqdir_s = reqdir.display().to_string();
        let skipped = fx.run(Phase::Plan, &[&w, "--approval-request", &reqdir_s], 1);
        assert!(skipped.result.is_ok(), "{:?}", skipped.result.err());
        assert_eq!(std::fs::read_dir(&reqdir).unwrap().count(), 1);
    }

    /// Owner #71 section 8.7 (L6.stale, corrected expectation (i)): on the
    /// approval path a `when` that reads a fact made stale by an earlier
    /// hostname change is refused at `plan --approval-request` as
    /// `approval_unusable: <id>: unknown_at_approval`, before any request
    /// is written. (`fact_stale` itself remains the plan/apply reason on
    /// the ordinary path; its contract is unchanged.)
    #[test]
    fn l6_stale_when_is_refused_as_unknown_at_approval_before_any_request() {
        let fx = ApprovalFx::new();
        let r = fx.write(
            "r6.yaml",
            "version: 1\nresources:\n  - id: h\n    type: hostname\n    with: { name: newhost01 }\n  - id: f\n    type: file\n    depends_on: [h]\n    when: facts.hostname == \"newhost01\"\n    with: { path: /etc/perf/f6, content: \"f\\n\" }\n",
        );
        let reqdir = fx.state.path().join("req-l6");
        let reqdir_s = reqdir.display().to_string();
        // A Rocky fake target: it carries hostnamectl, which the hostname
        // resource requires (the ubuntu fake does not).
        let target = FakeTarget::rocky9()
            .with_fake_fs()
            .with_fs_dir("/etc/perf")
            .with_hostnamectl("rocky9.test", "rocky9.test");
        let plan = fx.run_on(
            Phase::Plan,
            &[&r, "--approval-request", &reqdir_s],
            vec![target],
        );
        let m = match plan.result {
            Ok(code) => panic!("a stale-when request was accepted (exit {code})"),
            Err(e) => e.message,
        };
        assert!(
            m.contains("approval_unusable: f: unknown_at_approval")
                && m.contains("no approval request was written"),
            "{m}"
        );
        let written = std::fs::read_dir(&reqdir).map(|d| d.count()).unwrap_or(0);
        assert_eq!(written, 0, "no request file is written");
        assert!(fx.store().ledger_lines().unwrap().is_empty());
    }

    /// Owner §5: a `--var` equal to the recipe default is another source
    /// than the default; the refusal shows no value and says a new plan
    /// and approval are needed.
    #[test]
    fn ab1_cli_a_var_repeating_the_default_needs_a_new_approval() {
        let fx = ApprovalFx::new();
        let r = fx.write(
            "r.yaml",
            "version: 1\nvars:\n  greeting:\n    value: hello-default-canary\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/perf/a, content: \"{{ vars.greeting }}\" }\n",
        );
        let (id, _) = fx.plan_and_approve(&[&r]);
        let run = fx.run(
            Phase::Apply,
            &[
                &r,
                "--approval",
                &id,
                "--var",
                "greeting=hello-default-canary",
            ],
            2,
        );
        let e = run.result.expect_err("another source");
        assert!(
            e.message.starts_with("approval_vars_mismatch: "),
            "{}",
            e.message
        );
        assert!(!e.message.contains("hello-default-canary"), "{}", e.message);
        assert!(
            e.message
                .contains("make a new plan with --approval-request and approve it again"),
            "{}",
            e.message
        );
        assert!(
            e.message.contains("repeats the recipe default"),
            "{}",
            e.message
        );
        assert_eq!(run.untouched_targets, 2, "no host contacted");
        assert_eq!(fx.state_of(&id), "unused", "no approval used");
    }

    // -----------------------------------------------------------------------
    // v1.18.0 T1 (design §14.8, Owner instruction 2026-12-06 #2 §5.2): a
    // `syntax: 2` template on the local approval path. The body is read once
    // (SR1), its rendering and the evaluated `with` (including `vars`) are in
    // the AB1 applied digest, and the volatile / unknown fact refusals cover
    // the facts read in `{% if %}` and `{% for %}`.
    // -----------------------------------------------------------------------

    const T1_RECIPE: &str = "version: 1\nvars:\n  workers:\n    type: int\n    value: 2\n  tls:\n    type: bool\n    value: false\nresources:\n  - id: t\n    type: template\n    with:\n      path: /etc/perf/t1.conf\n      source: t1.tmpl\n      syntax: 2\n      vars:\n        names: [a, b]\n        workers: \"{{ vars.workers }}\"\n";
    const T1_BODY: &str = "{% if facts.os.family == \"debian\" %}user www-data\n{% endif %}workers {{ template.workers }}\n{% for n in template.names %}server {{ n }}{% if vars.tls %} tls{% endif %}\n{% endfor %}";

    fn t1_fx() -> (ApprovalFx, String) {
        let fx = ApprovalFx::new();
        fx.write("t1.tmpl", T1_BODY);
        let r = fx.write("r.yaml", T1_RECIPE);
        (fx, r)
    }

    fn t1_refused_as_changed(fx: &ApprovalFx, id: &str, run: &VarsRun, what: &str) {
        let e = run.result.as_ref().expect_err(what);
        assert!(
            e.message.contains("differs from the approved plan"),
            "{what}: {}",
            e.message
        );
        assert!(
            e.message.contains("nothing was changed"),
            "{what}: {}",
            e.message
        );
        assert_eq!(
            run.untouched_targets, 1,
            "{what}: the apply's target untouched"
        );
        assert_eq!(
            ledger_events(fx, id).last().map(String::as_str),
            Some("mismatch"),
            "{what}"
        );
    }

    #[test]
    fn t1_cli_a_syntax_2_template_is_approved_and_applied() {
        let (fx, r) = t1_fx();
        let (id, request) = fx.plan_and_approve(&[&r]);
        let req: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&request).unwrap()).unwrap();
        // The facts the body reads in `{% if %}` are bound like any other.
        assert_eq!(
            req["content"]["resources"][0]["fact_refs"],
            serde_json::json!(["os.family"])
        );
        let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
        assert_eq!(run.result.as_ref().map_err(|e| e.message.clone()), Ok(&0));
        assert_eq!(fx.state_of(&id), "used");
        // Spent: the same approval cannot be used again.
        let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
        assert!(run.result.is_err());
    }

    #[test]
    fn t1_cli_the_source_changed_after_approval_is_refused() {
        for (what, after) in [
            ("a changed branch", T1_BODY.replace("www-data", "nobody")),
            (
                "a changed loop",
                T1_BODY.replace("server {{ n }}", "server {{ n | upper }}"),
            ),
            // The same output from another body: the body digest differs.
            ("an added comment", format!("{{# note #}}{T1_BODY}")),
        ] {
            let (fx, r) = t1_fx();
            let (id, _) = fx.plan_and_approve(&[&r]);
            fx.write("t1.tmpl", &after);
            let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
            t1_refused_as_changed(&fx, &id, &run, what);
        }
    }

    #[test]
    fn t1_cli_a_variable_changed_after_approval_is_refused() {
        // A recipe default read through the evaluated `with.vars` (OD-T2),
        // and one read only in a condition.
        for (what, from, to) in [
            ("with.vars", "    value: 2\n", "    value: 3\n"),
            ("condition", "    value: false\n", "    value: true\n"),
            ("literal vars", "names: [a, b]", "names: [a, c]"),
            // The evaluated destination path (Owner §5.2).
            ("path", "path: /etc/perf/t1.conf", "path: /etc/perf/t2.conf"),
        ] {
            let (fx, r) = t1_fx();
            let (id, _) = fx.plan_and_approve(&[&r]);
            fx.write("r.yaml", &T1_RECIPE.replace(from, to));
            let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
            let e = run.result.as_ref().expect_err(what);
            if e.message.starts_with("approval_vars_mismatch: ") {
                // A recipe variable: refused before any contact.
                assert_eq!(run.untouched_targets, 2, "{what}: no host contacted");
                assert_eq!(fx.state_of(&id), "unused", "{what}");
            } else {
                // A literal of the recipe: the re-plan's applied digest.
                // (The approval was taken for this apply and is spent; the
                // ledger records the mismatch and nothing was changed.)
                t1_refused_as_changed(&fx, &id, &run, what);
            }
        }
        // A command-line variable: refused before any contact.
        let (fx, r) = t1_fx();
        let (id, _) = fx.plan_and_approve(&[&r]);
        let run = fx.run(
            Phase::Apply,
            &[&r, "--approval", &id, "--var", "tls=true"],
            2,
        );
        let e = run.result.expect_err("--var");
        assert!(
            e.message.starts_with("approval_vars_mismatch: "),
            "{}",
            e.message
        );
        assert_eq!(run.untouched_targets, 2, "no host contacted");
        assert_eq!(fx.state_of(&id), "unused");
    }

    #[test]
    fn t1_cli_the_apply_never_reads_the_body_again() {
        let (fx, r) = t1_fx();
        let (id, _) = fx.plan_and_approve(&[&r]);
        let dir = fx.dir.path().to_path_buf();
        BETWEEN_REPLAN_AND_APPLY.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                std::fs::write(dir.join("t1.tmpl"), "{% include \"x\" %}\n").unwrap();
            }))
        });
        let run = fx.run(Phase::Apply, &[&r, "--approval", &id], 2);
        BETWEEN_REPLAN_AND_APPLY.with(|h| h.borrow_mut().take());
        assert_eq!(run.result.as_ref().map_err(|e| e.message.clone()), Ok(&0));
        assert_eq!(fx.state_of(&id), "used");
    }

    #[test]
    fn t1_cli_volatile_unknown_facts_and_symlinks_are_refused_before_contact() {
        for (body, want) in [
            (
                "{% if facts.uptime_seconds > 0 %}x{% endif %}\n",
                "refused_volatile_fact: t: facts.uptime_seconds",
            ),
            (
                "{% for x in facts.nope %}{% endfor %}\n",
                "refused_unknown_fact: t: facts.nope",
            ),
            (
                "{{ \"a\" | default(facts.uptime_seconds) }}\n",
                "refused_volatile_fact: t: facts.uptime_seconds",
            ),
        ] {
            let (fx, _) = t1_fx();
            fx.write("t1.tmpl", body);
            let r = fx.write("r.yaml", T1_RECIPE);
            let reqdir = fx.state.path().join("req-t1");
            let reqdir_s = reqdir.display().to_string();
            let run = fx.run(Phase::Plan, &[&r, "--approval-request", &reqdir_s], 1);
            let e = run.result.expect_err(want);
            assert_eq!(e.kind.exit_code(), 2, "{}", e.message);
            assert!(e.message.contains(want), "{}", e.message);
            assert_eq!(run.untouched_targets, 1, "contacted");
            assert!(!reqdir.exists() || std::fs::read_dir(&reqdir).unwrap().next().is_none());
        }
        // A template source that is a symbolic link: refused on the
        // approval path (SR1), as in syntax 1.
        let (fx, _) = t1_fx();
        fx.write("real.tmpl", T1_BODY);
        std::fs::remove_file(fx.dir.path().join("t1.tmpl")).unwrap();
        std::os::unix::fs::symlink(
            fx.dir.path().join("real.tmpl"),
            fx.dir.path().join("t1.tmpl"),
        )
        .unwrap();
        let r = fx.write("r.yaml", T1_RECIPE);
        let reqdir = fx.state.path().join("req-t1-link");
        let reqdir_s = reqdir.display().to_string();
        let run = fx.run(Phase::Plan, &[&r, "--approval-request", &reqdir_s], 1);
        let e = run.result.expect_err("symlink");
        assert!(
            e.message.contains("refused_controller_file"),
            "{}",
            e.message
        );
        assert!(e.message.contains("symbolic link"), "{}", e.message);
        assert_eq!(run.untouched_targets, 1, "contacted");
    }

    // -----------------------------------------------------------------------
    // v1.24.0 B1: apply in the approval mode auto (DESIGN §43.4)
    // -----------------------------------------------------------------------

    type Nm = std::sync::Arc<std::sync::Mutex<sinter::fakesys::FakeNm>>;

    /// mgmt (eth0, the management connection) and lan (eth1).
    fn b1_nm() -> Nm {
        use sinter::fakesys::FakeNm;
        let mut n = FakeNm::default();
        let mut m = FakeNm::profile("mgmt", "eth0");
        for (k, v) in [
            ("ipv4.method", "manual"),
            ("ipv4.addresses", "192.0.2.10/24"),
            ("ipv4.gateway", "192.0.2.1"),
            ("ipv6.method", "ignore"),
        ] {
            m.insert(k.into(), v.into());
        }
        let id = n.add(m);
        n.activate(&id, "eth0");
        let mut l = FakeNm::profile("lan", "eth1");
        l.insert("ipv4.method".into(), "manual".into());
        l.insert("ipv4.addresses".into(), "198.51.100.10/24".into());
        l.insert("ipv6.method".into(), "ignore".into());
        n.add(l);
        std::sync::Arc::new(std::sync::Mutex::new(n))
    }

    fn b1_target(n: &Nm) -> FakeTarget {
        let mut t = base().as_root().with_nm(n.clone());
        t.manager.net = sinter::fakesys::FakeNet {
            ssh_connection: Some("203.0.113.9 50000 192.0.2.10 22".into()),
            host_key_sha256: Some("bb".repeat(32)),
            ssh_user: Some("admin".into()),
            ss: Some("0 0 192.0.2.10:22 203.0.113.9:50000\n".into()),
            ip_addr: Some(
                "2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\n".into(),
            ),
            default_route: Some("203.0.113.9 from 192.0.2.10 via 192.0.2.1 dev eth0\n".into()),
            reconnect: Some(true),
            ..Default::default()
        };
        t
    }

    /// Changes the gateway of the management connection: needs an approval.
    const B1_MGMT: &str = "version: 1\nresources:\n  - id: m\n    type: nm_connection\n    with: { name: mgmt, active: true, ipv4: { method: manual, addresses: [192.0.2.10/24], gateway: 192.0.2.254 } }\n";
    /// Another profile: no approval in any mode.
    const B1_LAN: &str = "version: 1\nresources:\n  - id: l\n    type: nm_connection\n    with: { name: lan, ipv4: { dns: [192.0.2.53] } }\n";
    /// A value from a fact: refused before contact without an approval.
    const B1_FACT: &str = "version: 1\nresources:\n  - id: l\n    type: nm_connection\n    with: { name: lan, zone: \"{{ facts.os.id }}\" }\n";

    fn b1_muts(n: &Nm) -> usize {
        n.lock().unwrap().mutations.len()
    }

    fn b1_code(r: &Result<u8, SinterError>) -> i32 {
        match r {
            Ok(c) => i32::from(*c),
            Err(e) => e.kind.exit_code(),
        }
    }

    fn b1_ledger(fx: &ApprovalFx) -> Vec<serde_json::Value> {
        fx.store().ledger_lines().unwrap_or_default()
    }

    /// `apply` in the mode auto with as many scripted targets as it may take.
    fn b1_auto(fx: &ApprovalFx, n: &Nm, argv: &[&str]) -> VarsRun {
        let mut a = argv.to_vec();
        a.extend_from_slice(&["--host", "web01", "--mode", "auto"]);
        fx.run_on(Phase::Apply, &a, (0..3).map(|_| b1_target(n)).collect())
    }

    #[test]
    fn b1_auto_apply_makes_approves_and_uses_its_own_approval() {
        let fx = ApprovalFx::new();
        let r = fx.write("r.yaml", B1_MGMT);
        let n = b1_nm();
        let run = b1_auto(&fx, &n, &[&r]);
        assert_eq!(run.result.as_ref().map_err(|e| e.message.clone()), Ok(&0));
        // The plan of the request, the re-plan and the apply.
        assert_eq!(run.untouched_targets, 0);
        assert_eq!(
            n.lock().unwrap().find("mgmt").unwrap()["ipv4.gateway"],
            "192.0.2.254"
        );
        assert_eq!(
            n.lock().unwrap().checkpoint_calls,
            ["create", "destroy"],
            "the same guarded procedure as with --approval"
        );
        let all = fx.store().list().unwrap();
        assert_eq!(all.len(), 1);
        let (rec, state) = &all[0];
        assert_eq!(state.to_string(), "used");
        assert_eq!(rec["host"], "web01");
        assert_eq!(rec["approval_mode"], "auto");
        assert_eq!(
            rec["approval_setting"],
            serde_json::json!({"mode": "auto", "source": "command_line"})
        );
        assert_eq!(
            rec["expires_at"].as_u64().unwrap() - rec["approved_at"].as_u64().unwrap(),
            30 * 60
        );
        let id = rec["approval_id"].as_str().unwrap().to_string();
        let ev = ledger_events(&fx, &id);
        let at = |e: &str| {
            ev.iter()
                .position(|x| x == e)
                .unwrap_or_else(|| panic!("{e}: {ev:?}"))
        };
        assert!(
            at("approved") < at("used") && at("used") < at("applied"),
            "{ev:?}"
        );
        let line = b1_ledger(&fx)
            .into_iter()
            .find(|l| l["event"] == "approved")
            .unwrap();
        assert_eq!(line["approval_setting"]["source"], "command_line");
        // The spent approval is no use to anybody.
        let again = fx.run_on(
            Phase::Apply,
            &[&r, "--host", "web01", "--approval", &id],
            vec![b1_target(&n)],
        );
        assert!(again.result.is_err());
        assert_eq!(again.untouched_targets, 1, "contacted");
        // Nothing left to change: no approval is made.
        let muts = b1_muts(&n);
        let run = b1_auto(&fx, &n, &[&r]);
        assert_eq!(run.result.as_ref().map_err(|e| e.message.clone()), Ok(&0));
        assert_eq!(b1_muts(&n), muts);
        assert_eq!(fx.store().list().unwrap().len(), 1);
        // No request file stays in the store.
        assert!(!std::fs::read_dir(fx.store().root()).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("request-")));
    }

    #[test]
    fn b1_without_auto_the_same_apply_stops_and_never_asks() {
        for mode in ["confirm", "short", "strict"] {
            let fx = ApprovalFx::new();
            let n = b1_nm();
            let r = fx.write("r.yaml", B1_MGMT);
            let argv = [r.as_str(), "--host", "web01", "--mode", mode];
            let run = fx.run_on(Phase::Apply, &argv, vec![b1_target(&n)]);
            assert_ne!(b1_code(&run.result), 0, "{mode}");
            assert_eq!(b1_muts(&n), 0, "{mode}");
            let r = fx.write("f.yaml", B1_FACT);
            let argv = [r.as_str(), "--host", "web01", "--mode", mode];
            let run = fx.run_on(Phase::Apply, &argv, vec![b1_target(&n)]);
            let e = run.result.unwrap_err();
            assert_eq!(e.kind.exit_code(), 2);
            assert!(e.message.contains("need an approval"), "{}", e.message);
            assert_eq!(run.untouched_targets, 1, "contacted");
            assert!(fx.store().list().unwrap().is_empty());
        }
    }

    #[test]
    fn b1_auto_runs_a_resource_that_is_refused_before_contact_without_an_approval() {
        let fx = ApprovalFx::new();
        let n = b1_nm();
        let r = fx.write("f.yaml", B1_FACT);
        let run = b1_auto(&fx, &n, &[&r]);
        assert_eq!(run.result.as_ref().map_err(|e| e.message.clone()), Ok(&0));
        assert_eq!(b1_muts(&n), 1);
        assert_eq!(fx.store().list().unwrap()[0].1.to_string(), "used");
    }

    #[test]
    fn b1_a_change_that_needs_no_approval_gets_none_in_any_mode() {
        for mode in ["confirm", "auto"] {
            let fx = ApprovalFx::new();
            let n = b1_nm();
            let r = fx.write("l.yaml", B1_LAN);
            let argv = [r.as_str(), "--host", "web01", "--mode", mode];
            let run = fx.run_on(Phase::Apply, &argv, (0..2).map(|_| b1_target(&n)).collect());
            assert_eq!(run.result.as_ref().map_err(|e| e.message.clone()), Ok(&0));
            assert_eq!(b1_muts(&n), 1, "{mode}");
            assert!(!fx.store_text().contains("approval_id"), "{mode}");
        }
    }

    /// The outcome of a person's approval (plan, approve, apply --approval).
    fn b1_by_hand(
        fx: &ApprovalFx,
        argv: &[&str],
        target: &dyn Fn() -> FakeTarget,
        between: &dyn Fn(),
    ) -> Result<u8, SinterError> {
        let dir = fx.state.path().join("by-hand").display().to_string();
        let mut a = argv.to_vec();
        a.extend_from_slice(&["--host", "web01", "--approval-request", &dir]);
        let code = fx.run_on(Phase::Plan, &a, vec![target()]).result?;
        let req = std::path::Path::new(&dir).join("web01.request.json");
        if code != 0 || !req.exists() {
            return Ok(code);
        }
        let rec = fx.store().approve(&req, 600, "test", |_| Ok(true))?;
        between();
        let id = rec["approval_id"].as_str().unwrap().to_string();
        let mut a = argv.to_vec();
        a.extend_from_slice(&["--host", "web01", "--approval", &id]);
        fx.run_on(Phase::Apply, &a, vec![target(), target()]).result
    }

    #[test]
    fn b1_every_other_refusal_is_the_same_in_auto() {
        type Change = fn(&mut FakeTarget);
        let none: Change = |_| {};
        let r = |s: &str| s.to_string();
        let first = |body: &str| B1_FACT.replace("resources:\n", &format!("resources:\n{body}"));
        let cases: Vec<(&str, String, Vec<&str>, Change, &str)> = vec![
            ("a wrong value", B1_MGMT.replace("[192.0.2.10/24]", "[nonsense]"), vec![], none, "ipv4.addresses"),
            ("an unknown key", B1_MGMT.replace("active: true", "active: true, mode: auto"), vec![], none, "mode"),
            ("a recipe with a mode", format!("{B1_MGMT}approval: {{mode: auto}}\n"), vec![], none, "approval"),
            ("a volatile fact", B1_FACT.replace("facts.os.id", "facts.uptime_seconds"), vec![], none, "facts.uptime_seconds"),
            ("an unknown rule", r(B1_FACT), vec!["--accept-risk", "no-such-rule"], none, "unknown rule"),
            ("not root, no sudo", first("  - id: h\n    type: hostname\n    with: { name: other.test }\n"), vec![], |t| { t.uid = 1000; t.gid = 1000; }, ""),
            ("a failed backup", B1_FACT.replace("resources:", "backup:\n  paths: [/etc/perf/kept]\nresources:"), vec![], |t| *t = t.clone().with_fs_file("/etc/perf/kept", "x"), "backup"),
            ("unknown management path", r(B1_FACT), vec![], |t| t.manager.net.ssh_connection = None, ""),
            ("an unknown target", r(B1_FACT), vec!["--config", "/nonexistent/sinter.yaml"], none, "/nonexistent"),
            (
                "a later activation",
                B1_MGMT.replace("active: true, ", ""),
                vec![],
                none,
                "",
            ),
            (
                "a missing allowance",
                first("  - id: open\n    type: file\n    accept_risk: [writable-parent]\n    with: { path: /etc/open/a, content: \"a\\n\" }\n"),
                vec![],
                |t| {
 t.fs.as_mut().unwrap().mkdir_node("/etc/open", 0o777, 0, 0) },
                "--accept-risk",
            ),
        ];
        let mut bad = Vec::new();
        for (name, recipe, extra, change, want) in cases {
            let n = b1_nm();
            let target = || {
                let mut t = b1_target(&n);
                change(&mut t);
                t
            };
            let hand = {
                let fx = ApprovalFx::new();
                let p = fx.write("r.yaml", &recipe);
                let mut a = vec![p.as_str()];
                a.extend(&extra);
                b1_by_hand(&fx, &a, &target, &|| {})
            };
            let hand_muts = b1_muts(&n);
            let fx = ApprovalFx::new();
            let p = fx.write("r.yaml", &recipe);
            let mut a = vec![p.as_str()];
            a.extend(&extra);
            a.extend_from_slice(&["--host", "web01", "--mode", "auto"]);
            let auto = fx
                .run_on(Phase::Apply, &a, vec![target(), target(), target()])
                .result;
            let text = |r: &Result<u8, SinterError>| match r {
                Ok(c) => format!("exit {c}"),
                Err(e) => e.message.clone(),
            };
            let same = b1_code(&hand) != 0 && b1_code(&auto) == b1_code(&hand);
            if !same || !text(&auto).contains(want) || hand_muts + b1_muts(&n) != 0 {
                bad.push(format!(
                    "{name}: by hand: {} ({}); auto: {} ({}); {hand_muts} and {} changes",
                    b1_code(&hand),
                    text(&hand),
                    b1_code(&auto),
                    text(&auto),
                    b1_muts(&n)
                ));
            }
        }
        assert!(bad.is_empty(), "{}", bad.join("\n"));
    }

    #[test]
    fn b1_auto_stops_when_the_recovery_or_the_approved_state_is_gone() {
        // No checkpoint: the change is refused, approved or not.
        let fx = ApprovalFx::new();
        let r = fx.write("r.yaml", B1_MGMT);
        let n = b1_nm();
        n.lock().unwrap().checkpoint_api = false;
        let run = b1_auto(&fx, &n, &[&r]);
        assert_ne!(b1_code(&run.result), 0);
        assert_eq!(b1_muts(&n), 0);
        drop(fx);
        // The profile changes between the re-plan and the apply.
        let fx = ApprovalFx::new();
        let r = fx.write("r.yaml", B1_MGMT);
        let n = b1_nm();
        let other = n.clone();
        BETWEEN_REPLAN_AND_APPLY.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                let mut g = other.lock().unwrap();
                let i = g
                    .profiles
                    .iter()
                    .position(|p| p["connection.id"] == "mgmt")
                    .unwrap();
                g.profiles[i].insert("ipv4.dns".into(), "192.0.2.99".into());
            }))
        });
        let run = b1_auto(&fx, &n, &[&r]);
        let left = BETWEEN_REPLAN_AND_APPLY.with(|h| h.borrow_mut().take());
        assert!(left.is_none(), "the hook ran");
        assert_ne!(b1_code(&run.result), 0);
        assert_eq!(b1_muts(&n), 0);
        drop(fx);
        // The host changes between the request's plan and the re-plan.
        let fx = ApprovalFx::new();
        let r = fx.write("r.yaml", B1_MGMT);
        let n = b1_nm();
        let mut other = b1_target(&n);
        other.hostname = "elsewhere.test".into();
        let run = fx.run_on(
            Phase::Apply,
            &[&r, "--host", "web01", "--mode", "auto"],
            vec![b1_target(&n), other, b1_target(&n)],
        );
        assert_ne!(b1_code(&run.result), 0);
        assert_eq!(b1_muts(&n), 0);
    }

    #[test]
    fn b1_the_project_file_makes_apply_automatic_and_a_bad_one_stops_it() {
        let fx = ApprovalFx::new();
        let r = fx.write("r.yaml", B1_MGMT);
        let p = fx.write("sinter.yaml", "version: 1\napproval: {mode: auto}\n");
        let set = |m| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(m)).unwrap()
        };
        let argv = [r.as_str(), "--host", "web01", "--config", p.as_str()];
        let go = |n: &Nm, extra: &[&str]| {
            let mut a = argv.to_vec();
            a.extend(extra);
            fx.run_on(Phase::Apply, &a, (0..3).map(|_| b1_target(n)).collect())
        };
        // A file others can write stops the run, also when --mode decides.
        set(0o666);
        let n = b1_nm();
        for extra in [[].as_slice(), &["--mode", "confirm"], &["--mode", "auto"]] {
            let run = go(&n, extra);
            let e = run.result.unwrap_err();
            assert_eq!(e.kind.exit_code(), 2);
            assert!(e.message.contains("writable by group"), "{}", e.message);
            assert_eq!(run.untouched_targets, 3, "contacted");
        }
        set(0o600);
        // The command line goes first.
        assert_ne!(b1_code(&go(&n, &["--mode", "confirm"]).result), 0);
        assert_eq!(b1_muts(&n), 0);
        let run = go(&n, &[]);
        assert_eq!(run.result.as_ref().map_err(|e| e.message.clone()), Ok(&0));
        assert!(b1_muts(&n) > 0);
        let (rec, _) = fx.store().list().unwrap().remove(0);
        assert_eq!(rec["approval_setting"]["source"], "project_file");
        assert!(rec["approval_setting"]["file"]
            .as_str()
            .unwrap()
            .ends_with("sinter.yaml"));
    }

    #[test]
    fn b1_mode_is_for_apply_only_and_the_remote_paths_never_read_it() {
        let a = target_args(Phase::Plan, &["r.yaml", "--mode", "auto"]);
        let e = run_phase(Phase::Plan, &a).unwrap_err();
        assert!(e.message.contains("--mode is for apply"), "{}", e.message);
        // No source file of the MCP server, the tunnel, the runner or the engine
        // names the setting or its reader.
        fn walk(p: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(p).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk(&src, &mut files);
        let mut seen = 0;
        for f in files {
            let rel = f.strip_prefix(&src).unwrap().display().to_string();
            let remote = ["operate", "mcp", "serve", "plugin", "engine"]
                .iter()
                .any(|p| rel.starts_with(p))
                || rel == "risk/engine.rs";
            if !remote {
                continue;
            }
            seen += 1;
            let text = std::fs::read_to_string(&f).unwrap();
            for word in [
                "approval_mode::",
                "load_project_for_approval",
                ".approve_by(",
            ] {
                assert!(!text.contains(word), "{rel}: {word}");
            }
            // Not under another name either. Only the test that puts `auto` in
            // force and shows that it changes nothing imports the module.
            if rel != "operate/tests.rs" {
                assert!(!text.contains("approval_mode"), "{rel}");
            }
        }
        assert!(seen > 10, "{seen}");
        // Nor do the commands of this file that start or serve those paths.
        let main = std::fs::read_to_string(src.join("main.rs")).unwrap();
        for f in [
            "serve_command",
            "confirm_digest",
            "approve_tunnel",
            "runner_command",
            "runs_command",
        ] {
            let body = main
                .split_once(&format!("\nfn {f}("))
                .unwrap_or_else(|| panic!("no fn {f}"))
                .1;
            let body = body.split_once("\n}\n").unwrap().0;
            for word in ["approval_mode", "am::", "own_approval", "load_project"] {
                assert!(!body.contains(word), "{f}: {word}");
            }
        }
    }
}
