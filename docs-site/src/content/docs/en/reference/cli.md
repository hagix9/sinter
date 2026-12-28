---
title: CLI Reference
description: sinter validate, plan, apply, audit, mcp, serve, secrets, skills, plugin, approve, approvals, discover, snapshot, convert — flags and exit codes.
---

```text
Usage: sinter <COMMAND>

Commands:
  validate   Validate a recipe or bundle without connecting to a target
  plan       Preview changes against a target without mutating it
  apply      Apply a recipe to a target
  audit      Audit whether a target already satisfies a recipe. Read-only
  mcp        Run a read-only MCP (Model Context Protocol) endpoint on stdio
  serve      Connect read-only MCP to ChatGPT via the official Secure MCP Tunnel client
  secrets    Encrypt, decrypt and list secret files (standard age format)
  skills     Manage the local Skills registry served by `sinter mcp --skills`
  plugin     Show, check, install and remove the Resource Plugins of this controller
  vars       Show where each variable of a run comes from (DESIGN §19.6). Read-only
  approve    Approve an approval request on this terminal (DESIGN §43.4)
  approvals  List approvals of this controller account and their state
  runner     Execute approved tunnel applies (ADR 0005 W2; Linux with systemd)
  runs       Show runs of the operate store, sign cancellations, export the ledger head (ADR 0005 §4.5, §6)
  discover   Read one host's state into a candidate recipe (DESIGN §46), and optionally collect named secrets into an encrypted artifact. Read-only
  snapshot   Check, explain and render a discover snapshot offline (v1.19.0)
  inventory  Show the hosts and groups of an inventory without connecting
  convert    Convert another tool's configuration into a candidate recipe (offline). `ansible` converts an Ansible playbook; nothing is contacted, run or evaluated, and what cannot be converted with the same meaning is listed in a report, never dropped silently
  help       Print this message or the help of the given subcommand(s)
```

See [Core MCP](/en/reference/mcp/) for the `mcp` subcommand and `--targets-file`,
[sinter secrets](/en/reference/secrets/) for the `secrets`
subcommand, and [Resource Plugins](/en/reference/resource-plugins/) for
`sinter plugin list`, `verify`, `install`, `remove`, `describe` and, from
v1.19.0, the third-party `update`, `permit`, `unpermit` and `publisher`
commands and `--unsigned` / `--dev-plugins`. `--api` of `validate`, `plan` and `audit`
exists only in a Sinter built with the feature `api`, and that of `apply` only with
`api-emulator-write`, for an AWS Emulator on the same machine:
[Plugins for External HTTPS APIs](/en/guides/api-plugins/#compare-a-service-with-a-recipe).
`sinter serve` (from v1.14.0) is described in
[ChatGPT via the Secure MCP Tunnel](/en/guides/chatgpt-tunnel/), and its named
profiles (`serve --name`, `serve list|check --all|start|stop|status`, since v1.17.0)
in [Multiple tunnels](/en/guides/multi-tunnel/); `approve` and
`approvals` (from v1.15.0), `discover` (from v1.15.0), `snapshot` and
`inventory` (since v1.19.0), `convert` (since v1.22.0) and `skills` (since v1.17.0) have their own
sections below. `vars`, `runner` and
`runs` are described with [environments](#environments-and-command-line-variables)
and in [Tunnel apply](/en/guides/tunnel-apply/). `help` prints the list above or the help of a
subcommand.

`sinter --version` prints the version (e.g. `sinter 1.24.0`).

## validate

```sh
sinter validate <RECIPE|BUNDLE> [SELECTOR] [--format text|json] [target options]
```

*From v1.10.0.* With a [selector](#selecting-hosts-on-the-command-line),
`validate` reads the inventory and evaluates the selection the way `plan` does.
It still contacts nothing and runs no `ssh`.

Checks recipe structure and semantics without contacting any target. Exits 0
on success. The result depends only on the recipe: the
[target options](#target-options) are accepted so the same command line works
for every phase, and are ignored — no host is contacted, no inventory,
key, or `known_hosts` file is read, and `ssh` is not run. Unknown or
misspelled options are still rejected.

*Available from v1.7.0.* With `--vars-file <PATH>`, `validate` checks the
recipes with the values that file gives, the way `plan`, `apply` and `audit`
do before they contact a host (see
[Host and group variables](#host-and-group-variables)). The variables file and,
with `--inventory`, the inventory are read, and each recipe's `targets` are
resolved against it; `--host` and `--inventory` stay mutually exclusive.
Nothing is contacted, `ssh` is not run and nothing is written. A problem is
exit 2 with the same diagnostics `plan` prints, none of which shows a value
from the file. Without an inventory the target is `localhost` (or `--host`):
`hosts.<name>` applies to that name and `groups` are refused, as with `plan`.
Not checked are what needs `ssh` or a connection or the environment (how
OpenSSH resolves the `--host` address, two inventory hosts resolving to one
address, `USER` or `HOME` not being set) and what happens only while running
(facts and registers, template rendering, secrets).
On success the output adds `ok: variables file <path> checked: N
execution(s)` and, with `--format json`, a `variables` object (`file`,
`executions`).

*Available from v1.7.0.* With `--vars-file` and `--inventory`, `--limit`
narrows the check to the hosts it selects, exactly as it does for `plan` (see
[Limiting a run](#limiting-a-run)): a wrong host-specific value of a host that
is left out does not fail `validate`. The output adds `limit` (the items) and
`variables.targeted_executions` in JSON, and a line `ok: --limit <items>
selects N of M execution(s)` in text.

*Available from v1.7.0.* `--limit` is checked by `validate` with or without
`--vars-file`. Without a variables file, `validate --inventory <PATH> --limit
<ITEMS>` reads the inventory, resolves each recipe's `targets` against it and
evaluates `--limit`, the way `plan` does before it contacts a host: a bad
`--limit` (syntax, an unknown host or group, an ambiguous name, a pattern that
matches nothing, an item no recipe's `targets` reach), a missing or broken
inventory, a recipe without `targets` and `--host` together with `--inventory`
are exit 2, with the messages `plan` prints. It resolves no variable beyond
what loading a recipe does for the recipes some host runs, contacts no host,
runs no `ssh` and writes nothing. The JSON document adds `limit` (the items),
`selected_executions` and `targeted_executions`; the text output adds the
`ok: --limit … selects N of M execution(s)` line. Without `--limit`, `validate`
reads no inventory and ignores the other target options, as before.

## plan

```sh
sinter plan <RECIPE> [target options]
```

Observation only — connects, observes state, prints a non-authoritative
preview. Never mutates; in particular it never runs `systemctl daemon-reload`.
The reloads an apply would perform are listed under `manager reloads`.

`--install-weak-deps=<true|false>` (plan and apply, since v1.22.0) installs
every built-in `package` resource of the run that installs on a DNF target with
or without its weak dependencies, over the recipe's `install_weak_deps`. It is
not applied on APT targets or to packages of plugin types, and plan prints one
line per host saying which resources take it. `validate`, `audit` and
`vars explain` refuse it. See
[Weak dependencies and Recommends](/en/reference/resources/package/#weak-dependencies-and-recommends).

## apply

```sh
sinter apply <RECIPE> [target options]
```

Re-observes state, applies changes, verifies outcomes, runs notified
handlers. When a change touches systemd manager input (unit files, drop-ins,
alias links, `system.conf`) or a unit reports `NeedDaemonReload=yes`, apply
runs `systemctl daemon-reload` on the system manager before the service or
handler that needs it, and at the end of a successful apply; see
[service](/en/reference/resources/service/#automatic-manager-synchronization).

### The host lock of apply

*From v1.25.0.* `sinter apply`, `sinter backup restore` and `sinter runner` take a **lock on the
managed host** before they change it and hold it until their last command, handlers included. The
lock is on the host itself, so it works whichever machine, name, address or inventory is used, and
also for applies requested over MCP or the Tunnel, which the runner carries out. A run that meets the
lock is refused **before any change**, with exit code 3. `plan`, `audit` and `backup list` take no lock.

**The host lock is not complete mutual exclusion:**

- Runs as root exclude each other. Runs of the same ordinary account exclude each other.
- While a run as root is active, a run that an ordinary account starts later is refused as a rule.
- A run as root that starts while an ordinary account's run is active is **NOT** excluded.
- Runs of different ordinary accounts do **NOT** exclude each other.
- The lock was added in v1.25.0: an older Sinter is not detected, in either direction.
- Other tools and manual work are not excluded.

An ordinary account can therefore not use this lock to hold up the configuration management of root. Give one host to one
account, or run the applies of different accounts one after the other.

Applies to different hosts do not disturb each other and may run at the same time. In a bundle,
each recipe takes the lock for itself and releases it at its end; another apply can come in between.

| Option (`apply`, `backup restore`) | Meaning |
|---|---|
| `--host-lock-wait SECONDS` | Wait for a run that is active, 0 to 3600 seconds; 0 (refuse at once) is the default |
| `--allow-no-host-lock` | Go on without a lock on a host that **cannot give one**, for this run only. The run says so. It does not help against the other refusals |

With `--format json` the error carries a `code`:

| `error.code` | Exit | Meaning | What to do |
|---|---|---|---|
| `host_lock_busy` | 3 | Another apply or restore is active; the message names its run and process | Try again later, or `--host-lock-wait` |
| `host_lock_unfinished` | 3 | An earlier run was cut off, and a command of it may still be running | Look on the host; see below |
| `host_lock_unavailable` | 3 | The host cannot give a lock: no `flock` (package util-linux), or sshd allows one session only (`MaxSessions 1`) | Correct that, or `--allow-no-host-lock` |
| `host_lock_unsafe` | 3 | The lock's directory or files are not as Sinter makes them | Find out who changed them |
| `handlers_owed_unknown` | 3 | The record of [handlers that are owed](/en/concepts/execution-model/#handlers-of-an-apply-that-stopped) cannot be read (`apply` only) | Look at the directory it is in. `no-machine-id`: run `systemd-machine-id-setup` on the host, or go on without a record with `--allow-no-host-lock` |
| `host_lock_lost` | 6 | The lock was lost during the run. Nothing more was changed, the result is not known | Look at the host, then `plan` again |

- **After a lost connection or a killed `sinter`** a command can go on running on the host. The next
  apply is then refused (`host_lock_unfinished`) until the host shows that nothing of that run is
  left: it was restarted, the login session of that run has ended, or its processes have. Time alone
  never opens it. When you have made sure on the host that nothing is left, remove the record that the
  message names, or restart the host. Sinter has no option for that.
- **Over SSH this normally clears itself** when the command has ended, because the host sees the end of
  the login session (not on EL 8). A run **on the host itself** as a systemd service has no login
  session: if it is stopped or killed while a command runs, also by `systemctl stop`, the record stays
  until you remove it or restart the host. The same holds for a cron job whose processes were all
  killed. For unattended runs, prefer an apply over SSH, or let the service finish. CI systems were
  not measured: a runner that applies over SSH should behave as SSH does, one that applies to its own
  machine as a service does.
- **When the network fails without closing the connection**, the host does not notice at once: the lock
  stays held (`host_lock_busy`) until its sshd gives the connection up, which can take a long time.
  `ClientAliveInterval` in the host's `sshd_config` makes that sooner. To end it by hand, look at the
  process that the message names and end its login session (`loginctl terminate-session`).
- **A left-over lock file is not a lock.** `/run/sinter-apply/apply.lock` (root) and the files in
  `~/.sinter-apply` (ordinary accounts) stay after a run. Do not delete them while a run is active.
- **Do not repeat an apply with exit 6 automatically.** Look at the host, run `plan` again, then
  decide. An approval whose apply was refused by the lock is spent; make a new one.

- **Update every machine that applies to a host** before you rely on the lock: Sinter up to v1.24.0
  neither takes nor sees it. Until then run applies to one host one after the other, or give the jobs
  a queue per host.
- **Work that a command handed to another service**, such as a systemd job, is not covered either.

### --accept-risk (*v1.22.0+*)

```sh
sinter plan  <RECIPE> --accept-risk <RULE> [--accept-risk <RULE>]… [target options]
sinter apply <RECIPE> --accept-risk <RULE> [--accept-risk <RULE>]… [target options]
```

Enables an administrator allowance (`package-trust`, `crypto-policy-weaker`
or `writable-parent`) for this run. It takes effect only on resources that
also declare it in `accept_risk:`; a declaration without the flag, or the flag
without a declaration, changes nothing (plan and apply add a note), and every
use is listed in the output (text: `allowance <rule> on <id> (host <h>): …`;
JSON: `"allowances"`, present only when non-empty, and `"allowance_notes"`).
The flag is repeatable, accepted only by `plan` and `apply` (elsewhere,
`audit` included, it is a usage error), never a project default or an
environment variable, and never passed by MCP, the tunnel or `sinter serve`.
With `apply --approval`, the flags must be the ones the approved plan was
made with (`approved_plan_mismatch` otherwise). See
[accept_risk](/en/reference/recipe-format/#accept_risk-v1220).

### --require-target-tools (*v1.22.0+*)

```sh
sinter apply <RECIPE> --require-target-tools [target options]
```

For unattended runs. Stops before the backup and the first change, with exit
code 3, when a program that this run needs is missing on a target
(`/usr/bin/getfattr`, package `attr`) and no earlier `package` resource is sure
to install it. The message names the program, the package, the resources and
what to do:

```text
--require-target-tools: SSH target 192.0.2.10 (hostname web1) has no /usr/bin/getfattr …
```

Without the option, apply runs the resources before the first one that needs the
program and stops there. With several hosts or a bundle, every host is checked
first and nothing is changed on any of them when one check fails or a host cannot
be reached; a recipe that installs the package counts for the recipes after it
on the same host. A resource whose condition cannot be decided before the run,
or a package that is installed already while its program is missing, is not a sure
installation. When the program is present the option does nothing.

It is an option of `apply` only (a usage error with `plan` and `audit`) and is
never accepted by MCP, the tunnel, `sinter serve` or the runner. See
[Platforms](/en/compatibility/platforms/#the-attr-package-is-a-target-requirement).

**With `--approval`, a stop uses the approval up.** Nothing was changed, but
the approval cannot be used again, also not after you installed the program.

- *Why.* An approval is for one run. Sinter marks every approval of the run as
  used before it contacts a target, so that no approval can start two runs.
  Whether the program is there is known only after contact.
- *What you see.* With one target, the read-only plan that Sinter repeats for an
  approval normally finds the missing program first: exit 4, with
  `the target has no /usr/bin/getfattr`. With several hosts or a bundle, the
  option stops the run: exit 3. The approvals of **all** hosts of the run are
  then used, also those of hosts that have the program.
  `sinter approvals list` shows them as `used (interrupted: state unknown)`,
  because the run ended before it could record a result; for this stop the
  message above is the result: nothing was changed.
- *What to do.* Install the package on the target, for example with a recipe of
  its own. Then make a new plan with `--approval-request`, approve it and run
  apply with the new ids.
- *How to avoid it.* Install the package before you make the plan to approve. A
  plan that finds the program missing fails or leaves the resource `unknown`,
  so the usual cause of a stop here is a target that changed after the plan.

## audit

```sh
sinter audit <RECIPE> [target options] [--format text|json|junit] [-d|--detail | -dd|--full-detail] [--audit-policy default|strict]
```

Verifies whether the target already satisfies the recipe. Audit is strictly
read-only: it uses the same observation paths as `plan`, never mutates,
never executes `command` resources, never runs handlers, and never runs
`daemon-reload`. Besides the existing observations it runs exactly two
read-only `systemctl show` shapes: `--property=LoadState,ActiveState,UnitFileState,NeedDaemonReload -- <unit>`
and `--property=UnitPath`.

The recipe is the sole desired-state authority — audit checks the state your
recipe describes, not a separate policy baseline. A recipe that manages
`/etc/ssh/sshd_config` is audited through its `file`/`template` resource
declarations; sshd run state is audited through the `service` resource.
There is no SSH-specific audit logic.

Audit also reports systemd manager synchronization as its own drift dimension,
`manager_reload` (see [Reading audit output](#reading-audit-output)).

A path whose only problem is a direct parent that other accounts can write to
(mode `0777` without the sticky bit, for example), which `plan` and `apply`
refuse unless the resource declares and the run enables the allowance
[`writable-parent`](/en/reference/recipe-format/#writable-parent),
is observed without following links: its `lstat`, and for a regular file of up
to 256 KiB with one hard link its content, read with
`dd iflag=nofollow,nonblock` between two `lstat`s that must agree and compared
by digest (never shown). The result is compliant or drift with the note
"parent … is writable by other accounts: observed without following links …".
A symbolic link or a file with several hard links there, a file of another
account, a larger file, a failed read and a writable directory higher up are
still errors.

### What an audit does and does not tell you

`plan` answers "what would `apply` do", `audit` answers "is the host as the
recipe says": also on an existing server that Sinter never configured. Neither
changes anything. Today an audit covers the declared configuration and part of
the running state; its text ends with a note on what it leaves out.

| Question | Where it is answered |
|----------|----------------------|
| Is the package installed, the file as declared? | `package`, `file`, `template`: audit |
| Is the service running and enabled at boot? | `service` with `state` and `enabled`: audit |
| Is a new configuration valid? | `validate` of `file`, `template`, `file_merge`, `ini_file`: **apply only**, before the file is put in place |
| Has the service loaded the present file? | `nginx.site` and `apache.vhost`: yes, their `runtime` line. Others: a file newer than the last start or reload of the service it notifies is reported as `NOT_CONFIRMED` (*v1.23.0+*) |
| Is the port open, by the right process? Is a process, mount, interface there? | [`checks`](/en/reference/recipe-format/#checks-v1230): `port`, `process`, `mount`, `interface` (*v1.23.0+*). Sinter never assumes a standard port |
| Does the name resolve, does it answer? | [`checks`](/en/reference/recipe-format/#checks-v1230): `dns`, `tcp`, `http` (*v1.23.0+*). Right after a change: a `command` handler after a change, or a program of yours between two hosts: [Apply to several hosts in stages](/en/guides/staged-apply/#check-the-health-in-the-recipe) |

A web server on a port of your own, with the check after a change:

```yaml
version: 1
resources:
  - { id: httpd_package, type: package, with: { name: httpd, state: present } }
  - id: vhost
    type: file
    depends_on: [httpd_package]
    with:
      path: /etc/httpd/conf.d/app.conf
      content: "Listen 8088\n<VirtualHost *:8088>\n  DocumentRoot /var/www/html\n</VirtualHost>\n"
      owner: root
      group: root
      mode: "0644"
      validate: { program: /usr/sbin/httpd, args: ["-t", "-c", "Include {{ staged }}"], timeout_seconds: 60 }
    notify: [reload_httpd, check_http]
  - { id: httpd_service, type: service, depends_on: [vhost], with: { name: httpd, state: running, enabled: true } }
handlers:
  - { id: reload_httpd, service: httpd, action: reload }
  - id: check_http
    type: command
    with:
      program: /usr/bin/curl
      args: ["-fsS", "--max-time", "3", "--retry", "5", "--retry-delay", "1", "--retry-connrefused", "-o", "/dev/null", "http://127.0.0.1:8088/"]
      timeout_seconds: 60
```

The handlers run only when the file changed, in the order they are declared;
an audit runs neither. With SELinux enforcing, a port other than the standard
ones must be allowed first.

## Connection-risk approvals (approve, approvals)

Some changes can cut the SSH connection Sinter uses (firewalld zones,
sources, interfaces, reload; NetworkManager profiles). Resources of such
types are classified before contact: **R** always needs an approval, **C**
needs one only if it is found on the management path, **N** never does.
After connecting, Sinter finds the interfaces and the firewalld zone that
carry its own connection; when it cannot determine them, the change is
refused, with or without an approval. From v1.15.0 the control is enforced for
firewalld 0.3.0 and `nm_connection`. firewalld 0.2.0 is not enforced in v1.15.0 (it
behaves as in v1.14.1; use firewalld 0.3.0 for changes that could cut the SSH
connection; this does not mean 0.2.0 changes are safe), so runs without those
types are unchanged.

- `sinter plan <recipe> --approval-request <dir>` writes
  `<dir>/<host>.request.json` for each host.
- `sinter approve <request> [--expires <minutes>]` shows the request on a
  terminal and asks for `y`, or, for a request that can cut the management
  connection or accepts a risk, for a 4-character code. It writes one
  approval per request (default 30 minutes, at most 24 hours) and prints its
  id. It refuses without a terminal. This can be changed, also for
  unattended runs ([below](#how-an-approval-is-given)); up to v1.23.0 the
  default was the `strict` mode.
  *Since v1.19.0* the value to type in the `strict` mode is shown on its own
  line after the full digest:

  ```text
  content digest: 0123456789abcdef…(64 hex digits)
  confirmation value: 0123456789abcdef (the first 16 hex digits of the content digest shown in full above)
  type the confirmation value (the first 16 hex digits of the content digest) to approve:
  ```

  Showing the value approves nothing: you still type it, and the comparison,
  the approval record and JSON output are unchanged. `sinter approve --sign`,
  `--cosign` and `--show` of [Tunnel apply](/en/guides/tunnel-apply/) print
  the same `confirmation value:` line after the rendering.
- `sinter apply <recipe> --approval <id>` (one per host) checks and spends the
  approvals before contacting any host, re-plans read-only, and stops before
  any change if the result differs from what was approved.
- *From v1.18.0* every approval binds the environment and every variable of
  the host (recipe defaults, bundle `vars`, environment and variables files,
  `--var`; used or not; keyed digests only) and the variables files read,
  whatever options the plan used. `apply --approval` with any other value,
  layer, file (also a comment-only edit) or environment is exit 2
  `approval_vars_mismatch` before contact, and the approval stays unused; the
  message names the non-sensitive variables that differ, never a value.
  A `--var` that repeats the recipe default is a different source and needs
  a new plan and approval. Approvals and requests of an older Sinter are
  refused.
- *From v1.18.0 (AB1)* every approval also binds, per resource, what it will
  apply (evaluated values with their types, paths and names, template output,
  `source` and secret bytes, the facts it read) and whether it changes.
  `apply --approval` checks each resource right before its change and stops
  the run with exit 5 `approved_plan_mismatch: <id>: <category>` on any
  difference, without showing values; nothing is changed for that resource.
  A resource unknown when approved never runs, one approved without a change
  is not changed, and a handler runs only when approved. Standard error and
  the approval ledger's `approved_plan_mismatch` list the resources already
  `changed` apart from those `not_run`, which are never reported as
  successful (the JSON shows the refused resource failed and the later ones
  not run).
- A resource no approval can let run is refused before a request is written,
  by `sinter approve` and when an approval is loaded (`approval_unusable`;
  approving again will not help). Plan never runs a `command`, so a `command`
  that would run, or a resource that reads `registers.*`, cannot be applied
  with `--approval` (from v1.18.0 a resource that reads `registers.*` is
  refused before any contact with `refused_until_approved_plan_binding`); a
  `command` whose `creates` / `removes` guard already
  holds (it does nothing) or whose `when` is false is accepted. Run other commands in a recipe applied
  without an approval (see [command](/en/reference/resources/command/#approvals-and-the-tunnel)).
- *What a refusal asks for (v1.18.0).* Each refusal says whether a new plan
  and approval are enough or the recipe has to change:
  `not_in_plan`, `disposition_differs`, `content_differs`,
  `inputs_changed_since_plan`, `no_change_approved` and
  `handler_not_approved` mean the target or the recipe changed since the
  approval: re-plan and approve again. `unknown_at_approval` and
  `approval_unusable` mean approving again will not help: the recipe has to
  change. `undeterminable` means what the resource would apply was
  determined when it was approved but not now: usually a value became
  unreadable on the host after the approval (the reason says which); fix
  that, then re-plan and approve again. Only if the resource reads a value
  an approval path cannot bind does the recipe have to change. `plan_failed`: fix why the plan failed first, then make a
  new plan and approval. `approval_vars_mismatch` needs a new plan and
  approval with the values to be used.
- `sinter approvals list` shows each approval and whether it is unused, used
  or expired; a used approval without a final result is shown as interrupted,
  and one of an older format as `unsupported (older format)`.
- `--management-path loopback` (with `--host`), or `management_path:
  loopback` for an inventory host, declares a direct local connection over
  the loopback interface. Without it a loopback connection is treated as
  unknown.

Approvals live under `$XDG_STATE_HOME/sinter` (else `~/.local/state/sinter`),
private to the controller account. They protect against mistakes, stale
reviews and replay, not against a process running as the same account.
Recovery after a cut connection is never guaranteed.

### How an approval is given

*From v1.23.0; the project file, the default `confirm` and unattended `auto`
from v1.24.0.* You choose how much you type: for a project in its
[project file](#project-file), or for yourself in your own settings file on
the machine you approve on.

```text
# sinter.yaml   (the project file)
version: 1
approval:
  mode: confirm        # strict, short, confirm or auto
```

```toml
# ~/.config/sinter/config.toml   ($XDG_CONFIG_HOME/sinter/config.toml)
[approval]
mode = "short"
```

| Mode | What you do |
|------|-------------|
| `strict` | Type the first 16 hex digits of the content digest. The default up to v1.23.0. |
| `short` | Type a 4-character code. It is shown alone on its own line; upper and lower case are the same. |
| `confirm` | Answer `y`; anything else, also just Enter, is no. For a dangerous request, one that can cut the management connection (class R or C) or accepts a risk, type the 4-character code. **The default** from v1.24.0. |
| `auto` | Nothing, for any request, also a dangerous one. For CI, timers and other unattended runs. |

The first of these that names a mode decides:

1. `--mode MODE` of `sinter approve` or `sinter apply`: for this one run.
2. `approval.mode` of the project file: `sinter.yaml` in the current
   directory, or the file named with `--config`; `--no-config` ignores it.
3. Your own settings file, a default for projects that name none.
4. `confirm`.

The mode and what named it are shown before the operation, in one line:

```text
approval: auto (./sinter.yaml)
```

`apply` prints it once, before it contacts a host, for `auto` and for any
mode that `--mode` or the project file names. `sinter approve --show-mode`
prints it without a request and approves nothing. The JSON of `apply` has it
as the field `approval` (`mode`, `source`, `file` and the `approvals` that
were used); the approval record and the ledger keep it too.

**Unattended runs.** With `auto`, one command is enough:

```sh
sinter apply site.yaml --host web01 --mode auto
```

When a change needs an approval, `apply` plans, writes the request, approves
it, uses it and applies, with the same checks as the three separate commands.
Nothing waits for input. In every other mode `apply` stops when an approval is
needed and `--approval` was not given, and `sinter approve` stops at once
when there is no terminal.

With `short` the screen of `sinter approve` ends like this:

```text
content digest: 0123456789abcdef…(64 hex digits)

    approval code:  K7RD

type the 4 characters of the approval code to approve:
```

- **What no mode changes.** The approval holds the full digest and is bound to
  the host, the plan, the variables and the files; it expires, works once, is
  checked again by `apply` and is written to the ledger. `auto` automates only
  the approval: privilege checks, validation, target limits, backups,
  integrity checks, `--accept-risk` and every refusal are the same.
- **Nothing else sets it.** A recipe, a bundle, an included file, a variables
  file, an inventory, a target, a plugin or an MCP client cannot. Both files
  must be regular files, not symbolic links, that belong to you (the project
  file may also belong to root) and that nobody else can write, in such a
  directory; this also holds for a file named with `--config`. If one is not,
  or holds an unknown key or mode, the command stops; it never uses another
  mode instead. A broken project file stops it also with `--mode`; your own
  file is read only when it decides.
- **Not affected:** tunnel approvals (`--sign`, `--cosign`) and the runner,
  `--accept-risk`, `sinter plugin install` and other confirmations. An
  ordinary `apply` that needs no approval asks nothing, as before.

**A project from somebody else.** If a repository you cloned has `approval.mode: auto` in its `sinter.yaml`,
`sinter apply` in that directory makes every change of the recipe without an
approval, also one that can cut the connection to the host. After a clone all
files are yours, so Sinter cannot see who wrote the setting, and your own
settings file does not go before it. Read `sinter.yaml` first (or run
`sinter approve --show-mode`). To be asked anyway, use `--mode confirm`, or
`--no-config` to ignore the whole project file.

## discover (since v1.15.0)

`sinter discover (--host H | <selector>) --output <file.yaml> [--include-path <abs path>]… [--profile packages,units,accounts,files[,unit-config,package-config]] [--snapshot <file.json>] [--inventory-candidate <file.yaml>] [--sudo] [connection options]`

Reads one host's state into a **candidate** recipe. It never plans or
applies: the connection is read-only (no mutation is possible), and the
candidate is not applied anywhere. Review it, then run `validate`, `plan` and
`audit` yourself.

- Exactly one host: `--host H`, or a selector naming one inventory host
  (no host, several hosts or an unknown name is exit 2, before any contact).
- `--output` is required. The recipe and `<file>.discover.json` (provenance)
  are written as new files with mode 0600; an existing file or symbolic link
  at either path, or a directory that is a symbolic link, not owned by you or
  writable by group or others, is exit 2. Nothing is ever overwritten.
- Profiles (default: all):
  - `packages`: manually installed packages (`apt-mark showmanual`) on the
    Debian family. On the Red Hat family the cache-only user-installed `dnf`
    query is not measured yet, so the profile is reported unsupported; no
    `dnf` command runs and the full package list is never used instead.
  - `units`: enabled service and timer unit files
    (`systemctl list-unit-files … --state=enabled`), as `service` resources
    with `enabled: true`. Units at their vendor preset are left out when the
    preset column exists; otherwise all are taken in with a warning. Template,
    alias and masked units are unsupported.
  - `accounts`: local users and groups (`getent -s files`) within
    `UID_MIN`–`UID_MAX` / `GID_MIN`–`GID_MAX` of `/etc/login.defs` (all four
    must be readable, otherwise unsupported). `/etc/shadow` is never read; the
    GECOS (comment) field and password fields are never written.
  - `files`: only the `--include-path` paths, not walked recursively. Regular
    files up to 64 KiB of UTF-8 text become `file` resources with their
    content; symbolic links (`link`) and directories (`directory`) are
    metadata only.
- Secrets fail closed: file content is taken in only when a heuristic
  positively classifies it as not secret. Always excluded: shadow/gshadow,
  SSH keys, `*.key`, `*.p12`, a `*.pem` file unless all it holds is public
  certificates or public keys (from v1.21.1; before, every `*.pem`), files
  not readable by others, private
  key blocks, credential assignments (`password = …`, `token: …`, …), long
  high-entropy tokens, crypt hashes, URLs with a password, template syntax
  (`{{`), control and Unicode format characters, invalid UTF-8, and a file whose
  size, mode, owner, inode or times changed while it was read (read with
  `dd iflag=nofollow`). Excluded items are listed with path and reason only:
  no content, fragment or digest is written anywhere. The classifier can be
  wrong; check every candidate before use.
- Generated ids: `pkg-`, `svc-`, `group-`, `user-`, `file-`, `link-`, `dir-`
  with a suffix `-2`, `-3`, … when two would collide. Every string is
  double-quoted. A header comment names the host label (the inventory name,
  or `cli-host` with `--host`, or `inventory-host` when the inventory name is
  an address; never an address) and the collection time.
- The text is loaded back with the recipe loader and must give exactly the
  collected resources; otherwise nothing is written (exit 4). A file that
  cannot be written is exit 5.
- Provenance (`sinter-discover-provenance/1`): Sinter version, host label,
  time, each collector (id, fixed argv, exit status, SHA-256 of its output
  when it holds no file content or personal data), each resource (id, type,
  collector, source key, SHA-256 of the observed value, never for file
  content), unsupported items (kind, key, reason) and warnings. Unsupported
  items and warnings are also printed on stderr.
- If the provenance cannot be written after the recipe was, the error says
  so and the recipe stays (it is never removed or replaced).
- Not an MCP tool. Real-host forms (apt-mark, systemctl, getent, login.defs,
  dd) are not measured yet.

### Configuration of units and packages, inventory candidate (*since v1.19.0*)

Two opt-in profiles and one option. The default run (`--profile` left out,
which means `packages,units,accounts,files`) is unchanged: these run only when
you name them, for example `--profile packages,units,files,unit-config,package-config`.

| Option | What it adds |
|---|---|
| `--profile …,unit-config` | Needs `units`. For each service or timer the `units` profile took in, `systemctl show --property=FragmentPath,DropInPaths` (read-only). A unit file in `/etc/systemd/system/` and a drop-in directly in `/etc/systemd/system/<unit>.d/*.conf` become `file` candidates, through the same secret and size checks as `--include-path`. Vendor (`/usr/lib/systemd/system`), runtime (`/run/systemd`) and other places are recorded, not taken in. No handler is generated: the provenance names a `handler_candidate` ("systemctl daemon-reload, then restart the unit") for you to add if you want it. `EnvironmentFile=` is not followed (one `unconfirmed` record and a warning per unit). |
| `--profile …,package-config` | Needs `packages` or `files`. **Debian and Ubuntu only.** Reads each manual package's conffiles (`dpkg-query -W` with `${Conffiles}`) and the owner of each `--include-path` (`dpkg-query -S`); Sinter compares the file with the package's recorded digest in memory and takes in only a conffile **changed from the package** (`package_modified`). Anything it cannot decide is `unconfirmed`, never "unchanged". Secret-like names and files others cannot read are not read at all. On Rocky Linux, RHEL and AlmaLinux the profile is reported unsupported and runs no `rpm` or `dpkg` command. |
| `--inventory-candidate <file>` | Writes a one-host inventory YAML for review (mode 0600, must not exist): the host label and only what you gave (`--host` / inventory address, `--port`, `--user`); nothing from `~/.ssh/config`, no `identity_files`, `known_hosts` or secret; OS facts as comments. It is loaded back before it is written and never used by any command until you name it with `--inventory`. Not with `--secrets preview`. |

With an association profile, the provenance and the snapshot get one more
top-level key, `associations` (kind, owner, path, role, state, whether a
candidate was made, and why not; never file content or digests). The RPM list
of user-installed packages is still not collected on the Red Hat family
(`unsupported profile packages`). Not measured on real hosts yet: the
`dpkg-query` answers on Debian 12/13 and Ubuntu 24.04/26.04, the
`systemctl show` answers for vendor, linked and masked units.

### Encrypted collection (*v1.18.0+*)

*Released in v1.18.0. The linux-x86_64 binaries up to v1.19.0 refuse encrypted collection and the expiry fence on every supported OS; from v1.20.0 they work on the measured ones (see [Supported platforms](/en/guides/migration/#supported-platforms)).* With `--secrets encrypt`,
discover also collects the files, directories and password hashes you name
into one age-encrypted artifact for migration and recovery. The procedure,
the safety rules and the restore side are described in
[Migration and recovery](/en/guides/migration/).

```sh
sinter discover (--host H | <selector>) --secrets encrypt|preview \
  --secret-purpose restore|deploy \
  [--include-secret <abs path>]… [--exclude-secret <glob>]… \
  [--include-password-hash <user>]… [--allow-private-keys] [--allow-host-keys] \
  (--recipient <age1…>… | --recipients-file <file>) \
  --secrets-output <file.age> [--output <file.yaml>] \
  [--snapshot <file.json>] [--procedure <file.txt>] [--sudo] [connection options]
```

| Option | Meaning |
|---|---|
| `--secrets exclude\|preview\|encrypt` | `exclude` (default): no secret is collected, discover behaves as above. `preview`: contact the host and list what would be selected without reading content, one line `preview: <kind> <size> <class> <decision> <path>` per entry (class by path; decision `collect` or the exclusion reason); no recording check, no confirmation, and no `--secrets-output`, `--snapshot` or `--procedure`. `encrypt`: collect into the artifact. The other options below are an error without `preview` or `encrypt`. |
| `--include-secret <abs path>` | A file or a directory (walked recursively, depth ≤ 16); repeatable, ≤ 128. UTF-8, spaces and non-ASCII allowed, no globs. |
| `--exclude-secret <glob>` | Relative to the roots (`*`, `?`, `[…]` inside one component, `**` as a whole component); repeatable, ≤ 128; exclusion wins. |
| `--include-password-hash <user>` | A local user whose password hash and aging fields are collected (one `getent -s files shadow` record); repeatable, ≤ 64. |
| `--allow-private-keys` | Permit private keys (SSH user keys and other private-key files). Without it a named key refuses the run and a key inside a directory is excluded. Needs a root login or `--sudo`: the sshd host key set is read with `sshd -T`, and the run is refused when it cannot be read. *Since v1.19.0* the configured host keys must also be exactly the keys the running sshd offers (`ssh-keygen -y` on the target, `ssh-keyscan` of the listener `sshd -T` names); otherwise the run is refused before anything is read (reload sshd after a HostKey change). If the keyscan gets no answer at all, Sinter waits 30 seconds, checks that nothing changed, and asks once more. |
| `--allow-host-keys` | Permit SSH host private keys; also needs `--allow-private-keys`, `--secret-purpose restore` and an inventory host name (not `--host`). Same-server migration or recovery only. |
| `--secret-purpose restore\|deploy` | Required with `preview` and `encrypt`. `restore`: the same server (migration or recovery). `deploy`: a new, different server; its artifact never yields host-key or user password entries at restore. |
| `--recipient <age1…>`, `--recipients-file <file>` | Explicit age recipients only, 1–16 (no `recipients.txt` search). For every encrypted collection every recipient must be listed in the root-owned `/etc/sinter/discover-recipients` (macOS `/private/etc/sinter/discover-recipients`); without the file the run is refused before contact. |
| `--secrets-output <file.age>` | The artifact (must not exist; mode 0600) and its sidecar `<file.age>.meta.json`. Required with `encrypt`. |
| `--output <file.yaml>` | The plaintext candidate recipe as above; optional with `--secrets-output` or `preview`. |
| `--snapshot <file>` | One `sinter-discover-snapshot/1` JSON file (mode 0600, must not exist). |
| `--procedure <file>` | A migration and recovery procedure text from fixed templates (English and Japanese; mode 0600, must not exist). |

- `encrypt` always asks for a confirmation on `/dev/tty` (type `yes` and the
  last 8 characters of each recipient); there is no `--yes`. Without a
  terminal it is exit 2.
- Exit codes: 0 collected; 2 usage or refused selection, before contact; 3
  connection, host key, or recording on the target detected or not
  determinable; 4 (a) a selected root or user missing or forbidden on the
  host, nothing published, or (b) some entries failed while collecting, the
  artifact is published marked `partial` and stderr starts with
  `PARTIAL ARTIFACT: <n> entries failed`; 5 operation failed, nothing
  published.
- The ciphertext SHA-256 of the artifact is printed; record it outside the
  artifact's directory for `restore-recipe --expect-sha256`.
- Not an MCP tool, not reachable through `sinter serve`, the tunnel or Tunnel
  apply.

## snapshot (since v1.19.0)

```sh
sinter snapshot verify  <FILE>
sinter snapshot explain <FILE> [--format text|json]
sinter snapshot render  <FILE> --output <PATH>
sinter snapshot diff    <OLD> <NEW> [--format text|json] [-q] [--cross-host]
```

Work with a snapshot written by `sinter discover --snapshot <FILE>` (schema
`sinter-discover-snapshot/1`) **without contacting any host**. None of the
four decrypts an artifact or applies anything, and none is an MCP tool. A
discover snapshot is unrelated to the Skills snapshots of `sinter skills`.

Every command first checks the file strictly: a regular file you own, not
writable by group or others, one link, at most 64 MiB, not a symbolic link
(final component); strict JSON (no duplicate keys, no trailing data); the
schema first (a snapshot of another schema is refused: use the Sinter version
that wrote it, or write a new one); every resource checked again as discover
checks it (names, paths, modes, link targets, template syntax, secret-like
names, and the secret classifier on file content), because a snapshot is
untrusted input once it leaves discover. Fix the mode with `chmod 600 FILE`.

| Command | What it does | Exit |
|---|---|---|
| `verify FILE` | The checks above, then each linked encrypted artifact found **beside the snapshot**: the age header (no decryption), the ciphertext SHA-256 and the sidecar. An artifact stored elsewhere is reported `NOT CHECKED` with the value for `restore-recipe --expect-sha256`. Writes nothing. | 0 valid, 2 invalid or refused, 5 read failure |
| `explain FILE [--format text\|json]` | A summary: schema, the Sinter version that wrote it, the SHA-256, host label (never an address), collection time, OS facts, packages, units, groups, users, files (mode, owner and content size only, never content), directories, links, what was not taken in and why (with counts), warnings, linked artifacts by id, and the next step. Text that looks secret is shown as `<withheld: secret-like text>`. JSON schema `sinter-discover-snapshot-explain/1`. | 0 shown, 2 invalid, 5 read failure |
| `render FILE --output PATH` | Writes the candidate recipe with the same writer as `discover --output`, headed as a candidate that was not applied, with the snapshot's SHA-256 and one comment line per linked artifact (restore it with `sinter secrets restore-recipe --expect-sha256`). The text is loaded back before it is written; the file is new (mode 0600) and nothing is ever overwritten. No `.age` file is copied. | 0 written, 2 invalid snapshot or output refused, 4 did not load back (nothing written), 5 write failure |
| `diff OLD NEW [--format text\|json] [-q] [--cross-host]` | Compares two snapshots (both get the checks above; nothing is written). Compared: packages and units (present or not), groups (gid), users (uid, group, home, shell), files (kind, mode, owner, group, and whether the content differs; content is never shown), directories (kind, mode, owner, group) and links (target). Matched entry by entry, never by count alone: encrypted artifacts by id and ciphertext SHA-256 (never decrypted), items not taken in by kind, key and reason, warnings by text, configuration associations by their full stored record; an entry that is not matched could not be compared and is listed with its reason. Package versions, unit preset and runtime state, and file §5.2 state are never stored in a snapshot: they are listed every time as not in scope and do not decide the result. The result is `same`, `different` (a compared field differs) or `not_determined` (nothing compared differs, but something could not be compared). Snapshots of two hosts, OS versions or architectures are compared only with `--cross-host`. `-q` prints nothing. JSON schema `sinter-discover-diff/1` with `result` and `determined`. | 0 same, 7 different or not determined (also with `-q` and JSON), 2 invalid or refused, 5 read failure |

A snapshot is not signed: its SHA-256 detects damage or substitution only if
you keep the digest somewhere else. Several snapshots at once, `--output-dir`,
decrypting artifacts for `diff`, and a Japanese `explain` or `diff` are not
available.

## inventory (since v1.19.0)

```sh
sinter inventory list [SELECTOR]... [--inventory <PATH>] [--env <NAME>]
                      [--config <PATH> | --no-config] [--format text|json]
```

Shows the hosts and groups of an inventory, or only the hosts a selector
names, without connecting. It runs no `ssh` or `ssh -G`, reads no variables
file, and sets `contacted: false` in the JSON output. The inventory is the
one a selector would use: with a project file that has `environments`,
`--env NAME` lists the inventory that environment is bound to;
`--inventory PATH` reads that file with no fallback; otherwise the project
file's `inventory` or the single inventory file detected in the current
directory (`hosts.yaml`, `hosts.yml`, `hosts.toml`, `inventory.yaml`,
`inventory.yml` or `inventory.toml`). A selector uses the same grammar and
checks as `plan`: `@all` only when written, and an undefined host or group is
exit 2. Text output lists each selected host's name, address, port and user
when set, groups, and a `management_path loopback` marker when declared, then
every group and its members. JSON uses schema `sinter-inventory-list/1` with
`inventory`, `inventory_source` (`--inventory`, `project file` or
`auto-detected`), `selector`, `hosts` (`name`, `address`, `port`, `user`,
`groups`, `management_path`), `groups` and `contacted`; paths from
`known_hosts` or `identity_files` and variable values are never shown. Exit 0
listed; 2 no or invalid inventory, an undefined selector, an environment error
or an unknown format.

## convert (since v1.22.0)

```sh
sinter convert ansible <PLAYBOOK> --output <RECIPE> [--report <REPORT>]
                       [--firewalld-plugin [--plugin-root <DIR>]]
```

Converts the tasks and handlers of the first play of an Ansible playbook into a
candidate recipe, and lists every item of the playbook, converted or not, in a
JSON report (default: `<RECIPE>.convert.json`). Works offline: no host is contacted, and neither Ansible
nor Jinja2 is run. Both files are new; an existing file is never overwritten.
Exit 0: everything converted; 2: input or output refused, nothing written; 4: both
files written, but some items are partial or not converted; 5: a file could not be
written or the generated recipe did not load. With `--firewalld-plugin` (since v1.25.0)
tasks of the `firewalld` module become resources of the plugin `firewalld` 0.3.0, which must be
installed (exit 2 if it is not); `--plugin-root` names another plugin root. See
[Convert an Ansible playbook](/en/guides/convert-ansible/).

## secrets

```sh
sinter secrets encrypt [--passphrase | -r, --recipient <RECIPIENT>...] [-o, --output <OUT>] [-f, --force] <FILE | ->
sinter secrets decrypt [-i, --identity <PATH>] <FILE>
sinter secrets list    [--format text|json] [--recipe <FILE>...] [<PATH>...]
sinter secrets keygen  -o, --output <OUT> [--passphrase]
sinter secrets keygen  -y <IDENTITY | ->
sinter secrets inspect <ARTIFACT.age> [--identity <PATH>] [--format text|json]
sinter secrets restore-recipe <ARTIFACT.age> --identity <PATH> --target-host <LABEL> --output-dir <DIR>
               (--recipient <age1…>… | --recipients-file <FILE>)
               (--expect-sha256 <HEX> | --expect-artifact-id <HEX>)
               [--secret-purpose restore|deploy] [--allow-private-keys] [--allow-host-keys]
               [--confirm-source-host-key <SHA256:…>] [--rebuilt-host-recovery <SHA256:…>]
               [--allow-overwrite] [--allow-setid]
               [--map-path <SRC=DST>]… [--map-owner <SRC=DST>]… [--map-group <SRC=DST>]…
               [--owner-by-id] [--users existing-only] [--select <PATH>]… [--selinux-relabel]
```

These flags are the whole interface; there are no other aliases. `secrets`
does not take the [target options](#target-options) below, and its `--identity`
is an **age** identity (`decrypt` only). `keygen` creates an age identity
file (`-o` is required; never stdout, never replaced) and `keygen -y` prints
its recipients. Behavior, identity discovery, the
`list` output contract and exit codes are documented on
[sinter secrets](/en/reference/secrets/).

Two interactions with the commands above:

- On `plan`, `apply` and `audit`, `--identity` is an **SSH** private key and is
  never used for secrets; secrets use `SINTER_IDENTITY`, the default identity
  file, or a repository `identity.age`.
- `inspect` and `restore-recipe` (*v1.18.0+*) read an
  artifact written by [encrypted collection](#encrypted-collection-v1180).
  Both are offline (no host is contacted). `inspect` without `--identity`
  shows the sidecar, the age header and the ciphertext SHA-256; with it, the
  artifact is decrypted and validated in memory and the entry and account
  table is shown, never content or hashes. `restore-recipe` writes a new
  directory with the candidate `restore.yaml`, `restore-report.json` and the
  re-encrypted `secrets/*.age`; one pin (`--expect-sha256` or
  `--expect-artifact-id`) is mandatory; `--confirm-source-host-key` is
  required for host-key entries; `--rebuilt-host-recovery` pins host-key
  entries to a rebuilt machine's new host key instead of the same-host
  machine-id check (prints a WARNING in `plan`, never for `deploy`); the
  root-owned recipient allow-list must list every `--recipient`, checked
  before decryption. Exit codes: 0 written; 2 usage, invalid or
  mismatched artifact, missing pin, refused permission; 5 operation failed;
  nothing is published on an error. See
  [Migration and recovery](/en/guides/migration/#restore).
- A `user` resource with `password_hash` needs root: a root login, or `--sudo`
  (`/etc/shadow` is readable only by root). The same holds for
  `postgresql_role` (since v1.5.1), whose `psql` runs as the
  cluster owner through `setpriv`.

## skills (since v1.17.0)

```sh
sinter skills [--registry <DIR>] list
sinter skills [--registry <DIR>] show <NAMESPACE>
sinter skills [--registry <DIR>] add <NAMESPACE> --dir <DIR> [--scripts withhold|publish-as-text]
sinter skills [--registry <DIR>] add <NAMESPACE> --git <HTTPS-URL> --rev <COMMIT-SHA> [--path <SUBDIR>] [--scripts ...]
sinter skills [--registry <DIR>] enable|disable <NAMESPACE>
sinter skills [--registry <DIR>] scope <NAMESPACE> none|local|tunnel
sinter skills [--registry <DIR>] verify
sinter skills [--registry <DIR>] check-update <NAMESPACE> --rev <COMMIT-SHA>
sinter skills [--registry <DIR>] update <NAMESPACE> --rev <COMMIT-SHA>
sinter skills [--registry <DIR>] remove <NAMESPACE>
sinter skills [--registry <DIR>] gc
```

Manages the local registry of Skills that `sinter mcp --skills` serves
(see [Core MCP](/en/reference/mcp/)). The registry is
`$SINTER_SKILLS_REGISTRY`, else `$XDG_DATA_HOME/sinter/skills`, else
`~/.local/share/sinter/skills`.

- `add --dir` copies a local directory into an immutable snapshot; `add
  --git` fetches exactly one commit (a full 40-character SHA; branch and tag
  names are refused) over `https://` into a quarantine, with an isolated git
  configuration, no working tree, no hooks, no submodules, no credential
  helper and time and size limits. With `--path`, the repository root's
  LICENSE/NOTICE files are kept as `_source/…`.
- Every file is checked: no symbolic or hard links, no special files, no
  `..` or non-ASCII paths, size and count limits, UTF-8 text without control
  or invisible characters (known image formats excepted), no credential-like
  tokens, valid `SKILL.md` frontmatter. A source without a license file whose
  skills do not all declare `license` is refused unless
  `--license-exception <REASON> --license-expires <YYYY-MM-DD>` is given.
- Bundled scripts (`scripts/`, `hooks/`, executable files) are never run.
  By default they are withheld from MCP; `--scripts publish-as-text` serves
  them as text.
- A new namespace starts **disabled** with scope **none**. `enable`
  re-verifies the snapshot first. `check-update` fetches a candidate commit
  and prints the file diff without changing anything; `update` shows the
  diff and needs `yes` typed on a terminal; the previous snapshot is kept.
  Nothing updates itself.
- Each served load re-hashes the files against the snapshot manifest; a
  mismatch fails closed. Administrative actions are appended to a
  hash-chained `skills-ledger.jsonl`.

Skills are reference information: importing, enabling or publishing one
grants no permission and approves nothing. Exit 0 on success, 2 when an
input is refused.

## Target options

Accepted by `validate`, `plan`, `apply` and `audit`; `validate` ignores them,
except `--vars-file`, `--limit`, `--plugin-root` and the `--inventory` and `--host` that go with them.

| Flag | Default | Description |
|------|---------|-------------|
| `-H`, `--host <HOST>` | localhost | SSH host or `~/.ssh/config` `Host` alias. Omit for local execution. |
| `--inventory <PATH>` (alias `--hosts`) | — | Hosts and groups; each recipe runs only on the hosts its `targets` select. See [Multiple hosts](#multiple-hosts). Mutually exclusive with `--host`. |
| `--limit <ITEMS>` | — | With `--inventory`: run only on these hosts (a comma-separated list of host names, group names, `host:<name>`, `group:<name>` and patterns). See [Limiting a run](#limiting-a-run). |
| `--vars-file <PATH>` | — | Variables file (YAML or TOML) with values for the whole run, per inventory group and per host, for variables the recipes declare. See [Host and group variables](#host-and-group-variables). |
| `--env <NAME>` | — | *v1.18.0+.* The environment of a project file with `environments` (required there). See [Environments](#environments-and-command-line-variables). |
| `--var NAME=VALUE` | — | *v1.18.0+.* One variable's value (a YAML literal of exactly the declared type); repeatable, at most 64. Not for secrets. |
| `--expect-vars-digest <HEX>` | — | *v1.18.0+.* Stop before contact unless the run's resolved-variables digest is this one. |
| `-p`, `--port <PORT>` | inventory, ssh_config `Port`, else `22` | SSH port. |
| `-u`, `--user <USER>` | inventory, ssh_config `User`, else `$USER` | SSH user. |
| `--known-hosts <PATH>` | inventory, ssh_config `UserKnownHostsFile`, else `~/.ssh/known_hosts` | Host-key database (strict). |
| `-i`, `--identity <PATH>` | inventory, ssh_config `IdentityFile`, else `~/.ssh/id_ed25519`, `id_ecdsa`, `id_rsa` | SSH identity file; repeatable; replaces the inherited list. Never used for [secrets](/en/reference/secrets/#identities-private-keys-and-where-they-live). |
| `--no-ssh-config` | off | Do not consult the OpenSSH client configuration. |
| `--plugin-root <DIR>` | `$XDG_CONFIG_HOME/sinter/plugins`, else `~/.config/sinter/plugins` | Resource Plugin root on the controller, read only when a recipe enables plugins (from v1.9.0). See [Resource Plugins](/en/reference/resource-plugins/). |
| `--sudo` | off | Run target-side operations via `sudo -n -u root`. A target user that is already root runs directly, without sudo. A `user` resource with `password_hash` needs root (a root login or `--sudo`). |
| `-d`, `--detail`; `-dd`, `--full-detail` | off | [How much `plan` and `apply` show](#how-much-plan-and-apply-show) (from v1.24.0) and [`audit`](#how-much-audit-shows). |
| `--verbose` | off | `plan` and `apply`: the same as `-dd`. |
| `--format` | `text` | `text` or `json`; `audit` also takes [`junit`](#audit-results-in-ci-junit-xml). |

The short forms `-H`, `-p`, `-u` and `-i` are available from v1.10.0.
The long options stay. `--inventory`, `--limit`, `--sudo` and `--format` have no
short form.

### OpenSSH configuration

*Available from Sinter v1.1.0.*

If `ssh <host>` works, `sinter plan recipe.yaml --host <host>` uses the same
connection parameters. Sinter asks the installed OpenSSH client to evaluate
its configuration (`ssh -G <host>`, which does not connect) and inherits
`HostName`, `User`, `Port`, `IdentityFile`, `IdentitiesOnly`, `IdentityAgent`,
`HostKeyAlias` and the first `UserKnownHostsFile`. The SSH connection itself
is still made by Sinter's built-in transport.

- Precedence, per setting: explicit CLI option > inventory host field >
  OpenSSH configuration > built-in default.
- Host-key policy is never inherited: `StrictHostKeyChecking`,
  `UpdateHostKeys` and similar settings cannot relax the rules in
  [SSH identity rules](#ssh-identity-rules).
- `ProxyJump` / `ProxyCommand` are not supported; a host that uses them fails
  with exit 3 instead of being connected to directly.
- Keys: Ed25519, ECDSA and RSA keys (OpenSSH or PEM format) work from files.
  Passphrase-protected keys are used only through `ssh-agent` (`ssh-add`
  them first); Sinter never prompts. Agent keys are tried first, keys that
  match configured identity files before others; `IdentitiesOnly yes` offers
  only those.
- Each inventory host can name its own keys (`identity_files`); `--identity`
  replaces them for every host. SSH password and keyboard-interactive
  authentication are not supported.
- `--no-ssh-config` skips all of this. Without an installed `ssh` client,
  the built-in defaults apply.

## Multiple hosts

*Available from Sinter v1.1.0.*

Three pieces, each explicit:

1. an **inventory** says which hosts exist (and groups of them);
2. each **recipe** says which of them it may run on (`targets`);
3. the command line names both.

A host being in the inventory never makes it a target.

```yaml
# hosts.yaml
hosts:
  web01:
    address: 10.0.0.11     # optional; defaults to the name (can be an ~/.ssh/config alias)
    user: ubuntu           # optional: port, user, known_hosts, identity_files
  web02:
    address: 10.0.0.12
  db01:
    address: 10.0.0.21
    user: rocky
groups:
  web:
    hosts: [web01, web02]
  db:
    hosts: [db01]
```

```yaml
# nginx.yaml
version: 1
targets:
  groups: [web]            # union with any listed hosts: hosts: [db01]
resources:
  - id: nginx
    type: package
    with:
      name: nginx
      state: present
```

```sh
sinter plan  nginx.yaml --inventory hosts.yaml
sinter apply nginx.yaml --hosts hosts.yaml
```

`audit`, and `plan` and `apply` with `-d` (up to v1.23.0 always), first print the
target resolution:

```text
== target resolution ==
recipe nginx (nginx.yaml)
  db01   SKIP   no matching target
  web01  MATCH  group:web
  web02  MATCH  group:web
  selected 2, excluded 1
executions: 2 (1 recipe(s), 3 host(s))
```

Fail-closed rules (all exit 2, before anything connects):

- a recipe without `targets` used with `--inventory` (a
  [selector](#selecting-hosts-on-the-command-line) (from v1.10.0) is the one
  exception);
- a target host or group the inventory does not define;
- targets that select no host;
- two selected hosts that resolve to the same address and port;
- a malformed inventory: unknown fields, a group listing an undefined host
  or the same host twice, no hosts, parse errors;
- `--host` together with `--inventory`.

Hosts that no recipe selects are never resolved or contacted. `targets`
only apply with an inventory: `--host` (or no host, i.e. localhost) keeps
the single-target behavior and ignores `targets`.

There are no nested groups, an implicit "all" group, dynamic inventory or
parallel runs; `targets` names hosts and groups exactly, and patterns exist
only in `--limit`. Host and group variables come from a separate
file (available from v1.6.0): see
[Host and group variables](#host-and-group-variables).

### Selecting hosts on the command line

*From v1.10.0.*

An optional second argument names inventory hosts and groups:

```sh
sinter plan  nginx.yaml web01
sinter apply nginx.yaml @web
sinter apply nginx.yaml web01 web02
sinter apply nginx.yaml group:web
sinter apply nginx.yaml web01 group:db
sinter audit nginx.yaml @web,@db
```

| Item | Selects |
|------|---------|
| `web01`, `host:web01` | the host `web01`, never a group |
| `@web`, `group:web` | the hosts of the group `web`, never a host |
| `web01 @db`, `web01,@db` | both; a host reached twice runs once |
| `@all` | every host of the inventory (*since v1.19.0*) |

A name that is both a host and a group is exit 2 without a prefix. There are no
patterns, exclusions or implicit "all": use
[`--limit`](#limiting-a-run) for patterns.

**Every host: `@all`.** *Since v1.19.0.* Only the exact item `@all` selects
every host of the inventory; leaving the selector out never does.

```sh
sinter plan  site.yaml @all
sinter apply site.yaml @all
```

| Written | Meaning |
|---------|---------|
| `@all` | every inventory host |
| `all`, `host:all` | the host called `all` (exit 2 if there is none; for `all` the message suggests `@all`) |
| `group:all` | the group called `all` |
| `@ALL`, `@All` | a group of that name (names compare exactly) |
| `@all*`, `@*`, `*` | refused (no patterns) |
| no selector, empty, `,` | unchanged: no host is selected by a selector |

`@all` follows every other selector rule below: with `targets` it narrows to
them and never widens, a bundle's recipe without `targets` is still exit 2,
and `@all` with `--host` or `--limit` is exit 2. If the inventory defines a
group named `all`, `@all` is refused as ambiguous (exit 2); write `group:all`
for that group, or rename it to use `@all`. A project file's
`default_target` may not contain `@all`: every host is selected only by a
command line that says so. `discover` (one host) and `--limit` do not take
`@all`.

**Several selector arguments.** The first argument is always the recipe; every
further argument is a selector (`sinter plan site.yaml @web @db web01`). An
item that looks like a recipe file (`other.yaml`) and is not an inventory host
is refused with the hint "only the first argument is a recipe, every further
argument is a selector"; run several recipes as a [bundle](#bundles). An
unknown name close to a defined one gets `did you mean web01?`.

What it does depends on the recipe:

| Recipe | Result |
|--------|--------|
| With `targets` | Narrows, like `--limit`. A name outside `targets` is exit 2; it never widens. |
| One recipe without `targets` | Runs on exactly the hosts named. |
| A bundle's recipe without `targets` | Exit 2, as with any inventory. |

Exit 2, before any `ssh -G` or connection: an unknown name, a group written
without `@` or a host written with it, an empty selection, and a selector with
`--host` or `--limit`. `--inventory` alone or `--limit` never select a host for a
recipe without `targets`.

**Finding the inventory.** `--inventory <PATH>` comes first and never falls back
to anything, then the project file's `inventory`. Otherwise Sinter looks for
`hosts.yaml`, `hosts.yml`, `hosts.toml` and, from v1.11.0,
`inventory.yaml`, `inventory.yml` and `inventory.toml` in the current directory and
the recipe's directory. Exactly one may be found: two, such as a `hosts.yaml` next
to an `inventory.yaml`, are exit 2 listing both, and `--inventory` or the project
file's `inventory` settles it. Parent directories and the
home directory are not searched. Without a selector nothing is detected, so
`sinter apply nginx.yaml` stays a local run even next to a `hosts.yaml`.

```text
project/
├── hosts.yaml
└── recipes/
    ├── nginx.yaml
    └── security.yaml
```

```sh
cd project
sinter plan  recipes/nginx.yaml web01
sinter apply recipes/nginx.yaml @web
```

The path used is always shown first, as `inventory: /path/to/project/hosts.yaml
(auto-detected)` (on stderr with `--format json`).

A detected file was not named by you, so these are refused with exit 2. Use
`--inventory` for a file you trust:

- several candidates (Sinter never picks one);
- a symbolic link, or a recipe directory reached through one;
- a file or its directory owned by another user (other than root), or writable by
  group or others;
- `known_hosts` on any host;
- a relative `identity_files` entry on any host (`~/...` and absolute paths are
  fine);
- a file that is invalid, not a regular file, or larger than 1 MiB.

Those checks do not stop a `hosts.yaml` from a repository you cloned, which you
own. It can point `address` at any host, and only hosts your own `known_hosts`
already trusts can be reached. Read the path shown, run `plan` first, and name
`--inventory` in automation.

SSH keys work as described in [SSH identity rules](#ssh-identity-rules). To use
your usual keys, leave `identity_files` out of the inventory.

### Limiting a run

*Available from v1.7.0.*

`--limit <ITEMS>` runs a recipe on some of the hosts its `targets` select
instead of all of them. It needs `--inventory`; with `--host` or a local run it
is an error (exit 2). It never adds a host: a host runs only if a recipe's
`targets` select it **and** `--limit` names it.

```sh
sinter plan  nginx.yaml --inventory hosts.yaml --limit web01
sinter apply nginx.yaml --inventory hosts.yaml --limit web01,web02
sinter apply nginx.yaml --inventory hosts.yaml --limit group:web
sinter audit nginx.yaml --inventory hosts.yaml --limit 'web*'
```

`<ITEMS>` is a comma-separated list (at most 256 items of at most 64
characters, with no spaces). Each item is one of:

| Item | Selects |
|------|---------|
| `web01` | the host `web01`, or the hosts of the group `web01` |
| `host:web01` | the host `web01` only |
| `group:web` | the hosts of the group `web` only |
| `web*`, `web0?` | the hosts whose names match; `*` is any run of characters, `?` one character. A pattern never matches a group; `host:web*` is the same. |

A bare name that is both a host and a group is ambiguous: write `host:` or
`group:`. There is no exclusion (`!`), and the option may be given once. Quote
a pattern so your shell does not expand it.

The selection is made first, before the OpenSSH configuration is read (`ssh
-G`, which can run local commands through `Match exec`), before any
connection and before any variable of a host is resolved, so a host left out
is never contacted, never has its SSH configuration evaluated and never has a
file changed. Each of these is exit 2, with nothing contacted:

- an empty list or item, a character outside host-name rules, or a repeated
  separator;
- a name that is neither a host nor a group of the inventory, and a pattern
  that matches no host;
- an item that reaches no host any recipe selects (it would run nothing);
- a name that is both a host and a group, written without `host:`/`group:`.

In a bundle each recipe runs on the selected hosts it targets. A recipe that
`--limit` leaves without a host is **skipped**: no value from the variables
file or from a host is applied to it, no model is built for running it, no
execution is planned for it and its hosts get no `ssh -G`. So a placeholder default, or a value the variables file does not give
it, no longer stops the hosts that do run. It is still held to what does not
depend on the value of a variable: it is read as a document (syntax, schema,
includes, variable declarations, its `targets` against the inventory, its place
in the bundle) and its structure is checked as when it runs (unknown resource
types and fields, duplicate ids, `depends_on` and `notify` references and
cycles, secret references, variables that are not declared, and the other
static checks of a resource). The ban on setting a sensitive variable it
declares still applies. What is left out is only what the value of a variable
decides: a field that references a variable the recipe declares and fails its
static check with the recipe's defaults (a path built from a placeholder, say),
and a conflict over a path or a name that such a variable takes part in. They
are checked, with the recipe's real values, when a host runs the recipe. The
other checks of the same resource and of the other resources are made, whatever
field they concern: an empty `owner`, `content` together with `source`, a secret
reference, a conflict between two literal paths or names. So is a field that
fails whatever the variables hold, such as a second, undeclared variable in the
same path, a fact, a sensitive value or a variable of another type. Text output shows `SKIP   recipe
not run: --limit leaves no host for it` under the recipe, the resolution keeps
the bundle order, and JSON marks the recipe in `resolution` with `excluded_by:
"limit"`. `validate` lists it as `skip` (text) or with `excluded_by` and null
counts (JSON). Without `--limit` every recipe is checked as before.

Two things follow from "no value is applied". The type of a value in a layer
that every recipe sees (the common `vars`, the selected hosts' layers) is still
checked against the skipped recipe's declaration, as without `--limit` (an
integer variable given a string is exit 2). And the check of a field that
references a variable judges only what holds for any value: a failure that
depends on a value is left to the time a host runs the recipe. It does so with
a neutral value of each variable's declared type (and every combination of the
booleans the field names, up to 8), so an expression whose short circuit is
decided by a comparison, such as `vars.x == 'a' || vars.s` (an operand of `||`
must be a boolean), can be refused although a value of `x` would make it
valid. This applies only to a recipe that already fails with its own defaults;
a recipe that freezes with them is never refused, and the refusal is never a
leak of a value. Give the variable a default that freezes, or avoid building
an identifier (a path, a name, a `source`) from such an expression.

With `--vars-file`, what concerns the structure is checked for the whole file
and inventory as before (syntax, schema, that every `groups` and `hosts` key
exists, the common `vars`, and the refusal to set a sensitive variable in any
layer, even for a host left out: this ban takes precedence over "a host that
is left out does not stop the run"). What concerns a host is checked for the
hosts that run: their own values, the values of their groups, group conflicts
that affect them. A wrong value that only a host left out would receive does
not stop the run, and neither does a misspelled variable name in the layer of
a host that is left out (the value is never used or printed). Without
`--limit` every layer is checked, as before.

What `--limit` does not cover, by design:

- The check that two hosts do not resolve to the same address and port
  compares only the hosts that run.
- An `audit --limit` that exits 0 says nothing about the hosts left out; it is
  not a statement that the whole inventory is clean.
- `excluded_by` currently has the single value `"limit"`; ignore values you do
  not know, as with any new field.

The text output adds a `limit:` line and marks the hosts left out:

```text
== target resolution ==
limit: web01
recipe nginx (nginx.yaml)
  db01   SKIP   no matching target
  web01  MATCH  group:web
  web02  SKIP   excluded by --limit (matched: group:web)
  selected 1, excluded 2 (1 by --limit)
executions: 1 (1 recipe(s), 3 host(s))
```

### Bundles

A bundle runs several recipes as one invocation:

```yaml
# web-stack.yaml
version: 1
name: web-stack            # optional; defaults to the file name
recipes:                   # relative to this file
  - common.yaml
  - nginx.yaml
  - app.yaml
```

```sh
sinter validate web-stack.yaml
sinter apply web-stack.yaml --inventory hosts.yaml
```

Each recipe is resolved against its **own** `targets`: `common` on
`groups: [linux]` and `nginx` on `groups: [web]` give different host sets —
never "every recipe on every host". A recipe without `targets` fails the
whole bundle before anything runs. Every listed recipe must exist and
validate; a recipe may be listed once. Without an
inventory, each recipe runs in order on the one `--host` (or localhost).

### Nested bundles

An entry of `recipes` may itself be a bundle. When the bundle is loaded, before
any host is resolved, every nested bundle is expanded where it is listed (depth
first, in the declared order) into one ordered list of recipes, and the run
works on that list exactly as on a flat bundle: one plan sequence per host
across the sub-bundles, `--limit`, partial runs, backups and `recipe_vars`.

```yaml
# site/bundle.yaml
version: 1
name: site
recipes:
  - os                                  # a bundle directory: site/os/bundle.yaml
  - ../postgresql-pgdg17/bundle.yaml    # a bundle file, relative to this file
  - 90_backup.yaml                      # a recipe of this bundle
```

The same bundle in TOML (`bundle.toml`):

```toml
version = 1
name = "site"
recipes = ["os", "../postgresql-pgdg17/bundle.yaml", "90_backup.yaml"]
```

```text
$ sinter validate examples/bundles/site/bundle.yaml
ok: bundle site: 10 recipe(s) from 2 nested bundle(s)
  ok  os/10_sysctl: 1 resource(s), 0 handler(s), 0 var(s); targets: none
  ok  os/20_motd: 1 resource(s), 0 handler(s), 0 var(s); targets: none
  ok  postgresql-pgdg17/01_repository: 3 resource(s), 0 handler(s), 0 var(s); targets: none
  ...
  ok  90_backup: 1 resource(s), 0 handler(s), 0 var(s); targets: none
```

- **Paths.** Each entry is relative to the bundle file that lists it (absolute
  paths are allowed). A directory is listed only by a name without an
  extension (`os`, `sub/os`) and must hold exactly one `bundle.yaml`,
  `bundle.yml` or `bundle.toml`, as on the command line; `./os` or `../os`
  is refused: list the bundle file instead.
- **Labels.** A recipe of the top bundle keeps its label (its file name
  without the extension). A recipe of a nested bundle is labelled
  `<bundle>/<file stem>`, where `<bundle>` is the nested bundle's `name`
  (default: its file name without the extension, or the directory's name for
  a bundle directory); deeper levels are joined with `/` (`os/net/10_hosts`).
  The top bundle's name is never part of a label. Labels appear in the text
  output and as `recipe` in JSON.
- **Naming recipes** (`--skip-recipe`, `--skip-resource recipe/id`,
  `recipe_vars` keys): the full label always works. A bare file stem
  (`03_package`) works as long as exactly one recipe of the run has it;
  when several have it, Sinter refuses and lists their full labels.
  `--skip-recipe <bundle label>` (`--skip-recipe os`) excludes every recipe of
  that nested bundle. `--skip-resource os/net/10_hosts/h1` is split at the last
  `/` (resource ids never contain `/`).
- **Refused, exit 2, before anything runs:** a cycle (the message names the
  chain, `site.yaml -> os/bundle.yaml -> site.yaml`; symbolic links and other
  spellings of a path cannot hide it), the same recipe or the same nested
  bundle reached twice anywhere in the expansion (both chains are named;
  nothing is de-duplicated silently), more than 8 bundle levels below the top
  bundle, more than 256 recipes in total, more than 64 entries in one bundle.
- A nested bundle has no `targets` and no `vars`, like any bundle; with an
  inventory every recipe is resolved against its own `targets`.

### Execution and failures

- Executions are (recipe, host) pairs: recipes in bundle order, hosts in name
  order. They run one at a time.
- `plan` and `audit` are read-only and attempt every execution.
- `plan` treats a bundle as one sequence per host: what an earlier recipe
  plans to change on a host is taken into account when a later recipe is
  planned for that same host. A parent directory an earlier recipe creates,
  an account an earlier `user`/`group` resource or a package's
  [`creates_accounts`](/en/reference/resources/package/#accounts-a-package-creates)
  creates, and a service unit that is not found while an earlier recipe plans
  to install a package are reported as **decided at apply** (with the earlier
  resource and its recipe named) instead of failing the plan. So a whole
  bundle can be planned on a host nothing is applied to yet. This only applies
  when the earlier resource is planned to change and the missing thing really
  is missing; nothing is carried between hosts, and `apply` re-checks
  everything on the real host.
- `audit` of a bundle that is not applied yet reports drift (exit 7): a
  missing file, directory, account, unit or package is a difference from the
  desired state, and each resource is checked on its own. Only what cannot be
  observed (permission denied, a failed or incomplete lookup, a lost
  connection) is an error (exit 6).
- `apply` is fail-fast: the first execution that exits non-zero, for any
  reason (2 validation, 3 connection, 4 plan, 5 backup or apply failure,
  6 indeterminate), stops the sequence. That execution keeps its own result
  or error; every later execution — later hosts of the same recipe and all
  later recipes — is reported `not_run` (reason names the failed execution),
  is never contacted, and runs neither backups nor resources. Earlier
  executions keep their results; nothing is rolled back.
- The exit code is the most severe code among executions that ran, in the
  order 6, 5, 4, 3, 2, 7, 8, 0 (8 applies only to strict audit; `not_run` contributes none). A partial failure
  never exits 0. The summary line counts `exit 0`, `non-zero` and `not run`.
- Text output prints `== <recipe> @ <host> (<user>@<address>:<port>) ==`
  before each execution's normal report and an `== executions ==` summary at
  the end. From v1.24.0 `plan` and `apply` list there only the executions that
  failed or did not run, all of them with `-d`.
- To change one host first and check its service before the others, see
  [Apply to several hosts in stages](/en/guides/staged-apply/).

### Host and group variables

*Available from v1.6.0.*

`--vars-file <PATH>` sets the variables that recipes declare under `vars` to
other values: for the whole run, for the hosts of an inventory group, or for
one host. The recipes stay unchanged; the file only replaces the `value` of
declared variables. `plan`, `apply` and `audit` take it.

```yaml
# vars.yaml
version: 1
vars:              # every host of this run
  log_level: info
groups:            # hosts that belong to the inventory group
  web:
    listen_port: 8080
hosts:             # one host; wins over vars and groups
  web02:
    site_name: shop
    listen_port: 8081
```

```yaml
# site.yaml
version: 1
targets:
  groups: [web]
vars:
  site_name:   { value: example }
  listen_port: { value: 80 }
  log_level:   { value: warn }
resources:
  - id: site-conf
    type: file
    with:
      path: /etc/myapp/site.conf
      mode: "0644"
      content: |
        name={{ vars.site_name }}
        port={{ vars.listen_port }}
        log={{ vars.log_level }}
```

```sh
sinter plan  site.yaml --inventory hosts.yaml --vars-file vars.yaml
sinter apply site.yaml --inventory hosts.yaml --vars-file vars.yaml
```

With the `hosts.yaml` above, `web01` gets `name=example`, `port=8080` and
`log=info`; `web02` gets `name=shop`, `port=8081` and `log=info`. The same
file in TOML:

```toml
# vars.toml
version = 1

[vars]
log_level = "info"

[groups.web]
listen_port = 8080

[hosts.web02]
site_name = "shop"
listen_port = 8081
```

**File format**

- YAML (`.yaml`, `.yml`) or TOML (`.toml`), UTF-8, at most 1 MiB.
- `version: 1` is required. The only other top-level keys are `vars`,
  `groups` and `hosts`, each optional. `vars` maps variable names to values;
  `groups` and `hosts` map a group or host name to such a map. Leave a layer
  out or write `{}`: a YAML key with nothing after it (`vars:`) is an error.
- Values are literals: strings, numbers, booleans, lists and maps. A
  variable's value may not be `null` (elements inside a list or map are not
  checked), and `{{ ... }}` in a value is plain text, not an expression.
- Variable names use ASCII letters, digits and `_`, at most 128 characters.
  A recipe variable with another character in its name, such as `-`, cannot
  be set from the file.
- Group and host names follow the inventory name rules: ASCII letters,
  digits, `.`, `_` and `-`, starting with a letter or digit, at most 64
  characters.

**Several files**

*From v1.10.0.* `--vars-file` may be repeated, and a
[project file](#project-file) can list `vars_files`. The project's come first, then the command
line's, in order, and a later file wins. With `recipe_vars` (from v1.12.0) each recipe has its own
files instead; see [Project file](#project-file). Each layer (`vars`, `groups.<g>`, `hosts.<h>`) is merged by
variable name, then the precedence below applies, so a host value of an earlier file still beats a
common value of a later one. A variable's value is replaced whole: a map or list is never merged with
an earlier one.

**Precedence**

For each host and variable: the recipe's `value` < `vars` < `groups` <
`hosts`.

- A host takes the values of every inventory group it belongs to, whichever
  `targets` selected it.
- Two groups of a selected host that give the same variable different values
  stop the run. For example, if `web02` were also in a group `eu` that sets
  another `log_level`:
  `hosts.web02: variable log_level is given different values by groups eu, web; set it in hosts.web02 to decide`.
  Setting the variable under `hosts.<host>` resolves it. Groups that give the
  same value do not conflict.

**What the file may set**

- A variable no recipe of the run declares (for a bundle, any of its recipes,
  includes counted) is a warning, since a file shared between recipes holds such
  names, and `--strict-vars` or `strict_vars: true` makes it an error, as it always was
  up to v1.9.0. A variable another recipe in the project's `recipe_paths` declares is
  accepted without a word, since only the names are read. A name that can only be a typo
  of a declared one (`app_prot` for `app_port`: two neighbouring letters swapped, or only
  the case differs) is an error and names the likely variable. A name one or two edits
  away stays a warning with `did you mean`, because `db_port` and `db_host` are that close
  and real: mark a variable that must be set `required: true`. In a bundle, a value applies only to the recipes that declare that
  variable.
- A variable declared `required: true` needs a value from a variables file for every
  host that runs the recipe, or the run stops before contacting anything.
- A value must have the type of the declared value: string, integer, float,
  boolean, list and map are different types (`8080` is not `"8080"`, `1` is
  not `1.0`). Only the outer type is checked, not list or map elements.
- A variable declared `sensitive: true` cannot be set from the file; this is
  an error. The file is plain text: never put secrets in it; use
  [secrets](/en/reference/secrets/) instead.
- With `--inventory`, every group under `groups` and every host under `hosts`
  must exist in the inventory, including hosts this run does not select.

**One host or the local machine**

- `groups` needs `--inventory`. With `--host`, or without a host (local
  run), a file with a non-empty `groups` layer is refused. A one-host
  inventory gives a single host its groups.
- `hosts.<name>` applies when `<name>` is exactly the `--host` value, or
  `localhost` for a local run. Other `hosts` entries are checked but not
  applied.

**Checks before any connection**

Every selected host is checked before any host is contacted: the file, its
values against the recipes, and every recipe with each host's values. If
anything fails, `plan`, `apply` and `audit` (and `validate --vars-file`) exit 2
and list the problems on standard error, ending with
`variables: the static checks failed (problems listed above); no host was contacted`.
`ssh -G` is not run, nothing connects, and with `--format json` standard
output is empty.

- Problems are reported in stages. A file that cannot be read or does not
  follow the format is reported first; the checks of its values against the
  recipes, and then the checks of each recipe with each host's values, run
  only after the earlier stage passes. These two later stages list at most 50
  problems, then a count.
- Messages never show a value from the file. A syntax error gives only the
  line and column, when the parser provides them
  (`YAML syntax error at line 2, column 20; the content is not shown`).
  Some YAML errors (a duplicate key, an anchor, alias or merge key, an
  unsupported tag, an out-of-range number, several documents) and TOML dates
  or non-finite numbers give no position. The YAML core tags, written with
  the default `!!` handle, are accepted on a value of their kind: `!!str`,
  `!!int`, `!!float`, `!!bool` and `!!null` on a single value, `!!seq` on a
  list and `!!map` on a map (a variable's value still may not be `null`).
  Any other tag, a core tag on another kind of value, or a value its tag does
  not accept is an error.
- A recipe check that fails because of a value from the file names the
  field (or the check), the variables and their layer, but not the value:
  `recipe <recipe> @ <hosts>: <id>: <type> static check failed: field <field>; it depends on variables from the variables file: <variable> (<layer>); the value is withheld`.
- Variable, group and host names are shown. Never write a value where a name
  belongs.
- The recipes are checked with the values each execution receives. A
  default that would fail on its own, such as a placeholder path, is
  accepted when every execution overrides it; `validate` without
  `--vars-file`, which uses the recipe's own values, still reports it. Failures that can only happen while
  running (facts and registers, template rendering, secrets, the connection)
  are not part of these checks and occur per execution as before.

**After the checks pass**

- The values are ordinary, non-sensitive values: they appear in plan diffs,
  results and error messages like any value written in a recipe. The output
  does not say which layer a value came from.
- For a `file` resource whose target file does not exist yet, `plan` shows
  only its size (`current: absent`, `desired: 32 bytes` for `web01` above),
  not its content, so the values a host receives are not visible there. A
  change to an existing text file (UTF-8, up to 256 KiB, not sensitive) is
  shown as a line diff.

**Other commands**

- `validate --vars-file` rejects an invalid `--host` value (a space, `user@host`)
  with exit 2, as `plan` does.
- `validate` without `--vars-file` ignores every target option and checks the
  recipe with its own values. With `--vars-file` it runs these same checks and
  contacts no host (see [validate](#validate)).
- `--vars-file` may be given once. `sinter mcp` has no variables file.
- A file with only `version: 1` changes no value or result; only the way
  some static recipe errors are reported differs (a `recipe <recipe> @ <host>:`
  prefix, the final `variables: ...` line and, in a bundle, their order).

### Environments and command-line variables

*From v1.18.0.* A project file may declare environments; each one is a
variables file and is bound to its inventory:

```text
# sinter.yaml
version: 1
recipe_paths: [./recipes]
environments:
  dir: ./environments          # default
  names: [dev, prod]
  common: common               # optional: environments/common.yaml for every environment
  bind:
    dev:  { inventory: ./inventories/dev.yaml }
    prod: { inventory: ./inventories/prod.yaml }
```

```sh
sinter plan  site --env prod
sinter apply site @web --env prod --var app_port=8081
sinter vars explain site --env prod [--format json]
```

- With `environments`, plan, apply, audit, validate and `vars explain` need
  `--env` (`environment_required`, exit 2). There is no default environment
  and nothing falls back to one; only that environment's file and the common
  file are read. An unknown name is `environment_unknown`; `--env` without
  `environments` (or with `--no-config`) is `environment_not_configured`.
- Every name needs `bind.<name>.inventory` (`environment_unbound`). The
  environment selects that inventory: another `--inventory` is
  `environment_inventory_mismatch`, `--host` is `environment_host_refused`.
  `environments` and a top-level `inventory` exclude each other.
- Precedence, lowest first: the recipe default, a bundle's `vars`, the
  environment's common file, the environment's file, `vars_files` (or the
  recipe's `recipe_vars`), `--vars-file`, `--var`. Inside the files the
  layers of [Host and group variables](#host-and-group-variables) apply.
  Values are replaced whole.
- A later file may not override a value an environment file gives, in any
  layer: exit 2 `environment_value_shadowed` (no value is shown). Write a
  per-host value in the environment file's own `hosts`. `--var` may override
  it.
- `--var NAME=VALUE`: one YAML literal of exactly the declared type
  (`--var port=8080` is an integer, `--var 'name="8080"'` a string; null and
  empty values are refused). Undeclared names (whatever `strict_vars` says),
  sensitive variables and a name given twice are exit 2; at most 64 options
  of at most 64 KiB. No diagnostic shows the value. Command lines end up in
  shell history: never pass secrets.
- A bundle may hold `vars:` with defaults for variables its recipes declare
  (an undeclared name, another type or a sensitive variable is exit 2).
- `vars.environment` holds the `--env` name. The name `environment` is
  reserved: a recipe declaring it is `reserved_variable_name`, a file or
  `--var` giving it is `environment_reserved`. Without `--env` it is absent:
  `defined(vars.environment)` is false, `vars.environment ?? "none"` gives
  the default, and an unguarded use is an error (`absent_unguarded`): in a
  field that is fixed before contact (such as `path`) the run stops before
  any host is contacted; in a field evaluated while the run executes (such
  as `content`) it stops when that resource is evaluated, after the host was
  contacted.
- `sinter vars explain` runs the checks plan runs before it contacts a host
  and shows, per recipe and host, each variable's value (`<redacted>` when
  sensitive), type, layer, file with SHA-256 and the layers it overrides.
  Nothing is contacted.
- With `--env`, `--var` or `--expect-vars-digest`, plan, apply, audit and
  validate print `vars: environment <e>, <n> variable(s), digest
  sha256:<hex>` and add `variables` to the JSON (layers and files, no
  values). `apply --expect-vars-digest <hex>` stops before contact with
  `vars_digest_mismatch` when the resolution differs. Every local approval
  (with or without these options) binds the environment and every resolved
  value: `apply --approval` with other values or another environment is
  exit 2 `approval_vars_mismatch` before contact, and the approval stays
  unused.

## Project file

*From v1.10.0.* A project file holds what you would otherwise repeat on every
command line, so that `sinter apply moge.yaml web01` works from your project directory
wherever the recipe is.

```text
# sinter.yaml
version: 1
recipe_paths:              # directories searched for a bare recipe name
  - /opt/sinter/recipes
  - ./recipes
inventory: ./hosts.yaml
vars_files:                # lowest precedence first
  - ./vars/common.yaml
  - ./vars/production.yaml
backup:
  directory: /var/backups/sinter   # a path on each target
  timestamp: false         # optional: a directory per host (v1.23.0)
default_target: "@web"     # optional
allow_implicit_apply: false
strict_vars: false
approval:
  mode: confirm            # optional: how an approval is given (v1.24.0)
```

Every field but `version` is optional. Relative paths are relative to the file, and `~` and
environment variables are not expanded.

- **Where it is read from.** `--config PATH`, or `sinter.yaml`, `.yml` or `.toml` in the
  current directory. Parent directories, the recipe's directory and the home directory are never
  searched. `--no-config` ignores it. `mcp` and `secrets` never read it. Without one, nothing
  changes. From a subdirectory, a project file above is not read and a note says so. A recipe
  called `sinter.yaml` in the current directory is read as the project file and refused: rename
  it, or use `--no-config`.
- **`approval.mode`.** *From v1.24.0.* `strict`, `short`, `confirm` or `auto`: how
  [an approval is given](#how-an-approval-is-given) by `apply` and `approve` in this directory. It
  goes before your own settings file; `--mode` goes before it. With `auto` nobody is asked, so read
  the project file of a repository from somebody else first. Sinter up to v1.23.0 refuses a file
  with this field.
- **What is refused.** A file found in the current directory is held to the rules of a detected
  inventory: exactly one, not a symbolic link, file and directory owned by you or root and not
  writable by group or others. So is every file a project file names (a recipe found by search,
  `inventory`, `vars_files`), however the project file was found. The inventory it names may not
  set `known_hosts` or a relative `identity_files`, as a detected one may not: name those with
  `--known-hosts` or `--inventory`. A bad project file is exit 2, it never means "no project".
- **Which recipe.** A single recipe is named with its extension (`nginx.yaml`), and no extension is
  ever added to it. A path that exists is used as given. A bare name is looked for in
  `recipe_paths` and the current directory; two different files are exit 2, and `./name` or a full
  path settles it. From v1.11.0, when that finds nothing: a bundle can be
  named by its directory (`sinter plan 02_moge web01`, holding one `bundle.yaml`, `bundle.yml` or
  `bundle.toml`; `02_moge.yaml` is never an alias for it), in the current directory also without a
  project file; and `recipe_paths` is searched below, at most 6 levels and 20,000 entries, where
  `security/ssh.yaml` or `common/02_moge` matches the end of a path. Every match is a candidate: two
  are exit 2 listing all, none is exit 2, and a tree beyond the limits or a directory that cannot be
  read stops the search. No other recipe is tried. The file used is shown first (`recipe: ...`), and
  JSON adds `match` and `query` to `resolved.recipe`. A bundle's `recipes` stay relative to the
  bundle.
- **Which inventory.** `--inventory`, else the project's `inventory`, else, for a selector, the
  detected one; a recipe found by name (through `recipe_paths`, or a bundle directory) adds no place
  to look.
- **Which hosts**, strongest first: `--host`; a selector; `--inventory` or the project's `inventory`
  with the recipes' `targets` (and `--limit`); `default_target`; the local target, only when the
  project names no inventory and no default target. `--host` turns the project's hosts off for that
  command. **No failure falls back to the local target.** To run locally in such a directory, use
  `--no-config`.
- **`apply` naming no host.** An `apply` with no `--host`, selector, `--limit` or `--inventory` that would
  reach hosts through the project's `inventory` or `default_target` is refused (exit 2) unless the file
  also says `allow_implicit_apply: true`. `plan`, `audit` and `validate` go on. No prompt is added.
- **Variables files per recipe.** *From v1.12.0.* `recipe_vars` gives each recipe of a run its own
  variables files, so a recipe gets only the values written for it and a run does not warn about
  variables that belong to other recipes:

  ```text
  # sinter.yaml
  version: 1
  recipe_paths: [./recipes]
  recipe_vars:
    05_ssh:
      - vars/ssh_key.yaml
    20_web:
      - vars/common.yaml     # merged in order: a later file wins
      - vars/web.yaml
  ```

  A key is a recipe's label: its file name without the extension, the rule of `--skip-recipe`, for a
  recipe given alone or as a member of a bundle. A recipe of a [nested bundle](#nested-bundles) is
  named by its full label (`postgresql-pgdg17/03_package`) or by its stem while that is unique in the
  run; a stem several recipes share, a nested bundle's label and two keys for one recipe are refused. Each recipe gets exactly the files under its label,
  merged in the order listed, and the layer precedence below is unchanged; no file of one recipe
  reaches another, even when both declare the same variable. A recipe that is not listed runs with
  its defaults, and a key that names no recipe of the run is ignored and its files are not read. Only
  the files of the run's recipes are checked (the rules above) and read. `recipe_vars` is refused
  together with `vars_files` in the same file, and together with `--vars-file` (exit 2); two recipes
  of a run that share a label a key names are refused too. Each recipe's files are shown first
  (`vars: recipe 20_web: ...`, `vars: none for recipe 30_c (not listed in recipe_vars)`).

What is in effect is shown first (`config:`, `recipe:`, `inventory:`, `vars:`, `backup store:`), on
stderr with `--format json`, whose document has a `resolved` object. From v1.24.0 the text output of
`plan` and `apply` shows these lines with `-d`; without it only what Sinter chose itself: an inventory
or a recipe it found, and the `default_target`.

### Defaults for options

*Since v1.19.0.* A `defaults` map (TOML: a `[defaults]` table) sets a few
options you would otherwise repeat:

```text
# sinter.yaml
version: 1
inventory: ./hosts.yaml
defaults:
  user: deploy          # SSH login name
  port: 2222            # 1-65535
  no_ssh_config: true
  format: json          # text or json
  verbose: true
  strict_vars: true     # the same as the top-level strict_vars (keep one)
```

- **Only these six keys.** They apply to `validate`, `plan`, `apply`,
  `audit` and `vars explain` where the option exists. Anything that grants
  privilege, approves, names keys or host keys, selects hosts, an environment
  or a recipe, or loosens a check cannot be a default: `sudo`, `yes`,
  `approval`, `identity`, `known_hosts`, `host`, `limit`, `selector`, `env`,
  `var`, `vars_file` and the like are refused, each with what to use instead
  (`inventory` is the top-level field, `selector` is `default_target`). Any
  other key, a wrong type or value, or `strict_vars` both at the top level and
  in `defaults` is exit 2 before anything is read or contacted.
- **Precedence**, strongest first: the option on the command line (`-u`,
  `-p`, `--no-ssh-config`, `--format`, also `--format text`, `--verbose`,
  `--strict-vars`); for `user` and `port`, the inventory host's own `user` /
  `port`; `defaults`; the OpenSSH client configuration (`ssh -G`, unless
  `no_ssh_config`); built-in defaults. A project-wide default never overrides
  what the inventory says about one host.
- A boolean default can only switch an option on; there is no `--no-verbose`
  or similar. To run with the built-in values, use `--no-config` (it ignores
  the whole project file, defaults included).
- The defaults a run took are shown first, with the other settings (`plan` and
  `apply` from v1.24.0: with `-d`):
  `defaults: user=deploy, port=2222 (defaults of the project file; …)`, on
  stderr with `--format json`, where `resolved.defaults` holds them (string
  values) only when one is in effect.

## Partial runs

*From v1.10.0.* `--skip-recipe NAME` and `--skip-resource ID` may be repeated, on
`validate`, `plan`, `apply` and `audit`, with one meaning: what is excluded is not observed, changed
or reported as passed. `ID` is a resource id, a loop's base id or one instance (`id[2]`), or
`recipe/id` in a bundle. In a [nested bundle](#nested-bundles) `NAME` is a full label
(`os/20_motd`), a file stem one recipe alone has, or a nested bundle's label, which excludes every
recipe below it.

```text
$ sinter plan bundle.yaml --skip-recipe ssh-hardening --skip-resource nginx/extra
Included:
  nginx/config
  nginx/service
Excluded:
  ssh-hardening/*  SKIPPED_BY_USER
  nginx/extra      SKIPPED_BY_USER
Blocked dependencies:
  none
```

Exit 2 before `ssh -G` or any connection: a name that matches nothing; a recipe label two recipes
share, or an id several recipes have without `recipe/`; a handler id (a handler runs only when an
included resource notifies it); an included resource whose `depends_on` names an excluded one, since
nothing is excluded automatically; nothing left to run; and `--audit-policy strict`, which answers for
the whole recipe. An excluded recipe is still validated, and takes no backup.

Declared backups follow what runs. A recipe that runs without any exclusion takes every declared
backup, as always. In a recipe with excluded resources, a declared backup is left out only when
nothing that still runs can need it:

- a backup written with `resources: [id, ...]` (see
  [recipe format](/en/reference/recipe-format/#backup)) is taken exactly when one of those
  resources runs;
- any other backup is left out only if every resource that runs is a `file`, `template`,
  `directory`, `link` or `file_merge` that notifies no handler, has no `validate`, and whose path is
  neither the backup path, nor inside it, nor above it. A package, a command, a service, a plugin
  type, a resource with `validate` or one that notifies a handler can change any path, so with one
  of them running every such backup stays.

A backup that is left out is not copied, its store is not created and nothing about it is checked,
so a path only an excluded resource needs cannot stop the rest (a missing parent, no permission).
`plan` and `apply` choose the same backups. Output lists a left-out backup as `[skipped]`
(`status: "skipped"`, `reason: "SKIPPED_BY_USER"` in JSON). A backup that is still needed and fails
stops the apply before any resource runs, as before.

Exit codes do not change, so the exclusion is always visible: the list above comes first, a final
`PARTIAL_APPLY`, `PARTIAL_PLAN` or `PARTIAL_AUDIT` line ends the output, and JSON has `skips` with
`partial: true` and each excluded resource with its reason.

## Backups before apply

*Available from Sinter v1.1.0.*

A recipe may declare paths to copy on the target before `apply` changes
anything:

```yaml
version: 1
backup:
  paths:
    - /etc/ssh/sshd_config
    - /etc/nginx
resources:
  - id: nginx
    type: package
    with:
      name: nginx
      state: present
```

- *From v1.18.0.* `plan` and `apply` refuse, before contacting the target,
  a backup path that overlaps a known secret (exit 2, `backup_covers_secret`).
  *From v1.24.0* a single secret file can be [kept encrypted](#encrypted-backups)
  instead. Every other copy is plaintext, and the check is not a secret
  detector: make sure the declared paths hold no other secret (see the limits
  in [`backup`](/en/reference/recipe-format/#backup)).
- `validate` checks the declaration only. `plan` lists the paths
  (`BACKUP  <path> [planned]`, from v1.24.0 with `-d`) and copies nothing. `audit` ignores backups.
- `apply` copies every path before the first resource runs, into
  `/var/lib/sinter/backups/<host>/latest/<original path>` with `--sudo`, or
  below `~/.sinter/backups/` of the target user otherwise. (Up to v1.23.0 the
  default was `<run-id>/<original path>`.) With `timestamp: true` there is a
  directory per run: one `<run-id>` (`<UTC timestamp>-<random>`) is shared by all hosts of an
  invocation (suffixed `-<NN>-<recipe>` per recipe of a bundle); each host
  keeps its backup on itself, and only selected hosts are backed up.
- Files, directories (recursively) and symlinks (as links) are copied with
  mode, ACLs, ownership and timestamps preserved; other extended attributes
  and SELinux labels are best effort. A path that does not exist is recorded
  as `absent`. *From v1.14.1* this includes a path whose parent directory, or
  a directory above it, does not exist yet, so a `directory` resource of the
  same recipe can create it; up to v1.14.0 such a path stopped `apply` before
  any resource ran (exit 5). A missing directory is accepted only when every
  directory above it passes the usual checks: a parent that cannot be read,
  a symbolic link or a directory others can write still stops the backup.
- *From v1.10.0.* A path's `directory`, else the recipe's `backup.directory`, else
  the project file's, names another store: see [`backup`](/en/reference/recipe-format/#backup). It
  is a path **on each target**, and `plan` lists each path with its store. Only that directory is created (mode 0700); its parent must exist. It is checked like
  the default store: no symbolic link, no directory another account owns or others can write, not
  directly in `/tmp`, and it may not overlap a declared path. `plan` reports the same refusals.
- *From v1.10.0.* As root, a **regular file in another account's directory**, such
  as `/var/lib/pgsql/data/postgresql.conf` (owner `postgres`, mode 0600, directory mode 0700), is read as that
  account and written by root into the private run directory, keeping owner, group, mode, times and
  ACL. Refused: a directory there, a symbolic link, a file owned by anyone else, a file with several
  hard links, a setuid or setgid file, a file over 1 GiB, a file that changes while it is read,
  anything directly in `/tmp`, and a declared directory owned by another account (`cp -a` accepted that
  up to v1.9.0). Declared paths that overlap are refused for every recipe, in every phase. Other extended attributes and SELinux labels are not copied.
  **This is not a database backup:** to back up a live PostgreSQL data directory, use PostgreSQL's
  own tools.
- If any backup fails, apply stops before any resource runs (exit 5) and the
  error names the partial run directory, which is kept.
- Backup content never appears in output. Sinter never restores a backup on its
  own, and never rotates or deletes one: a backup is not a rollback. To put a
  file back yourself, use [`sinter backup restore`](#list-and-restore-backups).

### A directory per host, and each state kept once

`backup.timestamp` (from v1.23.0) chooses how a store is laid out. The copies
stay on the managed host in every case; nothing is collected on the
controller.

| `timestamp` | A copy of `/etc/ssh/sshd_config` of host `web01` |
|---|---|
| not written, or `false` | `<store>/web01/latest/etc/ssh/sshd_config`: each state once (**the default from v1.24.0**) |
| `true` | `<store>/web01/<run-id>/etc/ssh/sshd_config`: a dated directory per run, under the host's name |

```yaml
backup:
  directory: /data/backups/sinter
  paths:
    - /etc/ssh/sshd_config
```

**Changed in v1.24.0.** Without `timestamp`, v1.23.0 and earlier made a directory per run
(`<store>/<run-id>/…`). Now each state is kept once below
`<store>/<host>/latest/`. Write `timestamp: true` to have a directory per run
(`<store>/<host>/<run-id>/…`). What v1.23.0 wrote with `timestamp: false`
(`<store>/<host>/<path>`, without `latest`) also stays where it is; the first
run of v1.24.0 starts `latest/` with a new copy. No older backup is moved,
changed or deleted, and `sinter backup list` and `restore` read all of them.
Scripts that look for copies by path must be adapted.

By default, or with `timestamp: false`:

- The copy under the original name is **always the newest one**. When the
  file has changed, the copy that was the newest gets a date (UTC, when it was
  replaced) and stays:

  ```text
  /data/backups/sinter/web01/latest/etc/ssh/sshd_config                    newest
  /data/backups/sinter/web01/latest/etc/ssh/sshd_config.20261224-190000Z   older
  ```

- When nothing has changed, no copy is added, however often you run `apply`.
- Compared are type, content, size, mode, owner, group, ACL and other extended
  attributes, the modification time of files, the targets of links, and which
  entries a directory has. The access time, and the modification time of a
  directory itself, do not count. The comparison runs on the managed host.
- When Sinter cannot tell that two copies are the same, it keeps both and
  says so.
- Older copies are never deleted or overwritten. Two within one second get
  `-2`, `-3` and so on.
- A copy counts only when it is complete. If a copy fails, or the run is
  killed, the newest good one stays where it was and `apply` stops before the
  first change. A source that no longer exists leaves its copies alone.
- Two runs at the same time wait for each other, and an earlier copy never
  replaces a later one.

The host's name is the inventory name, else the `--host` value, or `localhost`.
A name that is not a plain file name (letters, digits, `.`, `_`, `-`) is
replaced by a safe one with a short digest. The directory remembers the machine
it belongs to (`.sinter-host`), so another machine of the same name is refused
instead of mixed in; a clone with the same `machine-id` cannot be told apart.
Names beginning with `.sinter-` in that directory are Sinter's own.

A path whose copy would have the name of another copy is refused, for example
when `/etc/app` was backed up as a directory and now `/etc/app/x` is declared,
also by another recipe. Use another `directory` for it, or `timestamp: true`. **Existing backups are never moved, changed or
deleted**, also when you change `timestamp`.

`plan` shows the place without making anything, and the summary at the end
lists what happened:

| Word | Meaning |
|------|---------|
| `BACKED UP` | The first copy (with a directory per run: a copy). |
| `UPDATED` | A new copy; the one before has a date now, shown under `Previous backup`. |
| `UNCHANGED` | The same as the newest copy; nothing added. |
| `ABSENT` | The path does not exist. |
| `FAILED` / `SKIPPED` | Not copied; see the message. |

Sinter does not delete old copies. To make room, look at what is there and
remove what you do not need yourself.

### Encrypted backups

*From v1.24.0.* Name one or more age public keys, and secret files can be
backed up too. Only encrypted copies of them are written:

```yaml
backup:
  recipients:
    - age1...                       # public keys only (sinter secrets keygen)
  paths:
    - /etc/ssh/sshd_config          # an ordinary copy
    - /etc/pki/tls/private/web.key  # encrypted: web.key.age
    - path: /etc/app/settings.ini
      encrypt: true                 # encrypted because you say so
```

- `recipients` can also be in the project file; the recipe's list goes first.
- A path is encrypted when it is exactly a file that this run writes as a
  secret, when it is a file Sinter knows as a secret by its name (or, for a
  `.pem`, by its content), or when it says `encrypt: true`. `plan` and the
  summary say `(encrypted)`.
- Without `recipients` such a path is refused. It is never copied in
  plaintext instead.
- Still refused: a directory with a secret in it (name the file itself),
  links and other things that are not regular files, a file in another account's directory, a file above 16 MiB. A secret
  that another recipe on the same host writes needs `encrypt: true`.
- The controller reads the file over the connection, encrypts it in memory and
  sends only the encrypted copy back. No private key is needed for a backup,
  and none is sent to the host. **Keep the private key safe and apart: without
  it the copies cannot be read.**
- The copy has the owner, mode, times, ACL and other attributes of the source,
  and `age -d` alone gives the content back.
- Unchanged is decided without the content: the same inode, change time, size
  and recipients. Writing the same content again therefore keeps another copy.
  An administrator who sets the clock back can hide a change.
- A plaintext copy made earlier of a file that is encrypted now is named in a
  note and not deleted. Decide yourself whether to remove it.

#### Which files need encryption

An important file is not a secret one. Encryption is for files whose content
must not be read:

| Files | Backup |
|---|---|
| `/etc/sudoers`, `/etc/sudoers.d/*`, `sshd_config`, `/etc/passwd`, `/etc/group`, `/etc/pam.d/*`, `/etc/fstab`, `/etc/crypttab`, nftables and firewalld files | ordinary copy; no `sensitive`, no `recipients` |
| `/etc/security`, `/etc/security/opasswd` | plain while `opasswd` is absent or empty; else declare the file with `recipients` |
| `/etc/shadow`, `/etc/gshadow`, SSH and TLS private keys, a file a resource writes as `sensitive` | encrypted, needs `recipients`; declare exactly the file |

A directory is copied without encryption, so `/etc` and `/etc/ssh` are always
refused, `/etc/security` where `opasswd` holds something, and `/etc/sudoers.d`
only when a resource writes a file in it as a secret.

#### Limits of backups

- Sinter knows a secret by its path, by what a resource says about it and, for
  `.pem` and `.pub`, by its content. A password in a file with an ordinary name
  is not found: say `encrypt: true` for that file.
- A directory is never encrypted as a whole. Declare the secret files in it one
  by one.
- An encrypted copy is compared by the state of the source, not by its content,
  so the same content written again keeps one more copy.
- Runs that use the same store at the same time wait for each other, up to 120
  seconds; then the backup fails and nothing is changed.

### List and restore backups

*From v1.24.0.*

```bash
sinter backup list web01 --sudo                     # every copy of this host
sinter backup list web01 --sudo --path /etc/ssh/sshd_config
sinter backup restore /etc/ssh/sshd_config web01 --sudo
sinter backup restore /etc/ssh/sshd_config web01 --sudo \
  --from /var/lib/sinter/backups/web01/latest/etc/ssh/sshd_config.20261224-190000Z
```

The host is an inventory name, `--host H`, or `--local` for this machine. The
connection options are those of `plan`. The store is that of the project file,
else the default one; for a store that a recipe names, give `--store`. `list`
only reads, and shows no content.

`restore` puts **one file or symbolic link** back, with its owner, mode, times,
ACL and other attributes. The SELinux label is not taken from the copy: a file that exists keeps
its label, a missing one gets the type of the policy (*v1.25.0+*). Without `--from` it takes the newest copy below
`latest/`. `--from` names any copy on the host, of any layout, also those of
earlier versions. A directory is not restored; the message gives the `cp -a`
command.

- It shows the copy, the present file and where that will be kept, then asks.
  How it asks is the approval mode: `--mode`, else the mode you configured,
  else `confirm`. `confirm` asks `[y/N]`, and for a file that can cut the
  connection or the login (sshd, firewall, network, sudo, PAM, accounts) for a
  4-character code. `auto` asks nothing and is the only mode that works without
  a terminal; the others stop at once.
- The present file is backed up first, so the same command goes back again.
  `--no-backup` leaves that out: the present file is then lost. When you
  answer no, nothing is changed and the exit code is 2.
- To take one file out of the copy of a directory, name it with `--from`
  (`.../latest/etc/nginx/nginx.conf`). When the copy is in another store, name
  that store with `--store`.
- An encrypted copy needs your identity file: `--age-identity`, else
  `SINTER_IDENTITY`, else the default identity. It is decrypted in memory on the
  controller. The present file is then kept encrypted, which needs
  `--recipient` or the project file's `recipients`.
- The new file is prepared and checked beside the old one, then replaces it in
  one step. If anything fails before that, the present file is as it was.
- A sudoers file is checked with `visudo -cf`, an sshd_config file with
  `sshd -t`, alone and together with the rest of the configuration, before
  anything changes. A sudoers file that takes `sudo` away from the account you
  connect with is put back at once. Without the program, or with an `include`
  that cannot be followed, the restore is refused. `-d` shows which checks ran,
  `-dd` their commands and results. Other files have no check; restore account
  files (`passwd`, `shadow`, `group`, `gshadow`) only as a matching set; Sinter
  restores one file at a time and does not check that they fit together.
- The sudoers check runs for `/etc/sudoers` and `/etc/sudoers.d/*`. A file
  elsewhere that your sudoers includes is read in that check, but is restored
  like any other file, without a check of its own. When the host loses power, or the process is killed, in the moment
  between the replacement and the last check, the new file stays. It is valid
  for `visudo`, but the access of your account was not checked. If `sudo` no
  longer works, see [below](#if-sudo-does-not-work-after-a-restore).
- From v1.25.0 it takes the [lock of the host](#the-host-lock-of-apply) after your answer and
  before the first change, with the options `--host-lock-wait` and `--allow-no-host-lock`.
- **No service is reloaded or restarted.** Do that yourself, and correct the
  recipe too: the next `apply` writes what the recipe says.
- Without a terminal: `sinter backup restore PATH HOST --mode auto`. With
  `--format json` the result is JSON (`sinter-backup-restore/1`,
  `sinter-backup-list/1`).

It is not available over MCP or the Tunnel.

#### If sudo does not work after a restore

Keep a second root session open while you restore sudoers. Without one, use the
console of the machine or its rescue mode, as root:

```bash
ls -d /etc/.sinter-stage.* /etc/sudoers.d/.sinter-stage.*   # left only by an interrupted restore
ls /var/lib/sinter/backups/HOST/latest/etc/                 # or the store you use
cp -a /var/lib/sinter/backups/HOST/latest/etc/sudoers /etc/sudoers
visudo -c
```

An interrupted restore leaves the file that was there before as `previous` in
the `.sinter-stage.*` directory. The same file is also the newest copy in the
backup store, unless you used `--no-backup`. When `visudo -c` accepts the
configuration and `sudo` works again, remove the `.sinter-stage.*` directory.

## Terminal colors

*Available from Sinter v1.1.0.*

Text output colors status words (`ok`/`PASS`/`success` green,
`CHANGED`/`WILL CHANGE`/`POSSIBLE`/`DRIFT`/`blocked` yellow,
`FAILED`/`ERROR`/`INDET` and error messages red, `BACKUP` cyan; up to v1.22.0
`CHANGED` was green) only when the stream is a terminal. Pipes, redirects and CI
logs get plain text; `NO_COLOR` (any non-empty value) and `TERM=dumb` turn
color off. `--format json` output never contains color codes.

## Progress output

*Available since v1.3.0.*

While `plan`, `apply` and `audit` run, Sinter can show where it is. Progress is
written to **standard error** only: it never touches standard output, the report,
the JSON document or the exit code, and it is best effort (if progress cannot be
written, the run goes on without it). `validate`, `secrets` and `mcp` never print
progress.

| Situation | Progress |
|-----------|----------|
| Text output, stderr is a terminal, `TERM` is not `dumb` | **Transient line** (automatic) |
| Text output, stderr is not a terminal (pipe, redirect, CI log) | Off |
| Text output, `TERM=dumb` | Off |
| `SINTER_PROGRESS=plain`, text output | **Plain lines**, on any stderr |
| `--format json` | Always off |
| The recipe references an encrypted secret | Always off |

Precedence, strongest first:

1. `--format json` and recipes that reference secrets get no progress, whatever
   else is set.
2. `SINTER_PROGRESS=plain` selects plain lines, even on a terminal and even with
   `TERM=dumb`; it replaces the transient line there rather than adding to it.
3. Otherwise a terminal gets the transient line and everything else gets nothing.

A run that does not set `SINTER_PROGRESS` prints exactly what it printed before
progress existed, except on an interactive terminal, where the transient line
appears while the command runs and is gone when it ends.

### SINTER_PROGRESS

`SINTER_PROGRESS=plain` is the only way to ask for plain lines; there is no command-line
flag and no configuration setting. Only the exact value `plain` has an effect.
Any other value (`Plain`, `PLAIN`, `1`, `auto`, `off`, an empty string, `plain `
with a trailing space) is ignored without a warning, as if the variable were
unset. There is no value that turns progress off; to hide the transient line,
set `TERM=dumb` for that run or redirect stderr.

### Transient line (terminal)

One line on stderr, overwritten in place and erased when the run ends, so the
output that remains (the report on stdout, any `sinter:` error line) is exactly
what it would be without progress:

```text
resolve 0/3
connect
backup 1/2
apply 17/42 package:nginx 8s
handlers 0/1 handler:reload-nginx
```

- The first word is the stage: `resolve` (while Sinter asks the OpenSSH client
  for a host's configuration; not shown for localhost or with
  `--no-ssh-config`), `connect`, `backup`, the command itself (`plan`, `apply`
  or `audit`) for the resources, and `handlers`.
- `17/42` is the number of items that have finished out of the number that
  exist. It is a count, not a percentage, and there is no time-remaining
  estimate. A stage without a known total (`connect`) shows no count.
- `package:nginx` is the resource type and the recipe `id` of the item being
  processed.
- The time (`8s`, `2m05s`, `1h02m`) appears only after nothing has changed for a
  few seconds. It is the time since Sinter last moved on to a new item or
  stage. It is **not** the total run time, and it starts over with every item.
- A stage that ends badly says so (`apply 5/5 failed`, `indeterminate`); the
  count alone never means success.
- The line is cut to fit the terminal width, shortening the item first. When
  the width cannot be determined, 60 columns are assumed. If even the stage
  label and the counter do not fit, the counter is dropped before the `failed` or
  `indeterminate` word is cut, so a narrow terminal still shows the outcome.

The line only says how long Sinter has been waiting; it never claims that the
target is alive.

### Plain lines (`SINTER_PROGRESS=plain`)

Plain progress is for logs: CI jobs, redirected stderr, automation, and any
other place where progress should stay visible after it happens. Unlike the
transient line, plain lines are persistent. Nothing erases them, no cursor
control or color is used, and they are plain ASCII on stderr, never on stdout.
Every line starts with `progress: ` (never `sinter:`, which marks errors).

```text
progress: run: apply started
progress: connect: start
progress: connect: done (1s)
progress: apply: start 0/42
progress: apply: 5/42 (7s)
progress: apply: 5/42 on package:nginx, 30s since last progress
progress: apply: 5/42 on package:nginx, 1m30s since last progress
progress: apply: 9/42 (1m52s)
progress: apply: done 42/42 (3m41s)
progress: run: apply completed (3m43s)
```

- `run:` lines open and close one execution. An inventory or bundle run prints
  one pair per execution (and one for target resolution when that has work to
  do), in the order the executions run. Progress lines carry no host name or
  address. In an inventory or bundle run, the output that identifies the
  execution is Sinter's usual persistent output: the `== web @ web02 (...) ==`
  header on standard output, printed before that execution's progress lines, and,
  when the execution ends with an error instead of a report (for example when the
  connection fails), an error line on standard error of the form
  `sinter: [web @ web02] <message>`, printed after them. An execution that ends
  with a report, even a failing one, is shown in the report and gets no such
  line. Any other error, including one that stops the command before an execution
  starts, and every error of a single recipe run without an inventory, is
  `sinter: <message>` as before, with no header or prefix.
- `start`, `done`, `failed` and `indeterminate` mark a stage. A stage that does
  not succeed ends with `failed` or `indeterminate`, for example
  `progress: apply: failed 6/42 (12s)`, and the run line says the same
  (`run: apply failed`). Sinter's usual error text and report are unchanged and
  remain the only place a reason is given.
- `5/42 (7s)` is a count milestone: the number of finished items, and the time
  since the stage started. On the closing `run:` line the time is since the run
  started.
- The number of lines depends on the stages and on how long Sinter waits, never
  on how many resources the recipe has. Per stage there are a start line, an end
  line, and at most ten count milestones (about one per tenth of the items).
- Item ids are shown as the report shows them, except that any character that is
  not printable ASCII becomes `?` and an id longer than 64 characters is cut and
  ends with `...`.

#### Heartbeat lines

If a stage is quiet, Sinter writes a heartbeat line so the log shows that it is
still waiting. After 30 seconds without any line, the first heartbeat is
written. After each heartbeat the wait doubles (60, 120, then 240 seconds) up
to a maximum of 300 seconds, so while a stage is active a heartbeat appears at
least every five minutes. A start, milestone or end line puts the wait back to
30 seconds. A new item that does not complete a milestone does not.

`30s since last progress` is the time since the stage last started or moved on
to a new item. It is not the time since the last line and not the total run
time, so a heartbeat can report a short time (for example `5s`) while the
stage is making progress between milestones. Like the transient line, it states
elapsed time and does not claim the target is alive or hung.

A very long stall keeps adding one heartbeat line per five minutes until the
command ends or times out. This is deliberate: the log never goes quiet for
longer than five minutes, at the cost of output that grows with waiting time
(not with the number of resources). How well these intervals fit the idle-output
limits of particular CI systems has not been verified.

#### Interrupted or crashed runs

If Sinter is interrupted (Ctrl-C, `SIGTERM`) or stops because of an internal
error, the plain stream simply ends: there may be no closing
`run: ... completed` or `run: ... failed` line. Sinter does not invent an
outcome it does not know, so a log without a closing line means that the run did
not finish normally, not that it succeeded or failed. The exit status, as
always, is the authority. Sinter installs no signal handler for these commands;
on a terminal, an interrupted run can leave the last transient line on screen.

### Package progress (APT and DNF)

*Available from v1.8.0.*

While `apply` runs a `package` resource, the progress line can also show what
the package manager is doing: the phase, the package name and, when the manager
printed one, a measured count or percentage. `plan` and `audit` never run a
package manager and never show this detail. It is part of the same stderr line
(or plain line) and follows the same rules: best effort, never on stdout, never
in the report or the exit code.

Sinter does not allocate a pseudo-terminal, so it sees exactly what the manager
prints when stdout is not a terminal. That is what bounds the table below.

| Backend | Can be shown | Never shown |
|---|---|---|
| APT with status records | aggregate download percent (`download 42%`), transaction-wide operation percent (`install 42%`, `remove 42%`), package name, payload-file counts | a per-package percentage; a percentage derived from a count |
| APT without status records | the human stage words (`downloading`, `installing`, `configuring`, `triggering`) | any percentage or count; a removal phase |
| DNF 4 | download-meter completion (`downloading`, `file n/m`, a `B`/`B/s` value), transaction actions (`installing`, `removing`, `verifying`, `triggering`), `action n/m` on install and remove lines | a transaction percentage (the non-terminal output has none); `kB`/`MiB` values converted to bytes |

DNF 5 (a `/usr/bin/dnf` that is dnf5, as on Fedora) is not a supported package
backend, and no package detail is promised for it. On a real dnf5 host its
download bars were not recognized and package names could appear shortened as
dnf5 printed them.

```text
apply 17/42 package:nginx download 42% file 2/3 12s
apply 20/42 package:nginx install 64% nginx-1.24.0 15s
apply 21/42 package:nginx installing nginx-1.24.0 action 1/3 8s
apply 18/42 package:nginx downloading file 2/3 9s 512 B 648 B/s
```

The same detail in plain mode is one `progress:` line of its own:

```text
progress: apply: 20/42 on package:nginx, install 64% (nginx-1.24.0, 15s)
```

- **`install N%` / `remove N%`** is APT's transaction-wide operation percentage:
  the share of dpkg work over every package of the transaction, not the
  percentage of the package named beside it. It is shown while that transaction
  unpacks, configures and runs triggers, so the word names the direction, not
  the sub-step.
- **`action n/m`** is the position of a DNF 4 transaction action, not a count of
  distinct packages. An upgrade contributes an install action and a cleanup
  action, so one upgraded package is two actions. DNF's `Verifying` is a banner
  over the transaction's items (DNF does not verify payloads) and a `Running
  scriptlet` line can belong to a `%pre` before its package is installed, so
  neither carries a count.
- **`file n/m`** counts package payload files, not packages.
- **Bytes and rates** come only from values the manager printed. Sinter formats
  them in decimal units (`B`, `kB`, `MB`, `GB`; one decimal above 999). A DNF
  byte count or rate appears only for an exact `B` value; DNF's `kB`/`MiB` are
  rounded displays and are not converted. APT prints decimal SI sizes and Sinter
  converts the printed size to bytes, so an APT byte value is no more precise
  than the size APT printed (`80.1 MB`).
- A package name is shown only when the manager printed a plausible name; an
  unknown or implausible name is omitted, never invented.
- A `package` resource marked `sensitive`, or one whose `env` value is secret,
  shows no package detail at all. Its stage line is unchanged.
- DNF installs from the cache; Sinter's prefetch (`dnf install --downloadonly`)
  is where DNF downloads, so DNF's `downloading` detail belongs to that step.
  DNF 4 prints its `Downloading Packages:` heading even when the payloads are
  already cached (it then lists them as `[SKIPPED] … Already downloaded`), so
  `downloading` can appear although nothing is downloaded: it names the step,
  not a transfer. `file n/m` and byte values come only from DNF's completion
  lines for downloaded files.
- **Removal shows no package detail.** A `state: absent` resource on apt and
  DNF 4 targets removes the package with `dpkg --remove` / `rpm -e` (see
  [package](/en/reference/resources/package/)), and Sinter does not observe
  those commands: while the removal runs, only the stage line is shown, with no
  phase, package name, count or percentage from the package manager. `remove N%`
  and `removing` appear only when an install transaction itself removes a
  package (for example the old version DNF 4 cleans up when the install
  upgrades a dependency). The result, the JSON document and the exit code are
  the same either way.
- In plain mode a package detail is a line of its own only when the phase
  changes, at each 10% download milestone, and when a download completes: at
  most 24 lines per resource and 200 per stage, so a log stays bounded.

Over SSH the same rules apply: Sinter allocates no PTY on the target, so the
manager behaves as it does on a pipe, and only the install mutation and the
prefetch are observed. Other remote commands, including apt and DNF 4
removals, never contribute detail. If the connection drops or the command is
cancelled, progress stops; the result is the usual failed or indeterminate
classification, and package detail never changes it.

Package detail is not part of the stable text contract: its words and fields may
change in a minor release. It never reaches stdout and never appears in
`--format json`.

### No progress for JSON and for secrets

- **`--format json`** never produces progress on any stream, whatever
  `SINTER_PROGRESS` says and whether or not stderr is a terminal. Standard
  output is exactly the JSON document, and standard error contains only what it
  contained before (the `sinter:` error lines). See the
  [JSON output contract](#json-output-contract).
- **Recipes that reference encrypted secrets** (`content: { secret: <path> }`
  or `password_hash: { secret: <path> }`) never produce progress, not even with
  `SINTER_PROGRESS=plain`. Passphrase prompts and secret-related messages can
  appear during such a run, and progress is switched off so that nothing is
  ever mixed with them. In a bundle this applies to the executions of the
  recipes that reference secrets, and to target resolution for that invocation.

### What progress contains and what it does not

Progress is built only from the stage, the counts, the resource type and recipe
`id` of the item, the command name, a fixed set of phase and outcome words, and
— for a `package` resource — the package name and the numbers the package
manager printed. It never contains host names, addresses, user names, key paths,
command lines or their output, file content, diffs, secret references, or error
messages. Showing a
host or recipe label in progress is not part of the current behavior.

Progress text is informational, like other stderr text: do not parse it. Its
wording and the exact set of lines may change in a minor release. Use
`--format json` and the [exit code](#exit-codes) in automation.

### Limits

- On the transient line, a failure that happens within about a tenth of a second
  of the previous redraw can end the run before the line shows the failure word.
  The `sinter:` error line, the report and the exit code are unaffected.
- At the end of each progress scope, Sinter waits at most about half a second for
  the progress writer. A scope is each execution that runs (an inventory or
  bundle run has one per execution; executions that are not run have none), the
  target resolution of an inventory run or of a bundle run with `--host`, or, for
  a single recipe run without an inventory, its resolution and execution together
  as one scope (the report is printed after that scope has ended). Nothing is waited
  for when no progress is shown. If the terminal has stopped accepting output,
  Sinter then stops waiting for it and the run goes on: its output and its exit
  code are not changed. The wait applies to each scope separately, so a run of
  several scopes on a terminal that stays stalled can wait that long once per
  scope; it is not a limit on the whole run, and it does not limit other writes
  to the terminal. In that rare case, or if Sinter stops because of an internal
  error, a progress write that had already begun can still appear later,
  possibly mixed into text printed in the meantime. Progress writes are not
  synchronized with Sinter's other stderr output.
- Elapsed times are whole seconds; a stage shorter than a second shows `0s`.

## Reading plan / apply output

A `plan` starts with `== Sinter PLAN == <host>`, an `apply` with
`== Sinter APPLY == <host>`; with an inventory or a bundle the line is
`== <recipe> @ <host> (<user>@<address>:<port>) ==`. Each resource then prints
one line, with a reason where you need one:

```text
== Sinter APPLY == web01

ok    nginx [package]
CHANGED  motd [template]
FAILED  site [file] cannot inspect the parent paths of /srv/www/index.html: …
blocked  reload_check [command]
```

### How much plan and apply show

*From v1.24.0.*

| Level | Long | Short | Shows |
|---|---|---|---|
| Normal | none | none | Host; one line per resource; the full reason of a failure and of a change that is uncertain; `needs root`; files left on the target; warnings; used risk allowances; packages an install removes or replaces; a missing program on the target; handlers that ran or were left out; what a partial run left out; the count of backups; the summary |
| Brief detail | `--detail` | `-d` | Also: the reason of every resource, differences (before and after), target facts, install options, all package effects, where backups are stored, the settings in effect, the target resolution table |
| Full detail | `--full-detail` | `-dd` | Also: `known/…`, every note, unchanged backups, and the `summary:` and `status:` lines. Everything that v1.23.0 showed |

```text
CHANGED  motd [template]          # normal

CHANGED  motd [template]          # -d
    + managed by sinter
    - (previous content)

CHANGED  motd [template] known/normal          # -dd
    + managed by sinter
    - (previous content)
```

- The level changes the text only. What Sinter observes, decides and does, the
  exit code and the JSON output are the same, and sensitive values are redacted
  at every level.
- When something was left out, the output ends with `details: -d, -dd`. Before
  you apply, look at the differences with `sinter plan -d`.
- `--verbose` is the same as `-dd`. The fuller option wins, and `-d` on the
  command line wins over `verbose: true` in the project file.
- Scripts should read `--format json`. One that reads the text of an earlier
  version needs `-dd`.

The words for the status of a resource:

| Status | Meaning |
|--------|---------|
| `ok` | Resource already matched the desired state — nothing was mutated. |
| `CHANGED` | Resource was changed (`apply`). |
| `WILL CHANGE` | `apply` would change it (`plan`; up to v1.22.0 a plan printed `CHANGED`). |
| `POSSIBLE` | In `plan`: it may change; Sinter cannot tell before `apply` (for example a `command`, which `plan` never runs). In `apply`: a change may have occurred but could not be confirmed. |
| `FAILED` | Resource failed — remaining resources are blocked (fail-fast). |
| `INDET` | Mutation outcome is unknown (e.g. timeout after dispatch); never auto-retried. |
| `skip` | Resource's `when` condition evaluated to false. |
| `guard` | A `creates`/`removes` guard already satisfied — command not run. |
| `blocked` | Resource was not run because an earlier resource failed/was indeterminate, or a dependency was not satisfied. |
| `?` | Result is unknown (`apply`; up to v1.22.0 also in `plan`, where it is `POSSIBLE` now). |

With `-dd`, the `known/` prefix shows whether the resource's current state was fully
observed (`known`) or is partly unknown (`unknown`). Handlers, when they run,
are listed at the end under `handlers:`; handlers queued but not executed
appear under `pending handlers`: in a `plan` those `apply` will run, in an
`apply` that stopped those that did not run. From v1.25.0 the line says whether
**the next `apply` makes up for them** ([how](/en/concepts/execution-model/#handlers-of-an-apply-that-stopped));
do by hand what the others do (for example `systemctl reload nginx`). What earlier
runs owe is listed under `handlers owed since an earlier change:`.

When a file's content changes together with its mode, owner or group, the line
of the `plan` says so too: `also changes: mode 0600 -> 0644`.

### The summary at the end

*From v1.23.0.* `plan`, `apply` and `audit` end with a summary per host, the
list of what changed (or will, may, or drifted, or failed) and one result:

```text
== Sinter APPLY SUMMARY ==
HOST     OK  CHANGED  FAILED  RESULT
web01    15        3       0  SUCCESS
web02    18        0       0  SUCCESS

CHANGED RESOURCES (3)
web01
  file: /etc/nginx/nginx.conf
  package: nginx
  service: nginx

RESULT: SUCCESS
Hosts: 2 / OK: 33 / Changed: 3 / Failed: 0
```

- A `plan` says `WILL CHANGE` and `RESULT: PLANNED (nothing was changed)`; an
  `audit` says `DRIFT` or `NO DRIFT`. Neither changes anything.
- `POSSIBLE`, `UNVERIFIED`, `SKIPPED` and `NOT RUN` get a column of their own
  when there are any, and are never counted as `OK` or `CHANGED`.
- After a failure the lists show what was already changed, what failed and
  which hosts were not reached (`NOT RUN`, with `-` instead of numbers).
- When the recipe declares backups, `Backup result:` with the counts comes first.
  The whole `BACKUP SUMMARY` is shown with `-dd` and when a backup failed (up to
  v1.23.0 always).
- A sensitive resource appears with its id only.
- Color repeats the words; nothing is lost without it. JSON output and the MCP
  server are unchanged by the summary.

When a `daemon-reload` was planned, run, or skipped, the output also has a
`manager reloads (systemd daemon-reload):` section: one entry per reload with
its trigger (`pending_input`, `observed_stale`, `package_discovery`), the
resources that caused it, the consumer (service resource or handler) it
precedes, and its result. A reload is a manager operation, not a restart. In
`plan`, a service that depends on a not-yet-applied systemd input (or that
currently reports `NeedDaemonReload=yes`) shows `POSSIBLE` with a reason starting
"deferred/unknown until manager synchronization at apply…"; that is not
"unchanged" and not a failure.

Quick answers:

- **Did Sinter change anything?** Look for `CHANGED` lines; a converged run
  shows only `ok` (plus `skip`/`guard`).
- **Did plan only observe?** `plan` prints the same statuses but performs no
  mutation — a pending change appears as `WILL CHANGE` in the plan output while
  the target stays untouched.
- **Was something skipped or blocked?** `skip` means your own `when` chose it;
  `blocked` means an earlier problem prevented it.
- **Is a result unknown?** `?` or `POSSIBLE` / `INDET` — inspect the target
  before re-applying.

`--format json` emits the same information in structured form. In a `plan`,
notified handlers are always reported as pending — a plan never executes
handlers. Manager reloads appear in the top-level `manager_reloads` array.

## Reading audit output

An `audit` starts with `== Sinter AUDIT ==`. Each resource prints one status
line in deterministic dependency/execution order — a resource's dependencies
are reported before it — plus drift details or a reason where applicable:

```text
DRIFT  motd [file]
    content: observed=[redacted] desired=[redacted]
```

Content-related drift detail is conservatively redacted: audit reports
*that* content differs, never the content or its hashes.

| Status | Meaning |
|--------|---------|
| `PASS` | Observed state satisfies the desired state. |
| `DRIFT` | Observation established the desired state is not satisfied. |
| `NOT_AUDITABLE` | Cannot be verified without an action audit never performs — `command` resources are always `NOT_AUDITABLE` and are never executed. |
| `NOT_APPLICABLE` | The resource's `when` condition evaluated to false. |
| `ERROR` | A required observation could not be completed. Never reported as drift. |

The run ends with a `summary:` line (total, compliant, drifted,
not_auditable, not_applicable, errors) and a `status:` line
(`no_drift`, `drift`, `unhealthy`, or `indeterminate`).

The running state has results of its own (*v1.23.0+*), after the resources and
counted on a `checks:` line, never as drift. By default a check that passed is
only counted there; one that did not is shown with what was expected and observed:

| Status | Meaning |
|--------|---------|
| `PASS` | A declared [check](/en/reference/recipe-format/#checks-v1230) found what it expects. |
| `UNHEALTHY` | It found something else. Exit 7, like drift; `status: unhealthy` when nothing drifted. |
| `NOT_CONFIRMED` | It could not be established: no permission, a missing program, an answer that failed or may be incomplete. Exit 0, or 8 with `--audit-policy strict`; always 8 for `owed_handler` (*v1.25.0+*). |
| `ERROR` | The observation could not be made at all, for example because the connection was lost. Exit 6. |

`NOT_CONFIRMED <service> [loaded_config]` needs no declaration. A file, template,
`file_merge` or `ini_file` notifies a `service` handler, the service runs, and the
file was written after the service last started (`restart`) or last changed state
(`reload`). This happens when the file was changed by something else, or when an
apply stopped between the file and the handler. Restart or reload the service, or find out that it was
done another way. Audit never restarts or reloads, and this finding alone never
makes an apply do so. Times are not proof, so know the limits:

- **Shown although the service is up to date:** the process was told directly
  (`kill -HUP`), the program watches its files, or the file was written again
  with the same content or its time was changed.
- **Not shown although the service is not up to date:** the changed file is not
  one of the four types above or not in the recipe (an included file), it has no
  `notify`, its handler is a command, both happened within the same second, or
  the program refused or ignored the reload.

`NOT_CONFIRMED <handler> [owed_handler]` (*v1.25.0+*) is not about times: an apply has
[recorded](/en/concepts/execution-model/#handlers-of-an-apply-that-stopped) that it changed the resource, and no
run of the handler since then is on record. The next `apply` runs it. The name `handlers` stands for
those this recipe does not have, and for a record that cannot be read. An audit that finds one never
exits 0: without drift, `UNHEALTHY` or an error it exits 8, also without `--audit-policy strict`, and
JUnit shows a failure. (Only where an ordinary account's host has no machine id, so that no record can
exist, it stays exit 0.) Without `--sudo` audit
does not see what root's applies owe.

When `loaded_config` is shown, look at the service (`systemctl status`, its log), test its
configuration, and reload or restart it when that is safe. For `nginx.site` and
`apache.vhost` audit establishes what is loaded.

#### `selinux_type`

`NOT_CONFIRMED <path> [selinux_type]` (*v1.25.0+*) appears on hosts with SELinux, beside the
`PASS` of the resource, when a managed file, directory or link has another SELinux type than the
policy names for its path and the recipe does not say so. Three questions stay apart:

- **As declared?** The result of the resource. It says nothing about the type, unless
  `selinux_relabel: true` asks for it; then a difference is drift, and this finding is left out.
- **The type of the policy?** This finding. It can be on purpose, so it is no drift and exit stays 0 (8 with
  `--audit-policy strict`). When it is on purpose, declare it with `selinux_fcontext`: then the
  policy names that type. Otherwise run `restorecon` on the path. Sinter does neither by itself.
- **Does the service answer?** Only a declared [check](/en/reference/recipe-format/#checks-v1230) such
  as `http` shows that. A confined service can be refused by a type, and also by a mode, a port or its own
  configuration.

A type that cannot be compared is shown as `not known`, never left out. Mounts that have one
label for all files (NFS, a `context=` mount) are left out.

### How much audit shows

| Level | Long | Short | Shows |
|---|---|---|---|
| Normal | none | none | Resources one line each; drift, and checks that did not pass, with expected and observed; the counts |
| Brief detail | `--detail` | `-d` | Every result, also a check that passed, on one line with what was observed |
| Full detail | `--full-detail` | `-dd` | Every result with expected, observed and the evidence |

The checks, the verdict and the exit code are the same at each level, and nothing
more is observed for them. When several are given the fuller one wins; more than
`-dd` is the same as `-dd`. JSON and JUnit XML have no levels. In `audit`, `--verbose` is something
else and does not change them. (*v1.23.0+*)

```text
PASS           package nginx           installed 1.28.0-1.el10.x86_64
PASS           service nginx           active, enabled
DRIFT          file    /etc/nginx.conf mode=0644 (expected 0600)
PASS           port    8443/tcp        listening (nginx)
UNHEALTHY      http    https://app.example.com:8443/health  HTTP 503 (expected HTTP 200)
```

```text
PASS           port    8443/tcp
               Check    : web_port
               Expected : listening, by nginx
               Observed : listening (nginx)
               Address  : 0.0.0.0:8443
               PID      : 1428
```

Exit code `0` means "no detected drift and no observation errors" — it does
**not** mean every resource was verified. `NOT_AUDITABLE` stays visible in
the output and summary so unverified resources cannot silently pass.

With `--format json`, audit emits `{"mode", "status", "summary",
"resources"}` where per-resource `status` is one of `compliant`, `drift`,
`not_auditable`, `not_applicable`, `error`. See
[JSON output contract](#json-output-contract) for the full, stable shape.

Manager synchronization is a separate drift dimension, `manager_reload`
(observed "daemon-reload pending (NeedDaemonReload=yes)", desired "manager
synchronized"). It appears on a `service` resource even when its active/enabled
state matches, and on a managed unit file or drop-in that names a single unit.
It is independent of content/mode/owner and state/enabled drift, and audit
never reloads, so a pending reload is never treated as repaired.
`NeedDaemonReload=no` is a limited observation (systemd compares mtimes and
paths, not content hashes): it does not prove the loaded definition equals the
bytes on disk. A managed input that cannot be mapped to one unit (a template,
a type-wide or prefix drop-in, `system.conf`) carries a note "manager
consistency not verified…". If `NeedDaemonReload` or `UnitPath` cannot be
observed, the resource is an `ERROR` (aggregate `indeterminate`), never
`no_drift`. `link` resources have no manager facet in audit.

Sensitive resources never print raw values: drift details render as
`redacted` and secrets never appear in text, JSON, reasons, or stderr.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Invocation completed (plan differences still exit 0; audit found no drift and no errors) |
| 2 | Validation/schema error |
| 3 | Target connection/capability/security error |
| 4 | Plan could not be completed safely (from v1.18.0 this includes a plan whose `when` failed for one resource: that resource is `failed`, the rest is still planned) |
| 5 | Apply failed; from v1.25.0 also an apply that leaves a handler of its recipe [owed](/en/concepts/execution-model/#handlers-of-an-apply-that-stopped) |
| 6 | Indeterminate — apply became indeterminate, or audit recorded one or more `ERROR` results (errors dominate drift) |
| 7 | Audit detected drift, or a check that is `UNHEALTHY`, with no observation errors |
| 8 | Strict audit policy found at least one not-auditable resource, with no drift or error; from v1.25.0, with every policy: a handler is owed on the host (`owed_handler`) |

### Audit results in CI (JUnit XML)

`sinter audit --format junit` writes the result as JUnit XML, which Jenkins,
GitLab CI and other CI systems read as test results (*v1.23.0+*). Only `audit`
takes this format, and a project file cannot make it the default.

```sh
sinter audit site.yaml --inventory hosts.yaml --format junit > audit-results.xml
```

One test suite is one recipe on one host, one test case one resource or check.

| Result | JUnit | With `--audit-policy strict` |
|---|---|---|
| `PASS` | success | success |
| `DRIFT`, `UNHEALTHY` | `failure` | `failure` |
| `ERROR`, a host that could not be audited | `error` | `error` |
| `NOT_AUDITABLE`, `NOT_CONFIRMED` | `skipped` | `failure` |
| `NOT_APPLICABLE` | `skipped` | `skipped` |

- The observations, the verdicts and the [exit code](#exit-codes) are those of the
  other formats. The document holds nothing that `--format json` does not show;
  values of sensitive resources stay `[redacted]`. `--detail` and `--full-detail`
  change nothing in it.
- Standard output is the XML document only; messages go to standard error. An
  audit that ends with an error (a wrong recipe, a host it cannot reach) still
  writes a document, with an `error`. A wrong option on the command line writes
  none; the file is then empty, which Jenkins counts as one failed test named
  `[empty]`.
- The class name of a case is `<host>.<recipe>`, its name `<type> <id>` or
  `check <type> <name>`, so a CI system can follow one result over several runs
  of the same recipe on the same host.
  A dot in the recipe name is written `_`. The `loaded_config`, `owed_handler` and `selinux_type` notices exist only
  while there is something to report.
- No times are written, because Sinter does not measure them per result.
- What `--skip-recipe` and `--skip-resource` leave out is not in the results; the
  suite property `sinter.excluded` says so.

A Jenkins pipeline. `post { always { … } }` collects the results also when Sinter
exits non-zero. `site.yaml` names its hosts with `targets`; otherwise add a
[selector](#selecting-hosts-on-the-command-line) such as `@web`:

```groovy
pipeline {
  agent any
  stages {
    stage('Audit') {
      steps {
        sh 'sinter audit site.yaml --inventory hosts.yaml --audit-policy strict --format junit > audit-results.xml'
      }
      post {
        always { junit 'audit-results.xml' }
      }
    }
  }
}
```

Two things decide the build here. A non-zero exit code of Sinter fails the `sh`
step and so the build. The `junit` step marks a build with failed tests as
unstable; it does not know the exit code. To have drift only mark the build
unstable, and let everything else fail it, take the exit code yourself. This part
goes into `steps { … }` in place of the `sh` line, without the `post` block:

```groovy
script {
  int code = sh(returnStatus: true,
    script: 'sinter audit site.yaml --inventory hosts.yaml --format junit > audit-results.xml')
  junit 'audit-results.xml'
  if (!(code in [0, 7, 8])) { error "sinter audit: exit ${code}" }
}
```

GitLab CI:

```yaml
audit:
  script:
    - sinter audit site.yaml --inventory hosts.yaml --format junit > audit-results.xml
  artifacts:
    when: always
    reports:
      junit: audit-results.xml
```

## JSON output contract

`--format json` is available on `validate`, `plan`, `apply`, and `audit`.
From v1.0.0, everything documented in this section is a stable interface for
the whole 1.x series. `sinter mcp` is governed by the
[Core MCP](/en/reference/mcp/) reference instead.

### Framing and errors

- Output is one JSON object on stdout, followed by a newline. Nothing else is
  written to stdout in JSON mode.
- A document is written only when the command produces a report: `validate`
  on success (exit 0); `plan` and `apply` when the run completed (exit 0, 4,
  5, or 6); `audit` when the audit completed (exit 0, 6, or 7).
- When a command fails before producing a report — for example a schema
  error (exit 2) or a connection, capability, or security error (exit 3) —
  stdout is empty and one `sinter: …` line is written to stderr. The
  [exit code](#exit-codes) is the machine-readable error class; the stderr
  wording is not part of the contract.

### validate

| Field | Type | Values |
|-------|------|--------|
| `command` | string | `"validate"` |
| `status` | string | `"ok"` |
| `resources` | integer | Number of resources in the recipe. |
| `handlers` | integer | Number of handlers. |
| `vars` | integer | Number of vars. |
| `warnings` | array of strings | Present only when non-empty (since v1.5.1): non-fatal findings such as `{{ … }}` in `template.vars`. A warning that starts with `static_checks_deferred:` (since v1.20.0) means that the recipe is too large for all its values to be checked before connecting: `plan` and `apply` check the rest on each host. In a bundle document each recipe entry carries its own `warnings`. With `--vars-file` they cover every checked execution, each listed once, at most 50 per recipe. |
| `warnings_omitted` | integer | Present only with `--vars-file` and only when a recipe has more than 50 warnings; the value is the number left out of `warnings` (since v1.7.0). In a bundle document it is per recipe entry. |
| `variables` | object | Present only with `--vars-file` (since v1.7.0): `file` (string, the path as given) and `executions` (integer, the number of (recipe, host) executions checked; with `--limit`, those it leaves) and, with `--limit`, `targeted_executions` (before `--limit`). |
| `limit` | array of strings | Present only with `--limit` (since v1.7.0): the items as given. |
| `selected_executions`, `targeted_executions` | integer | Present only with `--limit` and no `--vars-file` (since v1.7.0): the (recipe, host) executions `--limit` leaves, and those the recipes' `targets` select. |
| `excluded_by` | string | In a bundle document, on the entry of a recipe no host runs because of `--limit` (since v1.7.0): `"limit"`; its `resources`, `handlers` and `vars` are then `null`, and it is not counted in the totals. |

### plan and apply

| Field | Type | Values |
|-------|------|--------|
| `mode` | string | `"plan"` or `"apply"` |
| `status` | string | `success` (exit 0), `plan_error` (exit 4), `apply_failed` (exit 5), `indeterminate` (exit 6) |
| `facts` | object | `hostname`, `os_name`, `os_family`, `os_version`, `arch` — strings, as detected on the target |
| `resources` | array | One resource object per resource, in execution order. |
| `handlers` | array | Handler objects for handlers that ran (always empty in `plan`). |
| `handlers_pending` | array of strings | IDs of notified handlers that did not run. A `plan` lists every notified handler here. |
| `manager_reloads` | array | Manager reload objects (see below). Always present, possibly `[]`. Additive field. |
| `handlers_owed` | object | From v1.25.0, only when there is something to say: `state` (`known`; `unknown`: the record on the host cannot be read; `not_recorded`: a run without a host lock), `reason` (string or null) and `entries`, each with `resource` and `handler` (null when this recipe has none; `resource` is also null for a record that stands for several resources), `run`, `result` (`due`, `made_up_for`, `not_needed`, `kept`) and `reason`. A `plan` over MCP does not look and has no such field |
| `install_weak_deps` | object | From v1.22.0, only with `--install-weak-deps` (additive): `command_line` (boolean) and the resource ids of this host it `applied_to`, those with `nothing_to_install`, and `not_applied` (objects with `id` and `reason`: `apt_target` or `plugin_type`). |

Resource object (`plan` and `apply`):

| Field | Type | Values |
|-------|------|--------|
| `id` | string | Resource ID from the recipe. |
| `type` | string | Resource type, e.g. `file`, `package`. |
| `loop_index` | integer or null | Iteration index for a loop-expanded resource; `null` otherwise. |
| `origin` | string | Where the resource was declared. The field is stable; its text is informational. |
| `execution` | string | `not_run`, `succeeded`, `failed`, `indeterminate` |
| `change` | string | `none`, `changed`, `possible` |
| `verification` | string | `not_applicable`, `not_performed`, `verified`, `failed`, `unknown` |
| `disposition` | string | `normal`, `skipped_by_condition`, `guard_satisfied`, `blocked_by_dependency`, `blocked_by_fail_fast` |
| `unknown` | boolean | `true` when current state was not fully observed (`?` in text output). |
| `sensitive` | boolean | `true` for a sensitive resource. |
| `reason` | string or null | Human-readable explanation; `"<redacted>"` for a sensitive resource. |
| `diff` | object or null | `null`, or an object whose `type` is `"redacted"`, `"summary"` (with `current`, `desired`), or `"text"` (with `removed`, `added`). |
| `notes` | array of strings | Human-readable notes; each is `"<redacted>"` for a sensitive resource. |
| `groups_absent_observation` | array | From v1.19.0, only on a `user` whose `groups_absent` removal did not end verified (additive): one object per group with `group` (string; `"<redacted>"` for a sensitive resource), `command` (the `gpasswd -d` result: `succeeded`, `failed`, `indeterminate`, `not_run`) and `observed` (the membership re-observed read-only afterwards: `not_member`, `member`, `unknown`). `unknown` is never a removal. |
| `install_weak_deps`, `install_recommends` | object | From v1.22.0, only on a `package` resource with a recipe value or, for `install_weak_deps`, with `--install-weak-deps` (additive): `effective` (boolean, or `null` when not applied), `source` (`recipe` or `command_line`), `recipe` (the recipe's value, when it has one) and `status` (`applies`, `nothing_to_install`, `not_applied_apt_target`, `not_applied_plugin_type`). |
| `condition` | object | From v1.18.0, only on a resource whose `when` was evaluated (additive): `result` (`true`, `false`, `unknown` or `error`), `reason` (string or null: the Unknown reason code such as `apply_time_value` or `fact_unavailable`, or the error category; never a value) and `inputs` (the names the condition reads, or `"<redacted>"` when the resource or a value read is sensitive). The audit JSON has no `condition`. |

A resource is identified by `id` together with `loop_index`.

Handler object: `id` (string), `type` (string, additive; `"service"`,
`"ca_trust"`, `"command"` or, from v1.15.0, `"plugin"`), `service` (string; the
unit of a `service` handler, `""` for the other types, which have no unit),
`action` (string; `restart`/`reload`, `refresh` for `ca_trust`, `run` for
`command` and `plugin`), `state` (string: `NotRun`, `Succeeded`, `Failed`, or
`Indeterminate`, capitalized exactly as shown), and `reason` (string or null).
A `plugin` handler that was run also carries `provenance` (string: the plugin,
catalog and operation with their SHA-256); the other types have no such key.

Manager reload object (`plan` and `apply`):

| Field | Type | Values |
|-------|------|--------|
| `phase` | string | `resource`, `handler`, `final`, `planned` (`plan` reports `planned`). |
| `trigger` | string | `pending_input`, `observed_stale`, `package_discovery` |
| `causes` | array of strings | IDs of the resources that made the reload necessary. |
| `consumer` | string or null | The service resource or handler ID the reload precedes; `null` for the final reload. |
| `execution` | string | `not_run`, `succeeded`, `failed`, `indeterminate` |
| `change` | string | `none`, `changed`, `possible` |
| `verification` | string | `not_applicable`, `not_performed`, `verified`, `failed`, `unknown` |
| `unknown` | boolean | `true` when the outcome is not known (always in `plan`). |
| `sensitive` | boolean | `true` when a cause or the consumer is sensitive. |
| `reason` | string or null | Human-readable explanation; `"<redacted>"` when sensitive. Unit names, paths and stderr never appear for sensitive resources. |

In `plan`, entries have `phase` `planned`, `execution` `not_run` and
`unknown: true`. The existing value sets above are not extended; a failed
`daemon-reload` makes the invocation `apply_failed` and a timed-out or lost one
`indeterminate`, with the existing exit codes.

### audit

| Field | Type | Values |
|-------|------|--------|
| `mode` | string | `"audit"` |
| `status` | string | `no_drift` (exit 0 by default; exit 8 is possible with strict policy, and with every policy when a check is `owed_handler`, *v1.25.0+*), `drift` (exit 7), `unhealthy` (exit 7, *v1.23.0+*, only with `checks`), `indeterminate` (exit 6) |
| `summary` | object | Integers `total`, `compliant`, `drifted`, `not_auditable`, `not_applicable`, `errors`. |
| `resources` | array | One object per resource, in dependency/execution order. |
| `checks` | array | *v1.23.0+*, only when there is one: `name`, `type`, `declared` (boolean; `false` for `loaded_config`, `owed_handler` and `selinux_type`), `status` (`pass`, `unhealthy`, `not_confirmed`, `error`), `subject`, `expected`, `observed`, `reason` (string or null). |
| `check_summary` | object | With `checks`: integers `total`, `pass`, `unhealthy`, `not_confirmed`, `errors`. |

Resource object (`audit`): `id` (string), `type` (string), `loop_index`
(integer or null), `origin` (string, informational text), `status` (string:
`compliant`, `drift`, `not_auditable`, `not_applicable`, `error`),
`sensitive` (boolean), `reason` (string or null), and `details` (array of
objects with string fields `dimension`, `observed`, and `desired`; `dimension` may be `manager_reload`; the
`observed` and `desired` values are human-readable and are `"[redacted]"`
for a sensitive resource).

### backup (plan and apply)

*Available from Sinter v1.1.0.*

Present only when the recipe declares `backup`:

| Field | Type | Values |
|-------|------|--------|
| `backup.run_id` | string or null | Run id (`apply`); `null` in `plan`. |
| `backup.directory` | string or null | Run directory on the target (`apply`); `null` in `plan`. |
| `backup.entries` | array | One object per declared path, in declaration order: `path` (string), `status` (`planned`, `backed_up`, `absent`; without `timestamp: true` also `updated` and `unchanged`), `kind` (`file`, `directory`, `symlink`, or null), `destination` (string or null); from v1.23.0, only when set, `previous` (the dated name of the copy that was the newest) and `note`; from v1.24.0 `encrypted: true` for an encrypted copy. |

### Inventory and bundles

*Available from Sinter v1.1.0.*

With `--inventory`, or with a bundle, `plan`, `apply` and `audit` print one
document for the whole invocation once every execution has been attempted:

| Field | Type | Values |
|-------|------|--------|
| `mode` | string | `"plan"`, `"apply"` or `"audit"` |
| `exit_code` | integer | The invocation exit code. |
| `bundle` | object or null | `name`, `path` for a bundle, and `recipes`: per recipe in run order, `recipe` (its label), `path` (relative to the bundle's directory when the file is below it, else the full path) and `bundle` (the label of the nested bundle it came from, or `null`). |
| `inventory` | string or null | Inventory path. |
| `resolution` | array or null | With an inventory: per recipe, `recipe`, `path`, `bundle` (as in `bundle.recipes`), and `hosts` (every inventory host: `name`, `selected` boolean, `reasons` such as `"group:web"`; `excluded_by`, `"limit"`, only on a host that `--limit` left out, whose `selected` is then false and whose `reasons` are kept; the recipe entry itself carries `excluded_by: "limit"` when `--limit` leaves it no host and it is skipped). |
| `limit` | array | Only with `--limit`: the items as given, without repeats. |
| `executions` | array | One object per (recipe, host), in execution order. |

Execution object: `recipe` (string), `target` (`name`, and `host`, `port`,
`user` — null for localhost), `exit_code` (integer, or null when not run),
`status` (the document's `status`, or `error`, or `not_run`), `backup` (see
below), and one of `result` (the document a single-target run would print),
`error` (`kind`: `schema`, `connect`, `plan`, `apply`, `indeterminate`;
`message`), or `reason` (why it was not run).

Execution `backup`: `null` when the recipe declares no backup or in `audit`;
otherwise an object with `status` — `planned` (plan), `completed` (apply
copied every path), `failed` (the backup step failed; no resource ran),
`not_started` (the execution failed before the backup step, e.g. connection),
`not_run` (the execution was not run) — plus `run_id`, `directory` (string
or null), and `entries` (`path`, `status`: `planned`, `backed_up`, `absent`,
`failed`, `not_run`; `kind`; `destination`). It is built only from that
execution, so recipe, host and backup never mix; it never contains file
content. For a completed run it repeats `result.backup`. A problem found before any execution
(inventory, targets, resolution, duplicate hosts) prints no document and
exits as described in [Framing and errors](#framing-and-errors).

`validate` on a bundle adds `bundle` (string) and `recipes` (per recipe:
`recipe`, `path`, `bundle`, `resources`, `handlers`, `vars`, `targets`) to its document;
`resources`, `handlers` and `vars` are then totals. A nested bundle adds
`nested_bundles` (`bundle`, its label, and `path`).

A [selector](#selecting-hosts-on-the-command-line) (from v1.10.0)
always gives this aggregate document, with `selector` (the items) instead of
`limit`, `inventory_source` (`detected` or `explicit`), `targets_declared` on each
`resolution` entry and `excluded_by: "selector"`. A `validate` document gains
`selector`, `inventory`, `inventory_source`, `selected_executions` and
`targeted_executions`.

### Project file and partial runs

*From v1.10.0.* Present only when in effect, so other documents are unchanged:

- `resolved`: `config` (`path`, `source`: `explicit` or `detected`), `recipe` (`path`, `via`: `given` or
  `recipe_paths`), `inventory` (`path`, `source`: `explicit` or `project`), `default_target`, `vars_files`,
  `backup_directory`; from v1.12.0, `recipe_vars` (one entry per recipe of the run: `recipe` and its `files`,
  empty when it is not listed), only when the project file has `recipe_vars`.
- `skips`: `partial: true`, `requested` (`recipes`, `resources`), `included`, `excluded` (`recipe`, `resource`,
  null for a whole recipe, and `reason`: `SKIPPED_BY_USER`) and `blocked`.
- `vars_warnings`: variables no recipe of the run declares. `inventory_source` can also be `project`.
- `validate`: `variables.files` replaces `variables.file` when there are several files.

### Compatibility rules

- **Stable in 1.x:** every field listed above, with its name, type,
  nullability, and documented values and their meaning; the status-to-exit-code
  mapping; the framing and error rules; resource identity; and resource
  order.
- **Additive changes** may appear in a 1.x minor release: new fields in any
  object (for example `manager_reloads`), new audit `dimension` values (for
  example `manager_reload`), and JSON output for new commands. Consumers must ignore fields they
  do not recognize.
- **Breaking changes** happen only in a new major version:
  - removing or renaming a documented field;
  - changing a documented field's type or nullability;
  - removing a documented value or changing its meaning;
  - adding a value to a documented value set (the `status`, `execution`,
    `change`, `verification`, `disposition`, audit `status`, handler `state`,
    and `diff.type` sets are closed, so consumers can match them exhaustively);
  - changing the exit code of a status.
- **Not guaranteed:**
  - object key order, whitespace, and indentation;
  - undocumented fields;
  - the wording of human-readable text (`reason`, `notes`, diff bodies, audit
    `details` values, `origin`, and the formatting of `facts` values);
  - stderr messages and text-mode output.
- **Redaction is part of the contract.** Sensitive values never appear in
  JSON output; they are replaced by the markers listed above.

## SSH identity rules

- The selected `known_hosts` file is authoritative — unknown or changed host
  keys fail; there is no auto-enrollment or insecure fallback.
- Port 22 uses a portless `host` entry; other ports require `[host]:port`.
- Hashed (`|1|…`) `known_hosts` entries are supported and matched against
  the same exact identity.
- A key listed on an `@revoked` line is refused.
- Host-key algorithms already recorded for the host are negotiated first, so
  a host enrolled with only its Ed25519 (or only its RSA) key is accepted.
- With an OpenSSH `HostKeyAlias`, the alias replaces the host name in the
  identity.

### Strict audit policy for CI

Audit keeps its default behavior unless `--audit-policy strict` is specified. In strict mode, an audit with one or more `not_auditable` resources exits 8 when there is no drift or observation error. Error still takes precedence (exit 6), followed by drift (exit 7). A `NOT_CONFIRMED` check counts as not auditable here (*v1.23.0+*). `not_applicable` alone does not fail the policy. A `not_auditable` resource remains unobserved; this option never runs command resources or handlers and does not turn them into compliant results. Scoped waivers are not supported.

For example, in a CI job with an already configured target:

```sh
sinter audit recipe.yaml --audit-policy strict --format json > audit.json
```

In strict mode the audit JSON includes an `audit_policy` object with `mode`, `not_auditable_total`, and `effective_exit_code`; the resource statuses and summary remain the underlying audit result. For bundles and inventories the object is per execution, and the outer `exit_code` is the aggregate. Default JSON and MCP audit are unchanged. A `no_drift` result with exit 8 is not a fully audited pass.
