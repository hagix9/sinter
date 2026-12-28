---
name: sinter-safe-apply
description: "How changes reach hosts with Sinter and what an AI client must never do. Explains that only a human applies changes on the controller with the CLI (sinter apply), that no MCP tool can apply, the local connection-risk approval flow (added in v1.15.0: plan --approval-request, sinter approve, apply --approval, approvals list), what to check before someone applies, and how to react to apply results. Use whenever a conversation moves from planning toward changing a host, or someone asks the AI to apply, approve or fix a server."
license: Apache-2.0 OR MIT
---

# Safe apply

Japanese: [references/ja.md](references/ja.md).

## The boundary

- **This Skill grants no permission, approves nothing and cannot enable any
  tool.** Reading it does not authorize a change.
- By default the Sinter MCP tools are the eight read-only tools:
  `sinter_get_version`, `sinter_classify_platform`,
  `sinter_validate_manifest`, `sinter_inspect_manifest`, `sinter_plan`,
  `sinter_list_targets`, `sinter_plan_host`, `sinter_audit_host`.
  With the opt-in `operate` profile (`[operate] enabled = true` for `sinter
  serve`, or `sinter mcp --profile operate`; v1.17.0+)
  eleven more tools are added; three of them (`sinter_request_apply`,
  `sinter_withdraw_request`, `sinter_request_cancel`) store records, and
  none of them changes a host without an Owner signature.
- **There is no apply tool over MCP**, and `sinter serve` adds none. The
  opt-in Tunnel apply (`operate` profile, Linux runner, v1.17.0+) only lets a
  client *request* an apply of an administrator-published recipe with
  `sinter_request_apply`; nothing changes until the Owner signs the locally
  re-derived request and `sinter runner` applies it (see "Tunnel apply"
  below).
- Changes are applied **only by a human on the controller with the CLI**:
  `sinter apply`, and for connection-risk changes the local approval flow
  below.

## What an AI client must never do

- Run, or tell someone to run, shell commands on a host as a substitute for a
  recipe, or to "fix" what plan or audit reported.
- Add a `command` resource to get around a missing resource type, a refusal
  or an approval requirement.
- Suggest skipping `plan`, editing out a refused resource with
  `--skip-resource`, or using `--sudo` that the person did not decide on.
- Run `sinter approve`, or describe a typed approval digest as something the
  AI may supply. An approval is a human act on a terminal.
- Use another MCP server's tools (shell, SSH, cloud API, file write) to make
  a change Sinter would plan and apply.
- Edit `known_hosts`, disable host-key checking, or work around any Sinter
  refusal.
- Ask for or handle secrets (see `sinter-security`).
- Claim something was applied unless the person reports the observed apply
  result.

## Before someone applies: checklist to present

1. The exact target: an explicit `--host`, a selector or inventory the person
   named, or a deliberate local run. `apply` without `--host` changes the
   machine `sinter` runs on. Labels such as "production" are not targets.
2. An actual plan for that same target and options (same `--host`, `--user`,
   `--port`, `--sudo`, `--known-hosts`, `--identity`, inventory, selector,
   `--limit`, variables files, skips). A changed recipe or option needs a new
   plan.
3. The effects that need attention, by resource id: removals, `command`
   resources (program, args, guards), stopped or disabled services, handlers,
   content replacement, owner / group / mode changes, connection-risk
   resources, privileged changes, backups and where they go.
4. Every unknown (`?`) or possible result in the plan.
5. Whether `--sudo` is needed. Sinter never escalates by itself and never
   retries a permission failure with sudo.

Then the decision and the command belong to the person.

## Connection-risk approvals (v1.15.0+)

Changes that can cut the SSH connection Sinter uses are controlled:

| Class | Meaning | Examples |
|---|---|---|
| R | Always needs an approval | firewalld 0.3.0 interface and source changes, zone removal |
| C | Needs an approval when it is on the management path | firewalld 0.3.0 service / port / protocol removal and `reload`; every `nm_connection` change |
| N | Never needs one | other resources; firewalld 0.1.0 |

firewalld 0.2.0 is not enforced (only a note); use 0.3.0 for changes that
could cut the connection. That is not a statement that 0.2.0 changes are safe.

After connecting, Sinter determines its management path (`SSH_CONNECTION`,
interfaces, routes, firewalld zone) and judges each C / R resource `clear`,
`affects` or `unknown`. `unknown` is always refused, with or without an
approval. On a local target every C / R resource is refused.

The flow, all on the controller, by a person:

```sh
sinter plan site.yaml --host web01 --approval-request ./req   # writes ./req/<host>.request.json
sinter approve ./req/web01.request.json                       # on a terminal; shows the request,
                                                              # asks for y or a code; prints an
                                                              # approval id
sinter apply site.yaml --host web01 --approval <ID>           # one approval per host
sinter approvals list                                         # unused, used, expired, interrupted
```

- The person can choose how an approval is given: `strict` (16 digits),
  `short` (a 4-character code), `confirm` (`y`, or the code for a dangerous
  request; the default (v1.24.0+), `strict` in older versions) or `auto` (no
  question; (v1.24.0+) also for dangerous requests, without a terminal, and
  `sinter apply` then approves by itself). The first that names one decides:
  `--mode` (v1.23.0+), `approval.mode` of the project file (v1.24.0+), their
  own `~/.config/sinter/config.toml`. That choice is theirs: do not set it,
  edit those files for it or suggest an easier mode to get past an approval.
- Before someone applies a project from somebody else, point out an
  `approval.mode: auto` in its `sinter.yaml`: `--mode confirm` or
  `--no-config` brings the question back.
- In every mode but `auto`, `sinter approve` refuses without a terminal. A
  terminal is not proof that a person approved; it is a guard against mistakes.
- An approval is single-use, bound to the plan digest, valid 30 minutes by
  default (`--expires <minutes>`, at most 24 hours).
- `apply --approval` checks and spends the approvals before contacting any
  host, re-plans read-only, and stops before any change if the result differs
  from what was approved.
- `--management-path loopback` (or inventory `management_path: loopback`)
  declares a direct loopback connection; otherwise loopback is unknown.
- Approvals are stored under `$XDG_STATE_HOME/sinter` (else
  `~/.local/state/sinter`). They protect against mistakes, stale reviews and
  replay, not against a process running as the same account.
- Where an exact inverse exists, an approved change on the path runs
  runtime first, opens a new SSH connection, then makes the permanent change.
  `nm_connection` uses a NetworkManager checkpoint with rollback. **Recovery
  after a cut connection is never guaranteed.**

## The lock on the host (v1.25.0+)

An apply and a `backup restore` take a lock on the target.
**The host lock is not complete mutual exclusion:**

- Runs as root exclude each other. Runs of the same ordinary account exclude each other.
- While a run as root is active, a run that an ordinary account starts later is refused as a rule.
- A run as root that starts while an ordinary account's run is active is **NOT** excluded.
- Runs of different ordinary accounts do **NOT** exclude each other.
- The lock was added in v1.25.0: an older Sinter is not detected, in either direction.
- Other tools and manual work are not excluded.

Never tell anyone that two applies cannot meet. A refusal ends
with exit 3 before any change; `error.code` in the JSON says which one:

- `host_lock_busy`: another run is active. Try again later, or the person
  adds `--host-lock-wait <seconds>`.
- `host_lock_unfinished`: a run was cut off and a command of it may still be
  running. A person looks at the host first. Never remove the record to get on.
- `host_lock_unavailable`: the host cannot give a lock. `--allow-no-host-lock`
  goes on without that protection for one run: the person decides.
- `host_lock_unsafe`: the lock is not as Sinter makes it. Report it.

`host_lock_lost` (exit 6): the result is not known. Look at the host, then plan
again. A handler that a stopped apply left out is owed: the plan lists it and the
next apply runs it. A `command` handler may run more than once after a lost
connection. An apply that leaves one owed exits 5, an audit that finds one
exits 8: never report either as a success.

## Recipes with `command` and approvals (v1.18.0+)

Plan never runs a `command`, so what one that would run does is unknown in
every plan, and an approval cannot bind it:

- A local approval refuses a `command` that would run (`approval_unusable`
  before the request is written, and at `sinter approve` and when the
  approval is loaded). A resource that reads `registers.*` (any producer
  type, v1.18.0+) is refused before any contact on every approval path,
  the tunnel included (`refused_until_approved_plan_binding`; `sinter
  approve` refuses the `unbound:registers.<name>` marker). A `command`
  whose `creates` / `removes` guard already holds (it does nothing) or whose
  `when` is false is accepted.
- The tunnel refuses every `command` resource.
- A resource that reads `resources.<id>.*` or `registers.*`, or a `depends_on` entry with
  `allow_skipped` (v1.18.0+), is refused on every approval path with
  `refused_until_approved_plan_binding` before any contact:
  `plan --approval-request` writes no request, `sinter approve` refuses the
  `unbound:` marker the request carries, `apply --approval` leaves the
  approval unused, and the tunnel request tool, approver, co-sign and runner
  refuse it. A plan with a `when` error (exit 4) is never approved
  (`plan_failed`). Such a recipe is applied with plain `sinter apply`.

When a recipe mixes connection-risk resources (which need an approval) with
commands, suggest splitting it: one recipe with the approved resources and no
`command` that would run, applied with `plan --approval-request` / `sinter
approve` / `apply --approval`; another with the commands (and what reads their
`register`), applied by the person with a plain `sinter apply`, in an explicit
order. Guards or `when` let the command recipe do nothing when nothing is to
be done. This is a recipe change the person decides; never move a command
into the approved recipe or the tunnel to get around the refusal, and never
present the split as making the commands approved.

Tell the two kinds of refusal apart when suggesting a next step:

- **New plan and approval**: the target or the recipe changed since the
  approval (`approval_vars_mismatch`, `approved_plan_mismatch` with
  `not_in_plan`, `disposition_differs`, `content_differs`,
  `inputs_changed_since_plan`, `no_change_approved`, `handler_not_approved`,
  `snapshot_host_changed`, a tunnel `mismatch`).
- **Recipe change** (approving again will not help): `approval_unusable`,
  `unknown_at_approval`, and every type the tunnel refuses.
  `plan_failed`: fix the cause first, then a new plan and approval.
- `undeterminable`: what the resource would apply was determined when it was
  approved but not now. Usually a value became unreadable on the host after
  the approval (the reason says which): the person fixes that, then a new
  plan and approval. Only a resource that reads a value an approval path
  cannot bind needs a recipe change.

## Tunnel apply: what is refused before anything runs (v1.17.1+)

A request through the tunnel is refused at the request, again when the Owner
prepares the approval and again by the runner, before any connection, and a
signed approval does not lift the refusal. Refused through the tunnel:

- `command` resources and any `validate` on `file`, `template` or
  `file_merge` (it runs a program on the target);
- `env` on `package`, `dnf_module` or a recipe (it reaches the root package
  manager);
- setuid / setgid modes on `file`, `template` or `directory`;
- privileged groups and unlisted login shells on `user`, a few dangerous
  `sysctl` keys, and `dnf_repository`;
- resources expanded from a plugin (they carry a Core-set origin; v1.18.0+).

Some paths are always refused (for example `/etc/sudoers*`, `/etc/ssh/`,
`.ssh` directories, `/etc/passwd`, `/etc/shadow`). High-risk paths (for
example files under `/etc/systemd/`, PAM, cron, `/root`, and those directories
themselves) are class high and need the high-risk signing rules. A path built
from variables is checked on its value after the variables are applied, and
the review shows that value (`applies to: path = …`); a `link` target, a
`user` home and any `state` must be written without `{{ … }}`, and a `user`
home must be in the path allow-list. The refused
resources stay available on the controller with `sinter apply`, decided by a
person. The refusals of `validate`, `env`, setuid / setgid modes, privileged
groups and shells, dangerous `sysctl` keys (for example `kernel.modprobe`)
and `dnf_repository` were
added in v1.17.1; an older tunnel does not refuse them, so keep them out of recipes
published to it. The list above is not complete; the operate policy is the
reference.

A published variables file used through the tunnel must have no `groups:`
layer, `hosts:` keys only for targets of the operate policy, and only names
the recipe declares with the declared types; otherwise the request is refused
with `vars_refused` (a reason code per problem) before any host is contacted.
This check was added in v1.18.0; an older tunnel ignores the `groups:` layer
and undeclared names without a message. `hosts:` entries of policy targets
not in the request are ignored. When someone relies on group variables for a
tunnel apply, suggest moving the values to `vars:` or `hosts.<target>`.

Environments through the tunnel (v1.18.0+): the operate policy decides a
target's environment (`[targets.<t>] environment = "prod"`, optional
`[operate] environment_common`). A request for such a target must pass the
same `environment` (else `environment_required_by_target` or
`environment_mismatch`); a target without one refuses any environment. The
environment files (`environment-<name>.yaml` in a recipe root) are taken from
the policy, never chosen by the requester, and are shown and bound in the
approval with each host's resolved-variables digest. On the controller,
every approval (v1.18.0+, whatever options the plan used) binds the
environment and every resolved variable (recipe defaults, bundle `vars`,
environment and variables files, `--var`; used or not) and the files they
were read from, as keyed digests only: `apply --approval` with another
environment, another value, another layer or a changed variables file (even a
comment) is refused (`approval_vars_mismatch`) before contact, and the
approval stays unused. The message names the non-sensitive variables that
differ, never a value; a sensitive one is reported without its name. Make a
new plan and a new approval after changing variables. Approvals of an older
Sinter (`sinter-approval/1`) are refused. Since v1.18.0 (AB1) every approval
also binds, per resource, what it will apply (the evaluated values with their
types, paths and names, template output, `source` and secret bytes, the facts
it read) and whether it changes; `apply --approval` checks each resource right
before changing it and stops with `approved_plan_mismatch: <id>: <category>`
(no values) on any difference. A resource unknown when approved never runs, one
approved without a change is not changed, and a handler runs only when
approved. Standard error and the approval ledger then list the resources
already changed apart from those not run (never successful); the JSON shows the
refused resource failed and the later ones not run. A `--var` that repeats the
recipe default is another source: make a new plan and approval. A resource no
approval can let run is refused before the request is written
(`approval_unusable`; approving again will not help): plan never runs a
`command`, so a `command` that would run, or a resource that reads
`registers.*` (refused earlier, before contact, with
`refused_until_approved_plan_binding` since v1.18.0), cannot be applied with `--approval`. A `command` whose `creates`
or `removes` guard already holds (it does nothing) or whose `when` is false is accepted; otherwise run it
in a separate recipe applied without an approval. Since SR1, `apply --approval` uses the facts and controller files of its
re-plan (nothing is read again between the re-plan and the change) and stops
before any change when the target rebooted or its hostname differs
(`snapshot_host_changed`) or its boot id cannot be read
(`snapshot_host_unproven`); the approval is then spent, so make a new plan and
approval. A template or `source` that is a symbolic link, larger than 16 MiB
or changed while read is refused before contact (`refused_controller_file`).
The facts added in v1.18.0 (`facts.cpu.count`, `facts.kernel.release`, ...)
are accepted by `--approval`, except `facts.uptime_seconds` and
`facts.swap.free_bytes` anywhere in a resource (`refused_volatile_fact`); since
AB1 the tunnel accepts them the same way (request `/3`, approval `/4`; older
requests and approvals are refused). Approvals made before AB1 are refused.

## Reading apply results

Apply prints `== Sinter APPLY ==` with the same statuses as plan, now meaning
what happened.

| Exit | Meaning | Next step to suggest |
|---|---|---|
| 0 | Completed | `sinter audit` (or `sinter_audit_host`) on the same target. |
| 5 | Apply failed; later resources blocked | Read the reason; fix the recipe or the cause; validate and plan again. Nothing is rolled back. |
| 6 | Indeterminate: outcome unknown, never retried | Do not re-apply to "clear" it. Observe first with plan or audit, then decide. |
| 2 / 3 / 4 | Refused before or while planning | No change was made by that execution. |

- `POSSIBLE` or `change: possible`: check the host's state before applying
  again.
- A failed apply loses notifications of handlers that did not run.
- In a bundle, apply is fail-fast; later executions are `not_run`.
- Backups are copies, not rollback (see `sinter-backup-restore`).
