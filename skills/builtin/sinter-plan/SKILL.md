---
name: sinter-plan
description: "Read and present a Sinter plan. Covers what plan observes and never does, the text statuses (ok, CHANGED, POSSIBLE, FAILED, INDET, skip, guard, blocked, ?), known/unknown, the JSON resource fields, manager reloads, needs-root notes, \"decided at apply\" in bundles, connection-risk notes, plan exit codes, and the difference between the snapshot tool sinter_plan and a real sinter_plan_host. Use after running a plan (CLI or MCP), or when someone asks what a plan result means and what to tell the person who will apply."
license: Apache-2.0 OR MIT
---

# Reading a plan

Japanese: [references/ja.md](references/ja.md).

## What plan is

- Connects (or uses the local machine), observes each resource and prints a
  **non-authoritative preview** of what apply would do.
- Never writes files, changes ownership or permissions, installs or removes
  packages, changes services, runs `systemctl daemon-reload`, runs `command`
  resources or runs handlers.
- A plan is not an approval and is never replayed: apply observes again
  before every decision, so its result can differ if the host changed.

Ways to get a plan:

| Way | Target | Notes |
|---|---|---|
| `sinter plan RECIPE [target options]` (human, CLI) | local machine, `--host`, or inventory | Full recipe features. |
| `sinter_plan_host` (MCP) | a name from `sinter_list_targets` | Real read-only observation; inline recipe only; content diffs redacted. |
| `sinter_plan` (MCP) | snapshot `ubuntu2404`, `ubuntu2604`, `rocky9`, `rocky10` | **Simulation** against canned facts: no SSH, no real host. Always say so. |

Only present a plan that actually ran. Never write an expected plan as if it
were output.

## Text output

Since v1.24.0 the normal output is short: host, one line per resource, failures,
warnings and the totals. Use `sinter plan -dd` to review a plan; differences,
facts and paths need at least `-d`. The rest of this section describes `-dd`;
earlier versions have no `-d` or `-dd` for plan and print this without one.

Starts with `== Sinter PLAN ==` and a `target facts:` line (hostname, OS,
family, version, architecture). Each resource prints one line, for example
`WILL CHANGE  motd [file] known/normal` (since v1.23.0; `CHANGED` before), then a diff or reason.

| Status | Meaning in a plan |
|---|---|
| `ok` | Already in the desired state. |
| `WILL CHANGE` | Would be changed (since v1.23.0; `CHANGED` before). Not an error. |
| `POSSIBLE` | It may change; not known before apply (often `?` before it was added in v1.23.0). |
| `FAILED` | The resource cannot be planned; later resources are blocked. |
| `INDET` | Outcome unknown (mainly an apply status). |
| `skip` | Its `when` was false. |
| `guard` | A `creates` / `removes` guard is already satisfied. |
| `blocked` | Not evaluated because of an earlier failure or an unmet dependency. |
| `?` | Unknown: for example every `command` resource (plan never runs it), a `when` that reads a register, or a service waiting for a manager reload. |

- `known/` or `unknown/` before the disposition says whether current state
  was fully observed.
- `pending handlers` lists every notified handler: plan never runs one. It
  also lists one that an earlier apply still owes, although no resource changes (v1.25.0+).
- `manager reloads (systemd daemon-reload):` lists the reloads an apply
  would perform. A service depending on a not-yet-applied unit change shows
  `POSSIBLE` (since v1.23.0; `?` before) "deferred/unknown until manager synchronization at apply"; that is not
  "unchanged" and not a failure.
- `needs root:` notes (shown by default since v1.5.2) mark changes only root
  can make when neither a root login nor `--sudo` is used. Apply will fail
  for them unless privilege is added by the person running it.
- `BACKUP <path> [planned]` lines list declared backups; nothing is copied.
- In a bundle (v1.16.0+), "decided at apply" names an earlier recipe that
  would create the missing parent, account or unit on the same host.
- With an inventory, `== target resolution ==` comes first; read which hosts
  were selected.

## JSON (`--format json`)

One object on stdout: `mode: "plan"`, `status` (`success` exit 0,
`plan_error` exit 4), `facts`, `resources`, `handlers` (always empty in a
plan), `handlers_pending`, `manager_reloads`, and `backup` when declared.

Resource object fields:

| Field | Values |
|---|---|
| `id`, `loop_index` | Identify a resource together. |
| `execution` | `not_run`, `succeeded`, `failed`, `indeterminate` |
| `change` | `none`, `changed`, `possible` |
| `verification` | `not_applicable`, `not_performed`, `verified`, `failed`, `unknown` |
| `disposition` | `normal`, `skipped_by_condition`, `guard_satisfied`, `blocked_by_dependency`, `blocked_by_fail_fast` |
| `unknown` | `true` when state was not fully observed (`?`) |
| `sensitive`, `reason`, `diff`, `notes`, `origin`, `type` | `reason` / `notes` are `"<redacted>"` for sensitive resources |
| `condition` (v1.18.0+) | Only when a `when` was evaluated: `result` (`true`, `false`, `unknown`, `error`), `reason` (Unknown code or error category, never a value), `inputs` (names read, or `"<redacted>"`) |

Value sets are closed; ignore unknown extra fields.

## Unknown, possible and indeterminate

- **Plan-side unknown** (`?`, `unknown: true`): the preview is incomplete for
  that resource. Nothing was changed. Name every such resource when you
  present the plan; its effect is known only after apply.
- **Possible change** (`change: possible`): a change may have happened or may
  happen and cannot be confirmed.
- **Indeterminate** (`INDET`, exit 6): an apply-side state; see
  `sinter-troubleshooting`.

## Connection-risk notes (v1.15.0+)

Resources that can cut the SSH connection (firewalld 0.3.0, `nm_connection`)
are classified R (always needs approval), C (needs approval when on the
management path) or N. After connecting, each C / R resource is judged
`clear`, `affects` or `unknown`; `unknown` is always refused, and on a local
target every C / R resource is refused. `plan --approval-request DIR` writes
one request per host for the approval flow (see `sinter-safe-apply`).

## Plan exit codes

| Code | Meaning |
|---|---|
| 0 | Plan completed. Differences (`CHANGED`) still exit 0. |
| 2 | Validation / usage error before contact. |
| 3 | Connection, capability or security error. |
| 4 | Plan could not be completed safely (`plan_error`). From v1.18.0 a `when` that fails in plan makes only that resource `FAILED` (`condition.result` `error`): its dependents are blocked and the rest is still planned. |

## Presenting a plan to the person who will apply

1. Say which target and options the plan used, and whether it was a real host
   or a snapshot simulation.
2. List what would change. Call out explicitly, with resource ids:
   removals (`state: absent`), `command` resources (show `program`, `args`,
   guards; explain plan did not run them), stopped or disabled services,
   handlers that restart or reload, content replacement of existing files,
   owner / group / mode changes, connection-risk resources, anything that
   needs root.
3. List every unknown (`?`) and possible result.
4. State that the plan is a preview and that applying is the person's own
   decision on the controller with the CLI. Do not apply, and do not suggest
   a way around a refusal.
