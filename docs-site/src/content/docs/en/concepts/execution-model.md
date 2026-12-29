---
title: Execution Model
description: plan vs apply vs audit — observation, verification, fail-fast, indeterminate states.
---

Sinter separates observation from mutation and keeps the outcome dimensions
distinct.

## validate

`sinter validate` loads the recipe, expands includes and loops, checks schema
and semantics — and never contacts a target.

## plan — observation only

`sinter plan` connects to the target and observes each resource's current
state, then reports what an apply would do. It never:

- writes files or uploads staging data
- changes permissions or ownership
- installs or removes packages
- changes services
- runs `systemctl daemon-reload`
- executes command resources

A plan is a preview, not an approval artifact — it is never replayed as
authority.

If an earlier resource in the plan changes a systemd manager input (a unit
file, drop-in, alias link or `system.conf`), or the manager already reports
`NeedDaemonReload=yes`, later `service` resources are reported as unknown
(`POSSIBLE`, up to v1.22.0 `?`; deferred until manager synchronization at apply) rather than "unchanged"
or failed. The reloads an apply would perform are listed separately under
`manager_reloads`.

## apply — observe, mutate, verify

`sinter apply` re-observes every stateful resource immediately before deciding
to mutate. After a mutation it verifies the outcome. Mutations that cannot be
confirmed are reported as **indeterminate**, never retried automatically
(timeout after dispatch, lost response, signal uncertainty).

**Manager synchronization.** When a changed resource touches a systemd manager
input, or a unit reports `NeedDaemonReload=yes`, `apply` runs
`systemctl daemon-reload` at the consumer boundary: before a `service`
resource decides, before each notified handler, and at the end of a successful
apply. The unit is observed again after the reload, and only that fresh state
decides what to do. A reload does not restart anything. See
[service](/en/reference/resources/service/#automatic-manager-synchronization).

**Handlers phase.** After normal traversal succeeds, handlers run in
declaration order, each preceded by a manager reload if one is pending, then a
fresh observation, the `restart`/`reload` action, and verification. A run that
stopped early does not start a new reload; the report then says the manager is
unsynchronized.

### Handlers of an apply that stopped

Handlers run only when the apply did not stop, that is when no resource failed or ended
indeterminate. If an apply fails, or is cut off, after a resource changed a file that notifies a
handler, the handler does not run.

**From v1.25.0 the next apply makes up for it.** Before an apply changes a resource that notifies a
handler, it writes a small record on the host, and removes it when the handler has succeeded. A later
apply that finds such a record, and the resource as declared, runs the handler, even though nothing
changes. This holds for `service`, `ca_trust` and `command` handlers.

- **What runs is the handler of your present recipe**, and only when that recipe still has the same
  resource, notifies the same handler, and the handler still does the same. Otherwise nothing runs,
  and the report says that the handler is *still owed*: do by hand what it did, then remove the record.
- **Several resources that notify one handler have one record**, which names them all by digest. It is there
  before the first of them changes. A later apply runs the handler when it has at least one of them as
  declared. The report then names the handler, not the resource.
- **Without a record nothing runs.** A file that is merely newer than its service, or was changed by
  hand, causes no restart.
- **A service that was started again in the meantime** has read the new file. The handler is then
  *not needed any more*. Sinter goes by the start that systemd reports, not by a clock. A `reload` by
  hand cannot be recognised, so the handler runs once more.
- **A `command` handler must stand being run more than once.** Sinter does not promise that it runs
  exactly once. When the connection is lost, or the apply is cut off, while the handler runs or before
  the record is removed, the next apply runs it again, also when it had succeeded. The same holds for
  `reload` and `ca_trust`, where it does no harm.
- **A handler that stays owed is never a normal end.** An apply whose recipe has the handler, but which
  does not run it (another definition, a skipped resource, a Tunnel apply, whose approval does not list it), ends as
  `apply_failed` with exit code 5, although its changes were made; a bundle stops there. An `apply --approval` on the terminal whose
  approval is older than the owed handler is refused before any change: plan and approve again. An `audit`
  that finds an owed handler exits 8, with every audit policy. A `plan` names it and exits 0, as for any
  change. An entry that only another recipe can make up for is named and does not change the exit code
  of `apply`.
- **`plan` lists such a handler** under `pending handlers`, with the run that owes it, although no
  resource changes. An approval made before that does not cover it: plan and approve again.
- **When the record cannot be read or written**, an apply that notifies a handler stops before it
  changes anything (`handlers_owed_unknown`, exit 3) or before it changes that resource. Sinter does
  not repair the directory; see who changed it.

The records are in `/var/lib/sinter/owed/` (with `--sudo` or as root) or in `~/.sinter-owed/`. They hold
the run, digests and the kind of handler, but no path, service name, argument or content. To dismiss
one without running its handler, remove its file on the host while no apply runs.

Each entry waits until the disk has confirmed it. If the disk reports a failed write, the resource is not
changed and the apply says so. On Ubuntu 26.04 Sinter uses the GNU program that the release installs as `gnusync`,
because its own `sync` does not report such a failure; nothing is installed or configured. A disk that
confirms a write and loses it afterwards cannot be found out.

:::caution[A working GNU `sync` is required to find failed writes]
Finding a failed write is supported only on hosts where the `sync` of GNU coreutils works. Every supported system has it
in its normal installation: as `sync`, on Ubuntu 26.04 as `gnusync` from the required package `gnu-coreutils`. Do not
remove it. Without it Sinter does not stop. It uses other calls, and these can miss a failed write: Sinter may then
report a backup, or another file it waits for, as stored although it is not on the disk. In a test on Ubuntu 26.04 with
a failing disk, 4 of 120 failures were missed without the GNU program and none of 120 with it. On Rocky Linux 9 with
ext4, 2 of 5 were missed in a test that kept Sinter from using it. To check a host, run
`gnusync --version` on Ubuntu 26.04 or `sync --version` elsewhere; the answer must contain `(GNU coreutils)`.
:::

:::caution[What is not made up for]
- An apply by Sinter before v1.25.0, or one with `--allow-no-host-lock`: neither leaves a record.
- Handlers of [plugins](/en/reference/resource-plugins/). They restore or check what was not loaded in their own way.
- `sinter backup restore` notifies no handler.
- MCP and the Tunnel do not read the record, so their plans do not show an owed handler, and an apply
  approved through the Tunnel leaves it owed. Run `sinter apply` on a terminal.
- A changed argument of a *sensitive* handler is not noticed: only its type and action are compared.
:::

**Recovering by hand.** The report names every handler that did not run: the
text output lists them under `pending handlers`, and the JSON output lists the
IDs in `handlers_pending` (a handler that ran and failed is in `handlers` with
`state` `Failed` or `Indeterminate`). When the next apply will not make up for one, find the
handler in the recipe and perform its action yourself, for example
`systemctl restart app.service` or `systemctl reload app.service` for the
handler's `service` and `action`; for a `ca_trust` handler run
`update-ca-certificates` (Debian, Ubuntu) or `update-ca-trust extract` (RHEL,
Rocky Linux, AlmaLinux) as root; for a `command` handler run its `program`
with its `args` yourself.

## audit — read-only verification

`sinter audit` answers a different question than `plan`. Plan asks *what
would an apply change?*; audit asks *does the target already match the
recipe?* It uses the same read-only observation paths, never mutates, and
reports each resource as `PASS`, `DRIFT`, `NOT_AUDITABLE`,
`NOT_APPLICABLE`, or `ERROR` in deterministic dependency/execution order.

- Command resources are always `NOT_AUDITABLE` — audit never executes them.
- Audit never runs `daemon-reload`. A service whose manager reports
  `NeedDaemonReload=yes` shows an independent `manager_reload` drift, even when
  it is active and enabled as desired. `NeedDaemonReload=no` is a limited
  observation, not proof that the loaded definition equals the file on disk.
- Exit codes encode the verdict: `0` when nothing drifted and no observation
  errors occurred, `7` on drift or an `UNHEALTHY` check, `6` when any observation errored — errors
  dominate drift. An exit-0 audit may still contain `NOT_AUDITABLE` or
  `NOT_APPLICABLE` resources, so check the summary rather than assuming
  every resource was verified.

## Result dimensions

Sinter reports execution, change, verification, and disposition separately so
states like `changed`, `failed`, `indeterminate`, `possible`, `verified`, and
`blocked` are not flattened into a boolean.

- A mutation that succeeded followed by a later failure still reports the
  change truthfully.
- A verification failure is never reported as success.

## Fail-fast

The first failed or indeterminate resource stops the run. Remaining resources
are reported as `blocked`.

## Target-side execution

- Local targets are used when `--host` is omitted; SSH otherwise.
- From v1.1.0, `--inventory` runs a recipe on several hosts — only on the
  hosts its own `targets` select. Being in the inventory never authorizes
  execution; a recipe without `targets` is an error. See
  [Multiple hosts](/en/reference/cli/#multiple-hosts).
- Remote commands run with exact argv — no unintended shell evaluation; NUL
  bytes are rejected.
- `--sudo` runs every target-side operation as root via non-interactive
  `sudo -n`. Sinter never retries a permission failure with sudo.
- Command resources get a fixed baseline environment (`PATH`, `LANG`,
  `LC_ALL`, `HOME`); controller and SSH-session variables are not inherited.
- Filesystem mutations enforce a parent-path trust boundary, reject
  unexpected symlinks, and publish content atomically: by rename outside a
  shared directory, or by hard-linking a private staging file inside a sticky
  shared directory such as `/tmp`. When running as root, a path inside an
  unprivileged account's own directory is managed as that account (`setpriv`).
- Captured stdout/stderr per command is limited (1 MiB each).

## Package backend isolation (dnf)

On RHEL-family targets, package installs run through a private snapshot of
the DNF metadata cache: cache-only metadata validation and deterministic
transaction resolution freeze the exact package identities; the resolved
RPM payloads are then downloaded through the native `dnf`/librepo transport
— repository authentication stays with dnf/librepo — and each payload's RPM
identity is verified against the frozen transaction set before a final
cache-only `dnf` install (`-C --setopt=cachedir=...`). If payload
completeness or identity cannot be proven, the install fails closed before
any mutation. The private snapshot is created with 0700 permissions and
removed after the operation, including on failure.
