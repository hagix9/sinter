# Making up for a handler that did not run (FR-038)

Status: implemented for v1.25.0 with the recommended option of each decision, not measured on Linux; differences are listed in
`../v1.25.0/host-lock-and-owed-handlers.md` §2. Depends on `apply-lock.md`. Owner decisions in §8 come first, because it changes what
`apply` does and what a plan shows.

## 1. The problem

A handler is queued when its resource has changed (`Engine::run_in_budget`, `notified`) and runs after all resources. If the run stops, is cut
off, or the handler fails, the next apply finds the resource correct and notifies nobody (DESIGN §18, "UNCHANGED LIMIT"). The service keeps the old
configuration, a `ca_trust` or `command` handler never runs. A run that ends by itself names them (`handlers_pending`); one that was
cut off cannot. Since v1.23.0 `audit` reports a file newer than its service as `NOT_CONFIRMED` (`checks::stale_configuration`, DESIGN §72.4).

## 2. How a later apply can learn of it

| | Time evidence (file newer than service) | Record on the target |
|---|---|---|
| Kinds of handler | `service` only; nothing for `ca_trust`, `command` | all |
| Needs a restart but is missed | changes within one second, clock set back, a reload the program refused, included files | changes by an older Sinter or without a lock |
| **Restarts without need** | file rewritten with the same content or touched by another tool; service told without systemd (`nginx -s reload`); clock set forward | only when a run is cut between the handler's success and the removal of the entry; §4 closes this for `restart` |
| Written on the target | nothing | one small file, only while something is owed |

**Recommendation: the record decides that a handler is owed; evidence of the service can only cancel it, never create it.** Time alone never causes
a restart; it stays what it is today, a finding of `audit`.

## 3. The record

One file per notifying resource and handler, so that no entry is lost when another is rewritten:

- root: `/var/lib/sinter/owed/` (0700). Not `/run`: a restart of the host makes a service read its files, but
  does not make up for `ca_trust` or `command`. An ordinary account: `~/.sinter/owed-<machine digest>/`. Root never reads an account's entries.
- Same rules as for the lock directory: owner, mode, no links; anything else is refused, not repaired.
- Content: format version, run id, boot id, digest of the resource's identity (type and path or name), handler kind and action, digest of the handler's
  definition, state, and for a `service` its `InvocationID`. **Digests only: no path, unit name, argument or content.** The record is never a
  source of what to run. What runs is always the handler of the present recipe; a forged entry can at most run a handler that this recipe notifies.

| State | Written | Means |
|---|---|---|
| `intent` | under the lock, **before** the first command that changes the resource | the change may have been made |
| `owed` | after the change was verified, with the `InvocationID` seen then | the change was made, the handler has not run |
| (removed) | after the handler ended and its verification succeeded | nothing is owed |

If `intent` cannot be written, the resource is not changed and the run stops there: a notification that could be lost silently is what this feature
exists to prevent. If a resource turns out not to have changed, or its publication was restored (`restore_unrun_handlers`) and that restore was verified,
the entry is removed. If the removal fails, the entry stays and the run says so.

## 4. What the next apply does

The lock is held and the lock script has shown that no command of the earlier run is left; otherwise there is no next apply
(`host_lock_unfinished`). Each resource is then observed as always, in its order:

| Entry | Resource now | Decision |
|---|---|---|
| any | not as declared | it is changed now and notifies as usual; the entry is replaced |
| `owed` or `intent` | as declared | the handler is queued with the cause `owed since run <id>`, unless cancelled below |
| any | indeterminate or failed | nothing is queued, the entry stays |
| any | not in this recipe, or skipped | nothing runs, the entry stays; a note gives the number of entries this recipe cannot make up for |
| any | in the recipe, but the handler is no longer notified or has another definition | not run; the entry stays and the note names the resource. The operator decides (OD-H3) |

`intent` with a resource that is as declared is enough: an entry is only written for a resource that was *not* as declared, so it has been changed since.

Cancelled, with the evidence shown in the report, only for a `service` handler and only when the service is active:

- `restart` or `reload`: the boot id differs from the entry's. The service has started since, after the change.
- `restart` or `reload`, state `owed`: the unit's `InvocationID` differs from the one noted after the change. systemd gives a new one at each start, without
  a clock. This also covers a run that was cut after a successful restart.
- State `intent` has no `InvocationID` from after the change, so only the boot id counts.

A reload has no such identity (`StateChangeTimestamp` has one-second display and other causes): without proof the reload is done. An inactive service is
not started because of an entry beyond what its handler does today.

Queued handlers join the normal handler phase: declaration order, each at most once, stop at the first failure, same verification.

## 5. Why it never restarts without need

A handler runs only if (a) an entry of a run under the lock says that its resource was being changed, (b) the present recipe declares the same resource, the same
handler and the same `notify`, (c) the resource is verified as declared now, and (d) nothing proves that the service has started since. No entry, no handler:
a first apply after the update, a touched file or a wrong clock cause nothing.

One case remains: a `reload`, `ca_trust` or `command` handler that succeeded when the run was cut before the entry was removed runs once more. For
`command` this must be documented: such a program has to stand being run twice. The alternative, removing the entry before the handler runs, would lose
it in exactly the case this feature is for.

## 6. Why it never reports success without evidence

- The entry is removed only after `run_handler` returned success with its verification, never because time has passed or because the resource is as declared.
- A handler that fails or whose end is unknown leaves its entry; the run ends `failed` or `indeterminate` as today, and the next apply tries again. No loop within
  a run.
- Entries that this recipe cannot make up for are shown in text and JSON (`handlers_owed`) in every plan and apply on that host.
- A cancelled entry is shown with its evidence, not as a handler that ran.
- `audit` reads the entries too: an owed handler is `NOT_CONFIRMED`, also for `ca_trust` and `command`, which FR-038 cannot see today.
- The success of a handler still means what DESIGN §18 says and no more (exit status for `ca_trust` and `command`).

## 7. Dependence on the lock, plan and approval

- **Lock.** Without it a second run could read an entry of a run that is still working and restart its service in the middle, or remove an entry that has just
  been written. Therefore entries are only written, used or removed under the lock. A run with `--allow-no-host-lock` does none of the three and says that lost
  handlers of it will not be made up for.
- **The lock's own record** (`apply.run`) answers "may something still run?", the entries answer "what is still to be done?". They stay apart: removing
  `apply.run` by hand, the documented way out, must not remove what is owed.
- **Plan** reads the entries (read-only, no lock; each file is replaced in one step) and shows an owed handler, otherwise apply would restart something no plan
  announced. A plan can then have no resource change and one handler.
- **Approval.** `ApprovedPlan::allows_handler` refuses a handler that was not approved. An owed handler is in the plan and its request (`handlers_pending`) as such; if
  entries appear between plan and apply, the apply refuses that handler and the entry stays. No exception for owed handlers.
- **Older Sinter** neither writes nor removes entries. If it changes the resource and restarts the service, the `InvocationID` cancels the entry; for the other
  kinds the handler runs once more.
- **Cost.** A run that changes nothing: the lock script can count the entries in its answer, so no further round trip. A change that notifies: two more short commands,
  and one per handler.

## 8. Owner decisions

- OD-H1: a record on the target as described (recommended), or only detection as in v1.23.0.
- OD-H2: when the entry cannot be written, stop before the change (recommended), or go on with a warning.
- OD-H3: an entry whose handler definition has changed: leave it to the operator (recommended), or run the present definition.
- OD-H4: `command` handlers take part (recommended, with the note of §5), or only `service` and `ca_trust`.
- OD-H5: a way to dismiss an entry without running the handler: remove the file on the target (recommended for a first version), or a command of Sinter.

## 9. Steps and tests

1. A fixed script `owed.sh` (`put`, `settle`, `list`, `drop`) with the directory checks of `applylock.sh`; its own tests with real shells.
2. Engine: `intent` before the first mutation of a notifying resource, `owed` after its verification, removal after the handler; plan and audit read.
3. Report, approval request and JSON.

Tests at least: a cut before the change, after the change, before, during and after the handler, for each kind; a second cut in the run that makes up for it; restart
of the host; service restarted by hand; resource or handler removed or changed in the recipe; skipped resource; touched file without an entry (nothing runs); unsafe
directory; entry that cannot be written; approval given before the entry existed; no lock; sensitive resources and handlers (redacted).

To measure on real hosts: `InvocationID` on all supported systems (EL 8 has systemd 239), after `restart`, `reload`, a crash with `Restart=` and socket activation; SELinux
label of `/var/lib/sinter/owed`.
