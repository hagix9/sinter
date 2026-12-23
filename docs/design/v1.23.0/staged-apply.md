# Staged application to several hosts

Status: **candidate A approved and done in v1.22.0; B to E are future candidates, not approved, not implemented.**
Research of 2026-12-23, read at commit `8591f04c`.

## 0. Note of 2026-12-23 (Phase 4-A, Owner decision)

- **A (document only) is approved and done in v1.22.0:** the guide "Apply to several hosts in stages"
  (`docs-site/src/content/docs/{en,ja}/guides/staged-apply.md`).
- **Parallel runs (D), batches and a native canary (B) stay future candidates to be examined.** They are not permanently
  rejected. The same holds for C and E. "Not recommended" and "not planned" below were the assessment of the research; they
  are kept as such and read "not now". DESIGN §40.9 says the same of parallel execution: "deferred, not refused".
- **Correction: serial execution alone does not prevent an outage of the whole service.** A unit can be `active` before
  it serves, so the next host may go down while the first is still starting; and without a health check the same bad
  change reaches every host in turn. Load balancer, quorum and dependencies are the operator's. Statements in §1, §4 and
  §7 that sound stronger are to be read with this.
- **The published `canary.sh` replaces the one in §5.2.** That one had no way to pass `--sudo` or other options, accepted
  a group (`@web`) or a list as one "host" and so could change several hosts without a check, returned the exit code of
  the health program (which can look like one of Sinter's), and found out that the health program cannot run only after
  the first host was changed.

## 1. 要約（日本語）

- 複数ホストへの `apply` は、いまも**1 台ずつ、ホスト名順**に進み、最初の失敗で止まる。残りのホストには接続しない。
- 1 つの `sinter` 実行の中で全台を同時に再起動することはない。ただし、それだけではサービス全体の停止は防げない（§0 の訂正）。
- 足りないのは「適用後に本当に動いているか」の確認である。`restart` handler は systemd の `active` しか見ない。
- いまの機能だけで、カナリア（1 台目を確認してから残り）は実現できる。§5 の短いシェルスクリプトで足りる。
- 注意点は 3 つ。bundle はレシピ単位で全ホストを回る。失敗した handler は次回に再実行されない。`--approval` は接続前に全台分を消費する。
- 推奨は**文書化だけを先に行う**こと。新機能は需要が確認できた場合に限り、`--first <HOST>` を v1.23.0 の候補とする。並列実行は今は推奨しない（将来の検討候補。§0）。

## 2. The need

1. Confirm health on the first host before the rest are changed.
2. Never stop the same service on all hosts at once.

Copying another tool's `serial` is not a goal. The measures are operational need, operator steps, safety and time.

## 3. How it works today

Evidence: **C** = code or design read; **R** = the real binary run against loopback listeners that record contacts;
**T** = existing test run for this study.

| Question | Answer | Evidence |
|---|---|---|
| Parallel or serial? | One (recipe, host) pair at a time, in one loop | C `src/main.rs` `run_executions`; DESIGN §19.4, §40.9; R |
| Order | Recipes in bundle order, then hosts by **name**. The order in the inventory, in `targets` or on the command line has no effect: `web03 web01` ran `web01` first | C `src/inventory.rs:96` (`BTreeMap`); R |
| One host fails in `apply` | The run stops. Later pairs are `not_run`, never contacted. Nothing is rolled back | C `src/main.rs:8044`; R; T `apply_stops_at_the_first_failed_execution` |
| One host fails in `plan`/`audit` | All hosts are still attempted | R; T `read_only_phases_attempt_every_selected_host` |
| Exit code | The most severe that ran: 6 > 5 > 4 > 3 > 2 > 7 > 8 > 0. Never 0 after a partial failure | C `src/main.rs:8050`; R |
| Unreachable host | Exit 3, a failure like any other. SSH setup has a 60 s budget | C `src/executor.rs:1382`; R |
| Narrowing | `--limit` or a selector (`web01`, `@web`, `@all`). No exclusion: `!web01` is exit 2 | C DESIGN §19.2, §39.2; R |
| Resume | No option. Run again: correct hosts report no change. JSON lists the `not_run` hosts | C DESIGN §19.4; R (JSON) |
| Lock between two CLI runs | None found. Only the approved runner locks hosts | C `src/operate/hostlock.rs:1` |

### 3.1 What verifies a host

- **Resources** are observed again after a change. A failed one stops the host and therefore the run.
- **A `service` handler** passes when `systemctl` exits 0 and the unit is `active` right after
  (`src/resources.rs:7292`). That does not show that the application answers.
- **A `command` handler** passes on exit 0. Handlers run in declaration order after all resources (DESIGN §18), so one
  declared after the restart is a per-host health check. Its failure is exit 5 and stops the run.
- **A `command` resource** runs before the handlers, so it cannot check what a handler restarts. There is no
  `failed_when` and no retry; `success_codes` and the program's own retry (`curl --retry`) take their place.
- **`audit`** compares state. It never runs commands or handlers, so exit 0 does not mean healthy.

### 3.2 Three traps

1. **A bundle is not host by host.** `[app, check]` on three hosts runs `app` on all three, then `check` on all three
   (R). A check in a later recipe comes after every host was changed. Run the bundle once per host instead.
2. **A failed handler is not repeated.** If the health handler fails on the first host, the next apply finds the file
   correct, notifies nobody, succeeds there **and goes on to the next host** (C DESIGN §18; T
   `no_notification_or_an_unchanged_notifier_means_no_run_and_several_mean_one`). Repair the first host and perform
   the actions in `handlers_pending` before running again.
3. **Approvals are used up together.** `apply --approval` marks the approvals of every selected host as used before
   any contact (`src/risk/approval.rs:626`). If the first host fails, the others need a new plan and approval. One
   run per host avoids this.

### 3.3 Approved runs through the tunnel

- The runner plans every host again first. Any difference on any host changes nothing anywhere
  (`src/operate/runner.rs:887`).
- It then applies one host at a time in the **order of the request**, not by name, and stops at the first failure.
  The rest are `not_started` and the run is `cancelled_partial` (`src/operate/runner.rs:1018`, `:1163`).
- `command` resources and handlers are refused (`src/operate/policy.rs:539`, `:1378`), so the only built-in health
  signal is `active`. For a real canary, make two requests: first host, check, then the rest.

## 4. Comparison

`n` hosts; `A` = apply time of one host including its restart; `H` = health check; `P` = read-only plan of one host;
`k` = batch size. Assumes equal hosts and a controller that is not the bottleneck. These are formulas, not measurements.

| | (a) all in parallel | (b) one at a time | (c) `k` at a time | (d) canary, then the rest |
|---|---|---|---|---|
| Today? | Not in Sinter; one process per host from a shell | **Yes, the default** | Not in Sinter; `batch.sh` (§5.3) | **Yes**, `canary.sh` (§5.2) |
| Command | `sinter apply app.yaml --inventory hosts.yaml HOST &` per host, then `wait` | `sinter apply app.yaml --inventory hosts.yaml` | `batch.sh app.yaml hosts.yaml "web01 web02" "web03"` | `canary.sh app.yaml hosts.yaml web02 web01 web03` |
| Operator steps | 1 script | 1 command | 1 script | 1 script, or 3 commands by hand |
| Time | `A + H` | `n(A + H)` | `ceil(n/k)(A + H)` | `nP + n(A + H)`; with the rest in batches `nP + (1 + ceil((n-1)/k))(A + H)` |
| On failure: applied | Up to all hosts | The hosts before it; the failed one perhaps in part | Earlier batches and up to all of this one | Canary fails: only the canary, perhaps in part |
| On failure: not applied | Perhaps none | All later hosts | Later batches | All later hosts |
| Exit code | The script's own | Most severe: 2 to 6 | 1 from `batch.sh` | That of the failed step |
| To continue | Repair, rerun the failed hosts | Repair, do pending handlers, rerun | Same; name the batches left | Same; the hosts done report no change |
| All stopped at once? | **Yes, likely** | No, if the health check waits until the service answers | Up to `k` at once | No |
| Unattended | Possible, not advised | Yes | Yes | Yes |

- (b) with a health handler already is a canary for a single recipe: the first host by name is checked before the
  second is contacted. (d) adds the choice of host, a check from outside, and a check that runs on every attempt.
- Without a health check, (b) can still overlap outages: a unit may be `active` before it serves, and the next restart
  follows at once.
- `sinter approve` needs a terminal (`src/main.rs:7225`), so a recipe that needs an approval is never fully
  unattended. Cron and CI suit recipes that need none.

## 5. Working examples with today's features

### 5.1 Health check inside the recipe

```yaml
version: 1
targets:
  groups: [web]
resources:
  - id: conf
    type: file
    with:
      path: /etc/myapp/app.conf
      content: "workers = 4\n"
      owner: root
      group: root
      mode: "0644"
    notify: [restart_app, check_app]
handlers:
  - id: restart_app
    service: myapp.service
    action: restart
  - id: check_app              # declared after the restart: runs after it
    type: command
    with:
      program: /usr/bin/curl
      args: ["-fsS", "--retry", "10", "--retry-delay", "1", "--retry-connrefused", "-o", "/dev/null", "http://127.0.0.1:8080/health"]
      timeout_seconds: 60
```

Trap 2 applies. To check on **every** apply, use resources instead of handlers:

```yaml
  # conf as above, without notify
  - id: restart_app
    type: command
    depends_on: [conf]
    when: "resources.conf.changed"
    with: { program: /usr/bin/systemctl, args: ["restart", "--", "myapp.service"] }
  - id: check_app
    type: command
    depends_on: [{ id: restart_app, allow_skipped: true }]
    with:
      program: /usr/bin/curl
      args: ["-fsS", "--retry", "10", "--retry-delay", "1", "--retry-connrefused", "-o", "/dev/null", "http://127.0.0.1:8080/health"]
      changed_when: "false"
```

This form is refused on approval paths (DESIGN §9.1) and through the tunnel. In both forms, if a run ends between the
file change and the restart, a later check may pass against the old process. A health endpoint that reports the
configuration version closes that gap. Both recipes pass `sinter validate`; neither was applied to a real host here.

### 5.2 `canary.sh`

`HEALTH` is a program that takes a host name and exits 0 when that host is healthy. It should wait and retry.

```sh
#!/bin/sh
# canary.sh RECIPE INVENTORY CANARY HOST...
SINTER=${SINTER:-sinter}
HEALTH=${HEALTH:?set HEALTH to a program that takes a host name and exits 0 when it is healthy}
recipe=$1 inventory=$2; shift 2

"$SINTER" plan "$recipe" --inventory "$inventory" "$@" || exit $?

for host in "$@"; do
    "$SINTER" apply "$recipe" --inventory "$inventory" "$host"; rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "stopped: apply on $host exited $rc; later hosts not started" >&2; exit "$rc"
    fi
    "$HEALTH" "$host"; rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "stopped: $host is applied but not healthy ($rc); later hosts not started" >&2; exit "$rc"
    fi
done
echo "all hosts applied and healthy"
```

By hand it is `sinter apply R --inventory I web02`, the check, then `sinter apply R --inventory I @web`. One script run
per bundle also avoids trap 1, because each host gets the whole bundle before the next.

What was checked:

- **Real binary, apply on the canary fails** (the loopback listener is not an SSH server): exit 3, and only the
  canary was contacted. The plan line was disabled for this run, because it stops earlier; with it, no apply started.
- **Stand-in for `sinter`** (control flow only): apply exit 5, apply exit 6, unhealthy canary and unhealthy second host
  each stopped with that exit code, and no later host was called.

The plan step means that one unreachable host stops the run before the canary is changed. Remove the host from the
list to go on.

### 5.3 `batch.sh`

```sh
#!/bin/sh
# batch.sh RECIPE INVENTORY BATCH...   (a BATCH is "web02 web03")
SINTER=${SINTER:-sinter}
HEALTH=${HEALTH:?set HEALTH}
LOGS=${LOGS:?set LOGS to a directory}
recipe=$1 inventory=$2; shift 2
for batch in "$@"; do
    pids=
    for host in $batch; do
        ( "$SINTER" apply "$recipe" --inventory "$inventory" "$host" && "$HEALTH" "$host" ) \
            >"$LOGS/$host.log" 2>&1 &
        pids="$pids $!"
    done
    bad=0
    for p in $pids; do wait "$p" || bad=1; done
    [ "$bad" -eq 0 ] || { echo "stopped: a host of batch \"$batch\" failed; see $LOGS" >&2; exit 1; }
done
```

A failed batch stopped the next one with the real binary and with the stand-in. `--limit web02,web03` is **not** a
batch: those hosts still run one after the other. Never start two processes for the same host, as the CLI has no host lock.

## 6. Candidates

### A. Document only (approved; done in v1.22.0)

A guide "Apply to several hosts in stages" (English and Japanese) with §3.2, §5.1 and §5.2. No code, digest or
compatibility effect. Test: the recipes pass `validate`, and the script stops on failure with a stand-in.
It leaves the operator with a script to keep and nothing that enforces the check.

### B. `apply --first <HOST>` (only if demand is confirmed)

| Point | Semantics |
|---|---|
| Order | `HOST` runs every recipe of the bundle, handlers included, before any other host is contacted. The rest keep today's order |
| Selection | `HOST` must already be selected, else exit 2 before contact. It never adds a host |
| Failure | Today's rule: stop, the others `not_run`, same exit codes |
| Health | From the recipe (§5.1). `--first` alone proves only that apply succeeded, and the help text must say so |
| Plan output | `plan` accepts it too and shows a `first: web02` line and the real order; JSON gains one key |
| Approval | Order is not part of a host's content digest, so digests do not change. All approvals are still used before contact (trap 3 stays) |
| Handlers | Unchanged. Trap 2 stays |
| MCP and tunnel | Not offered. The runner already follows the request order, which the approver sees and signs |
| Compatibility | Without the option nothing changes |
| Tests | Order with one recipe and with a bundle; failure in each recipe of the first host; unselected name; with `--limit`, a selector and `--skip-recipe`; variables stay with their host; unchanged digests |

It removes trap 1 and the choice by name. It saves a script only when the check lives in the recipe.

### C. `checks:`, commands run after the handlers on every apply

This would replace the handler or resource forms of §5.1 with one construct, and would also help single hosts. A failed
check would be exit 5 and stop the run. It is a new recipe section: it needs a place in the approval content digest,
a tunnel refusal like that of `command`, plan output ("runs at apply") and an audit rule. It does not close the
old-process gap; persisted notifications (FR-038) would. Design it together with FR-038, not as part of this item.

### D. `--parallel N` (future candidate; not recommended for now)

FR-039 and DESIGN §40.9 defer it: output and progress need buffering, and "stop at the first failure" needs a new
meaning, because hosts already started cannot be un-started. It raises the risk of a simultaneous stop. Its only gain is
time, which `batch.sh` gives where it matters.

### E. A stage setting in the inventory or project file (future candidate; not recommended for now)

An inventory "never selects a host for execution" (DESIGN §19.2). A hidden order there would change what a command does
without showing it on the command line.

## 7. Recommendation

| Order | Candidate | Target |
|---|---|---|
| 1 | A, document only | Done in v1.22.0 |
| 2 | B, `--first` | v1.23.0 at the earliest, if users ask for bundles or a single unattended command |
| 3 | C, `checks:` | After v1.23.0, with FR-038 |
| - | D and E | No target yet; to be examined later (§0; the research said "not planned") |

Today's serial, fail-fast run meets need 2 only when a check waits for the service (§0), and a short script meets
need 1 with an outside check that Sinter could not make itself. Code would mainly save typing.

**Decision (2026-12-23):** A approved. B, and D with batches, stay candidates for later examination.

## 8. Not verified

- A successful multi-host apply, a real restart and a real health check. The runs here ended at the SSH handshake.
- The second recipe form of §5.1 at apply time: only `validate` was run.
- The rerun of trap 2 across two hosts. It follows from the handler test and the loop, which were checked separately.
- The runner with a failing first host and a second host: read in code; no existing test for it was found.
- Several `sinter` processes at once beyond two that failed to connect, and all times.
