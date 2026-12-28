---
title: Apply to Several Hosts in Stages
description: Apply to one host first, check that its service really works, then go on with the other hosts one at a time. What Sinter does by itself, a short script for the rest, and how to recover when a check fails.
---

When several hosts provide the same service, a change is safer in stages: change
one host, check that the service works there, then change the others. This guide
does that with the options Sinter already has and a short shell script.

:::caution[One host at a time is not enough by itself]
Sinter changes one host at a time, but that alone does **not** prevent an outage of
the whole service:

- A systemd unit can be `active` before the application answers, or while it
  answers only errors. A `restart` handler checks that the unit is `active`, not
  that the application works. The next host can then be restarted while the first
  one is still starting.
- When nothing checks the health of the service, the same bad change reaches
  every host, one after the other.
- Sinter knows nothing about your load balancer, a cluster's quorum or the
  services that depend on a host. Taking a host out of service, and deciding how
  many may be missing, is up to you.

The health check between two hosts is what makes the stages useful.
:::

## What `apply` does with several hosts

```yaml title="hosts.yaml"
hosts:
  web01:
    address: 10.0.0.11
    user: deploy
  web02:
    address: 10.0.0.12
    user: deploy
  web03:
    address: 10.0.0.13
    user: deploy
groups:
  web:
    hosts: [web01, web02, web03]
```

- **One at a time.** `sinter apply app.yaml --inventory hosts.yaml @web` finishes a
  host, its handlers included, before it starts the next one.
- **By name.** Hosts run in the order of their names, compared character by
  character (`web10` comes before `web2`). The order in the inventory, in `targets`
  or on the command line has no effect: `web03 web01` runs `web01` first.
- **The first failure stops the run.** Any exit code other than 0 on a host ends
  it. The later hosts are not contacted and are reported as `not_run`.
  (`--require-target-tools` is the exception: it looks at every host before the first
  change.)
- **Nothing is rolled back.** Hosts done before the failure keep the change, and the
  host that failed may have a part of it.

```text
== executions ==
app  web01  apply_failed  exit=5  deploy@10.0.0.11:22
app  web02  not_run  exit=-  deploy@10.0.0.12:22
app  web03  not_run  exit=-  deploy@10.0.0.13:22
executions: 3 total, 0 exit 0, 1 non-zero, 2 not run
```

`plan` and `audit` change nothing and go through all hosts even when one fails.
Options for parallel runs, batches or a built-in canary are not available in this
version.

## Check the health in the recipe

Handlers run in the order they are declared, after all resources. A `command`
handler declared after the restart can therefore ask the application itself:

```yaml title="app.yaml"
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
  - id: check_app          # declared after the restart, so it runs after it
    type: command
    with:
      program: /usr/bin/curl
      args: ["-fsS", "--max-time", "3", "--retry", "10", "--retry-delay", "1", "--retry-connrefused", "-o", "/dev/null", "http://127.0.0.1:8080/health"]
      timeout_seconds: 60
```

`curl` runs on the target, so it must be installed there. It retries while the
connection is refused or the answer is a temporary error such as 503, and the handler
fails when the application is still not healthy. `apply` then ends with exit 5, and
the hosts after this one are `not_run`.

- The check runs only when the restart was notified, that is when the file changed.
  See [A failed handler is not repeated](#a-failed-handler-is-not-repeated-before-v1250).
- A `command` **resource** cannot take its place: resources run before the handlers,
  so it would check the old process.
- `sinter audit` compares the state with the recipe. It runs no command and no
  handler, so exit 0 does not mean that the service is healthy.

## Check the health from outside

A check on the host does not see the network, the firewall or the name that clients
use. A small program that takes a host name covers that. Adapt it to your service:

```sh title="check-health.sh"
#!/bin/sh
# check-health.sh HOST: exit 0 when the service on HOST answers.
exec curl -fsS --max-time 3 --retry 10 --retry-delay 1 --retry-connrefused \
    -o /dev/null "http://$1:8080/health"
```

It must wait until the service has had time to start, and exit 0 only when the
service works. An endpoint that also reports the version or the configuration in use is
better: a plain `ok` can come from a process that was never restarted.

## First one host, then the others

By hand:

```sh
sinter plan app.yaml --inventory hosts.yaml --sudo @web      # read it
sinter apply app.yaml --inventory hosts.yaml --sudo web02    # the first host
./check-health.sh web02
sinter apply app.yaml --inventory hosts.yaml --sudo web01    # only if web02 is healthy
./check-health.sh web01
sinter apply app.yaml --inventory hosts.yaml --sudo web03
./check-health.sh web03
```

Choose a first host whose loss you can bear. Because each command names one host,
you also choose the order.

`sinter apply app.yaml --inventory hosts.yaml --sudo @web` for the rest is shorter. It
is only as safe as the health check in the recipe, because nothing outside looks at the
hosts in between.

### As a script

```sh title="canary.sh"
#!/bin/sh
# canary.sh "HOST [HOST]..." RECIPE [SINTER OPTION]...
#
# Plans all hosts, then applies to one host at a time, in the order given.
# After each host, the program $HEALTH is run with the host name; it must
# exit 0 before the next host is changed. The first problem stops the script.
#
# Exit: 0   every host applied and healthy
#       1   a host was applied but is not healthy
#       64  wrong usage, nothing was run
#       else the exit code of the sinter command that failed
set -u
set -f
SINTER=${SINTER:-sinter}
HEALTH=${HEALTH:-}

usage() {
    echo "canary.sh: $1" >&2
    echo 'usage: HEALTH=PROGRAM canary.sh "HOST [HOST]..." RECIPE [SINTER OPTION]...' >&2
    exit 64
}

[ "$#" -ge 2 ] || usage "a host list and a recipe are needed"
[ -n "$HEALTH" ] || usage "set HEALTH to the health check program"
health_path=$(command -v "$HEALTH") && [ -x "$health_path" ] || usage "cannot run $HEALTH"

hosts=$1
shift
selectors=
for host in $hosts; do
    case $host in
        *[!A-Za-z0-9._-]*) usage "not a single host name: $host" ;;
    esac
    selectors="$selectors host:$host"
done
[ -n "$selectors" ] || usage "the host list is empty"
for arg in "$@"; do
    case $arg in
        @* | host:* | group:*) usage "name hosts only in the first argument, not: $arg" ;;
    esac
done

# $selectors is split into words on purpose.
"$SINTER" plan "$@" $selectors
rc=$?
if [ "$rc" -ne 0 ]; then
    echo "canary.sh: stopped: plan exited $rc; no host was changed" >&2
    exit "$rc"
fi

for host in $hosts; do
    "$SINTER" apply "$@" "host:$host"
    rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "canary.sh: stopped: apply on $host exited $rc; later hosts were not started" >&2
        exit "$rc"
    fi
    "$HEALTH" "$host"
    rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "canary.sh: stopped: $host was applied but is not healthy (check exited $rc); later hosts were not started" >&2
        exit 1
    fi
    echo "canary.sh: $host applied and healthy"
done
```

```sh
HEALTH=./check-health.sh sh canary.sh "web02 web01 web03" app.yaml --inventory hosts.yaml --sudo
```

- The first argument is the list of hosts, in the order you want. Everything after it is
  passed to both `plan` and `apply`, for example `--vars-file vars.yaml`. Use only options
  that both accept.
- Groups are refused: `@web` would change the whole group at once, without a check in
  between.
- The script does not stop to let you read the plan. Run `sinter plan` yourself first.
- An unreachable host stops the script at the plan, before any host is changed. To go
  on without that host, leave it out of the list.
- The script does not look at the other hosts before it changes the first one. Make sure
  that enough of them are healthy.

The script and the check work well together with the handler: the handler stops a run
early, and the script checks on every run, also when no handler runs.

## When it stops

1. **Leave the other hosts alone.** They still run what they had before.
2. **Read the report of the failed host.** `FAILED` shows what went wrong. `pending
   handlers` (JSON: `handlers_pending`) lists the handlers that were notified and did
   not run. With exit 6 the result is unknown: look at the host first.
3. **Repair the host or go back:**
   - *Forward.* Correct the recipe or the value and apply it to this host only.
   - *Back.* Take the earlier version of the recipe from your version control and apply
     it to this host only. Sinter then writes the earlier content, and because the file
     changes, the restart and the check run again. What only the newer recipe added,
     such as another file or a package, stays until you remove it.
   - *From a backup.* If the recipe declares [`backup`](/en/reference/cli/#backups-before-apply),
     the files as they were before the run are on the host, by default under
     `/var/lib/sinter/backups/<host>/latest/` with `--sudo`. Put a file back with
     [`sinter backup restore`](/en/reference/cli/#list-and-restore-backups) and restart the
     service yourself. If an apply ran after the one that made the change, the newest copy is
     the changed file: choose an older one with `--from`. Correct the recipe too, or the next apply writes the same
     content again.
4. **Do the pending handlers by hand**, for example `sudo systemctl restart
   myapp.service`. From v1.25.0 the next apply also makes up for them when the resource is as declared. See
   [Handlers of an apply that stopped](/en/concepts/execution-model/#handlers-of-an-apply-that-stopped).
5. **Check the health of this host.** When it is good, run the script again with the full
   list. Hosts that are already correct report no change and are checked again.

Sinter has no automatic rollback: going back is always an apply or a copy that you
start.

## Three traps

### A failed handler is not repeated (before v1.25.0)

From v1.25.0 the next apply runs a handler again that failed or did not run, and stops again if it
still fails. The trap remains with older versions, with `--allow-no-host-lock` and with plugin
handlers: suppose the health check fails on `web01`, and you run the same apply over all hosts
again without a repair. The file on `web01` is already correct, so nothing changes,
no handler is notified and `web01` counts as a success. **The run goes on to `web02`**
and brings the same bad change there.

The same holds for a restart that never ran because a resource failed after the file
was changed: the old process keeps running and may even pass the health check.

Repair the first host, do its pending handlers and check it before you run again.
`canary.sh` checks from outside after every apply, so it stops at `web01` in the first
case. In the second case only a check that sees the version or the configuration in use
notices.

### A bundle runs recipe by recipe

With a [bundle](/en/reference/cli/#bundles), Sinter runs the first recipe on every host,
then the second recipe on every host. A check in the second recipe comes only after the
first recipe has changed all hosts.

Run the bundle once per host instead, as `canary.sh` does: each host then gets the whole
bundle before the next host is touched. Every recipe of the bundle needs `targets`.

```sh
HEALTH=./check-health.sh sh canary.sh "web02 web01 web03" site.yaml --inventory hosts.yaml --sudo
```

### Approvals are used up together

Some changes need an approval (see
[Connection-risk approvals](/en/reference/cli/#connection-risk-approvals-approve-approvals)).
`apply --approval` marks the approvals of all selected hosts as used before it contacts
the first one. If the first host then fails, the approvals of the others are gone too,
and they need a new plan and a new approval.

Use one run, with one approval, per host. An approval lasts 30 minutes unless you say
otherwise, so approve each host when its turn comes:

```sh
sinter plan network.yaml --inventory hosts.yaml --sudo web02 --approval-request requests
sinter approve requests/web02.request.json
sinter apply network.yaml --inventory hosts.yaml --sudo web02 --approval <ID>
./check-health.sh web02
```

`canary.sh` does not handle approvals.

## Also good to know

- From v1.25.0 `sinter apply` takes a lock on the host: while another apply as root, or of the
  same account, is active there, the script stops with exit code 3 and changes nothing. It is not
  complete mutual exclusion; for what it does not hold back see
  [The host lock of apply](/en/reference/cli/#the-host-lock-of-apply).
- [Tunnel apply](/en/guides/tunnel-apply/) refuses `command` resources and handlers, so a
  recipe cannot carry this health check there. Request the first host alone, check it from
  outside, then request the others.

See also [Execution and failures](/en/reference/cli/#execution-and-failures) and
[Selecting hosts on the command line](/en/reference/cli/#selecting-hosts-on-the-command-line).
