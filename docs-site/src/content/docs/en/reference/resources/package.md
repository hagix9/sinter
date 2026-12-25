---
title: package
description: Install or remove a package via the target's package backend.
---

**Purpose:** ensure a package is installed (`present`) or removed (`absent`)
using the target's native package backend — `apt` on Ubuntu, `dnf` on
RHEL-family targets.

## Synopsis

```yaml
- id: tree
  type: package
  with:
    name: tree
    state: present
```

An operation may provide environment variables explicitly. They are passed only
to this package operation (including its privileged apt/dnf execution); they do
not configure a persistent host-wide environment.

```yaml
- id: install-tools
  type: package
  with:
    name: curl
    state: present
    env:
      HTTP_PROXY: "http://proxy.example.com:3128"
      HTTPS_PROXY: "http://proxy.example.com:3128"
      NO_PROXY: "localhost,127.0.0.1,.example.internal"
```

## Parameters

| Parameter | Required | Type | Default | Description |
|-----------|----------|------|---------|-------------|
| `name` | yes | string | — | Package name (validated). On dnf targets also DNF's arch-qualified form `NAME.ARCH` (for example `glibc.i686`); see [Architecture-qualified names](#architecture-qualified-names-dnf). |
| `state` | yes | string | — | `present` or `absent`. Required. |
| `env` | no | map of strings | empty | Environment variables for this package operation. |
| `creates_accounts` | no | map | empty | Accounts that installing this package creates: `{ users: [...], groups: [...] }`. See [Accounts a package creates](#accounts-a-package-creates). |
| `timeout_seconds` | no | integer | `300` | Seconds the package mutation command may run, `1`–`3600`. See [Time limit](#time-limit). Since v1.17.0. |
| `install_weak_deps` | no | boolean | host setting | DNF targets only: install with (`true`) or without (`false`) weak dependencies (RPM `Recommends:` / `Supplements:`). See [Weak dependencies and Recommends](#weak-dependencies-and-recommends). Since v1.22.0. |
| `install_recommends` | no | boolean | host setting | APT targets only: install with (`true`) or without (`false`) the packages the package recommends. See [Weak dependencies and Recommends](#weak-dependencies-and-recommends). Since v1.22.0. |

## Expected behavior

- Backend is chosen automatically from the target's `/etc/os-release`
  identity — recipes stay platform-neutral.
- `present` on Ubuntu → `apt`; on RHEL-family targets (Rocky Linux, RHEL,
  AlmaLinux, Oracle Linux) → `dnf`.
- No version pinning.
- **Several installed versions or architectures (dnf).** An installonly package
  such as `kernel-core` keeps several versions installed, and a multilib host
  can have one name for two architectures. Every installed instance of the
  exact `name` is read and checked; any valid set satisfies `present`, which
  never removes old versions or upgrades. `absent` is refused while more than
  one instance is installed (a plan error; a failed result with no change in
  `apply`): remove the extra versions first, or name one architecture with
  `NAME.ARCH` (see [Architecture-qualified names](#architecture-qualified-names-dnf)).
  `name-version` is not a selector and fails.
  *(Since v1.17.0; earlier releases failed `present` on such a host.)*
- On dnf targets, installs run through a private cache snapshot — see
  [Execution Model](/en/concepts/execution-model/) and the
  [Rocky guide](/en/guides/rocky-linux/).
- On apt targets Sinter never runs `apt-get update`: the package lists must
  already be present. On a fresh image without them an install fails
  (`E: Unable to locate package`, reported as a possible change because apt's
  output is not trusted); refresh the lists first, for example with a
  `command` resource that runs `/usr/bin/apt-get update` (with
  `changed_when: "false"`) declared before the package.
- Broken package states (half-configured etc.) fail rather than auto-repair.

## Accounts a package creates

Many packages create a system account when they are installed (`postgres`,
`apache`, `nginx`). On a host where the package is not installed yet, that
account does not exist when `plan` runs, so a `file` or `directory` owned by it
cannot be checked. Sinter never guesses which accounts a package creates. Say
it on the package:

```yaml
- id: server
  type: package
  with:
    name: postgresql-server
    state: present
    creates_accounts:
      users: [postgres]
      groups: [postgres]

- id: conf_d
  type: directory
  depends_on: [server]
  with:
    path: /var/lib/pgsql/data/conf.d
    owner: postgres
    group: postgres
    mode: "0700"
```

```toml
[[resources]]
id = "server"
type = "package"
with = { name = "postgresql-server", state = "present", creates_accounts = { users = ["postgres"], groups = ["postgres"] } }
```

- In `plan`, a resource that runs after the package and names one of these
  accounts as `owner`, `group` or a supplementary group is reported as
  **decided at apply** instead of failing — but only while the package is
  planned to be installed and the account really is absent.
- If the package is already installed and the account is still missing, plan
  reports the error: installing nothing will not create it.
- `apply` is unchanged. It looks the account up for real after the package was
  installed and fails if it is not there.
- `creates_accounts` adds no dependency and does not change the order. Names are
  literal (no expressions); only `users` and `groups` exist.
- The same works across the recipes of a [bundle](/en/reference/cli/#bundles):
  a package in an earlier recipe covers later recipes on the same host.
- The alternative is unchanged: declare the account with a `user`/`group`
  resource before the package, using the attributes the package uses.

## Removal (`state: absent`) on apt and dnf targets

> **Since v1.8.0.** This section describes the removal released in v1.8.0
> (WP-PKG-CORE-REPAIR). v1.7.0 and earlier asked the package manager to
> remove the package (`apt-get remove`, `dnf remove`), which can remove reverse
> dependencies too.

Sinter removes **exactly the named, installed package** and nothing else.

| Backend | Removal | Dry run before it |
|---------|---------|-------------------|
| apt (Ubuntu) | `dpkg --remove NAME` | `dpkg --dry-run --remove NAME` |
| dnf (RHEL family) | `rpm -e NEVRA`, while holding dnf's own process lock | `rpm -e --test NEVRA` |

- The package manager's resolver is never asked for a removal set: no
  `apt-get remove`, no `dnf remove`, no autoremove, no purge, and never
  `--force-depends` / `--nodeps`.
- **If other installed packages depend on the package, nothing is removed**
  and the resource fails, naming the dependents (for a sensitive resource only
  their number). Remove or replace the dependents first, in the same recipe or
  another one.
- **Dependencies the package pulled in stay installed** (they become unneeded
  but are not removed). Declare them with their own `state: absent` resources
  if you want them gone.
- Sinter also refuses, before removing anything, when the package is
  essential or protected (dpkg), is protected by dnf (`dnf` itself,
  `/etc/dnf/protected.d`, `protected_packages` in `dnf.conf`), is the package
  that owns the running kernel's image, is installed more than once
  (another architecture or version; a leftover of another architecture that
  only keeps configuration files, or is not installed, does not count), is not
  in a clean installed state, or when
  the DNF configuration or the package database cannot be read or understood.
- After the removal Sinter reads the package database back: the package must
  be gone, **no other package may be gone**, and no new dependency or
  half-configured-package problem may have appeared compared with before.
  Otherwise the resource fails and says so; Sinter never repairs the host.
  The plan (what was checked) and the outcome (what was found) are reported
  separately.
- Only `DEBIAN_FRONTEND`, `DEBIAN_PRIORITY`, `NEEDRESTART_MODE` and
  `NEEDRESTART_SUSPEND` of `with.env` reach the removal commands; other names
  are dropped (the result says how many).

### What is recorded, and what is left behind

- A removal done this way is **not** recorded by the package manager's own
  history (`dnf history`, `/var/log/apt/history.log`), and apt/dnf hooks
  (needrestart, etckeeper, …) do not run. dpkg keeps configuration files, as
  `apt-get remove` does.
- **dpkg records the request to remove before it checks dependencies and runs
  the pre-removal script.** If dpkg then refuses or the script fails, the
  package stays installed but in the state `deinstall ok installed` (or
  `half-installed` after a failing post-removal script). Sinter does not read
  these states: the resource reports a possible change with an unknown
  verification, and later resources that observe the package fail until the
  state is repaired (for example `dpkg --set-selections` with `<name> install`,
  `dpkg --configure -a`). A normal reverse-dependency refusal does not leave this
  behind, because the dry run runs first and does not write to the database.

### Locking and what it does not cover

| Concurrent activity | apt targets | dnf targets |
|---------------------|-------------|-------------|
| `apt`, `dpkg`, unattended-upgrades | the removal fails at once (dpkg's locks); nothing is changed | – |
| `dnf`, `dnf-automatic`, `yum` | – | a running transaction makes the removal fail before `rpm` starts; one that starts meanwhile waits until `rpm` is done (Sinter holds dnf's process lock) |
| another `rpm` transaction | – | `rpm` fails at once instead of waiting (no terminal) |
| PackageKit, `microdnf`, a hand-run `rpm -U` | – | **not excluded** |

dpkg checks dependencies while holding its lock. rpm checks them just before it
takes its transaction lock, so a dependent installed by a process that does not
use dnf's lock, in that instant, can be missed. Sinter's check afterwards
reports a broken dependency as a failure **if the other process has committed
by the time Sinter reads the database**; if its commit comes later the removal is
reported as successful. Sinter cannot undo such a removal.

If dnf's `persistdir` is not the default (in `dnf.conf` or `automatic.conf`),
the removal is refused, because dnf's lock is somewhere else.

Other cases that refuse or fail instead of removing:

- `dnf` is not installed, or `/var/lib/dnf` does not exist, on a dnf target (the
  lock wrapper cannot run): the removal is refused with no change.
- A `dpkg.cfg` line `ignore-depends=NAME` cannot be cancelled from the command
  line: dpkg then removes the package although a dependent needs it, and only
  the check afterwards (`apt-get -s check`) reports the broken dependency.
- A maintainer script of the removed package that itself runs `dnf` or `yum`
  waits for the lock Sinter holds while `rpm` runs; when the time limit
  (`timeout_seconds`, default 300 seconds) runs out Sinter kills the whole
  command, which can leave a half-finished rpm transaction.
- If the Sinter process itself is killed (SIGTERM or SIGKILL) while the removal
  runs, the `dpkg` / `rpm` command is not stopped: it runs to the end and the
  package database stays consistent, but nobody reports the result. Run the
  audit afterwards. (Tested with packages whose scripts do not write to the
  closed connection; a script that keeps writing to it was not tested.)
- If another process removed the package first, the resource reports no change
  and fails ("the package was already gone"), on both apt and dnf targets.
  On apt this is recognised from dpkg's own "ignoring request to remove NAME"
  warnings (the plain "which isn't installed" one and the "only the config files
  ... are on the system" one, with the name optionally followed by `:arch`) when
  they name this package and dpkg did not print a "Removing" line; the
  post-removal checks run in every case.
- On apt, "nothing was changed" after a failed `dpkg --remove` is only reported
  when dpkg printed no "Removing" line and its own refusal is on stderr as a
  whole line (a dependency problem for this package, a lock held by another
  process, missing privilege, an ambiguous name, an essential package). Words a
  maintainer script prints do not count. If dpkg had started, or the output does
  not show how far it got, the result is a (possible) change, never "no change";
  if the package is gone but nothing shows who removed it, it is reported as a
  possible change. The post-removal checks run in every case.
- On apt, a package that has another architecture's instance left with only its
  configuration files (or not installed) is handled like a package without it:
  its state is read per architecture. Two installed architectures, or an
  instance in any other state, are still refused.

### Time

On dnf targets Sinter lists the installed packages and verifies their
dependencies before and after the removal (`rpm -qa`, `rpm -Va --nofiles`).
This is CPU-bound and grows with the number of installed packages and the speed
of the host: about 7 s per removal on a lightly loaded 2-vCPU Rocky Linux 9 VM
with 412 packages, and 1–2 minutes on a small Rocky Linux 10 VM with 450
packages (rpm 4.19 is much slower here). apt targets take about 5 s. The time grows with the
number of installed packages; each of the two dependency verifications is limited to
300 seconds (before the removal this refuses it, after it the result is
`verification: unknown`).

### Verified on real hosts

Ubuntu 24.04, Rocky Linux 9.8 and Rocky Linux 10.2 were exercised on real
hosts with throw-away packages (removal, dependency refusal, lock contention,
script failure, cancellation). Ubuntu 26.04, RHEL 9/10 and AlmaLinux 9/10 use
the same tools and are expected to behave the same, but those cases have **not**
been verified on them. The v1.17.0 release acceptance did remove one package (`sl`
on Ubuntu, `tree` on the Red Hat family) on Ubuntu 24.04/26.04, Rocky Linux 9/10
and AlmaLinux 9/10, confirmed with the native package tool; on RHEL 9/10 this
removal was last verified in the v1.16.0 release acceptance. Removal has not been verified on Rocky Linux 8 or Oracle
Linux. Fedora is not a supported target.

## Time limit

`timeout_seconds` (seconds, a plain YAML integer from `1` to `3600`; default
`300`, the limit every earlier release used) bounds the **one command that
changes packages**: `apt-get install` / `dnf install` for `present`, and
`dpkg --remove`, `rpm -e` (DNF4) or `dnf remove` (DNF5) for `absent`. Raise it
for a large package or a slow host (for example an emulated VM) whose install
takes longer than five minutes.

```yaml
- id: kernel
  type: package
  with:
    name: kernel
    state: present
    timeout_seconds: 1800
```

- `0`, a negative number, a value above `3600`, a quoted number, a decimal, a
  boolean, `null` and an expression are refused when the recipe is loaded.
- It does not change `plan` or `audit` (they never run a mutation), the package
  queries, or the preparation steps, which keep their own limits: the dnf
  snapshot check, dry run and removal preview 120 s, `dnf makecache` and the
  payload download 600 s, the removal's dependency verifications 300 s each.
- When the limit runs out the result is **indeterminate** (`change: possible`,
  `verification: unknown`) and the run stops: no other command is sent to that
  host and later resources are not run. **The package command may still be
  running on the target**; Sinter never runs it again. The next run observes
  the package afresh, so check the target (for example that no `dnf` or `apt`
  process is left) before running again.
- The value is part of the recipe, so it is part of what a Tunnel Apply
  approval covers. The runner has no overall time limit of its own; a signed
  cancellation still stops the run before the next resource.

## Weak dependencies and Recommends

*Since v1.22.0.* Two install options, one per backend. Neither is a general way
to pass arguments to the package manager.

```yaml
- id: minimal-httpd
  type: package
  when: "facts.os.family == 'redhat'"
  with:
    name: httpd
    state: present
    install_weak_deps: false     # DNF: --setopt=install_weak_deps=False

- id: minimal-nginx
  type: package
  when: "facts.os.family == 'debian'"
  with:
    name: nginx
    state: present
    install_recommends: false    # APT: -o APT::Install-Recommends=false
```

| Option | Backend | What it passes | Not given |
|---|---|---|---|
| `install_weak_deps` | DNF (EL 8, 9, 10) | `--setopt=install_weak_deps=True` / `False` for this one install | the host's `dnf.conf` decides (DNF default: `True`) |
| `install_recommends` | APT (Ubuntu) | `-o APT::Install-Recommends=true` / `false` for this one install | the host's APT configuration decides (APT default: `true`) |

- The value is a literal `true` or `false`. A string (`"false"`, `"no"`), a
  number, `null` or an expression is a validation error (exit 2) that names the
  field.
- Only an install: with `state: absent` it is a validation error (removal never
  asks the resolver). Both options on one resource are refused too.
- **The other backend refuses it.** `install_weak_deps` on an APT target and
  `install_recommends` on a DNF target stop the plan or apply before any
  resource runs (exit 2); Sinter never maps one onto the other, because they
  do not cover the same packages. A resource with `when` is checked when it
  runs, after its condition (then a plan error, exit 4). Keep each option
  behind a `when` on `facts.os.family`, as above, in a recipe for both
  families.
- On DNF the same value is given to all three commands of one install: the
  cache-only dry run that resolves the transaction, the payload download and
  the cache-only install (see [Metadata snapshot](#metadata-snapshot-dnf)). On
  APT it is given to the one `apt-get install`. It is an option of that one
  command: `dnf.conf` and `apt.conf` are not written.
- It never removes anything. Weak dependencies or recommended packages that are
  already installed stay installed, and an installed package is not
  re-installed whatever the value (`plan` shows `nothing_to_install`).
- `audit` does not compare it and never reports it as drift (like `env`).
- `plan` and `apply` show it: a line under the resource in text
  (`install_weak_deps: false (recipe)`), and `install_weak_deps` /
  `install_recommends` objects in the JSON resource (`effective`, `source`,
  `recipe`, `status`).

### On the command line: `--install-weak-deps`

```sh
sinter plan  site.yaml --install-weak-deps=false
sinter apply site.yaml --install-weak-deps=false
```

- `plan` and `apply` only; the value is exactly `true` or `false`.
  `validate`, `audit` and `vars explain` refuse it (exit 2) rather than ignore
  it. There is no project-file default for it.
- It applies to every built-in `package` resource of the run that installs on
  a DNF target, across recipes and bundles, and wins over the resource's own
  `install_weak_deps` (the text line then says `overrides the recipe's true`).
- It is **not applied** on APT targets (APT has `install_recommends`, which
  the command line does not set) and to the packages of plugin types. No error:
  `plan` and `apply` print one line per host that says where it applies (from
  v1.24.0 with `-d`, and always where it is not applied):

  ```text
  --install-weak-deps=false: applies to web-pkg; no effect (nothing to install): tools
  --install-weak-deps=false: not applied: web-pkg (APT target, use install_recommends)
  ```

  The JSON document has `install_weak_deps` with `command_line`, `applied_to`,
  `nothing_to_install` and `not_applied` (`id`, `reason`: `apt_target` or
  `plugin_type`).
- An approval binds it: the effective value and its source are part of each
  package resource's approved content, and the approval request records the
  command-line value, which `sinter approve` shows. An `apply --approval` with
  another value, or without it, stops before any change. Without the option and
  without the fields, the commands, the output and the approval digests are
  the same as in earlier releases.
- MCP and the tunnel have no such argument. A recipe field reaches them like
  any other `with` value: it is part of the tunnel's digest, and the tunnel
  takes it for a package its target's policy allows (it names no package,
  repository or program).

## Other packages an install changes (side effects)

*(Since v1.22.0.)* Installing one package can make the package manager also
install other packages, change the version of installed ones, or remove one
— ordinary dependency resolution. For example, on Ubuntu 24.04 installing
`chrony` removes `systemd-timesyncd`, which conflicts with it. Sinter does
not refuse such an install and does not decide for you; it shows what it
can establish, so that you can judge.

From v1.24.0 the normal text output shows removed packages, changed versions, a
difference from the prediction and an effect that is `not determined` after an
`apply`; `-d` shows all of the following.

What is shown, under the resource (and as `package_side_effects` in the JSON
report and in MCP `sinter_plan`):

| | apt (Ubuntu) | dnf (EL) |
|---|---|---|
| `plan` | `sinter plan`: the answer of a read-only simulation, `apt-get -s install <name>` with the install's own `install_recommends` argv. MCP `sinter_plan`, the tunnel and the operate runner run no package-manager command: `not determined` | `not determined`: plan does not refresh metadata or resolve a transaction; apply shows the changes |
| `apply`, before the change | the same simulation, right before the install, with the install's `env` | the transaction table dnf already resolved for the install (`dnf -C install --assumeno`; no extra resolution) |
| `apply`, actual | the installed-package list (`dpkg-query -W`) before and after the install | the installed-package list (`rpm -qa`) before and after the install |
| `apply`, comparison of the last two | `match`, `partial`, `differs` or `unknown` (see below) | same |

```text
  ~ package p
    package side effects (plan preview, apt-get -s simulation): remove 1, install 0 other, change version 0
      remove systemd-timesyncd 255.4-1ubuntu8
```

```text
  ✓ package p (changed)
    package side effects (predicted by apply right before the change, apt-get -s simulation): remove 1, install 0 other, change version 0
      remove systemd-timesyncd 255.4-1ubuntu8
    package side effects (actual, installed-package list before and after): remove 1, install 0 other, change version 0
      remove systemd-timesyncd 255.4-1ubuntu8 [amd64]
    package side effects: no difference found from the prediction made right before the change, but not everything could be compared
      not compared: remove systemd-timesyncd [amd64]: architecture
```

- The requested package is kept apart from the others; `install N other`
  counts only dependencies, `change version` counts upgrades, downgrades and
  reinstalls.
- Anything Sinter cannot establish is `not determined` with a reason, never
  "nothing": an unrecognized simulation answer, an unreadable package list,
  or an install that did not finish (a timeout or a lost connection). After
  an unfinished install nothing more is sent to the target, so its actual
  changes stay `not determined`.
- Three moments are kept apart: the plan's preview (`plan preview`; JSON
  `stage: plan`, `preview.moment: plan`), the prediction `apply` makes itself
  right before the change (`predicted by apply right before the change`;
  `stage: apply`, `preview.moment: before_change`) and the result (`actual`;
  `actual.moment: after_change`). `apply` compares the last two only. With
  `sinter apply --approval` it does the same: the prediction it shows is not
  the preview of the approved plan, which the approval does not keep.
- The comparison covers every package, the requested one included, by kind,
  name, architecture, version before and version after:

  | Result | Meaning |
  |---|---|
  | `match` | every change is on both sides, and every one of these fields was known on both and equal |
  | `partial` | no difference was found, but some fields were not known on both sides; `not_compared` lists the packages and the fields (`arch`, `from`, `to`) |
  | `differs` | a package, a version or an architecture differs: `only_in_preview` (predicted, not done) and `only_in_actual` (done, not predicted) |
  | `unknown` | one of the two is not determined |

  `partial` is ordinary where the package manager prints less than the
  installed-package list has: apt names no architecture for a package it
  removes, and dnf's table names only the new version of an upgrade. For rpm,
  epoch 0 and no epoch are the same version; no other versions are treated as
  equal.
- A repository or another process can change what the install does between
  these moments. A difference is shown as `differs`; it is not an error and an
  approval is not refused for it. The report is not part of an approval digest.
- For a sensitive resource the package names are `[redacted]` and versions
  and architectures are left out; the counts, the kinds of change and the
  comparison result are shown.
- Only the terminal `sinter plan` (and the re-plan of `sinter apply
  --approval`) runs the simulation; a plan over MCP, the tunnel or the
  operate runner sends only observations and says the changes are shown by
  apply.
- The simulation (`-s`) takes no lock and changes nothing; it is given
  `-o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=` so that it does not
  write apt's binary caches either. In plan it runs with the observation
  environment, not the resource's `env`; apply's simulation uses `env`.
- An already-installed package runs none of these commands and has no side
  effect section. `state: absent` is unchanged (see the removal section).
- `audit` does not report side effects: it changes nothing and observes only
  whether the package is installed.
- Not verified on real hosts yet: the whole report on a real Ubuntu or EL
  host, the apt 3 summary form (Ubuntu 26.04), and that `apt-get -s` with
  the empty cache options writes nothing on every apt version. DNF 5 is not a
  supported package backend; nothing is claimed about its install output.

## Idempotency

Fully idempotent — already-installed `present` and already-absent `absent`
produce no mutation and no package transaction. A removal that was refused leaves
the host as it was (see the dpkg note above for the one exception).

## Failure behavior

- Unsupported platform / missing backend → capability error.
- Unresolvable package, repository errors, or ambiguous observation → failure
  or indeterminate, never a false change report.
- Observation failure before mutation is never reported as a change.
- A removal that cannot be proven safe — dependents, protected package, unreadable
  configuration, a lock held by another process — fails with `change: none` and
  `nothing was changed` in the reason. A removal that removed another package, or
  left a new broken dependency, is reported as failed with `verification: failed`.

## Metadata snapshot (dnf)

On RHEL-family targets an install runs cache-only against a private snapshot of
the target's dnf metadata. The snapshot must be complete for every enabled
repository. If an enabled repository has no cached metadata — a fresh image, or
a repository added since the last refresh — Sinter refreshes the target's own
dnf metadata cache once, exactly as `dnf makecache` does, then rebuilds and
re-verifies the snapshot; no manual preparation is needed. Only absent metadata
is fetched (`metadata_expire=-1`), so a warm host does no extra network
traffic, and only repository metadata is fetched — no package payload is
downloaded by that step. If the metadata cannot be established the resource
fails closed before any package mutation. The snapshot no longer treats packages
already downloaded in the live cache as the transaction payloads, and it never
removes or copies the live cache. The
package identity query (`rpm -qp`) ignores an untrusted-signature warning;
whether a signature is trusted is still decided by dnf and the payload digest.

## Package names and provides (dnf)

Declare a package by its **own name**. dnf also accepts a name that some other
package only *provides* (on RHEL-family 8, `python3` is provided by
`python36`, and `python311` by `python3.11`), but Sinter verifies the result by
that exact name, so it could never confirm such an install. Before installing
anything, Sinter checks that the dry-run transaction installs the requested
name itself. When dnf resolved it to another package — or reports nothing to do
because an installed package already provides it — the resource fails with
**no change** and names the real package:

```text
python3 is not a package name: dnf resolves it through a provides match to
package python36; nothing was changed. Declare the package by its own name
(name: python36) so the result can be verified
```

`plan` does not run dnf's resolver, so it reports such a name as an install;
`apply` then refuses it without changing the host.

## Architecture-qualified names (dnf)

*(Fixed in v1.22.0: from v0.4.0 to v1.21.x a `NAME.ARCH` name such as
`glibc.i686` could not be managed — the observation failed with "named a
different package", and an install was refused.)*

On dnf targets `name` may be DNF's and RPM's own arch-qualified form
`NAME.ARCH`, for example to install 32-bit (multilib) libraries on an x86_64
host:

```yaml
- id: glibc-32bit
  type: package
  with:
    name: glibc.i686
    state: present

- id: libstdcxx-32bit
  type: package
  with:
    name: libstdc++.i686
    state: present

- id: no-32bit-zlib
  type: package
  with:
    name: zlib.i686
    state: absent        # removes only zlib.i686; zlib.x86_64 stays
```

- The resource manages **exactly that architecture**. With `glibc.x86_64`
  installed and `glibc.i686` not, `glibc.i686` is absent: `plan` shows an
  install, `audit` shows drift. With both installed it is present and a
  second `apply` changes nothing.
- `state: absent` on `zlib.i686` removes only the i686 instance; the x86_64
  package stays. The removal checks (exact NEVRA, the installed-package list
  before and after, the DNF 5 removal preview) refuse — before any change —
  a removal that would also take another architecture of the name or any
  other package.
- The bare name is unchanged: `glibc` with both architectures installed is one
  installed set of two instances (`present` is met; `absent` is refused).
- Sinter treats the text after the **last** `.` as an architecture only when
  it is one of rpm's architecture names (`noarch`, `i386`–`i686`, `x86_64`,
  `x86_64_v2`–`v4`, `aarch64`, `armv7hl`, `ppc64le`, `s390x`, `riscv64`,
  `loongarch64`, …; not `src`/`nosrc`). Any other name is a whole package
  name: `python3.11` stays `python3.11`.
- The name is passed to `rpm` and `dnf` exactly as written and is bound
  to an approval as written: `glibc` and `glibc.i686` are different
  resources.
- **What is installable is up to the host's repositories**, not Sinter. If no
  enabled repository has the package for that architecture (EL 10, for
  example, may ship no i686 packages), dnf finds no match and the resource
  fails with no change (`dnf found no package named glibc.i686 …`). If dnf
  resolves it to another architecture instead, the install is refused
  (`… installs glibc.x86_64 instead of the requested architecture`).
- In the side-effect report the requested `NAME.ARCH` is the requested
  package; the same name for another architecture is shown as another package.
- Still not supported: version pinning, and `name-version` / NEVRA selectors.
- **apt targets:** names are always used verbatim; a `.` is part of a Debian
  name. Debian's multiarch form `pkg:arch` (for example `libc6:i386`) is not
  supported: the `:` makes it an invalid package name when the recipe is
  loaded.

## Why dnf refused (dnf)

When dnf refuses an install, the reason names the cause dnf reported,
measured on dnf 4.7 (EL8), 4.14 (EL9) and 4.20 (EL10). Nothing is installed in
any of these cases:

| Cause | Reason starts with |
|-------|--------------------|
| No package of that name (or providing it) in the enabled repositories | `dnf found no package named …` |
| The name is only a provides match | `… is not a package name: dnf resolves it …` / `no package named … is installed, but dnf reports …` |
| `NAME.ARCH` resolved to another architecture | `the dnf transaction for … installs <name>.<arch> instead of the requested architecture …` |
| A dependency is missing (often a repository such as CRB/PowerTools is not enabled) | `dnf cannot resolve the dependencies of …: nothing provides <capability>` |
| A package is unsigned or signed by a key its repository does not trust | `dnf refused a package signature … (GPG check FAILED …)` |
| An enabled repository cannot be reached | `dnf could not download the metadata of repository <id> …` |
| The package download failed for another reason | `dnf could not download the packages required for …` |
| Repository metadata is not usable from the local cache after the bounded refresh | `dnf repository metadata not locally complete (…)` |

Only fixed text and validated tokens (package names, repository ids,
capabilities) are shown — never dnf's raw output, which can contain repository
URLs. Output Sinter does not recognize is reported by size only
(`… bytes of unrecognized dnf error output withheld`) and still fails closed.
For a sensitive resource every name is redacted.

## Platform notes

| Platform | Backend |
|----------|---------|
| Ubuntu 24.04 / 26.04 LTS | apt |
| Rocky Linux 8 (SSH target only) | dnf |
| Rocky Linux 9 / 10 | dnf |
| RHEL 9 / 10 | dnf |
| AlmaLinux 9 / 10 | dnf |
| Oracle Linux | dnf (expected compatible — not acceptance-tested) |

## Related

[service](/en/reference/resources/service/) ·
[Execution Model](/en/concepts/execution-model/)
