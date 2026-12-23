# Package install side effects (v1.22.0 Phase 2-D, OD-V0-1 / P2C-F02)

Status: implemented on the Phase 2-D track; verified with the scripted target
only (see "Not verified" below). Normative summary: DESIGN §27.4.

## Problem

In the V0 run on Ubuntu 24.04, a `package` resource installing `chrony` made
apt remove `systemd-timesyncd` (it `Conflicts` with chrony). Sinter reported
only `changed`, with no note and no diff. The Owner decided: never refuse
normal package operations for this; make the side effects visible so that the
administrator can judge (DESIGN §1.6: Sinter does not decide for the
administrator).

## What is shown

For a `package` resource that installs (`state: present`, not installed), a
`package_side_effects` record beside the result (text lines under the
resource; the JSON member `package_side_effects`; the same member in MCP
`sinter_plan` and the operate runner, which reuse the report renderer):

- `requested`: the requested name (`[redacted]` for a sensitive resource).
- `stage`: `plan` or `apply`.
- `preview`: what the install was expected to change: in plan the plan's
  preview (`moment: plan`), in apply the prediction apply itself makes right
  before the change (`moment: before_change`). `determined` with a source and four parts (whether the requested package itself is installed;
  other installs; removals; version changes = upgrades, downgrades,
  reinstalls), or `not_determined` with a fixed reason.
- `actual` (apply only, `moment: after_change`): what changed, from the installed-package list
  before and after, in the same parts; or `not_determined`.
- `comparison` (apply only): `match`, `partial`, `differs` or `unknown`; see
  "Comparison" below.

A determined side also has `requested_package` (name, architecture and
version as the package manager reports them) when the requested package is
installed. For DNF's `glibc.i686` that is name `glibc`, `arch: i686`;
`requested` keeps the text of the recipe.

Nothing is shown for an already-installed package, a removal, or audit.

## Where it comes from

| | apt | dnf |
|---|---|---|
| plan | `sinter plan`: `apt-get -s install` (read-only channel, exact argv); MCP / tunnel / operate runner: not determined | not determined: plan adds no refresh and no resolution |
| apply, preview | the same simulation right before the install, with `with.env` | the `dnf -C install --assumeno` table the install already resolved (sections `Installing`, `Installing dependencies`, `Installing weak dependencies`, `Upgrading*`, `Downgrading`, `Reinstalling`, `Removing*`; `replacing` lines as removals; `Cleanup` ignored) |
| apply, actual | `dpkg-query -W -f=${binary:Package}\t${Version}\t${Architecture}\t${Status}\n` before and after | `rpm -qa --queryformat %{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n` before and after |

The simulation argv is `[-o APT::Install-Recommends=true|false] -o
Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -s install <name>`: the
install's own resolution argv (`install_recommends`) and operand, `-s`
instead of `-y`. apt-get(8): a simulation deactivates locking; apt.conf(5):
an empty cache file value disables the binary cache file, so nothing is
written. Plan runs it through `TargetFs::observe_apt_install_simulation`,
which accepts only that argv shape (checked again at the channel), runs with
the observation environment (not `with.env`), and needs no mutation permit.
No dependency resolution is reimplemented; no arbitrary argument is added.

Only the terminal CLI turns the plan simulation on
(`Engine::with_plan_package_simulation(true)` in `sinter plan` and in the
re-plan of `sinter apply --approval`). Engines built by MCP, the tunnel and
the operate runner keep it off, so their plan stays inside the MCP boundary's
observation-only command set (`mcp_boundary_tests`: no package manager is
run from a remote or AI path) and reports
"this plan (MCP, tunnel) runs no package-manager command; apply shows the
changes".

Environments: the list reads are package queries and get the baseline
environment only (never the recipe or resource `env`, like `rpm -q` and
`dpkg-query`); the apply-time APT simulation gets the same environment as the
install it previews (`with.env` / recipe `env`), so that a proxy or
`APT_CONFIG` the install uses also shapes the preview.

Parsing fails closed. APT: the `Inst`/`Remv`/`Purg`/`Conf` records are
authoritative, the prose lists are not read; the record counts must equal the
one summary line (APT 2 `N upgraded, N newly installed, ... to remove and N
not upgraded.` or APT 3 `Upgrading: N, Installing: N, ..., Removing: N`);
exit 0; stderr only `W:`/`N:` lines. A `Remv` record may end with a second bracket that lists packages left
without a dependency until a later record (measured on Ubuntu 26.04, apt 3.2.2: `Remv chrony [4.8-2ubuntu1]
[ubuntu-minimal:amd64 ]`); it is checked for its form and is no change of its own. Inventory: every record recognized, a
non-empty list, APT states only installed / not-installed / config-files
(a half-installed package makes the list "not recognized"). Anything else is
`not_determined` with a fixed reason; no command output is copied into a
reason.

## Comparison (Phase 2-D-R1, audit finding P2D-F01)

The first version compared packages by kind and name only, so another
version, another architecture, or one of two architectures of a name was
still `match`, and the requested package was compared only by whether it was
installed. Now one change is identified by kind, name, `arch`, `from` and
`to` (an install has no `from`, a removal no `to`), and the requested package
is compared like every other one.

| `result` | when | members |
|---|---|---|
| `match` | every change is on both sides and every field was known on both and equal | |
| `partial` | nothing contradicts, but a field was not known on both sides | `not_compared`: `kind`, `name`, `arch` if known, `fields` |
| `differs` | a change is on one side only; another version or architecture is another change | `only_in_preview`, `only_in_actual`; `not_compared` when there are any |
| `unknown` | one side is not determined | |

```json
{"result": "partial", "not_compared": [
  {"kind": "remove", "name": "systemd-timesyncd", "arch": "amd64", "fields": ["arch"]}]}
{"result": "differs",
 "only_in_preview": [{"kind": "install", "name": "apr", "arch": "x86_64", "to": "1.7.0-12.el9"}],
 "only_in_actual": [{"kind": "install", "name": "apr", "arch": "x86_64", "to": "1.7.0-13.el9"}]}
```

Pairing: changes with every field known and equal first, the rest where no
known field contradicts (a maximum pairing). When one side names no
architecture and the name has several candidates, the pair is `partial` at
best and `not_compared` names no architecture; if a candidate is left over the
result is `differs`, and which of them is listed as left over is arbitrary.

What the sources do not say, and so is never claimed:

- apt `Remv` records name the architecture only for a foreign one
  (`libfoo:i386`); an unqualified name is the native architecture or `all`.
  Sinter does not guess it: a plain removal is `partial` (`arch`).
- dnf's table names only the new version of an upgrade or downgrade: `from`
  is not known (`partial`), unless a `replacing` line of the same name and
  architecture gives it. Sinter does not fill it from the installed-package
  list, because comparing that list with itself would prove nothing.
- A version change that also changes the architecture (`amd64` to `all`) is a
  removal and an install in the installed-package list. It is recognized as
  the predicted change only when the new version and architecture agree and
  exactly one removal and one install of that name are left; the old
  architecture was not predicted, so `partial` (`arch`).
- A reinstall of the same version leaves no trace in the list: `partial`
  (`from`, `to`).

Versions: rpm treats a missing epoch and epoch 0 as the same version, so
`0:1.2-3`, `(none):1.2-3` and `1.2-3` are read as `1.2-3` from the DNF table,
its `replacing` lines and the rpm list. Every other difference in the text is
a difference (`1:1.2-3`, `1.20-3`, `1.2-3.el9_4`); APT versions are compared
as printed. A `replacing` line for another architecture of a package that is
upgraded is a removal of its own.

Installed-package list: a `(name, arch)` whose installed versions gave way to
one other version is a version change; any other difference is told per
version (each new version an install, each gone version a removal), as the
package managers tell installonly packages such as kernels. No command and no
query format changed.

Text: `plan preview`, `predicted by apply right before the change` and
`actual` name the three moments, and each line shows the architecture when it
is known (`install apr 1.7.0-12.el9 [x86_64]`). An apply from an approved plan
shows its own prediction; the approval record holds no preview, so there is no
comparison with the approved plan's preview.

Redaction: for a sensitive resource `requested_package`, the listed changes
and `not_compared` have `name: [redacted]` and no version or architecture; the
kinds, counts, field names and the result are shown.

## Failure rules

- Mutation completion indeterminate (timeout, lost connection): nothing more
  is sent (R2-02); `actual` is `not_determined` ("the package manager did not
  finish; nothing more was sent to the target"); comparison `unknown`.
- Mutation finished with a non-zero exit or a signal: the list is read again
  (read-only), so a partial change is visible.
- Dispatch failure: `actual` is `not_determined` ("could not be dispatched").
- The simulation or the list failing never stops or changes the install, its
  result, its verification or the run status.

## Approval

The record is kept in `RunReport::package_effects`, outside the resource
result. The applied digest (`approved_plan::applied_body`: frozen part and
evaluated `with`) and the approved entry (disposition, execution, change,
unknown) are unchanged, so a resolver change between the approved plan and
the apply is a `differs`, never an `approved_plan_mismatch`. Tests:
`p2d_side_effects_never_enter_the_applied_digest` and
`p2a01_unset_is_byte_identical_to_the_base` (digests byte-identical).

## TOCTOU

Plan, the apply-time preview and the install are different moments. A
repository change, an unattended upgrade or another process can change what
the install does in between, and the inventory diff includes every change
between the two list reads (including another process's). The comparison
shows such a difference; it does not claim which process made it.

## Commands added

Per install on apply: one list before (after the dnf snapshot on DNF), one
APT simulation right before the install, one list after. Per APT install on
`sinter plan`: one simulation (none over MCP, the tunnel or the operate
runner). All other argv are byte-identical (pinned by
`p2a01_unset_is_byte_identical_to_the_base` and
`p2d_side_effect_reads_are_the_only_new_commands`).

## Not verified (V1 / limited real-host checks)

- The whole report on a real Ubuntu 24.04 host (chrony / systemd-timesyncd)
  and a real EL 9/10 host (an install with dependencies).
- That `apt-get -s` with the empty `Dir::Cache::*pkgcache` values writes
  nothing (no `/var/cache/apt/*.bin` change) and takes no lock as root.
- The APT 3 summary form (Ubuntu 26.04) and APT `Purg` records.
- The `dpkg-query ${binary:Package}` and `rpm %{EPOCHNUM}` inventories on
  real hosts, including multi-arch and installonly (kernel) packages.
- DNF 5 is not a supported package backend; nothing is claimed about it.
