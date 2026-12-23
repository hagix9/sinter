# v1.22.0 V0: development pre-check on real hosts (final plan, Phase 2-B-R1)

- Status: **r2 (Phase 2-D, 2026-12-22). Executed in Phase 2-C (2026-12-21/22) as a development record;
  results in §8.** §1-§7 are the plan as it was run (r1, Phase 2-B-R1, final before execution); §8 holds the
  results and what V1 takes over. V0 is a development pre-check, not acceptance: a V0 PASS is never a V1 PASS.
  This document approves nothing.
- Refines `phase2b-scope-and-acceptance.md` §3.1 (the check letters W, T, A, S, M, U, B, N, C, L used there are
  kept). V1 (formal acceptance of the RC with the 8-target kit) is planned in `v1-acceptance-plan.md`, which
  takes over the V0 findings (H-1..H-10, OD-V0-1) and the kit revision of `phase2b-scope-and-acceptance.md` §4.

## 1. Role of V0 versus V1

| | V0 (this plan) | V1 |
|---|---|---|
| Purpose | find design and implementation errors on real package managers and systemd before the RC | formal acceptance of the frozen RC artifact |
| Build | one Linux x86_64 **development** build of the audited integration HEAD | the formal build of the RC (release procedure) |
| Targets | one VM per OS below | the 8-target matrix (Rocky 9/10, Alma 9/10, RHEL 9/10, Ubuntu 24.04/26.04) + EL8 SSH-target check outside the matrix |
| Record | development record, not acceptance; failures return to design | formal evidence, approval set |
| Kit | ad-hoc scripted checks in the task area (kept with the record) | the revised acceptance kit (OD-P2B-2), frozen in V1 |

A V0 PASS never stands for a V1 PASS; V1 re-runs the checks inside the kit.

## 2. Build once, reuse everywhere

- One `cargo build --release --locked` of the audited HEAD for `x86_64-unknown-linux-gnu`, in one EL9 VM
  (the same glibc baseline as the release builder), with the pinned Rust 1.98.1. Record HEAD, `Cargo.lock`
  SHA-256, toolchain, target, flags and the binary's SHA-256.
- The binary is copied to every V0 VM and its SHA-256 is checked after each transfer; no VM rebuilds.
- If V0 finds a defect and the fix changes product code, one new build is made for the fixed HEAD; checks
  already passed on OSes the fix does not affect are not repeated unless the fix touches their code path
  (recorded per check).

## 3. Host choice

- Candidates: the local KVM host and the local Hyper-V host, under the shared rules
  (reservation, capacity, maintenance, existing VMs and templates protected; restricted volumes of the Hyper-V host never touched).
  No Incus, no cloud, cost 0.
- Choose per run by current availability and template readiness. KVM has read-only bases for every OS below;
  Hyper-V has the same bases, with a live start verified so far for Rocky 9 and 10 only — a base without a
  verified live start costs extra preparation time there.
- **One OS is checked on one host only** (no duplicate runs of the same OS on both hosts). Hosts may be
  mixed across OSes; the record states host, hypervisor and base image for each.
- One VM at a time (4 vCPU / 8 GiB, 60 min limit each), differencing disk on a read-only base, removed after
  the record is saved.

## 4. Checks per OS (one boot each, this order; destructive last)

| VM | OS | Checks |
|---|---|---|
| V0-EL10 | Rocky or Alma 10 | W, T, A, S, M, U, B, N, C, L, X (all of §3.1 of the scope document) |
| V0-EL9 | Rocky or Alma 9 | W, T, A, S, M, U, B, N, C, X (DNF 4.14 output; EL9 crypto policies) |
| V0-EL8 | Rocky 8, **SSH target only** (the controller runs elsewhere) | W and T on DNF 4.7, M, U |
| V0-UB24 | Ubuntu 24.04 | APT side of W (refusal of `install_weak_deps`, `install_recommends` true/false), T for APT (`[trusted=yes]`, deb822 `Trusted:`, apt.conf), B ("no SELinux" error), M (incl. `ssh.socket` refusal), U, A, L (apt removal case), X |
| V0-UB26 | Ubuntu 26.04 | same as V0-UB24 if a 26.04 base is ready on the chosen host; otherwise only in V1 (recorded) |

Letters: W weak deps/recommends, T package-trust (incl. interpretation by the real package manager:
does dnf/apt really read the file as Sinter's rule does — the items of `phase2b-r1-safety-mapping.md`
marked "real host"), A account names with `.`, S sysctl `/`, M `service.masked`, U `user.comment` and
lock/aging without hash, B `selinux_boolean`, N `nm_connection` mtu/zone with checkpoint rollback, C
`crypto-policy-weaker`, L package-manager lock wait (P2A-36), X Ansible equivalence (below).

DNF 5: no V0 target has DNF 5; no DNF 5 support is claimed (N/A until a DNF 5 target exists).

## 5. X: Ansible conversion equivalence (Phase 1 finding P1-F05)

- Take a representative subset of the converter corpus outputs (`tests/fixtures/ansible/*.recipe.yaml`):
  at least one converted resource per resource type the converter emits for that OS (package incl.
  `install_weak_deps`/`install_recommends`, service incl. `masked`, user incl. `comment`, file, file_merge from
  lineinfile/blockinfile, ini_file, sysctl, timezone, kernel_module, dnf_repository, dnf_module,
  selinux_boolean on EL).
- Apply the Sinter recipe on a fresh VM and compare the resulting state with the state the Ansible task is
  documented to produce (checked by commands, not by running Ansible: Ansible content is never run in V0).
  Partial conversions are checked for the stated difference only.
- Record per item: equivalent / differs as the report says / differs unexpectedly (→ converter defect).

## 6. Publication gate item (P2B-F05)

> Correction (2026-12-23, Phase 3-B): `e31be93c` will not be part of the published history. The gate is: the tutorial names
> `P1`, `P1` is in the published history, and `tutorial:check` passes with `TUTORIAL_REQUIRE_PIN=1`
> (`publication-history-plan.md` §2). The text below is the earlier form.

The OpenStack tutorial pins commit `e31be93c` (on `work/v1.22.0`). Before any publication of v1.22.0 the
gate checks that this commit is contained in the published history (`git merge-base --is-ancestor e31be93c
<published main>` and that the published `examples/openstack` equals the pinned one, i.e. `tutorial:check`
with `TUTORIAL_REQUIRE_PIN=1` on the published tree). If the history is rewritten (squash/rebase), the pin
must be moved before publication (decided 2026-12-23: v1.22.0 is published as a clean history, so the pin
moves; `publication-history-plan.md`). The tutorial's v1.22.0 run on a real host is NOT part of V0 or V1 (it
needs a cloud-size host); it stays "not run" in the tutorial text.

## 7. Out of scope of V0 (tracked elsewhere)

Host-lock alias/IP issue, external API ADR 0012 open decisions, AWS/Cloudflare plugins, MCP external
connection OWNER-ACTIONS and the formal MCP CT (no exception inherited from v1.21.x).

## 8. V0 results (Phase 2-C, 2026-12-21/22) and what V1 takes over

Development record, not acceptance; nothing here is a V1 result. One Linux x86_64 development build of
`086d1420` (Rocky Linux 9.9, Rust 1.98.1, `cargo build --locked --release`), reused unchanged on every VM
(SHA-256 checked after each transfer). All VMs on the local KVM host; no OS on two hosts. Per OS, latest run
of each check (status words as in `v1-acceptance-plan.md` §2):

| OS (package manager measured on the VM) | PASS | FAIL | SKIP | N/A | HOLD | NOT-RUN | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| Rocky 10.3 (DNF 4.20.0) | 181 | 0 | 4 | 5 | 1 | 0 | C-02..04 SKIP (no NO-SHA1 module; LEGACY used, C-05), N-11 SKIP (by design) |
| Rocky 9.9 (DNF 4.14.0) | 189 | 0 | 1 | 5 | 1 | 0 | N-11 SKIP |
| Rocky 8.10, SSH target (DNF 4.7.0) | 84 | 1 | 1 | 26 | 0 | 0 | FAIL = harness cleanup (runtime mask link left on systemd 239; H-11, numbered in Phase 2-D); M-14 SKIP |
| Ubuntu 24.04 (apt 2.8.4) | 102 | 1 | 0 | 28 | 0 | 0 | FAIL = harness expectation (T-UB-07b, H-10), kept as recorded; not re-run |
| Ubuntu 26.04.1 | 101 | 0 | 1 | 28 | 0 | 0 | L-UB-02 SKIP (no candidate) |

HOLD (EL10, EL9) = B-99s: after the harness restores SELinux booleans with `setsebool -P`, a local
customization equal to the original value stays (harness cleanup, not a product result; H-12, numbered in
Phase 2-D).

- No product defect was found; no product code changed after the build.
- Ten harness defects H-1..H-10 were found and fixed during V0 (report 16 §5; each failing run kept). Together
  with the two cleanup findings above (H-11 EL8 runtime mask, H-12 B-99s; not fixed in V0) they are classified and mapped to the formal
  kit in `v1-acceptance-plan.md` §3. Earlier FAIL and HOLD records stay as recorded.
- DNF: only DNF 4 was run (4.7.0, 4.14.0, 4.20.0 as listed). DNF 5 was not run on any host and is not claimed
  (N/A). DNF 4.20.0 on EL10 does not read `/etc/dnf/repos.override.d` or `/etc/dnf/libdnf5.conf.d` (Sinter
  refuses a weakening there anyway). The acceptance kit's stand-in tests model EL hosts as DNF 4 (`dnf` →
  `dnf-3`); a DNF 5 host is detected by the kit and gets the "not DNF 4" expectations, never a DNF 5 PASS.
- X (Ansible conversion): the converted recipes were applied and the resulting state was compared with the
  state the Ansible modules are documented to produce. Ansible itself was not run; no result here is a
  comparison with an Ansible run.
- Ubuntu 24.04's apt is recorded as measured (2.8.4); report 16 §5 H-10 calls it apt 2.7. The behaviour (the
  built-in default `false` reported once the file is gone) is what matters for the check, not the version.

Open for an Owner decision (OD-V0-1, not implemented in V0): an `apt` install whose transaction removes
another package (`chrony` removes `systemd-timesyncd` on Ubuntu 24.04) is applied and reported as `changed`
without any note of the removal (P2A-36/AC-0044). Phase 2-D builds the recommended option (b) in a separate
track; V1 checks it with the new group of `v1-acceptance-plan.md` §4.1.

V1 takes over (details and check ids in `v1-acceptance-plan.md`): `attr` as an environment precondition
(installed by the target preparation, an explicit precondition stop otherwise); Ubuntu package lists refreshed
by the preparation before any package check (Sinter never runs `apt-get update`); package state restored by
removing exactly what a check added; runtime masks removed with `systemctl unmask --runtime` and verified;
SELinux boolean local customizations restored exactly; X stays a comparison with Ansible's documented state;
`dnf_module` only on EL9 (EL10 AppStream has no module streams); the decision on apt removals; the
publication gate items of §6 and the Git-history privacy check (RELEASE.md, "Publication privacy scan").
