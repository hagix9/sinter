---
title: Supported Platforms
description: Platform, architecture, and package-backend support matrix.
---

## Managed targets

| Platform | Architecture | Package backend | Status |
|----------|--------------|-----------------|--------|
| Ubuntu 24.04 LTS | amd64 | apt | Supported, acceptance-tested |
| Ubuntu 26.04 LTS | amd64 | apt | Supported, acceptance-tested |
| Rocky Linux 9 | x86_64 | dnf | Supported, acceptance-tested |
| Rocky Linux 10 | x86_64 | dnf | Supported, acceptance-tested |
| RHEL 9 | x86_64 | dnf | Supported; last release acceptance: RHEL 9.9 x86_64 in v1.22.0 |
| RHEL 10 | x86_64 | dnf | Supported; last release acceptance: RHEL 10.3 x86_64 in v1.22.0 |
| AlmaLinux 9 | x86_64 | dnf | Supported; last release acceptance: AlmaLinux 9.9 x86_64 in v1.22.0 |
| AlmaLinux 10 | x86_64 | dnf | Supported; last release acceptance: AlmaLinux 10.3 x86_64 in v1.22.0 |
| Oracle Linux | x86_64 | dnf | Expected compatible — not acceptance-tested |
| Rocky Linux / RHEL / AlmaLinux 8 | x86_64 | dnf | SSH target only (from v1.5.1); verified on Rocky Linux 8.10 for v1.5.1, not in the eight-target acceptance matrix. From v1.21.1, encrypted collection and the expiry fence were measured on Rocky Linux 8.10 and AlmaLinux 8.10 (not on RHEL 8). In v1.25.0 the release artifact passed a separate group of 16 checks on Rocky Linux 8.10 and on AlmaLinux 8.10 over SSH; **RHEL 8 is not verified** |

RHEL 9.9 and RHEL 10.3 x86_64 passed the v1.22.0 full-scope release
acceptance; other RHEL 9/10 minor releases were not individually tested.

Oracle Linux is recognized as a Red Hat-family platform and uses Sinter's
DNF backend. It is expected to be compatible with the corresponding Red
Hat-family implementation, but it is not currently part of Sinter's
real-host acceptance matrix.

**Package removal (`state: absent`, since v1.8.0)** was verified at two
depths. The v1.22.0 release acceptance removed one package (`sl` on Ubuntu,
`tree` on the Red Hat family) on all eight targets — Ubuntu 24.04/26.04,
Rocky Linux 9/10, RHEL 9/10 and AlmaLinux 9/10 — and confirmed it with the
native package tool; v1.23.0, v1.24.0 and v1.25.0 repeated this on Ubuntu and Rocky Linux. The wider cases (dependency refusal, lock contention,
script failure, cancellation) were exercised on real hosts only on Ubuntu
24.04, Rocky Linux 9.8 and Rocky Linux 10.2. Ubuntu 26.04, RHEL and AlmaLinux
use the same tools but those cases are not verified on them. Oracle Linux and
Rocky Linux 8 are not verified for removal. See the
[package reference](/en/reference/resources/package/#removal-state-absent-on-apt-and-dnf-targets).

On RHEL-family targets, standard configured DNF repositories must be
functional. Repository transport and authentication are delegated to the
native `dnf`/librepo stack — including cloud images whose repositories are
entitled by the provider — so no Sinter-specific repository configuration
is required.

## Unified Linux x86_64 distribution

Sinter v1.25.0 uses one `sinter-v<VERSION>-linux-x86_64.tar.gz` for all
supported x86_64 version lines. The executable is unified; runtime platform
detection still selects APT on Ubuntu and DNF on RHEL-family targets. This
is not a claim of support for arbitrary Linux systems or architectures.

Each release from v1.0.0 on is acceptance-tested as its exact release
artifact before it is published; the acceptance manifest, raw logs, and
checksums are published as release assets
(see [acceptance evidence](https://github.com/hagix9/sinter/blob/main/release/ACCEPTANCE_EVIDENCE.md)).
From v1.17.0 the scope follows the change impact: the full scope (every check
on every supported target) or, when no full-scope trigger applies, a
representative scope with a compatibility profile on AlmaLinux and RHEL.
From v1.23.0 the full scope runs every check on Rocky Linux 9/10 and Ubuntu
24.04/26.04. AlmaLinux 9/10 and RHEL 9/10 stay supported; they are added when
a change, a defect or a compatibility concern needs them, and are otherwise
reported as NOT-RUN. No check was removed or relaxed.

The v1.25.0 release passed the Linux x86_64 validation gate and was then
acceptance-tested as its exact release artifact
(`sinter-v1.25.0-linux-x86_64.tar.gz`) with the **full scope**: 158 checks on
each of Rocky Linux 9/10 and Ubuntu 24.04/26.04, each on a fresh local x86_64 virtual machine (Hyper-V; native
hardware virtualization, not emulation).
The artifact and executable SHA-256 were re-verified on every target. Totals:
**632 checks, 571 passed, 61 not applicable, 0 failed, 0 skipped. AlmaLinux 9/10 and
RHEL 9/10 were not run (NOT-RUN).
Not applicable is never counted as passed**; each not-applicable check is listed
in the acceptance manifest with its pinned applicability reason and proof
line. Every one of the 158 checks passed on at least one target.

| Target | v1.25.0 release acceptance | Not applicable (recorded reasons) |
|--------|----------------------------|-----------------------------------|
| Ubuntu 24.04.5 LTS x86_64 | 136 of 158 passed | 22 (DNF hosts only: 16; NetworkManager not installed: 3; EL 10 crypto-policy case only: 1; Red Hat family only: 1; SELinux not installed: 1) |
| Ubuntu 26.04.1 LTS x86_64 | 136 of 158 passed | 22 (DNF hosts only: 16; NetworkManager not installed: 3; EL 10 crypto-policy case only: 1; Red Hat family only: 1; SELinux not installed: 1) |
| Rocky Linux 9.9 x86_64 | 150 of 158 passed | 8 (APT hosts only: 5; single installed `kernel-core` version: 1; EL 10 crypto-policy case only: 1; hosts without SELinux only: 1) |
| Rocky Linux 10.3 x86_64 | 149 of 158 passed | 9 (APT hosts only: 5; no i686 package that could be installed without changing others: 2; no DNF module streams: 1; hosts without SELinux only: 1) |
| RHEL 9.9 x86_64 | NOT-RUN (supported) | — |
| RHEL 10.3 x86_64 | NOT-RUN (supported) | — |
| AlmaLinux 9.9 x86_64 | NOT-RUN (supported) | — |
| AlmaLinux 10.3 x86_64 | NOT-RUN (supported) | — |

The four NOT-RUN rows are not passes, and the Rocky Linux results are not results of
RHEL or AlmaLinux. RHEL 9 and RHEL 10 were last run in v1.22.0 (as in every release from v1.19.0) on RHEL 9.9 and RHEL 10.3 x86_64.
That confirmed those two targets within the full-scope release acceptance;
it does not individually verify other RHEL 9/10 minor releases. Earlier
v1.17.0, v1.17.1, v1.18.0 and v1.18.1 ran six targets on local virtual
machines, with RHEL 9 and RHEL 10 not run under written Owner exceptions
(until 2027-01-31 for v1.17.0 to v1.18.0; limited to the release artifact
for v1.18.1). v1.16.0 ran eight cloud x86_64 hosts including RHEL.

On every target the release acceptance ran the 158-check scenario: the
scenario of v1.16.0 (artifact identity, platform detection, SSH command
execution, `package` install and remove with independent native verification
and idempotency, package progress output, `file`, `service`, `command`
guards, a pre-mutation failure, secret redaction, `audit` including the
strict and default audit policies, the plugin commands, `recipe_vars`,
`systemd_timer`, the connection-risk refusal and an approved apply,
firewalld 0.3.0 on disposable objects, an inactive `nm_connection` profile,
`sinter discover`, the v1.16.0 resource and bundle checks) plus the v1.17.0
checks: `sinter mcp` over stdio with the `2025-03-26` and `2026-07-28`
protocols and the built-in Skills, the `timeout_seconds` value of `package`
(validation only), several installed `kernel-core` versions, and SSH
observation batching in `plan` and `audit`, plus the v1.22.0 checks: DNF
packages named with an architecture, package side effects in plan and report, a
missing `attr` package installed by the same run, `install_weak_deps` and
`install_recommends`, the `package-trust`, `writable-parent` and
`crypto-policy-weaker` rules with their limited allowance, `selinux_boolean`,
`service` masking, new `user` and `nm_connection` fields, and recipes made by
`sinter convert ansible`, plus the v1.23.0 checks: the declared `checks:` of the
running system on a disposable unit (as declared, not as declared, not observable),
the two levels of audit detail and the JUnit XML report, the finding that a service
has not loaded a newer file, and a backup store that keeps each state once. The per-target results, the
checks that were not applicable and why, and the release manifest are in the
[v1.25.0 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.25.0)
and its [manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.25.0/acceptance-manifest.json).

The host lock, the handlers that are made up for, downloads and archives, the end of accounts, the
backups, the restore and the approval modes were checked separately with the same artifact on the
same four targets, and the SELinux rules on Rocky Linux 9 and 10; those checks are not part of the 632.

### SSH performance in v1.21.0

v1.21.0 sends small SSH packets without delay (`TCP_NODELAY`). Packet timings
recorded during development showed pauses of about 40 ms between remote commands, in a
pattern that matches the interaction of Nagle's algorithm with the target's delayed
acknowledgement; with `TCP_NODELAY` set, these pauses and the run times went down in
the test environment. The cause is inferred from those measurements, not proven for
every command or environment. The commands Sinter sends, their content, their number
and their order did not change.

**Measured with the release artifact (x86_64):** v1.21.0 and v1.20.0 on the same
fresh local KVM virtual machine for each of the eight supported targets, with three
recipes (no change; four changes; no change with `sudo`) and two network conditions
(no added delay; 20 ms of round-trip time added on the target), five runs of each
version, alternating: 480 timed runs. Every run ended with the expected result. The
median duration was shorter in all 48 conditions, each by at least 30 %:

| Targets (x86_64) | No added delay | 20 ms round-trip time added |
|------------------|----------------|-----------------------------|
| RHEL, Rocky Linux and AlmaLinux 9 / 10 (6 targets) | about 55–67 % shorter | about 41–47 % shorter |
| Ubuntu 24.04 / 26.04 (2 targets) | about 75–90 % shorter | about 46–56 % shorter |

These are results of a controlled test environment, not a guarantee for every
environment: the gain depends on the network, the target, the recipe and the number
of remote commands. The figures in the
[CHANGELOG](https://github.com/hagix9/sinter/blob/main/CHANGELOG.md) (80–96 % and
48–57 % shorter) were measured earlier, during development, on aarch64 virtual
machines against Enterprise Linux 9 and Ubuntu 24.04, not with the release artifact.

**Known limitations of v1.25.0:**

- **Platform:** the released artifact is Linux x86_64 only. aarch64 is not
  released and was not tested with the release artifact.
- **Test environments:** the four acceptance targets ran on native x86_64
  Hyper-V virtual machines.
  This does not cover building or running Sinter on a Windows controller.
- **EL 8** is an SSH target only; RHEL 8 is not verified.
- **Plugin format 2** (external HTTPS APIs) can be checked, signed, installed and
  removed, but it **cannot run** in this release: the released program contacts no external API. It may
  change until the first release that can run it.
- **`package-trust`** judges the content that Sinter writes. It does not guarantee the
  packages of the whole system: removing a configuration file, commands and changes made
  outside Sinter are not judged.
- **Packages:** DNF 5, versions in package names (`NAME-VERSION`) and APT foreign
  architectures are not supported.
- **Several hosts** are applied one after the other; there is no built-in parallel, batch
  or canary mode. See [Apply to Several Hosts in Stages](/en/guides/staged-apply/).
- **Two applies to one host:** from v1.25.0 a lock on the host keeps apart runs as root, and runs of
  the same ordinary account. It is not complete mutual exclusion: a root run that starts during an
  ordinary account's, runs of different ordinary accounts, versions up to v1.24.0, other tools and
  manual work are not excluded. See
  [The host lock of apply](/en/reference/cli/#the-host-lock-of-apply).
- **A handler that did not run** is made up for by the next `apply` only from v1.25.0, and not for
  plugin handlers, for runs without a host lock, or over the Tunnel. When a file was changed
  elsewhere, `audit` reports that it is newer than the service (*not confirmed*), and `apply` does
  not restart the service. See
  [Handlers of an apply that stopped](/en/concepts/execution-model/#handlers-of-an-apply-that-stopped).
- **Backups:** a secret in a file with an ordinary name is not recognised; write `encrypt: true`
  for it. A directory is never encrypted as a whole. An encrypted copy is compared by the state
  of its source, so rewriting the same content keeps one more copy. Runs that use one store wait
  for each other for up to 120 seconds; after that the backup fails and nothing is changed.
- **Restore** puts back one file at a time. Restore account files as a set that fits together;
  Sinter does not check that they do. See [Limits of backups](/en/reference/cli/#limits-of-backups).
- **sudoers:** when the host stops in the moment between the replacement and the last check, the
  new file stays without the check of your own access. See
  [If sudo does not work after a restore](/en/reference/cli/#if-sudo-does-not-work-after-a-restore).
  On Ubuntu 26.04 the check is that of sudo-rs, which refuses some content of the original
  sudo. See [sudoers on Ubuntu 26.04](/en/reference/resources/file/#sudoers-on-ubuntu-2604-sudo-rs).
- **`approval.mode: auto` in a repository** applies to whoever runs Sinter in it. The mode and its
  source are shown first; read the project file of a foreign repository before you run it.
- **`checks:`** work with `sinter audit` on the command line only. They show what was observed at
  that moment; they are not monitoring, and nothing is said about parts without a check.
- **JUnit XML** was checked for its form and content; reading it with a real Jenkins server is
  not verified.
- **Official recipe `journald-storage.yaml`** is for the plain CLI only: MCP and the
  tunnel refuse it, and `sinter approve` cannot approve it. If `/var/log/journal` is
  deleted by hand after a finished run, `audit` does not report it before the next
  boot. On a host where the recipe of v1.19.0 or v1.20.0 ran, apply the v1.21.0
  recipe. Details: [recipe overview](/en/recipes/overview/#known-limitation-journald-storageyaml).
- **Official recipe `chrony-source.yaml`** needs v1.21.0 (`file_merge` with `validate`).
- **`file_merge` `validate`:** the check command's output is never shown, because it
  may quote lines the resource does not manage. Through the tunnel `validate` is
  refused, as for `file`.
- **Speed:** over SSH, v1.25.0 took longer than v1.24.0 in every measured case: about 2–14 % on Rocky Linux 9 and
  about 4–27 % on Ubuntu 26.04 (1 and 10 files; other systems were not measured). See
  [Ubuntu](/en/guides/ubuntu/#speed-of-small-changes-on-ubuntu-2604).
- **Disks:** a failed write is found reliably only with a working GNU `sync` on the host (Ubuntu 26.04: `gnusync`; part
  of every supported system). Without it Sinter can miss the failure and report data as stored that is not on the disk.
  A disk that confirms a write and loses it afterwards cannot be found out. See
  [Handlers of an apply that stopped](/en/concepts/execution-model/#handlers-of-an-apply-that-stopped).
- **Last administrator:** only the end of the account (`expires`, `expire_date`) is refused. Locking it, another
  shell, and removing the account, its membership or its group are not stopped.
- **SELinux:** up to v1.24.0 a new file or directory keeps the SELinux type of its parent
  directory, so a confined service may be refused (nginx answered 403 below `/srv/www`);
  from v1.25.0 it gets the type of the policy. Where another type is needed, for example for a
  container, declare `selinux_fcontext`. Hosts in permissive mode were not tested.
- **Timeout message:** when a remote command reaches its timeout, the error reads
  `remote command timed out after <N>s after dispatch`. v1.20.0 and v1.21.0 could
  also print `SSH operation deadline exceeded` for the same timeout. Every version
  ends with exit 6 (indeterminate) within the time limit; do not depend on the
  wording.
- **Encrypted collection** (`discover --secrets`) and the `password_locked` /
  `password_aging` expiry fence work on x86_64 on Rocky Linux 9 / 10,
  AlmaLinux 9 / 10 and Ubuntu 24.04 / 26.04, and from v1.21.1 on Rocky Linux 8 and
  AlmaLinux 8 as SSH targets (8.10 measured). From v1.22.0 the expiry fence, and lock and
  aging without a password hash, also work on RHEL 9 / 10 on x86_64 (9.9 and 10.3 measured).
  Encrypted collection is **refused on RHEL 8 / 9 / 10** and the expiry fence on RHEL 8:
  they are not measured there. On Ubuntu 26.04 a collection with `--sudo` is refused.
- **Red Hat family package queries:** `package-config` and the package list of
  `discover` stay refused on every platform.
- **nginx plugin 0.1.1** is measured on x86_64 on Rocky Linux 10 only and
  refuses every other x86_64 system.
- **Other official recipes** (`many-directories-and-services`, `rsyslog-dropin`,
  `logrotate-app`) were measured for v1.20.0 (with the release artifact on RHEL and
  AlmaLinux 9 / 10, with a development build on Ubuntu and Rocky Linux), not again
  for later versions.
- **Certificates and public keys:** from v1.21.1 Sinter decides from the content whether
  a `*.pem` or `*.der` file is public (certificates, chains, CRLs, public keys) or secret.
  It does not check trust, expiry or signatures.
- **ChatGPT through Secure MCP Tunnel** is a preview for an isolated, single-owner setup. On 2026-12-29
  ChatGPT Plus called one read-only tool, `sinter_get_version`, of the v1.25.0 release artifact on Rocky Linux 9
  through `tunnel-client` v0.0.23, also after a restart. In v1.25.0, `plan`, `audit` and `apply` from ChatGPT, long
  connections, automatic reconnection, other ChatGPT plans and a tunnel with a restricted client network were not tested.
- **Host lock of Tunnel apply:** the lock that keeps the runners of two stores from
  changing one host at the same time belongs to the pinned host key. If one machine is
  written under two names (its host name and its IP address, say) **and** a different host
  key is pinned for each, the two are not seen as one host and can be changed at the same
  time. Use one name per machine, or pin the same key for every name. `sinter apply` on the
  terminal does not take this lock; from v1.25.0 it and the runner take
  [another one on the host itself](/en/reference/cli/#the-host-lock-of-apply). Details:
  [Tunnel apply](/en/guides/tunnel-apply/#starting-and-stopping-the-runner).
- **Third-party plugins** rely on trusted publishers: a valid signature shows
  who published the files, not that they are safe, and `observe` is not an OS
  sandbox. NFSv4, MDM-managed and Windows ACLs are not verified.
- **Integrity:** the release files carry no electronic signature. `SHA256SUMS`
  shows that a file is intact when the checksum itself comes from a trusted
  place; alone it does not prove who made it. A reproducible build has not been
  confirmed.
- **Not run or not verified:** a Windows controller build, `F_FULLFSYNC`
  durability on macOS, and the upper-case `User=`/`Group=` path of `sinter serve`.

The release acceptance does not verify: a real ChatGPT connection or the
official Secure MCP Tunnel client, Tunnel Apply (`sinter runner`, signed
approvals, FIDO2 hardware keys), named multi-tunnel profiles, Skills import,
a package command that runs longer than 300 seconds, or any aarch64 hardware
(the released artifact is x86_64 only). It applies firewalld 0.3.0 only to
disposable objects (a zone, a dummy interface, a source network) over a
declared loopback management path; it installs, verifies and removes the
firewalld 0.2.0 plugin without applying its rules, and it does not exercise
`nm_connection` activation, deactivation or the NetworkManager checkpoint,
`sinter serve` (new in v1.14.0) or the features new in v1.11.0 (bundles by
directory name, the recipe search below `recipe_paths`, the `inventory.*`
names) or in v1.10.0 (selectors, inventory detection, the project file,
several variables files, the backup store, partial runs); see the
[v1.25.0 release notes](https://github.com/hagix9/sinter/releases/tag/v1.25.0).

Sinter v1.24.0 passed the full-scope acceptance of 158 checks on Rocky Linux 9/10 and
Ubuntu 24.04/26.04 (571 of 632 checks passed, 0 failed, 61 not applicable;
[v1.24.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.24.0) and its
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.24.0/acceptance-manifest.json)).
Sinter v1.23.0 passed the full-scope acceptance of 158 checks on Rocky Linux 9/10 and
Ubuntu 24.04/26.04 (571 of 632 checks passed, 0 failed, 61 not applicable;
[v1.23.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.23.0) and its
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.23.0/acceptance-manifest.json)).
Sinter v1.22.0 passed the eight-target full-scope
acceptance of 154 checks (1,136 of 1,232 checks passed, 0 failed, 96 not applicable;
[v1.22.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.22.0) and its
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.22.0/acceptance-manifest.json)).
Sinter v1.21.1 passed the eight-target full-scope
acceptance of 112 checks (877 of 896 checks passed, 0 failed, 19 not applicable;
[v1.21.1 evidence](https://github.com/hagix9/sinter/releases/tag/v1.21.1) and its
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.21.1/acceptance-manifest.json)).
Sinter v1.21.0 passed the same eight-target full-scope
acceptance with the same counts (877 of 896 checks passed, 0 failed, 19 not applicable;
[v1.21.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.21.0) and its
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.21.0/acceptance-manifest.json)).
Sinter v1.20.0 passed the same eight-target full-scope
acceptance with the same counts (877 of 896 checks passed, 0 failed, 19 not applicable;
[v1.20.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.20.0) and its
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.20.0/acceptance-manifest.json)).
Sinter v1.19.0 passed the same eight-target full-scope
acceptance with the same counts (877 of 896 checks passed, 0 failed, 19 not applicable;
[v1.19.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.19.0) and its
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.19.0/acceptance-manifest.json)).
Sinter v1.18.1 ran the same 112-check scenario on six targets (656 of 672
checks passed, 0 failed, 16 not applicable); RHEL 9 and RHEL 10 were not run
(Owner exception limited to that release). Its ChatGPT connection through
Secure MCP Tunnel did not complete its formal acceptance test, so it was not
verified end to end. The v1.18.0 release evidence has a known limitation of
its own: its Linux x86_64 validation gate ran on an earlier release-candidate
commit with identical product inputs (source, dependencies and Rust tests),
so its published manifest fails the release checker on the gate commit
(recorded as a scoped Owner exception).
[v1.18.1 evidence](https://github.com/hagix9/sinter/releases/tag/v1.18.1) and
its [manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.18.1/acceptance-manifest.json).
Sinter v1.18.0 and v1.17.1 (a security fix release for Tunnel Apply) passed
it with the same counts.
Sinter v1.17.0 passed the same six-target full-scope acceptance (656 of 672 checks, 0 failed, 16 not applicable;
[v1.17.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.17.0) and its
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.17.0/acceptance-manifest.json)).
Sinter v1.16.0 passed the earlier eight-host acceptance (827 of 840 checks, 0 failed, 13 not applicable;
[v1.16.0 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.16.0) and its
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.16.0/acceptance-manifest.json)).
Sinter v1.15.0 passed the earlier eight-host acceptance (606 of 608 checks, 0 failed, 2 not applicable;
[v1.15.0 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.15.0) and its
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.15.0/acceptance-manifest.json)).
Sinter v1.14.1 passed the earlier eight-host acceptance (480 checks, 0 failed;
[v1.14.1 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.14.1) and its
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.14.1/acceptance-manifest.json)).
Sinter v1.14.0 passed the earlier eight-host acceptance (480 checks, 0 failed;
[v1.14.0 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.14.0) and its
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.14.0/acceptance-manifest.json)).
Sinter v1.13.0 passed the earlier eight-host acceptance (480 checks, 0 failed;
[v1.13.0 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.13.0) and its
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.13.0/acceptance-manifest.json)).
Sinter v1.12.0 passed the earlier eight-host acceptance (480 checks, 0 failed;
[v1.12.0 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.12.0) and its
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.12.0/acceptance-manifest.json)).
Sinter v1.11.0 passed the earlier eight-host acceptance (312 checks, 0 failed;
[v1.11.0 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.11.0) and its
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.11.0/acceptance-manifest.json)).
Sinter v1.10.0 passed the earlier eight-host acceptance (312 checks, 0 failed;
[v1.10.0 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.10.0) and its
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.10.0/acceptance-manifest.json)).
Sinter v1.9.0 passed the earlier eight-host acceptance (312 checks, 0 failed;
[v1.9.0 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.9.0) and its
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.9.0/acceptance-manifest.json)).
Sinter v1.8.0 passed the earlier eight-host acceptance (264 checks, 0 failed;
[v1.8.0 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.8.0)).
Sinter v1.7.0 passed the earlier eight-host acceptance (264 checks, 0 failed;
[v1.7.0 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.7.0)).
Sinter v1.5.2 passed the earlier eight-host acceptance (264 checks, 0 failed;
[v1.5.2 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.5.2)).
Sinter v1.5.1 passed the earlier eight-host acceptance (264 checks, 0 failed;
[v1.5.1 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.5.1)).
Sinter v1.5.0 passed the earlier eight-host acceptance (264 checks, 0 failed;
[v1.5.0 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.5.0)).
Sinter v1.4.0 passed the earlier eight-host acceptance (264 checks, 0 failed;
[v1.4.0 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.4.0)).
Sinter v1.2.0 passed the earlier eight-host acceptance (1240 checks, 0 failed;
[v1.2.0 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.2.0)).
Sinter v1.1.3, v1.1.2, v1.1.1, v1.1.0 and v1.0.0 each passed the earlier
eight-host acceptance (408/408), and v0.5.1 and v0.4.1 each passed the
earlier one (344/344); those records are historical. Other and future point releases have not each been independently
validated.
Historical v0.2.1 retains its distro-specific assets; see
[Installation](https://sinter.fulltrust.co.jp/en/getting-started/installation/)
for current downloads.

All managed targets require:

- systemd
- OpenSSH server (strict `known_hosts` verification)
- `/bin/sh`
- the `attr` package (`/usr/bin/getfattr`), see below
- passwordless `sudo -n` when privilege escalation is required

### The `attr` package is a target requirement

Sinter enumerates the extended attributes and POSIX ACLs of every path it
writes or reads (and of the parent directories it must trust) before touching
it, so a path whose security metadata cannot be proved safe is refused rather
than copied over. Enumeration uses `/usr/bin/getfattr`, provided by the `attr`
package. `/usr/bin/getfacl` (package `acl`) is optional: without it Sinter
reads the ACLs through `getfattr`.

Minimal and cloud images often lack `attr` (the Rocky Linux 8 and Ubuntu cloud
images did in v1.22.0 testing). Check `test -x /usr/bin/getfattr` on each
target. Sinter looks for it when a run connects and never installs it on its own;
a recipe can (see below).

The resource types that need it are `file`, `template`, `directory`, `link`,
`file_merge`, `ini_file`, `dnf_repository`, `dnf_module`, `systemd_timer`,
`kernel_module`, `sysctl`, `tuned`, `locale`, `timezone`, `selinux_boolean`,
`selinux_fcontext`, `selinux_port`, `crypto_policy` and plugin configuration-file types, as well as `backup.paths`
and `sinter collect`. Other types (`package`, `service`, `user`, `group`,
`command`, `hostname`, `nm_connection`, `postgresql_role`) do not need it.

When it is missing and the run has resources that need it, `sinter plan` and
`sinter apply` print one note for the target on stderr before the run reaches
its first resource, and a run report repeats it at its top (JSON:
`target_notices`). `sinter audit` prints a note too, and lists those resources
as errors; its exit codes are unchanged. For an SSH target the note says to install the package on
the managed host, not on the controller:

```text
sinter: note: SSH target 192.0.2.10 (hostname web1) has no /usr/bin/getfattr (package 'attr'):
Sinter cannot inspect access metadata (POSIX ACLs, SELinux labels, other extended attributes)
there, so it refuses what needs it before that changes anything: 2 resource(s): app-conf,
app-dir. Resources that do not need it run normally. Install the package on the managed host,
not on the controller that runs sinter: apt install attr, or put a package resource that installs
it (name: attr, state: present) before them in the recipe. Sinter never installs it on its own
```

Each resource that needs it still fails closed, before it changes anything,
with an error that names the missing program:

```text
app-conf: the target has no /usr/bin/getfattr, so the access metadata (POSIX ACLs, SELinux
labels, other extended attributes) of parent path / cannot be inspected and Sinter refuses to
read or change the path; this is a missing program on the target, not an unsafe path (install
the 'attr' package on the managed host: apt install attr; Sinter never installs it)
```

The plan stops at the first such resource (exit 4). Apply stops at the first
such resource like at any failure: resources before it are applied, later ones
are not run.

Install it once per target — the refusal is by design and is not bypassed:

```sh
sudo apt install attr          # Debian / Ubuntu
sudo dnf install attr          # RHEL family (Rocky, etc.)
```

### Installing `attr` from the recipe

A `package` resource that installs `attr` (`state: present`; on the RHEL family
also `attr.x86_64` and the like) before the resources that need it works in one
run:

```yaml
version: 1
resources:
  - id: tools
    type: package
    with: { name: attr, state: present }
  - id: app-conf
    type: file
    with: { path: /etc/app.conf, content: "a = 1\n" }
```

Plan does not refuse the later resources then. It reports them as `unknown`,
because it could not check them, not as changes that will succeed:

```text
parent path check deferred to apply: the target has no /usr/bin/getfattr now, and package
resource tools is to install the 'attr' package earlier in this run; apply looks for
/usr/bin/getfattr again after it, then checks the path in full (parent directories, ACLs,
extended attributes, SELinux labels) and refuses it if the program is still missing or the path
is not safe; nothing at the path was observed
```

Apply looks for the program again once that resource has succeeded and then runs
every ordinary check on the later resources. If the program is still missing, or
a parent directory, an ACL or a label is not safe, the resource is refused. A
failed installation stops the run as any failure does.

- Execution order counts (`depends_on` included). A `package` resource after the
  resource that needs the program does not help it, nor does one whose condition
  is known to be false. When the condition cannot be decided before the run, the
  plan says "may install". A `command` that installs the package is not
  recognised: plan refuses what comes after it.
- If the package is installed already but the program is missing, the resource
  changes nothing and plan refuses what comes after it. Reinstall the package on
  the host.
- `backup.paths` is copied before the first resource, so a recipe that declares
  it needs the package before the run.
- An [approved plan](/en/reference/cli/#connection-risk-approvals-approve-approvals) cannot contain a resource that is
  `unknown`. Install the package with a recipe of its own first, then plan and
  approve the rest.
- For unattended runs,
  [`sinter apply --require-target-tools`](/en/reference/cli/#require-target-tools-v1220)
  stops before the first change when the program is missing and nothing in the
  recipe is sure to install it in time. With `--approval`, such a stop uses the
  approval up.

Do not assume image defaults: install `attr` only if the required tool is
missing.

## Controller

The controller (where `sinter` runs) is supported on macOS, Ubuntu 24.04 LTS,
Ubuntu 26.04 LTS, Rocky Linux 9, Rocky Linux 10, RHEL 9, RHEL 10,
AlmaLinux 9, AlmaLinux 10, and other x86_64 Linux environments where the
binary builds. The Linux release binary needs glibc 2.34 or later
(`GLIBC_2.34`), so it does not run on EL8 (glibc 2.28): run Sinter on a
supported controller and manage an EL8 host over SSH. Sinter release binaries use a single Linux x86_64 artifact;
published v0.2.1 retains distro-specific assets (see
[Installation](/en/getting-started/installation/)).

## Real-host acceptance of the secrets features before v1.2.0

The encrypted-secret features (`sinter secrets`, `file.content: { secret: … }`,
`user.password_hash`) shipped in v1.2.0, but they were accepted on real hosts
on **2026-10-04**, before the release, on a pre-release build from source
commit `bce63a5fe8a6ab8e8756f7e117b6c707ea124b91`, on the same eight targets
as release acceptance:

| Target | OS | sudo | Result |
|---|---|---|---|
| Ubuntu 24.04 LTS | 24.04.5 | sudo 1.9.15p5 | PASS |
| Ubuntu 26.04 LTS | 26.04.1 | **sudo-rs 0.2.13** | PASS |
| Rocky Linux 9 | 9.8 | sudo 1.9.17p2 | PASS |
| Rocky Linux 10 | 10.2 | sudo 1.9.17p2 | PASS |
| RHEL 9 | 9.8 | sudo 1.9.17p2 | PASS |
| RHEL 10 | 10.2 | sudo 1.9.17p2 | PASS |
| AlmaLinux 9 | 9.8 | sudo 1.9.17p2 | PASS |
| AlmaLinux 10 | 10.2 | sudo 1.9.17p2 | PASS |

All x86_64. **8 of 8 targets passed.**

One binary was built for the run, on Rocky Linux 9.8 x86_64 with
`cargo build --locked --release` and no extra flags; its SHA-256 is
`fe1a200e896b287c98543b6450298bc469ab3aff6bb427dbe77be91eb8b4488b` and its
highest required GLIBC symbol version is `GLIBC_2.34`. That exact binary was
verified byte-identical on all eight targets before use. **It is not the
published release artifact**: it is not
`sinter-v1.2.0-linux-x86_64.tar.gz`. The v1.2.0 acceptance evidence linked
above describes the release artifact; it did not re-run the secrets acceptance
described here, and the `user.password_hash` path was not re-run on the release
artifact.

What was accepted:

- **File secrets** — byte-exact publication (random binary with NUL, CRLF and
  no trailing newline), declared owner/group/mode, `validate`/`plan`/`apply`/
  `audit`, idempotence, out-of-band drift and restore, and fail-closed
  behaviour when the identity is missing or wrong.
- **`password_hash`** — one real `sudo -n /usr/sbin/chpasswd -e` per change,
  the hash on standard input only, verified against the stored field and by a
  functional `crypt` comparison on the target; `getent -s files shadow` under
  `sudo`; `/etc/shadow` mode and owner unchanged; failure without `--sudo`;
  last-change date recorded.
- **`$y$` behavior** — accepted and stored on Ubuntu 24.04, Ubuntu 26.04,
  Rocky Linux 10, RHEL 10 and AlmaLinux 10; **refused** on Rocky Linux 9, RHEL 9
  and AlmaLinux 9. The refusal message is
  `yescrypt ($y$) hashes are not supported on this platform (RHEL-family 9); use a $6$ hash`,
  no `chpasswd` is invoked, and the stored field is unchanged.
- **Locked-account protection** — an account locked with a *different* hash is
  refused before any command runs (zero `chpasswd`, stored field unchanged, the
  account still locked, `audit` reports `DRIFT`); the same hash is a no-op.
- **sudo-rs** — Ubuntu 26.04's native sudo is sudo-rs 0.2.13
  (`/usr/bin/sudo` → `/usr/lib/cargo/bin/sudo`). Delivering the hash and file
  payloads on standard input through it passed both over a local pipe and over
  an SSH channel with no pty. Nothing was installed or replaced on any target.
- **SSH** — Sinter over SSH to each target's own sshd with full host-key
  verification. A 16 MiB secret over SSH took **4.2 s** on Ubuntu 26.04 and
  **4.4 s** on Rocky Linux 9 (peak Sinter RSS 93,580 kB and 92,692 kB), far
  below the 300 s stdin deadline; the other six targets ran the same
  host-key-verified SSH smoke with a smaller payload.
- **No leakage** — zero confirmed secret hits in Sinter output, the sudo
  journal, the system auth log, evidence files, file names or process listings
  on all eight targets.
- **Cleanup** — every target returned to its baseline (account databases,
  sub-uid/sub-gid files, packages, enabled units, `authorized_keys`) and to its
  original `TERMINATED` power state.

Limits of this record, stated rather than implied:

- SSH was exercised over loopback to the target's own sshd. It proves Sinter's
  SSH transport, the target's sshd, host-key verification and the remote
  execution path; it does **not** measure an external network path.
- Process-argument sampling is best effort; the sudo journal and Sinter's
  stdin-only design are the stronger evidence.
- Only an Ed25519 key was deployed as a secret; other key formats were not
  exercised.
- FIPS mode, exFAT/network volumes, NSS-only accounts, the `*`/empty/`!*`
  password markers and the `user`/`group` create-and-remove dimensions were
  not exercised; those remain covered only by the scripted tests.

## Explicitly not supported

- Other distributions. One whose `/etc/os-release` `ID_LIKE` names a supported
  family (`debian`, `ubuntu`, `rhel`, `fedora`, `centos`) is driven with that
  family's backend but is not supported; any other fails closed with a
  capability error rather than guessing a backend. The backend is chosen by family (Debian/Ubuntu → apt,
  Red Hat family → dnf), not by release: another release of a supported
  family is driven with the same backend but is not supported unless listed
  above.
- aarch64 artifacts are not validated — presence of a build does not imply
  support.

## Scope

Sinter scope does not include dynamic inventory, roles, plugins that run code,
orchestration, or embedded scripting. [Resource Plugins](/en/reference/resource-plugins/)
(from v1.9.0) are data only and limited to first-party catalogs. See the
[CHANGELOG](https://github.com/hagix9/sinter/blob/main/CHANGELOG.md) for
release history.
