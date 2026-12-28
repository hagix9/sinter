---
title: Red Hat Enterprise Linux
description: RHEL 9 and 10 x86_64 managed-target guide — dnf backend.
---

RHEL 9 and RHEL 10 x86_64 are supported managed targets.
Both use the **dnf** package backend.

**v1.24.0:** RHEL 9 and RHEL 10 stay supported, but the v1.24.0 release acceptance did
not run on them (NOT-RUN). From v1.23.0 the standard release acceptance runs on Rocky Linux 9/10
and Ubuntu 24.04/26.04; RHEL is added when a change, a defect or a compatibility concern needs it.
A Rocky Linux result is not a result of RHEL. The last release acceptance on RHEL is v1.22.0:

**Acceptance references:** RHEL 9.9 x86_64 and RHEL 10.3 x86_64 passed the
v1.22.0 full-scope release acceptance (154 checks each) on the frozen release
artifact: RHEL 9.9 had 146 passed + 8 not applicable and RHEL 10.3 had
144 passed + 10 not applicable, with 0 failed, 0 skipped and 0 not run on
both. Not applicable is never counted as passed; the not-applicable checks
are recorded with their reasons and proof lines in the acceptance manifest.
This confirms RHEL 9.9 and RHEL 10.3 x86_64 only; other RHEL 9/10 minor
releases were not individually tested. Earlier real-host checks covered
RHEL 9.8 and RHEL 10.2 for package install/remove/idempotency, file, service
and command resources over real SSH with `sudo -n`.

**v1.17.0–v1.18.1 history:** RHEL 9 and RHEL 10 were **not run** in the
v1.17.0, v1.17.1, v1.18.0 and v1.18.1 release acceptances (published under
written Owner exceptions: until 2027-01-31 for v1.17.0 to v1.18.0, limited to
the release artifact for v1.18.1). The v1.18.1 results on Rocky Linux and
AlmaLinux are not RHEL results: RHEL-specific behaviour and compatibility
were not verified for those releases. See
[Supported Platforms](/en/compatibility/platforms/).

## Requirements

| Requirement | Notes |
|-------------|-------|
| RHEL 9 or 10 | x86_64 |
| OpenSSH server | Strict `known_hosts` verification |
| systemd | Required for `service` resources |
| `/bin/sh` | Target-side shell |
| `attr` package | `/usr/bin/getfattr`; check on the target; install `attr` with dnf if missing |
| `sudo -n` | Passwordless sudo when using `--sudo` |
| dnf | Package backend; configured repositories must be functional |

## Package management

`type: package` recipes are platform-neutral — the same recipe runs under
dnf on RHEL:

```yaml
version: 1

resources:
  - id: nano
    type: package
    with:
      name: nano
      state: present
```

Standard configured DNF repositories must be functional. Repository
transport and authentication are delegated to the native `dnf`/librepo
stack — including cloud images whose repositories are already entitled by
the provider's repository infrastructure. Sinter does not handle repository
credentials itself, and no Sinter-specific repository configuration is
required.

## How dnf installs work

A dnf install never lets the mutating `dnf` process touch the network for
metadata:

1. A private snapshot of the DNF metadata cache is created under
   `/var/tmp/sinter-dnf.*` with mode 0700.
2. Transaction resolution and metadata validation run **cache-only** against
   the snapshot, freezing the exact resolved package identities.
3. The resolved RPM payloads are downloaded into the snapshot through the
   native `dnf`/librepo transport — repository authentication stays with
   dnf/librepo — and each payload's RPM identity is verified against the
   frozen transaction set.
4. The final mutation runs `dnf -C --setopt=cachedir=<snapshot>` — cache-only.
5. The snapshot is removed afterward, including on failure.

If payload completeness or identity cannot be proven, the install fails
closed before any mutation.

## Platform detection

`/etc/os-release` `ID=rhel` (RHEL family) selects the dnf backend. Unknown or
unsupported platforms are capability errors — Sinter does not guess a
backend.

## Limitations

**The journald recipe up to v1.20.0**

Up to v1.20.0 the official recipe `journald-storage.yaml` did not make the journal
persistent right after `apply` on RHEL 9 and 10. It is corrected since v1.21.0: apply
the new recipe, or run `sudo journalctl --flush`, and check the result; see the
[recipe overview](/en/recipes/overview/#known-limitation-journald-storageyaml).

The corrected recipe of v1.21.0 was measured with the v1.21.0 release artifact on RHEL 9.9 and 10.3
x86_64, together with the other supported targets: the journal is on disk right after `apply`.

- Only x86_64 is validated; do not assume aarch64 support.
- RHEL 9.9 and 10.3 are the v1.22.0 acceptance references — other RHEL 9/10 minors share the
  same interfaces but are not individually verified.
- Hashed `known_hosts` entries are not supported (same as all targets).
- Runs over SSH can be faster when the login shell skips its start files for commands. This is optional, and Sinter never sets it: see [Faster SSH runs](/en/guides/ssh-speed/).
