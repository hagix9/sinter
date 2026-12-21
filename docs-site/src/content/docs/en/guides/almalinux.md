---
title: AlmaLinux
description: AlmaLinux 9 and 10 x86_64 managed-target guide — dnf backend.
---

AlmaLinux 9 and AlmaLinux 10 x86_64 are supported, acceptance-tested managed
targets. Both use the **dnf** package backend.

**Acceptance references:** AlmaLinux 9.9 x86_64 and AlmaLinux 10.3 x86_64
passed the v1.21.1 full-scope release acceptance (112 checks each: 111 passed,
1 recorded not applicable, 0 failed, 0 skipped, 0 not run). Earlier real-host
checks covered AlmaLinux 9.8 and AlmaLinux 10.2 for package
install/remove/idempotency, file, service and command resources over real SSH
with `sudo -n`. AlmaLinux 9/10 are the supported version lines; other minor
releases are not individually verified.

**v1.17.0–v1.21.1:** AlmaLinux 9.9 and AlmaLinux 10.3 ran the full-scope
release acceptance (every check) in v1.17.0, v1.17.1, v1.18.0, v1.18.1,
v1.19.0, v1.20.0, v1.21.0 and v1.21.1 (111 passed + 1 not applicable in v1.19.0, v1.20.0, v1.21.0 and v1.21.1). These are AlmaLinux
results, not RHEL results. See
[Supported Platforms](/en/compatibility/platforms/).

## Requirements

| Requirement | Notes |
|-------------|-------|
| AlmaLinux 9 or 10 | x86_64 |
| OpenSSH server | Strict `known_hosts` verification |
| systemd | Required for `service` resources |
| `/bin/sh` | Target-side shell |
| `attr` package | `/usr/bin/getfattr`; check on the target; install `attr` with dnf if missing |
| `sudo -n` | Passwordless sudo when using `--sudo` |
| dnf | Package backend; configured repositories must be functional |

## Package management

`type: package` recipes are platform-neutral — the same recipe runs under
dnf on AlmaLinux:

```yaml
version: 1

resources:
  - id: nano
    type: package
    with:
      name: nano
      state: present
```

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

`/etc/os-release` `ID=almalinux` (RHEL family) selects the dnf backend.
Unknown or unsupported platforms are capability errors — Sinter does not
guess a backend.

## Limitations

**The journald recipe up to v1.20.0**

Up to v1.20.0 the official recipe `journald-storage.yaml` did not make the journal
persistent right after `apply` on AlmaLinux 9 and 10. It is corrected since v1.21.0: apply
the new recipe, or run `sudo journalctl --flush`, and check the result; see the
[recipe overview](/en/recipes/overview/#known-limitation-journald-storageyaml).

The corrected recipe of v1.21.0 was measured with the v1.21.0 release artifact on AlmaLinux 9.9 and 10.3
x86_64, together with the other supported targets: the journal is on disk right after `apply`.

- Only x86_64 is validated; do not assume aarch64 support.
- AlmaLinux 9.9 and 10.3 are the v1.21.1 acceptance references — other minors share
  the same interfaces but are not individually verified.
- Hashed `known_hosts` entries are not supported (same as all targets).
