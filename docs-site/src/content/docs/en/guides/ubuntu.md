---
title: Ubuntu
description: Ubuntu 24.04 and 26.04 LTS amd64 managed-target guide — apt backend.
---

Ubuntu 24.04 LTS amd64 is the original Sinter reference target, and Ubuntu
26.04 LTS amd64 is supported with the same `apt` backend. The repository
support policy covers both version lines; both are acceptance-tested.

## Unified Linux x86_64 distribution

Sinter v1.25.0 uses one `sinter-v<VERSION>-linux-x86_64.tar.gz` for all
supported x86_64 version lines. The executable is unified; runtime platform
detection still selects APT on Ubuntu and DNF on RHEL-family targets. This
is not a claim of support for arbitrary Linux systems or architectures.

The Sinter v1.25.0 release artifact passed the **full-scope** acceptance
(158 checks per target) on Rocky Linux 9/10 and Ubuntu 24.04/26.04, all x86_64, each on
a fresh local x86_64 virtual machine (Hyper-V; native
hardware virtualization, not emulation).
Ubuntu 24.04.5 LTS had 136 passed + 22 not applicable and Ubuntu 26.04.1 LTS
had 136 passed + 22 not applicable; most of these need a DNF host,
NetworkManager, TuneD or SELinux. They are listed with their reasons and proof
lines in the acceptance manifest and never counted as passed. Total across these
four targets: 632 checks, 571 passed,
61 not applicable, 0 failed, 0 skipped
and 0 not run. See [Supported Platforms](/en/compatibility/platforms/).
Other and future point releases have not each been independently validated.
Historical v0.2.1 retains its distro-specific assets; see
[Installation](https://sinter.fulltrust.co.jp/en/getting-started/installation/)
for current downloads.


## Requirements

| Requirement | Notes |
|-------------|-------|
| Ubuntu 24.04 or 26.04 LTS | amd64 |
| OpenSSH server | Strict `known_hosts` verification; no auto-enrollment |
| systemd | Required for `service` resources and handlers |
| `/bin/sh` | Target-side shell |
| `attr` package | `/usr/bin/getfattr`; check on the target; run `sudo apt install attr` if missing |
| `sudo -n` | Passwordless sudo when using `--sudo` |

## Package management

`type: package` uses **apt** on Ubuntu. Package names must be valid Debian
package names; `state` is `present` or `absent`.

```yaml
version: 1

resources:
  - id: nginx
    type: package
    with:
      name: nginx
      state: present
```

## Speed of small changes on Ubuntu 26.04

From v1.25.0 every record of a handler and every backup waits until the disk has confirmed it. The standard
`sync` of Ubuntu 26.04 does not report a failed write, so Sinter calls the GNU program `gnusync` that is installed
beside it (package `gnu-coreutils`). Keep it installed: without it Sinter can
[miss a failed write](/en/concepts/execution-model/#handlers-of-an-apply-that-stopped).

Over SSH, v1.25.0 took about 4–27 % longer than v1.24.0 (1 and 10 files, with and without a handler; one virtual
machine as controller and managed host). Replacing one file with a handler took 0.78 s instead of 0.62 s. The figures
depend on the machine, the disk and the recipe.

## Platform detection

Sinter reads the target's `/etc/os-release` and selects the `apt` backend for
`ID=ubuntu` / Debian-family systems. There is no recipe-level backend switch —
recipes stay platform-neutral.

## Example session

```sh
sinter plan --host web01 --sudo recipe.yaml
sinter apply --host web01 --sudo recipe.yaml
```

If `known_hosts` lacks the host key (or the port is non-default without a
`[host]:port` entry), the connection fails closed.

## Testing note

The repository's SSH integration test suite targets disposable Ubuntu hosts
via `SINTER_TEST_SSH_*` environment variables — see
[Contributing](/en/contributing/).
