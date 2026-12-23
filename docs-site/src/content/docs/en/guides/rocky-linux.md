---
title: Rocky Linux
description: Rocky Linux 9 and 10 x86_64 managed-target guide — dnf backend.
---

Rocky Linux 9 x86_64 has been supported since v0.2.0; Rocky Linux 10 x86_64
since v0.4.0. Both lines are acceptance-tested in v1.21.1 (111 of 112 checks
passed on each line; the single not-applicable check is the kernel-core
multiversion check: one installed kernel-core version on 9.9, no DNF module
streams on 10.3; not applicable is never counted as passed) and use the **dnf**
package backend.

**Acceptance references:** Rocky Linux 9.9 x86_64 and Rocky Linux 10.3 x86_64
passed the v1.21.1 full-scope release acceptance (112 checks each: 111 passed,
1 recorded not applicable, 0 failed, 0 skipped, 0 not run). Earlier real-host
checks covered Rocky Linux 9.8 (DNF 4.14.0) and Rocky Linux 10.2 (DNF 4.20.0,
rpm 4.19) for package install/remove/idempotency, file, service and command
resources, including converge-back purge idempotency. Rocky 9/10 are the
supported version lines; other minor releases are not individually verified.

## Unified Linux x86_64 distribution

Sinter v1.21.1 uses one `sinter-v<VERSION>-linux-x86_64.tar.gz` for all
supported x86_64 version lines. The executable is unified; runtime platform
detection still selects APT on Ubuntu and DNF on RHEL-family targets. This
is not a claim of support for arbitrary Linux systems or architectures.

The Sinter v1.21.1 release artifact passed the **full-scope** acceptance
(112 checks per target) on all eight supported targets, all x86_64, each on a
fresh local x86_64 KVM virtual machine (native hardware virtualization, not
emulation). Rocky Linux 9.9 x86_64 and Rocky Linux 10.3 x86_64 each passed 111
of 112 checks; the one not-applicable check on each is listed with its reason
and proof line in the acceptance manifest and is never counted as passed;
there were 0 failed, 0 skipped and 0 not run checks. RHEL 9.9 and RHEL 10.3
x86_64 were also run in v1.21.1. Total across all eight targets: 896 checks,
877 passed, 19 not applicable. See [Supported Platforms](/en/compatibility/platforms/).
Other and future point releases have not each been independently validated.
Historical v0.2.1 retains its distro-specific assets; see
[Installation](https://sinter.fulltrust.co.jp/en/getting-started/installation/)
for current downloads.


## Requirements

| Requirement | Notes |
|-------------|-------|
| Rocky Linux 9 or 10 | x86_64 |
| OpenSSH server | Strict `known_hosts` verification |
| systemd | Required for `service` resources |
| `/bin/sh` | Target-side shell |
| `attr` package | `/usr/bin/getfattr`; check on the target; install `attr` with dnf if missing |
| `sudo -n` | Passwordless sudo when using `--sudo` |
| dnf | Package backend |

## Package management

`type: package` recipes are platform-neutral — the same recipe runs under dnf
on Rocky:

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

## Rocky Linux / RHEL 8 as an SSH target (v1.5.1)

Sinter itself cannot run on EL8 (the Linux build needs glibc 2.34), but it can
**manage** an EL8 host over SSH from a supported controller (EL9/EL10 or
Ubuntu; macOS only as a source build). Measured for v1.5.1 on Rocky Linux 8.10 (dnf 4.7.0) —
not yet a release acceptance claim:

- **Prerequisite:** the `attr` package (`getfattr`). Minimal and cloud images
  often lack it (the Rocky Linux 8.10 cloud image did in v1.22.0 testing), and
  every resource that reads or writes a path (`file`, `directory`,
  `template` and the others listed in
  [Platforms](/en/compatibility/platforms/#the-attr-package-is-a-target-requirement))
  then fails closed with a message saying so; the run says it once for the
  target before any change. Install it first (`sudo dnf install attr`), or put
  a `package` resource `attr` before those resources: apply then looks for the
  program again and continues in the same run.
- **Python:** declare real package names. `python36` (module stream
  `python36:3.6`, enabled automatically), `python3.11`, `python3.12`,
  `python3.11-pip`, `python39`, `python38`. `python3` and `python311` are not
  package names on EL8 (provides only); Sinter refuses them before installing
  and names the real package. See [`examples/recipes/python-el8.yaml`](https://github.com/hagix9/sinter/blob/main/examples/recipes/python-el8.yaml).
- **Multilib (32-bit) libraries:** declare them with DNF's arch-qualified
  name, for example `glibc.i686` or `libstdc++.i686`; the resource manages
  exactly that architecture. Whether i686 packages exist depends on the
  release and its repositories. See
  [package: Architecture-qualified names](/en/reference/resources/package/#architecture-qualified-names-dnf).
- **Module streams:** an install that enables a module's default stream works
  (`Enabling module streams:` in the transaction). To get a non-default stream,
  enable it first; see [`examples/recipes/postgresql-os.yaml`](https://github.com/hagix9/sinter/blob/main/examples/recipes/postgresql-os.yaml).

## PostgreSQL, EPEL / CRB and other repositories

- **PostgreSQL from the OS:** EL8 defaults to 10 and EL9 to 13 (both past their
  upstream end of life); EL10 ships 16. Use **16** from the OS, or **17** from
  PGDG; do not take the default 10 or 13 for a new server.
  [`examples/recipes/postgresql-os.yaml`](https://github.com/hagix9/sinter/blob/main/examples/recipes/postgresql-os.yaml) installs 16 on all three (module stream
  `postgresql:16` on EL8/EL9), with a validated `postgresql.conf`,
  `pg_hba.conf` and a [`postgresql_role`](/en/reference/resources/postgresql_role/).

  | Major | EL8 (module stream) | EL9 | EL10 | Upstream support ends |
  |-------|---------------------|-----|------|-----------------------|
  | 10 | `postgresql:10` (default) | — | — | 2022-11 (ended) |
  | 12 | `postgresql:12` | — | — | 2024-11 (ended) |
  | 13 | `postgresql:13` | default (not modular) | — | 2025-11 (ended) |
  | 15 | `postgresql:15` | `postgresql:15` | — | 2027-11 |
  | 16 | `postgresql:16` | `postgresql:16` | default | 2028-11 |
  | 17 | PGDG | PGDG | PGDG | 2029-11 |

  The EL8 streams are those `dnf module list postgresql` shows on Rocky Linux
  8.10 (it also lists 9.6). The EL8/EL9 `postgresql:16` and EL10 16 installs and
  PGDG 17 on all three were verified for v1.5.1; the other rows
  are not. The dates are the PostgreSQL project's; how long the distribution
  maintains a module stream is set by its own application-stream life cycle.
- **PostgreSQL 17 from PGDG:** [`examples/recipes/postgresql-pgdg17.yaml`](https://github.com/hagix9/sinter/blob/main/examples/recipes/postgresql-pgdg17.yaml)
  declares the PGDG repository as files with a pinned, fingerprint-checked key
  and `gpgcheck`/`repo_gpgcheck` on. Installing the PGDG repo RPM from a URL is
  not recommended: dnf does not check a local/URL RPM's signature by default
  (`localpkg_gpgcheck=0`). Since v1.18.0 it runs `initdb` only when a
  `postgresql_data_dir` probe finds the data directory absent or empty (a
  non-empty, mismatched, wrongly owned or linked directory is skipped, an
  unobservable one fails the run), instead of trusting a missing
  `PG_VERSION`. The probe has `refresh: on_use`, so apply reads it again right
  before `initdb` (the package installed before makes the first reading stale). This generic form is weaker than a dedicated resource; see the
  [recipe format](/en/reference/recipe-format/). A recipe with a probe cannot
  be used on an approval path (local approval or Tunnel apply). A dedicated
  PostgreSQL cluster resource is not available in v1.18.0.
- **EPEL and CRB/PowerTools:** [`examples/recipes/epel-crb.yaml`](https://github.com/hagix9/sinter/blob/main/examples/recipes/epel-crb.yaml). dnf imports a
  repository's key from its `gpgkey` file on first use; the key file is the
  trust anchor, so pin it (manage it as a file) for third-party repositories.
- **Any signed repository:** [`examples/recipes/signed-repo.yaml`](https://github.com/hagix9/sinter/blob/main/examples/recipes/signed-repo.yaml) (key file +
  repository file + package). Unsigned packages and packages signed by another
  key are refused (`GPG check FAILED`).

**How to manage repositories (recommended).** Declare a third-party
repository as files — the pinned key and the `.repo` file — with `gpgcheck`
on. Both files are planned, applied and **audited** like any managed file, and
a second apply reports no change. There is no dedicated repository resource.
A repository that ships with the OS but is disabled (CRB, PowerTools) has no
file of its own to manage; enable it with a read-only check first and the
enable command only when the check finds it disabled (`epel-crb.yaml`). The
packages are audited, but the repository's enabled state that the command
changed is **not** part of `sinter audit` (command resources are not audited).

## Platform detection

`/etc/os-release` `ID=rocky` (RHEL family) selects the dnf backend. Unknown or
unsupported platforms are capability errors — Sinter does not guess a backend.

## Limitations

- Only x86_64 is validated; do not assume aarch64 support.
- Rocky Linux 9.9 and 10.3 are the v1.21.1 acceptance references — other 9.x and 10.x minors share the same
  interfaces but are not individually verified.
- Hashed `known_hosts` entries are not supported (same as all targets).
