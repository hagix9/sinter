---
title: Resource Reference
description: All built-in Sinter resource types implemented in v1.25.0.
---

Sinter v1.25.0 implements twenty-six built-in resource types (`selinux_fcontext` and `selinux_port` are new in v1.25.0; `selinux_boolean` is new in v1.22.0; `postgresql_role` is new in v1.5.1; `systemd_timer` and `nm_connection` are new in v1.15.0; `file_merge`, `dnf_repository`, `dnf_module`, `crypto_policy`, `sysctl`, `hostname`, `tuned`, `timezone`, `locale` and `kernel_module` are new in v1.16.0; `ini_file` and the `dnf_repository` options are new in v1.19.0); [Resource Plugins](/en/reference/resource-plugins/) can add more. Parameters below are the
complete supported set — unknown `with` fields are schema errors.

| Type | Purpose | Key parameters |
|------|---------|----------------|
| [file](/en/reference/resources/file/) | Regular file content + metadata | `path`, `state`, `content`/`source`/`url`, `owner`, `group`, `mode` |
| [directory](/en/reference/resources/directory/) | Directory presence + metadata | `path`, `state`, `owner`, `group`, `mode`, `parents`, `archive` |
| [link](/en/reference/resources/link/) | Symbolic links | `path`, `target`, `state` |
| [template](/en/reference/resources/template/) | Rendered controller-side templates | `path`, `source`, `vars`, `mode` |
| [command](/en/reference/resources/command/) | Exact-argv program execution | `program`, `args`, `creates`/`removes`, `changed_when`, `register` |
| [package](/en/reference/resources/package/) | Package install/remove (apt/dnf) | `name`, `state` |
| [service](/en/reference/resources/service/) | systemd state + enablement | `name`, `state`, `enabled` |
| [systemd_timer](/en/reference/resources/systemd_timer/) | systemd timer unit + enablement | `name`, `on_calendar`, `on_boot_sec`, `state`, `enabled` |
| [nm_connection](/en/reference/resources/nm_connection/) | NetworkManager Ethernet profile (since v1.15.0) | `name`, `ifname`, `autoconnect`, `ipv4`, `ipv6`, `state`, `active` |
| [group](/en/reference/resources/group/) | Local Linux group | `name`, `state`, `gid`, `system` |
| [user](/en/reference/resources/user/) | Local Linux user (`groups_absent` since v1.19.0; ASCII upper case in names) | `name`, `state`, `uid`, `group`, `groups`, `groups_absent`, `shell`, `home`, `create_home`, `system`, `password_hash` |
| [file_merge](/en/reference/resources/file_merge/) | One part of an existing text file: a line, a marked block or a `key = value` (since v1.16.0) | `path`, `merge`, `line` / `marker`+`content` / `key`+`value`, `state`, `create` |
| [ini_file](/en/reference/resources/ini_file/) | Declared keys in named sections of one INI-style file, keeping unmanaged bytes (since v1.19.0) | `path`, `settings` (`section`, `key`, `value` or `state: absent`), `create`, `create_sections`, `owner`, `group`, `mode` |
| [dnf_repository](/en/reference/resources/dnf_repository/) | One repository section in `/etc/yum.repos.d` (since v1.16.0) | `name`, `file`, `enabled`, `baseurl`, `gpgcheck`, `gpgkey`, `state`; options since v1.19.0: `priority`, `cost`, `excludepkgs`, `includepkgs`, `module_hotfixes`, `skip_if_unavailable`, `metadata_expire`, `countme`, `timeout`, `retries`, `proxy` |
| [dnf_module](/en/reference/resources/dnf_module/) | DNF 4 module stream state (since v1.16.0) | `name`, `stream`, `state` |
| [crypto_policy](/en/reference/resources/crypto_policy/) | System-wide cryptographic policy, RHEL family (since v1.16.0) | `policy` |
| [sysctl](/en/reference/resources/sysctl/) | One kernel parameter: running value and persistent setting (since v1.16.0) | `name`, `value`, `state`, `runtime`, `persist` |
| [hostname](/en/reference/resources/hostname/) | The static host name (since v1.16.0) | `name` |
| [tuned](/en/reference/resources/tuned/) | The selected TuneD profile (since v1.16.0) | `profile` / `recommended` / `state: off`, `verify` |
| [timezone](/en/reference/resources/timezone/) | The system time zone (since v1.16.0) | `name` |
| [selinux_boolean](/en/reference/resources/selinux_boolean/) | One SELinux boolean, runtime and persistent (new in v1.22.0) | `name`, `value`, `persist` |
| [selinux_fcontext](/en/reference/resources/selinux_fcontext/) | One local SELinux file context rule, and the labels of existing files (new in v1.25.0) | `target`, `setype`, `file_type`, `relabel`, `state` |
| [selinux_port](/en/reference/resources/selinux_port/) | The SELinux type of one port or range (new in v1.25.0) | `port`, `protocol`, `setype`, `state` |
| [locale](/en/reference/resources/locale/) | The system default locale (since v1.16.0) | `lang`, `lc` |
| [kernel_module](/en/reference/resources/kernel_module/) | A kernel module loaded now and at boot, or blacklisted (since v1.16.0) | `name`, `state`, `runtime`, `persist` |
| [postgresql_role](/en/reference/resources/postgresql_role/) | Role of a local PostgreSQL server (since v1.5.1) | `name`, `state`, `login`, `superuser`, …, `connection_limit`, `password_verifier` |

## Shared conventions

- `path`-type parameters are absolute paths; parent paths must already exist
  and pass the trust-boundary check (no unexpected symlinks; sticky, root-owned
  shared directories such as `/tmp` and `/var/tmp` are accepted, and when
  running as root a path inside an unprivileged account's own directory is
  accepted — see [file § Trust boundary](/en/reference/resources/file/#trust-boundary)).
- `mode` is a quoted four-digit octal string (`"0644"`). From v1.20.0 it may
  also be an expression of the loop `item` and of variables
  (`mode: "{{ item.mode ?? '0644' }}"`) that gives such a string, or null for
  "not set". It is resolved and checked when the recipe is loaded. Facts,
  command results and sensitive variables may not be used, and through the
  tunnel only a literal is accepted.
- `state` defaults to `present` for filesystem resources; `package` requires
  it explicitly.
- Content publication is atomic (rename); existing metadata is preserved when
  omitted.
- All types are idempotent — a converged resource mutates nothing on re-apply.


Not provided: kernel command-line arguments and boot-loader settings (GRUB).
A wrong change there can leave a host unable to boot, and these types need
testing with reboots on every supported system before they can be offered.
Their design is recorded (DESIGN §58); until then use the distribution's own
tools by hand.
