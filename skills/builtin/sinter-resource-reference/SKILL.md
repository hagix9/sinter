---
name: sinter-resource-reference
description: "Look up Sinter's built-in resource types and their fields. Explains how to read the bundled machine-readable reference (references/resources.json and resources.ja.json, copied from the documentation site), lists all 26 built-in types with their purpose, supported systems and MCP availability, and points to the first-party plugin types. Use when you need the exact fields, defaults or platforms of a resource type, or to check whether a type exists before using it in a recipe."
license: Apache-2.0 OR MIT
---

# Resource reference

Japanese: [references/ja.md](references/ja.md).

## Rule

Use only types and fields that this reference lists. Unknown `with` fields
are schema errors (exit 2). If a type the user asks for does not exist (for
example a container, a generic firewall, GRUB / kernel command line, or an
AWS resource), say that Sinter does not provide it; do not invent syntax and
do not substitute a `command` resource.

## The bundled files

- [references/resources.json](references/resources.json): a copy of the
  documentation site's `resources.json` without its `"version"` field (the
  built-in copy names no release; `sinter --version` and the MCP
  `serverInfo.version` name the binary that serves it).
- [references/resources.ja.json](references/resources.ja.json): its Japanese
  text (summaries and parameter descriptions only).

`resources.json` shape:

```text
{ "resourceTypes": [
    { "type", "summary", "docPath",
      "parameters": [ { "name", "required", "type", "default", "description" } ],
      "platforms": ["ubuntu", "rocky", "rhel", "almalinux"],
      "example": "<YAML text>" } ] }
```

- `required: true` means the field must be present; `default: null` means
  no default (the attribute is unmanaged when omitted, unless the description
  says otherwise).
- `type` is descriptive text (`string (absolute path)`, `integer 1..86400`,
  `{ secret: <path> }`), not a schema language.
- `example` is a YAML fragment that starts at `resources:`.
- `resources.ja.json` is `{ "locale": "ja", "resourceTypes": { "<type>":
  { "summary", "parameters": { "<name>": "<description>" } } } }`; field names,
  types and defaults come from `resources.json`.

**Coverage.** The JSON lists all 26 built-in types. The table below gives
the key fields and MCP status; the reference page of each type
(`reference/resources/<type>` on the documentation site) has the details.

## All built-in types

Systems: "all" = Ubuntu 24.04 / 26.04 and Rocky Linux, RHEL, AlmaLinux 9 / 10.
MCP: whether `sinter_validate_manifest` / `sinter_plan` / `sinter_plan_host`
/ `sinter_audit_host` accept the type (refused types need the CLI).

| Type | Since | Purpose | Key fields | Systems | MCP |
|---|---|---|---|---|---|
| `file` | v1.0.0 | Regular file content and metadata | `path`, `state`, `content` / `source` / `url` + `sha256` (download, v1.25.0+), `owner`, `group`, `mode`, `validate`, `on_conflict`, `selinux_relabel` (v1.18.0+) | all | yes (no `source`, no `url`, no secret) |
| `directory` | v1.0.0 | Directory and metadata | `path`, `state`, `owner`, `group`, `mode`, `parents` (v1.16.0+), `archive` + `sha256` (unpack, v1.25.0+), `on_conflict`, `selinux_relabel` (v1.18.0+) | all | yes (no `archive`) |
| `link` | v1.0.0 | Symbolic link | `path`, `target`, `state`, `on_conflict` (v1.18.0+) | all | yes |
| `template` | v1.0.0 | Render a controller-side template | `path`, `source`, `vars`, `syntax` (v1.18.0+), `owner`, `group`, `mode`, `validate` | all | no in practice (`source` is refused) |
| `command` | v1.0.0 | Program with exact argv | `program`, `args`, `cwd`, `env`, `timeout_seconds`, `success_codes`, `creates` / `removes`, `changed_when`, `register` | all | yes (never executed) |
| `package` | v1.0.0 | Install / remove (apt, dnf) | `name`, `state` (required), `env`, `creates_accounts` (v1.16.0+) | all | yes |
| `service` | v1.0.0 | systemd run state and enablement | `name`, `state`, `enabled` | all | yes |
| `group` | v1.2.0 | Local group | `name`, `state`, `gid`, `system` | all | yes |
| `user` | v1.2.0 | Local user | `name`, `state`, `uid`, `group`, `groups`, `groups_absent`, `shell`, `home`, `create_home`, `system`, `password_hash`, `password_locked` / `password_aging` (v1.18.0+), `expires` (v1.25.0+: `YYYY-MM-DD` UTC, `never`, `expired`) | all | yes (no secret) |
| `postgresql_role` | v1.5.1 | Role of a local PostgreSQL server | `name`, `state`, role attributes, `connection_limit`, `password_verifier`, `os_user`, `psql`, `port`, `database` | RHEL family | yes (no secret) |
| `systemd_timer` | v1.15.0 | Timer unit file, enablement, run state | `name`, `unit`, `on_calendar`, `on_boot_sec`, `persistent`, `state`, `enabled` | all | no |
| `nm_connection` | v1.15.0 | NetworkManager Ethernet profile | `name`, `ifname`, `autoconnect`, `ipv4`, `ipv6`, `state`, `active`, `mtu`, `zone` (since v1.22.0) | NetworkManager hosts | yes (v1.17.0+, read-only) |
| `file_merge` | v1.16.0 | One part of an existing text file | `path`, `merge` (`line` / `block` / `key_value`), `line` / `marker` + `content` / `key` + `value`, `state`, `create`, `validate` (v1.21.0+) | all | no |
| `ini_file` | v1.19.0 | Declared keys in named sections of one INI-style file | `path`, `settings` (`section`, `key`, `value` / `state: absent`), `create`, `create_sections` | all | no |
| `dnf_repository` | v1.16.0 | One `[id]` section in `/etc/yum.repos.d` | `name`, `file`, `enabled`, `baseurl`, `gpgcheck`, `gpgkey`, `state`; `excludepkgs`, `includepkgs`, `priority`, `cost`, `proxy` and other options (v1.19.0+) | DNF 4: RHEL family 9 / 10 | yes (v1.17.0+, read-only) |
| `dnf_module` | v1.16.0 | DNF 4 module stream state | `name`, `stream`, `state` (`enabled`, `disabled`, `reset`) | DNF 4: RHEL family 9 | yes (v1.17.0+, read-only) |
| `crypto_policy` | v1.16.0 | System-wide crypto policy | `policy` | RHEL family 9 / 10 | no |
| `sysctl` | v1.16.0 | One kernel parameter, runtime and file | `name`, `value`, `state`, `runtime`, `persist` | all | yes (v1.17.0+, read-only) |
| `hostname` | v1.16.0 | Static host name | `name` | all | no |
| `timezone` | v1.16.0 | System time zone | `name` | all | yes (v1.17.0+, read-only) |
| `selinux_boolean` | v1.22.0 | One SELinux boolean, runtime and persistent | `name`, `value`, `persist` | RHEL family 9 / 10 with SELinux enabled | no |
| `selinux_fcontext` | v1.25.0 | One local SELinux file context rule; with `relabel` also the labels of existing files | `target`, `setype`, `file_type`, `relabel`, `state` | RHEL family 9 / 10 with SELinux enabled | no |
| `selinux_port` | v1.25.0 | SELinux type of one port or range | `port`, `protocol`, `setype`, `state` | RHEL family 9 / 10 with SELinux enabled | no |
| `locale` | v1.16.0 | System default locale | `lang`, `lc` | all | yes (v1.17.0+, read-only) |
| `kernel_module` | v1.16.0 | Module loaded now and at boot, or blacklisted | `name`, `state`, `runtime`, `persist` | all | no |
| `tuned` | v1.16.0 | Selected TuneD profile | `profile` / `recommended` / `state: off`, `verify` | RHEL family 9 / 10; Ubuntu with `tuned` installed | no |

Since v1.0.0 means present since the first stable release. Several newer types are tested against a
scripted target only, or only partly measured on real hosts; each reference
page states what is not yet verified. Report those limits instead of
promising behaviour.

Safety-relevant behaviour to mention when a recipe uses these types:

- `nm_connection` changes are connection-risk class C (see
  `sinter-safe-apply`).
- `dnf_repository` writes `gpgcheck=0` and enables a repository without
  `gpgcheck=1` only with the allowance `package-trust` (v1.22.0+:
  `accept_risk: [package-trust]` on the resource and
  `--accept-risk package-trust` on the run); otherwise it refuses.
- Any writer of DNF, RPM or APT trust configuration (`file`, `template`,
  `file_merge`, `ini_file`) is checked by the same content rule
  `package-trust` at plan and apply (v1.22.0+); ordinary edits there need
  nothing.
- `crypto_policy` refuses silent weakening unless the allowance
  `crypto-policy-weaker` is in effect (v1.22.0+; `allow_weaker` before).
- `locale` refuses a locale that is not installed; `kernel_module` never
  unloads a module; `timezone` never touches the clock or NTP; `tuned` never
  installs TuneD or starts its service; `selinux_boolean` never enables
  SELinux and fails on a host without it, and its persistent comparison is
  the local customization only (the policy default is not read).
- `selinux_fcontext` and `selinux_port` (v1.25.0+) manage local rules only.
  They refuse a target or port that the policy itself gives to another type,
  fail on a host without SELinux, and never change the SELinux mode. Declare
  the directory, then `selinux_fcontext` with `relabel: true`, then the files.
  A local file rule goes before every rule of the policy with a wildcard, also a
  more specific one. So a target is refused when it reaches a `.ssh` directory,
  `/etc/ssh` or the like, the home of an account that can log in, a whole tree
  of the operating system, or rules of the policy of another type. There is no
  override; propose a directory of its own or a single file.
- `package` `state: absent` removes exactly the named package and fails if
  other packages depend on it (v1.8.0+).
- `user` `state: absent` runs `userdel` without `-r` or `-f`.

Not provided: kernel command-line arguments and boot-loader (GRUB) settings.

## Plugin types

Enabled with `plugins:` in the recipe; first-party plugins only (see
`sinter-plugin-development`). Never accepted over MCP or the tunnel.

| Plugin | Types |
|---|---|
| `firewalld` 0.1.0 | `firewalld.service` (present only) |
| `firewalld` 0.2.0 | `firewalld.service`, `firewalld.port`, `firewalld.port_range`, `firewalld.protocol` |
| `firewalld` 0.3.0 (v1.15.0+) | the 0.2.0 types, `firewalld.interface`, `firewalld.source`, `firewalld.zone`; handler operation `reload` |
| `nginx` 0.1.0 (v1.18.0+, file format 2; the whole plugin supports Rocky Linux 10 aarch64 only, any other system is `os_unsupported`) | `nginx.install`, `nginx.site`; handler operation `reload` |
| `nginx` 0.1.1 (v1.20.0+) | the same as 0.1.0, also on Rocky Linux 10 x86_64 |
| `apache` 0.2.0 (v1.18.0+, file format 2) | `apache.install`, `apache.vhost`; handler operation `reload` |

## Shared conventions

- Paths are absolute; parents must exist and pass the trust-boundary check.
- `mode` is a quoted four-digit octal string.
- `state` defaults to `present` for filesystem types; `package` requires it.
- Omitted owner, group and mode of an existing file are left unchanged.
- Every type is idempotent: a converged resource changes nothing on re-apply.
