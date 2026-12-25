---
name: sinter-troubleshooting
description: "Diagnose Sinter failures and unknown states. Covers exit codes, SSH and known_hosts errors, authentication, sudo and needs-root, platform detection, trust-boundary and symlink refusals, systemd daemon-reload problems, indeterminate results, dnf refusals and leftover snapshots, plugin and MCP refusals, and what to report. Use when a Sinter command or MCP tool returned a non-zero exit code, an error message, INDET, POSSIBLE or ERROR, and you need to explain the cause and the safe next step."
license: Apache-2.0 OR MIT
---

# Troubleshooting

Japanese: [references/ja.md](references/ja.md).

## First principles

- The exit code is authoritative; stderr wording is not a stable interface.
- Diagnose from what was observed. Separate observations from guesses.
- Never propose shell commands on the host, a `command` resource, disabled
  checks or skipped plans as the fix. Suggest a corrected recipe, a corrected
  invocation, or a step the host owner takes deliberately.
- `--verbose` (the same as `-dd` for plan and apply since v1.24.0) adds per-resource detail; `--format json` gives structured
  results.

## Exit codes

| Code | Meaning | Typical cause |
|---|---|---|
| 0 | Success | Audit: no drift, no error (not-auditable may remain) |
| 2 | Validation / schema / usage | Unknown field, bad value, refused option combination, unsafe project or plugin files |
| 3 | Connection / capability / security | Host key, authentication, `ProxyJump`, unsupported platform |
| 4 | Plan incomplete | Unsafe to produce a plan |
| 5 | Apply failed | A resource, backup or `daemon-reload` failed |
| 6 | Indeterminate / audit ERROR | Timeout after dispatch, lost response; audit observations failed |
| 7 | Audit drift | |
| 8 | Strict audit: not-auditable resource | |

## SSH

- **`unknown host key` / `host key changed`**: Sinter never enrolls keys. The
  host owner adds the correct key to the selected `known_hosts` (default
  `~/.ssh/known_hosts`) or passes `--known-hosts`. Never suggest disabling
  checks. A non-default port needs a `[host]:port` entry.
- **`ProxyJump` / `ProxyCommand`**: not supported (exit 3). Use a directly
  reachable address, or `--no-ssh-config`.
- **`SSH authentication failed`**: no accepted key. Keys come from ssh-agent,
  `--identity`, the OpenSSH `IdentityFile`, or the default key files.
  Passphrase-protected keys work only through ssh-agent. Password and
  keyboard-interactive authentication are not supported. Sinter does not
  provision keys.
- MCP host tools: only names from `sinter_list_targets`; `unknown target`
  means the administrator's targets file does not define it (or none was
  given). Connection details cannot be passed as arguments.

## Privilege

- `--sudo` runs every target command as `sudo -n -u root`. The target user
  needs passwordless sudo. The error names the case (not installed, password
  required, refused, unidentified). Sinter never retries with sudo.
- `needs root:` in plan is a note; apply fails for those changes unless the
  person connects as root or adds `--sudo`.
- `cannot inspect PATH: permission denied` (v1.5.2+): a parent directory is
  not searchable by the target user.
- `user.password_hash`, `postgresql_role`, `ca_trust` handlers, firewalld
  operations and many of the types added in v1.16.0 need root.

## Platform

- `package resources require a supported target platform`: `/etc/os-release`
  is not a supported platform (see `sinter-overview`). Oracle Linux is
  recognized as RHEL family but not acceptance-tested.
- DNF 4 only for `dnf_repository` and `dnf_module`; DNF 5 hosts are refused.
- `crypto_policy` is RHEL family only; `tuned` needs `tuned-adm`.

## Resource failures

- **Parent path / symlink refusals**: unexpected symlinks, a group- or
  other-writable non-sticky parent, or a parent owned by a third account are
  refused before mutation. Fix the directory layout, or (as root, for whole
  files only) the recipe owner may decide on `accept_risk: [writable-parent]`
  with `--accept-risk writable-parent` (v1.22.0+; `allow_writable_parents`
  before).
- **Package trust refusals** (v1.22.0+, "(rule package-trust)"): the change
  would switch package signature or transport checks off in DNF, RPM or APT
  configuration. Keep the check on; only the recipe owner may decide on
  `accept_risk: [package-trust]` with `--accept-risk package-trust`. A refusal
  that says one half is missing ("declares … but this run does not enable
  it", "enables … but this resource does not declare it") needs the other
  half, not a workaround.
- **Missing parent** for `directory`: add `parents: true` (v1.16.0+) or an
  earlier `directory` resource. `file`, `template` and `link` never create
  parents.
- **`service unit ... was not found`**: install the package first, or fix the
  unit name.
- **`unknown group` / `unknown user` in plan**: the account is created by a
  package. Declare it with `creates_accounts` on the `package` (v1.16.0+) or
  as `group` / `user` resources before the package.
- **`daemon-reload` failed (exit 5)**: earlier changes stay; read the reason
  (rate limits, broken unit file), fix, apply again. A timed-out reload is
  indeterminate.
- **`NeedDaemonReload` still `yes`**: something outside Sinter keeps changing
  the unit; the apply fails rather than loop.
- **Template validation errors**: Jinja tags with `syntax: 1`, undeclared
  `vars.*`, undefined `template.*` (v1.16.0+); with `syntax: 2` (v1.18.0+)
  also the `template_*` codes (`template_syntax`, `template_unsupported`,
  `template_type_error`, `template_loop_variable`, `template_too_large`,
  `template_too_deep`, ...) with the line and column.

## Unknown states

- **`?` in plan**: not observed fully (commands, register-dependent `when`,
  pending manager reload). Not a failure.
- **`POSSIBLE` / `change: possible`**: a change may have happened. Observe
  before applying again.
- **`INDET` / exit 6 in apply**: the outcome is unknown and never retried
  automatically. Next step: plan or audit the same target, then decide. Do
  not re-apply to "clear" it. A local command whose wait failed is reported
  the same way (v1.5.2+) and may still be running.

## dnf

- Installs run cache-only against a private snapshot under
  `/var/tmp/sinter-dnf.*`; missing metadata is refreshed once. After an
  indeterminate install the snapshot is kept on purpose: the host owner
  checks that no `dnf` runs, removes that directory, then applies again.
- Refusals name the cause and nothing was installed:

| Reason | Fix |
|---|---|
| provides match to package X | Declare `name: X` |
| request already satisfied by installed package X | Declare `name: X` |
| no package named ... | Check the name and that the repository is enabled |
| nothing provides ... | Enable the repository with the dependency |
| GPG check FAILED | Fix the key; never turn `gpgcheck` off |
| could not download the metadata of repository | Fix or disable that repository deliberately |

- `package` `state: absent` fails, naming them, when other packages depend
  on the package (v1.8.0+).

## Plugins and MCP refusals

- Plugin problems (unsafe plugin root, unpinned or changed file, unattested
  observe operation, catalog not first-party) are exit 2 before anything runs.
- A mutate operation not in `allowed_mutate` refuses `plan` and `apply`
  (exit 2) but `audit` works.
- MCP refuses manifests with `include:`, `source:`, `{ secret: ... }`,
  `plugins`, `accept_risk` (and the removed `allow_writable_parents`), and the types listed in
  `sinter-overview`. Use the CLI for those recipes.
- Connection-risk refusals (`unknown` judgement, local target, missing or
  mismatched approval): see `sinter-safe-apply`. Do not work around them.

## Secrets

- `secret unavailable: <reference>: <cause>` on stderr: no identity found, or
  a passphrase-protected secret needs a terminal. Plan reports it before
  anything changes. See `sinter-security`.

## What to report

The command or tool call, target name, exit code, status lines and the
relevant JSON fields, then your interpretation labelled as such. Never paste
secrets, private keys or full sensitive output.
