---
title: Core MCP
description: sinter mcp — a read-only Model Context Protocol endpoint for inspecting Sinter operations over stdio.
---

Core MCP is Sinter's operational MCP surface: `sinter mcp` serves a minimal,
strictly **read-only** MCP (Model Context Protocol) endpoint over stdio, so
MCP-capable clients and agents can validate recipes, inspect structure, plan
against supplied-facts targets, and observe real named hosts — without ever
mutating anything.

It is unrelated to this site's **Documentation WebMCP**, which is a
browser-side feature that only looks up documentation pages. Core MCP
exposes Sinter's own operations.

## Running the server

```sh
sinter mcp                          # no targets; host tools fail closed
sinter mcp --targets-file targets.toml
```

Transport is newline-delimited JSON-RPC 2.0 on stdin/stdout. stdout
carries protocol frames only; diagnostics go to stderr.

Protocol revisions (since v1.17.0): the server answers
both eras in one process.

- **Legacy `2025-03-26`** (unchanged): `initialize`, `ping`, `tools/list`,
  `tools/call`, JSON-RPC batches, `notifications/*`. ChatGPT through the
  Secure MCP Tunnel and older clients use this path.
- **`2026-07-28`**: every request carries `_meta`
  `io.modelcontextprotocol/protocolVersion` and
  `io.modelcontextprotocol/clientCapabilities`; methods `server/discover`,
  `tools/list`, `tools/call` (results add `resultType` and
  `structuredContent`), and, with `--skills`, the Skills extension. `ping`,
  batches, logging, sampling, roots and tasks are not offered on this path.
  A request with another version gets error `-32022` (with the supported
  versions); a request without the required `_meta` fields gets `-32602`.
- A `tools/call` with `_meta.progressToken` receives two coarse progress
  notifications (started, finished). Requests are processed one at a time,
  so `notifications/cancelled` is accepted but has no effect.

How-to for both revisions and the error codes: [Using sinter mcp](/en/guides/mcp-clients/).

## Skills (`--skills`)

```sh
sinter mcp --skills local                 # local stdio clients
sinter mcp --skills tunnel                # what a tunnel may see
sinter mcp --skills local --skills-registry /path/to/registry
```

With `--skills`, `2026-07-28` clients see the MCP Skills extension
(`io.modelcontextprotocol/skills`, stage **Beta**): `skills/list`,
`skills/get`, `resources/list`, `resources/read` and
`resources/directory/read`. Served are Sinter's built-in Skills (namespace
`sinter`) and the administrator's registry namespaces that are enabled and
whose scope matches (`local` serves scope `local` and `tunnel`; `tunnel`
serves scope `tunnel` only). Each Skill entry lists every file with its
SHA-256 digest and size, computed from the exact bytes served.

Skills are reference information. Serving one grants no permission,
approves nothing and enables no tool: the tool list stays the eight
read-only tools. Client support differs (see the ADR for the current state);
legacy clients never see Skills. Importing external Skills, scopes and the
credential screen: [Skills over MCP](/en/guides/skills/).

The operate profile (`--profile operate`, off by default) adds request-only
tools for Owner-approved applies; see [Tunnel Apply](/en/guides/tunnel-apply/).
The tool tables below describe the default read-only profile.

Client configuration example (stdio servers):

```json
{ "mcpServers": { "sinter": { "command": "sinter", "args": ["mcp"] } } }
```

## Tools

All eight tools are read-only. There is intentionally no apply, exec, or
shell tool. Every tool carries the MCP annotations `readOnlyHint: true`,
`destructiveHint: false`, and `openWorldHint: false`.

| Tool | Purpose |
|------|---------|
| `sinter_get_version` | Crate version and read-only capability statement. |
| `sinter_classify_platform` | Classify a platform from `/etc/os-release` content (family, package backend) via the real platform model. |
| `sinter_validate_manifest` | Validate recipe text with the real `load_model` parser; structured diagnostics, and `warnings` when the recipe has any (as `sinter validate` shows them). |
| `sinter_inspect_manifest` | Structural recipe summary: resource identities, types, dependencies, sensitivity flags. Values are never returned. |
| `sinter_plan` | Plan a recipe against a **supplied-facts** target snapshot (`ubuntu2404`, `ubuntu2604`, `rocky9`, `rocky10`) using the in-process scripted target — production planning code, no SSH, no real host, `Mode::Plan` only. |
| `sinter_list_targets` | List the opaque names of administrator-configured SSH target profiles (names only — never connection details). |
| `sinter_plan_host` | Plan a recipe against a **named** SSH target profile: real-host read-only observation via the production `Mode::Plan` path. |
| `sinter_audit_host` | Audit whether a named SSH target satisfies a recipe via the production `run_audit` path. Reports `no_drift`/`drift` with per-resource `PASS`/`DRIFT`/`NOT_AUDITABLE`/`NOT_APPLICABLE`/`ERROR` detail. |

## Tool arguments

Every tool's input schema declares `additionalProperties: false`. The server
enforces that only for the two host tools; the other six ignore an argument
they do not know, as they always have (compatibility).

| Tool | Arguments | Unknown argument |
|------|-----------|------------------|
| `sinter_get_version` | none | ignored |
| `sinter_classify_platform` | `os_release` (required), `arch`, `hostname` | ignored |
| `sinter_validate_manifest` | `manifest` (required) | ignored |
| `sinter_inspect_manifest` | `manifest` (required) | ignored |
| `sinter_plan` | `manifest`, `target` (one of the four snapshots; required), `sudo` (models sudo on the snapshot; no SSH) | ignored |
| `sinter_list_targets` | none | ignored |
| `sinter_plan_host` | `manifest`, `target` (a profile name; both required) | **rejected** before anything is read or contacted |
| `sinter_audit_host` | `manifest`, `target` (a profile name; both required) | **rejected** before anything is read or contacted |

A tool name that is not one of the eight is refused before anything runs.

## Named targets (`--targets-file`)

`--targets-file` points at an administrator-owned TOML registry of SSH
profiles, loaded once at startup and immutable while serving:

```toml
[targets.web01]
host = "web01.example.com"
port = 22                                        # optional, default 22
user = "deploy"
known_hosts = "/secure/path/known_hosts"
identity_files = ["/secure/path/id_ed25519"]     # optional
sudo = false                                     # optional privilege policy

[targets.db01]
host = "10.0.0.20"
user = "ops"
known_hosts = "/secure/path/known_hosts"
sudo = true
```

- Profile names: `[A-Za-z0-9_-]`, start alphanumeric, max 64 chars.
- A missing, unreadable, malformed, or structurally invalid file aborts
  `sinter mcp` startup — the server never runs with a partial registry.
- Without `--targets-file`, host tools stay registered but fail closed:
  `sinter_list_targets` returns an empty list and host calls report
  `unknown target`.
- An omitted or empty `identity_files` follows the existing Sinter SSH
  authentication behavior and may use default identity resolution; it does
  not disable authentication.
- `probe_paths = ["/srv/app/**", ...]` (*v1.18.0+*, optional): the absolute
  path globs a recipe's [probes](/en/reference/recipe-format/)
  may observe through `sinter_plan_host` and `sinter_audit_host` on this
  target (at most 64). Empty or omitted (the default) allows no probe of any
  type. `package` and `service` probes have no path, so `probe_paths` cannot
  bound them: they are refused over MCP even when it is set. Even
  inside it, paths the operate policy always refuses (`/etc/ssh/**`, `.ssh`,
  sudoers, account databases) are refused, `read` and `digest` are refused, a
  probe may be read only in a `when`, and no probe value is returned; the
  result of the `when` (a skipped resource) is, so list only paths whose
  presence the MCP client may learn.

## Plan vs audit

- `sinter_plan_host` answers "what would change" — a non-authoritative
  preview, observation only.
- `sinter_audit_host` answers "does the target currently satisfy the
  recipe" — per-resource compliance/drift classification, observation only.

Both are real SSH observations of the named target, read-only end to end.

Neither ever runs `systemctl daemon-reload`. The plan output (`sinter_plan` and
`sinter_plan_host`) gains an additive top-level `manager_reloads` list — the
reloads an apply would perform, each with phase `planned`, execution `not_run`
and `unknown: true` — and a service whose unit depends on a pending systemd
input change is reported as unknown (deferred until manager synchronization at
apply) rather than unchanged. `sinter_audit_host` reports a pending manager
reload as an independent `manager_reload` drift dimension. See
[service](/en/reference/resources/service/#automatic-manager-synchronization)
and the [JSON output contract](/en/reference/cli/#json-output-contract).

## Resource-type coverage

Every built-in resource type is either offered to all five manifest tools
(`sinter_validate_manifest`, `sinter_inspect_manifest`, `sinter_plan`,
`sinter_plan_host`, `sinter_audit_host`) or refused by all five before
anything is loaded or contacted. A type is offered when its plan and audit
send observation commands only and disclose nothing beyond what the plan
output already redacts; the boundary tests check each offered type on the
commands actually sent (against a scripted target, not a real host).

| Type | validate / inspect / plan / plan_host / audit_host | Observation on a host, or reason for refusal |
| --- | --- | --- |
| `file`, `template` | offered | `stat`, file reads, hashes; `source:`, `url:` and `content: { secret: … }` refused; host-plan text diffs redacted |
| `directory`, `link` | offered | `stat`, `readlink`; `archive:` refused |
| `package` | offered | `dpkg-query` / `rpm -q` |
| `service` | offered | `systemctl show` |
| `command` | offered | never executed; audit reports `NOT_AUDITABLE` |
| `user`, `group` | offered | `getent` (never `shadow`, so `password_locked`, `password_aging` and `expires` are refused); `password_hash: { secret: … }` refused |
| `postgresql_role` | offered | one fixed `SELECT` from `pg_authid`; `password_verifier: { secret: … }` refused |
| `dnf_repository` | offered (v1.17.0) | reads only the `.repo` file directly in `/etc/yum.repos.d/` and the `/usr/bin/dnf` link; never runs `dnf`; a file with credentials makes the resource sensitive (values redacted) |
| `dnf_module` | offered (v1.17.0) | reads only `/etc/dnf/modules.d/<name>.module`; never runs `dnf` (no metadata refresh) |
| `sysctl` | offered (v1.17.0) | `sysctl -n -- <name>`, `systemd-analyze cat-config sysctl.d`, its own file in `/etc/sysctl.d` |
| `timezone` | offered (v1.17.0) | `stat` / `readlink` of `/etc/localtime` and the zone file |
| `locale` | offered (v1.17.0) | reads the locale file; plan also runs `locale -a`; `localectl` only in apply |
| `nm_connection` | offered (v1.17.0) | `nmcli -t -e yes -f … connection show` / `device` and NetworkManager's read-only D-Bus calls (introspection, `GetPermissions`, `GetDeviceByIpIface`); no secret settings are read; NetworkManager must already be running |
| `systemd_timer` | refused | `systemd-analyze calendar` is not yet confirmed read-only (DESIGN §42.4) |
| `file_merge` | refused | plan and audit would disclose the current value of a key, or whether an exact line is present, in any file the target account can read |
| `ini_file` | refused | plan and audit would disclose the current value of a managed key in any file the target account can read |
| `crypto_policy` | refused | `update-crypto-policies --show` is not yet confirmed read-only on real hosts |
| `hostname` | refused | `hostnamectl` asks systemd-hostnamed over D-Bus, which can start that service (bus activation) |
| `kernel_module` | refused | that `modprobe -n` changes nothing is not proven on every supported OS |
| `tuned` | refused | `tuned-adm` talks to the TuneD daemon and `tuned-adm verify` (audit) is not measured to be free of side effects |
| `selinux_boolean` | refused (new in v1.22.0) | not reviewed for MCP yet: its observation reads the SELinux policy store and is not measured on every supported target |
| `selinux_fcontext`, `selinux_port` | refused (new in v1.25.0) | not reviewed for MCP yet: they read the SELinux policy store as root, and `selinux_fcontext` can walk a file tree |
| Resource Plugin types | refused | `plugins:` is refused; MCP has no plugin root |

The offered types are not yet measured through MCP on real hosts; the
evidence is the scripted-target boundary tests.

## Security model

- **Read-only tools, enforced at run time.** The tool surface has no
  mutating tool. Beyond that, the host tools construct the engine in
  `Mode::Plan` on a `TargetFs` that cannot produce a mutation permit, and
  every mutating operation requires that permit: this run-time check is what
  stops a change. `run_audit` additionally refuses any engine that could
  produce one. Command resources are never executed and audit as
  `NOT_AUDITABLE`. Tests check the commands the host tools actually send
  (observations only).
- **What a host tool can see.** It observes what the profile's SSH account
  (with the profile's sudo setting) can read on the target; Sinter adds no
  further limit to that.
- **Connection authority stays server-side.** Callers reference targets by
  opaque name only; host, port, user, known_hosts, identity files, and sudo
  cannot be supplied or overridden through tool arguments. The two host
  tools reject any parameter other than `manifest` and `target`; see
  [Tool arguments](#tool-arguments) for the other tools.
- **Strict host-key verification.** The profile's `known_hosts` is
  mandatory; unknown or changed host keys fail the connection. No automatic
  enrollment, no insecure fallback.
- **Manifest authority is constrained.** MCP manifests accept inline content
  only: `include:` and `source:` are rejected on the parsed structure before
  loading, so an MCP manifest grants no controller-local filesystem read
  authority. Staging uses a private 0700 directory and a `create_new` 0600
  file. Ordinary CLI recipes keep full `include:`/`source:` support.
- **No administrator allowances over MCP** (v1.22.0+). A manifest with a
  resource that declares `accept_risk:` (see
  [accept_risk](/en/reference/recipe-format/#accept_risk-v1220)) is refused by
  every manifest tool before loading, and no MCP tool can pass
  `--accept-risk`: an allowance is given only with `sinter plan` /
  `sinter apply` on the terminal. The removed top-level
  `allow_writable_parents` is refused as well.
- **No encrypted secrets over MCP.** A manifest that references an encrypted
  secret — `content`, `password_hash` or (v1.5.1) `password_verifier` written
  as a map such as `{ secret: … }` (see [sinter secrets](/en/reference/secrets/)) — is refused
  on the parsed structure before loading, with a message saying that
  decryption is not permitted over MCP; the reference text is not echoed.
  Every manifest-consuming tool passes through this one boundary. The MCP
  server never opens an identity and never decrypts a file, so recipes that
  use secrets are planned, applied and audited with the CLI, not through MCP.
- **Bounded input.** Manifest text is limited to 4 MiB; SSH setup, socket,
  and per-command operations are all time-bounded.
- **Redaction.** Profile internals and staged paths are removed from
  tool-facing diagnostics, and host-plan file/template content diffs are
  always redacted regardless of manifest sensitivity flags.
- **A plain secret that is not marked is not recognized.** Sinter knows a
  secret by its `sensitive` mark, by `{ secret: … }` or by the field that
  holds it, never by looking at the text. A password written as plain text
  without a mark is an ordinary value to Sinter: `sinter_get_recipe` returns
  it with the published file, and other answers can contain it, for
  example an audit that shows an expected value. Keep such values out of
  published recipes, variables files and manifests that a client sends.
- **No effect without an answer.** A `tools/call` message without an `id`
  calls nothing.
- **No approval mode.** `approval.mode` (project file, your own settings or
  `--mode`) belongs to the local commands (`sinter apply`, `sinter approve`,
  `sinter backup restore`). The MCP server does not read it.

## What MCP deliberately cannot do

- Apply or remediate — no mutation tool exists.
- Execute arbitrary commands or shells.
- Reach arbitrary hosts — only administrator-named profiles are reachable.
- Read controller files — `include:`/`source:` are rejected for MCP
  manifests.
- Decrypt or handle secrets — encrypted-secret references are rejected for
  MCP manifests.
- Return remote file or template bodies — content diffs are redacted at the
  MCP boundary.

## Limitations

- stdio transport only; there is no built-in network listener. Exposing it
  to remote clients requires a separate transport bridge operated outside
  Sinter.
- Sequential request handling; the server is a single stdio process.
- The Skills extension (Beta) and the `2026-07-28` path are new in v1.17.0;
  whether the Secure MCP Tunnel relays them is not verified.
- Sinter distributes Linux x86_64 artifacts only; `sinter mcp` on other
  platforms is a build-from-source capability, not a shipped artifact.
