---
title: ChatGPT via the Secure MCP Tunnel
description: Connect ChatGPT to your own read-only sinter mcp through the OpenAI Secure MCP Tunnel, with sinter serve or the documented systemd unit.
---

This guide connects ChatGPT to **your own** [`sinter mcp`](/en/reference/mcp/)
through the OpenAI **Secure MCP Tunnel**, using the official OpenAI
`tunnel-client`. `sinter serve` and its setup commands were released in
Sinter v1.14.0.

```text
ChatGPT (custom MCP app: Connection = Tunnel)
  → OpenAI Secure MCP Tunnel   (outbound HTTPS from your controller only)
  → official tunnel-client     (started by sinter serve, or by systemd)
  → sinter mcp                 (stdio child; the eight read-only tools)
  → named SSH targets          (only those in your targets file)
```

## What this is, and what it is not

- **Core MCP** (`sinter mcp`) is the read-only tool server: eight tools, no
  apply, no command execution, targets only from the administrator's targets
  file. See the [MCP reference](/en/reference/mcp/).
- **`sinter serve`** only starts the official `tunnel-client` in the
  foreground, which runs `sinter mcp` as its child. It opens no listener, has
  no HTTP client, implements no part of the tunnel, restarts nothing, and is
  not a central server or an agent. Starting it grants a connection to the
  read-only tools, nothing else.
- **WebMCP** is the documentation site's own read-only lookup tools in your
  browser ([WebMCP reference](/en/reference/webmcp/)); it has nothing to do
  with your hosts or this tunnel.
- **Nothing in this guide can change a host.** The tunnel carries the
  read-only tools. From v1.17.0, an optional operate profile lets a client
  *request* an apply that you approve with an SSH signature outside the
  tunnel and a separate runner executes ([Tunnel Apply](/en/guides/tunnel-apply/));
  it is off unless you enable it, and its relay through the tunnel to
  ChatGPT has not been verified.

Nothing in the path is operated by the Sinter project: there is no Sinter
gateway, relay, OAuth server or account database.

## Before you start

- Linux controller (`sinter serve` exits 3 on other systems).
- The official `tunnel-client` installed by you (Sinter does not bundle,
  patch or download it).
- An existing tunnel and a Restricted API key with the Tunnels Read and Use
  permissions, created by you in the OpenAI Platform. Sinter cannot create
  either.
- A [targets file](/en/reference/mcp/#named-targets---targets-file) naming the
  hosts ChatGPT may plan and audit, each with a `known_hosts` file.
- In ChatGPT, a custom MCP app whose connection is the tunnel, added by you.

## Connect the app in ChatGPT

What OpenAI's pages said when read on 2026-12-13 (they may change; check them
yourself):
[Connecting custom MCP servers in ChatGPT](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt),
[Connect to ChatGPT](https://developers.openai.com/plugins/deploy/connect-chatgpt),
[Secure MCP Tunnels](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels),
[Add a custom MCP server](https://developers.openai.com/api/docs/guides/developer-mode).

- **Plans and settings.** The help article names ChatGPT Business and
  Enterprise/Edu on the web; it does not mention Plus or Pro. Workspace
  settings, roles (RBAC) and admin choices can stop you from creating or using
  a custom app. Whether a Plus account can create and use a new custom MCP
  app is not settled: Sinter neither guarantees it nor says that it is
  impossible.
- **Developer Mode.** The current Plugins flow adds the server directly from
  Plugins; the help article says Developer Mode does not need to be turned on
  first.
- **Tunnel association.** The tunnel must be associated with the ChatGPT
  workspace, and the person creating the app needs Tunnels Read and Use.
- **After a change on the server** (a new Sinter version, a profile or tool
  list change): open the connection under Plugins, select **Refresh**, check
  that the tool list changed, then start a **new conversation** and test again.
  Sinter marks `server/discover` and `tools/list` as immediately stale
  (`ttlMs` 0, `cacheScope` private), so a client may re-fetch them; ChatGPT
  may still keep its own snapshot until you refresh.
- **Do not count on re-creating the app.** Deleting and adding the app again
  is not a reliable fix, and you do not need to remove an app that works.
- **A working tunnel is not a working tool call.** That `tunnel-client` is
  connected, and that ChatGPT discovered the server and listed its tools, does
  not show that ChatGPT will call a tool. Check a real call separately: in a
  new conversation, ask for `sinter_get_version`, and watch the client's
  `/metrics` (`command_end_to_end_latency_milliseconds_count` with `request_method="tools/call"`).

## Who can use it

A stdio server receives no user, workspace or connection identity. Anyone who
can use the tunnel from ChatGPT gets the same read-only authority over the
same targets file; Sinter adds no authentication or authorization of ChatGPT
users. The boundary is OpenAI's (the organization's Tunnels Use permission and
the tunnel's workspace). Where people need different access, use separate
tunnels, separate targets files and separate OS users: from v1.17.0, named
profiles make that a supported setup ([Multiple tunnels](/en/guides/multi-tunnel/)).

## Set up and run

1. Write the configuration and the key file (on a terminal; the key is read
   with echo off and stored in a 0600 file, the configuration holds no key;
   nothing existing is replaced):

   ```bash
   sinter serve init --client /usr/local/bin/tunnel-client --targets-file /etc/sinter/targets.toml
   ```

   It asks for the tunnel ID (an identifier, not a secret) and the key, then
   runs the checks and `tunnel-client doctor`. `--check-online` also asks the
   official client whether the key can read the tunnel.

2. Check the setup at any time without starting or writing anything:

   ```bash
   sinter serve check --online
   ```

3. Start the connection in the foreground, for as long as you want it:

   ```bash
   sinter serve --max-duration 1h
   ```

   Ctrl+C, `SIGTERM`, `SIGHUP` or the end of `--max-duration` stop it
   (`SIGKILL` follows after 10 seconds). Exit 0: stopped on request or at the
   time limit; 2: configuration invalid, nothing started; 3: the client could
   not start or ended by itself.

4. Replace the key when needed: `sinter serve rotate-key`.

Before anything starts, `sinter serve` checks the configuration, the key file
(regular file, private, owned by you; its content is never read), the client
executable and the targets file, and gives the client a cleared environment
with an allowlist only, so no key reaches the client or `sinter mcp` through
the environment.

## Under systemd

For several tunnels on one controller, the template unit
`sinter-tunnel@.service` runs one named profile per instance
(`sinter serve --name %i`); see [Multiple tunnels](/en/guides/multi-tunnel/).
The single unit below is unchanged.

`contrib/systemd/sinter-tunnel.service` runs the official client directly
(without `sinter serve`), with the key handed over as a systemd credential.
It has no `[Install]` section, so it is never started at boot; start and stop
it explicitly (`systemctl start sinter-tunnel`, `systemctl stop
sinter-tunnel`). `sinter serve init --systemd` (as root) stores the key
root-owned for `LoadCredential=` and prints the filled unit; it installs
nothing. Replace every placeholder named in the unit's header before
installing it:

| Placeholder | Value |
|-------------|-------|
| `<SERVICE_USER>` | a dedicated unprivileged user that runs both processes |
| `<KEY_FILE>` | the file holding the Restricted key (Tunnels Read + Use); systemd hands it to the service as a credential |
| `<TUNNEL_CLIENT>` | absolute path of the official `tunnel-client` |
| `<TUNNEL_ID>` | the tunnel ID in full (it starts with `tunnel_`) |
| `<SINTER_BIN>` | absolute path of the `sinter` binary |
| `<TARGETS_FILE>` | absolute path of the targets file |

**Restart behaviour.** The unit has `Restart=always`: once started, it is
restarted after any end, including a clean exit with status 0, until you run
`systemctl stop sinter-tunnel`. So the connection stays up longer than one
client run; this trades a strict connection window for automatic recovery.
If you want a connection that ends when the client ends, use `Restart=no`
(optionally with `RuntimeMaxSec=` as a time limit) instead; that variant has
not been verified on a real host. From `tunnel-client` v0.0.19 the client
itself restarts a `sinter mcp` child that dies (not verified on a real host).

## Verified and not verified

With v1.25.0 (2026-12-29): one connection test with ChatGPT Plus, the release artifact on a Rocky Linux 9 x86_64
controller and `tunnel-client` v0.0.23. ChatGPT called `sinter_get_version`, the only tool that was offered, also
after a restart of `sinter serve`. Not tested with v1.25.0: `plan`, `audit` and `apply` from ChatGPT, long
connections, automatic reconnection, other ChatGPT plans, and a tunnel that restricts the client network.

From the v1.14.0 entry of `CHANGELOG.md`:

- Verified once, with a development build before the v1.14.0 release, on one
  temporary Ubuntu 24.04 x86_64 controller with `tunnel-client` v0.0.21:
  ChatGPT called `sinter_get_version`, `sinter_list_targets`,
  `sinter_validate_manifest`, `sinter_inspect_manifest`, `sinter_plan_host`
  and `sinter_audit_host` against one real target, and Ctrl+C stopped it with
  exit 0 and no remaining process.
- The setup commands were checked once with a real Restricted key
  (`init --check-online`, `check --online`, `rotate-key --check-online`).
- Not verified: the released build itself on a real host, other controller
  distributions, a ChatGPT call with a configuration written by `init`, the
  corrected HTTP-status reading of a failed client check against the live
  service, and the systemd unit with `tunnel-client` v0.0.21 (it was verified
  earlier with Sinter v1.5.2 and `tunnel-client` v0.0.16).

## Limits

- No guarantee that every process ends after an abnormal end; no lock per
  tunnel ID (run one instance per tunnel); no per-user authorization.
- The read-only tool list, the named-target model, the mandatory
  `known_hosts` and the refusal of secret references are those of
  `sinter mcp`, unchanged.
- A plain secret without a `sensitive` mark is not recognized and can reach
  ChatGPT in an answer ([Security model](/en/reference/mcp/#security-model)).
- `sinter serve` needs OpenAI's client and service, because this connection is
  theirs. Nothing else in Sinter does: `sinter mcp`, with the read-only tools
  and with [Tunnel Apply](/en/guides/tunnel-apply/), works with a local MCP
  client over stdio and needs no outside service.
- This guide is not an enterprise security review; your organization's
  review is a separate decision.
