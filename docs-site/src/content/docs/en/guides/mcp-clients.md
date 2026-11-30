---
title: Using sinter mcp
description: Connect MCP clients to sinter mcp with the legacy 2025-03-26 protocol or the 2026-07-28 protocol, and choose between the read-only and the operate profile.
---

`sinter mcp` is Sinter's MCP server on stdio. Since v1.17.0 one process
answers two protocol revisions, and it has two profiles. This guide is the
how-to; the [Core MCP reference](/en/reference/mcp/) lists the tools and the
security model.

## Two protocol revisions in one process

| | Legacy | Modern |
|---|---|---|
| Revision | MCP `2025-03-26` | MCP `2026-07-28` |
| How a client speaks it | `initialize`, then requests | every request carries `_meta` with `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities`; no handshake |
| Methods | `initialize`, `ping`, `tools/list`, `tools/call`, JSON-RPC batches | `server/discover`, `tools/list`, `tools/call`; with `--skills` also `skills/list`, `skills/get`, `resources/list`, `resources/read`, `resources/directory/read` |
| Tool results | JSON text in `content[0].text` | the same text plus `structuredContent`, `resultType` and cache hints |
| Skills | never | with `--skills` ([Skills over MCP](/en/guides/skills/)) |
| Who uses it today | ChatGPT through the Secure MCP Tunnel, older clients | clients that implement 2026-07-28 |

You do not choose the revision on the Sinter side: the server reads it from
each request. A client that sends `initialize` gets exactly the behaviour of
earlier Sinter releases (protocol `2025-03-26`, whatever version it asked
for). A client that sends the modern `_meta` is served under 2026-07-28;
another version in `_meta` is refused with error `-32022` and the list of
supported versions, so the client can retry. A dual-era client that probes
with `server/discover` gets a discovery result and stays modern.

Not offered on either revision: prompts, completion, logging, sampling,
roots, elicitation, subscriptions and the Tasks extension. `ping` and
batches exist on the legacy revision only. The full list, the error codes
and what each behaviour is based on are in the conformance matrix of the
design documents (`docs/design/v1.17.0/mcp-conformance.md`).

## Client configuration

Any stdio client starts the server as a command:

```json
{ "mcpServers": { "sinter": { "command": "sinter", "args": ["mcp", "--targets-file", "/etc/sinter/targets.toml"] } } }
```

Add `"--skills", "local"` to the arguments to serve Skills to a modern
client. stdout carries protocol frames only; diagnostics go to stderr.

Which clients speak which revision changes over time; Sinter's dual-era
server works with both. Only local tests (scripted legacy, modern and
probing clients over stdio) have been run against v1.17.0; no specific
third-party client is claimed as verified.

## Profiles

### Read-only (default)

```sh
sinter mcp --targets-file /etc/sinter/targets.toml
```

Eight read-only tools: validate, inspect and plan recipes, list the named
targets, plan and audit against a named target over SSH. No apply, no shell,
no command execution, no secret decryption, targets only from the
administrator's targets file. This is the right profile for almost every
use, including the ChatGPT tunnel.

### Operate (tunnel apply)

```sh
sudo -u sinter-mcp sinter mcp --profile operate --targets-file /var/lib/sinter-mcp/targets.toml
```

Adds request-only tools: a client can ask for an apply of an
administrator-published recipe, follow the run and record a cancellation
wish. It can never approve or start anything: the Owner signs approvals
outside MCP and a separate runner executes them. It is off unless enabled
in the operate policy, runs only as the `sinter-mcp` account and needs a
read targets file without sudo. Setup and the whole workflow:
[Tunnel Apply](/en/guides/tunnel-apply/).

## Through the ChatGPT tunnel

[ChatGPT via the Secure MCP Tunnel](/en/guides/chatgpt-tunnel/) runs
`sinter mcp` as the child of the official `tunnel-client`. ChatGPT uses the
legacy revision there; that path is unchanged. Whether the tunnel relays
2026-07-28 requests, Skills or the operate tools to ChatGPT has **not** been
verified: treat the tunnel as legacy-protocol only.

## Errors you may see

| Code | Meaning |
|---|---|
| `-32700` | the line is not JSON |
| `-32600` | not a request object (for example no `method`), an empty batch, a modern request inside a batch, a modern request with a `null` id, or a message over 8 MiB |
| `-32601` | the method does not exist on this revision (for example `server/discover` without modern `_meta`, `ping` with it, Skills methods without `--skills`) |
| `-32602` | invalid parameters: unknown tool, `arguments` not an object, missing modern `_meta` fields, unknown Skill or resource, invalid cursor |
| `-32022` | the protocol version in `_meta` is not supported; `data.supported` lists `2026-07-28` |

A tool that runs and fails (an invalid recipe, an unknown target, a refused
resource type) returns a result with `isError: true`, not a JSON-RPC error.
