# MCP conformance matrix (v1.17.0, `sinter mcp`)

Status: v1.17.0 development line, not released. This page records which
MCP specification revisions `sinter mcp` targets, what was compared against,
and, feature by feature, whether a behaviour comes from a formal
specification revision or from an extension (Beta), what Sinter does, and
which test checks it. It closes the documentation part of the Phase 1 exit
criterion NV-1 and records the re-scope of M-4 (ADR 0004 §6).

## 1. Targeted revisions

| Revision / document | Status at the source | Path in Sinter | Targeted |
|---|---|---|---|
| MCP `2025-03-26` | Final (past revision) | legacy path, `src/mcp.rs` | **yes**: the only version answered by `initialize` |
| MCP `2026-07-28` | Current revision | modern path, `src/mcp_modern.rs` (requests carrying the `_meta` protocol version) | **yes**: the only version accepted in `_meta` |
| Skills extension `io.modelcontextprotocol/skills` | SEP-2640 Final; the extension specification is at stage **Beta** (`ext-skills`, `specification/beta/skills.mdx`) | modern path only, with `sinter mcp --skills local\|tunnel` | **yes**, as an opt-in extension |
| MCP `2024-11-05`, `2025-06-18`, `2025-11-25` | Final (past) | — | no: an `initialize` asking for one of them is answered with `2025-03-26` (allowed by the 2025-03-26 lifecycle: "respond with another protocol version it supports") |
| MCP `draft` | Draft | — | no |
| Tasks extension `io.modelcontextprotocol/tasks` | Beta | — | no (ADR 0004 §3.1; ADR 0005 uses its own run store) |
| Streamable HTTP, OAuth 2.1 authorization | formal, HTTP only | — | no: stdio only (ADR 0002 §8) |

## 2. What was compared against

- The official specification text on `modelcontextprotocol.io`, read
  (read-only) on 2026-12-01:
  - `specification/2026-07-28/basic/index` (messages, ids, error codes and
    the `-32000..-32099` partition, required `_meta` fields)
  - `specification/2026-07-28/basic/lifecycle` (versioning and
    compatibility, `UnsupportedProtocolVersionError`, dual-era servers)
  - `specification/2026-07-28/basic/transports/stdio` (framing,
    cancellation, the stdio backward-compatibility probe)
  - `specification/2026-07-28/server/discover`
  - `specification/2026-07-28/server/utilities/pagination`
  - `specification/2025-03-26/basic/lifecycle` (initialize and version
    negotiation)
  - `extensions/skills/overview` (capability, `skills/list`, `skills/get`,
    `resources/read`, `resources/directory/read`, errors, limits)
- Not used: the official MCP conformance test tooling and the schema files
  (`schema.ts` / `schema.json`) were not run or validated against; no
  `ext-skills` repository commit was fetched or pinned (ADR 0004 §2.3 asks
  for a pin in the release notes: still to do at release). The suite below
  is Sinter's own, written from the text above.

## 3. Tests

| Test | Kind | What |
|---|---|---|
| `tests/mcp_conformance.rs` (8 tests) | client programs: the real `sinter mcp` process over stdio | legacy client, modern client, dual-era probing client, Skills host behaviour, error codes on both eras, method boundary, pagination across pages through the administrator CLI |
| `tests/mcp.rs` | client program | legacy surface, tools, batches, adversarial input, confidentiality |
| `src/mcp_modern_tests.rs` | in-process | byte-identical legacy `initialize`, `_meta` errors, progress, hostile cursors, page boundaries, empty catalog |
| `src/mcp_boundary_tests.rs` | in-process | read-only boundary per resource type (commands actually sent) |

`skills_list_pagination_across_pages_through_the_cli` needs a `TMPDIR`
whose ancestors no other user can write (the registry refuses anything
else); with such a `TMPDIR` (for example the macOS per-user temporary
directory) it runs, otherwise it prints `SKIPPED` and passes.

## 4. Matrix

"Formal" = a requirement of the named specification revision.
"Extension (Beta)" = a requirement of the Skills extension specification.
"Sinter" = a Sinter decision where the specification leaves a choice.

### 4.1 Negotiation and capabilities

| Feature | Source | Sinter behaviour | Test |
|---|---|---|---|
| Legacy `initialize` version negotiation | Formal 2025-03-26 | answers `protocolVersion: "2025-03-26"` for every requested version (also a missing one); byte-identical to v1.16.0 | `legacy_client_initialize_negotiates_2025_03_26_for_any_requested_version`, `legacy_initialize_is_byte_identical` |
| Legacy capabilities | Formal 2025-03-26 | `{"tools":{"listChanged":false}}` only, with or without `--skills`: a legacy client never sees resources or Skills | same |
| Per-request version in `_meta` | Formal 2026-07-28 | `2026-07-28` accepted; any other string → `-32022` with `data.supported = ["2026-07-28"]` and `data.requested` | `probing_client_follows_the_stdio_backward_compatibility_rules`, `modern_meta_errors` |
| Required `_meta` fields | Formal 2026-07-28 | missing/non-string `protocolVersion` or missing/non-object `clientCapabilities` → `-32602` | `json_rpc_error_codes_are_consistent_between_eras` |
| `server/discover` | Formal 2026-07-28 | `supportedVersions`, `capabilities`, `instructions`, `_meta["io.modelcontextprotocol/serverInfo"]`, `resultType`, `ttlMs`, `cacheScope` | `modern_client_discover_tools_and_capabilities` |
| Dual-era selection | Formal 2026-07-28 (dual-era servers MAY serve both eras concurrently) | chosen per request: modern `_meta` → modern; everything else, `initialize` included (even with modern `_meta`), → legacy. A modern request after `initialize` is still modern | `probing_client_…` |
| stdio probe outcome | Formal 2026-07-28 | modern probe → `DiscoverResult` or `-32022`; a probe without modern `_meta` → `-32601` (a non-modern error, so a legacy-only client falls back to `initialize`, which works) | `probing_client_…` |
| Skills capability | Extension (Beta) | `capabilities.resources = {}` and `capabilities.extensions["io.modelcontextprotocol/skills"] = {"directoryRead": true}` only with `--skills`; absent otherwise | `skills_client_discovers_lists_verifies_and_reads`, `discover_without_and_with_skills` |
| Client capabilities | Formal 2026-07-28 | read for presence and type only; no Sinter method needs a client capability, so `-32021` is never emitted | — |
| Operate tools | Sinter (ADR 0005) | listed only with `--profile operate`; never otherwise | `supported_and_unsupported_methods_per_era` |

### 4.2 Methods

| Method | Legacy path | Modern path | Source |
|---|---|---|---|
| `initialize` | yes | (always legacy) | Formal 2025-03-26 |
| `ping` | yes | `-32601` (removed) | Formal 2025-03-26 / 2026-07-28 |
| `server/discover` | `-32601` | yes | Formal 2026-07-28 |
| `tools/list` | yes (no pagination) | yes, one page, no `nextCursor`; any `cursor` → `-32602` | Formal; page size is the server's choice |
| `tools/call` | yes (`content[0].text`) | yes (`content[0].text` + `structuredContent`, `resultType`) | Formal |
| `skills/list`, `skills/get` | `-32601` | with `--skills` (else `-32601`) | Extension (Beta) |
| `resources/list` | `-32601` | with `--skills`: one resource per Skill (its `SKILL.md`), paginated | Formal 2026-07-28 (resources) |
| `resources/read` | `-32601` | with `--skills`: every manifest file; text or base64 `blob` | Formal + Extension |
| `resources/directory/read` | `-32601` | with `--skills` (`directoryRead: true`) | Extension (Beta) |
| `resources/templates/list`, `resources/subscribe`, `resources/unsubscribe`, `subscriptions/listen`, `prompts/*`, `completion/complete`, `logging/setLevel`, `sampling/*`, `roots/list`, `elicitation/create`, `tasks/*` | `-32601` | `-32601` | not offered |
| `notifications/*` (any) | never answered | never answered; `notifications/cancelled` has no effect (requests are serial) | Formal |
| JSON-RPC batch | accepted (required by 2025-03-26); a modern request inside → `-32600` for that element | not accepted | Formal 2025-03-26 / 2026-07-28 |

### 4.3 Pagination and caching

| Feature | Source | Sinter behaviour | Test |
|---|---|---|---|
| Opaque cursor, `nextCursor` | Formal | cursor `o:<n>`; only boundaries this server issued are accepted; 50 entries per page; entries are atomic | `skills_list_pagination_across_pages_through_the_cli`, `hostile_cursors_are_rejected_without_overflow` |
| Invalid cursor | Formal ("SHOULD" `-32602`) | `-32602` | `skills_client_…`, `modern_client_…` |
| `resultType`, `ttlMs`, `cacheScope` on list/get/read | Extension (Beta) + Formal | always present; `server/discover` and `tools/list` carry `ttlMs` 0 and `cacheScope` `private` (v1.18.1 C1); every other result `ttlMs` 1 h (L-2: a shorter TTL for site/ext is not implemented); `cacheScope` `public` for built-in content and `private` when the result includes registry content, except `resources/list`, which is always `private` (L-11, harmless) | `skills_client_…` |

### 4.4 Skills entries

| Feature | Source | Sinter behaviour | Test |
|---|---|---|---|
| Entry shape | Extension (Beta) | `{uri, frontmatter (verbatim), resources: [{uri, digest: "sha256:<hex>", size}]}`; never `"dynamic"` | `skills_client_…` |
| Complete manifest including `SKILL.md`, from the bytes served | Extension (Beta) | yes; the test re-hashes every file returned by `resources/read` | `skills_client_…` |
| `skills/get` for every served Skill | Extension (Beta) | same entry as in the list; unknown URI → `-32602` | `skills_client_…` |
| URI scheme and name | Extension (Beta) | `skill://<namespace>/<name>/SKILL.md`; the last directory segment equals `frontmatter.name` | `skills_client_…` |
| Directory reads | Extension (Beta) | direct children, no trailing slash, `inode/directory` for directories, paginated | `skills_client_…` |
| Limits | Extension (Beta) "SHOULD NOT exceed 512 files / 16 MiB" | refused at import above these limits | `src/skills/tests.rs` |
| Unknown skill/file/directory | Extension (Beta) | `-32602`; `-32002` (removed in 2026-07-28) is never emitted | `json_rpc_error_codes_…` |

### 4.5 Error codes (both eras)

| Condition | Code | Legacy | Modern |
|---|---|---|---|
| Not JSON | `-32700`, id null | yes | yes |
| Not an object (number, string, `null`, `true`) | `-32600`, id null | yes (v1.17.0; before: no answer) | yes |
| Object with an `id` but no string `method` | `-32600`, the id | yes (v1.17.0; before: `-32601`) | yes |
| Object without `id` and without `method` | no answer | yes | yes |
| Empty batch | `-32600`, id null | yes | n/a |
| Modern request inside a batch | `-32600` for that element | — | yes |
| Request id `null` | — | answered (2025-03-26 compatibility) | `-32600` |
| Message over 8 MiB | `-32600`, id null | yes | yes |
| Unknown method | `-32601` | yes | yes |
| Unknown or missing tool name; `arguments` not an object | `-32602` | yes | yes |
| Missing / malformed required `_meta` | `-32602` | — | yes |
| Unsupported protocol version | `-32022` (`data.supported`, `data.requested`) | — | yes |
| Unknown skill, resource, directory; invalid cursor | `-32602` | — | yes |
| Tool failure (invalid recipe, unknown target, refused type) | result with `isError: true` (not a JSON-RPC error) | yes | yes (+ `structuredContent`) |
| `-32002`, `-32042`, `-32020`, `-32021`, `-32603` | never emitted | — | — |

## 5. Known deviations and limits

- Legacy path: the `jsonrpc` member is not checked, a `null` request id is
  answered, and an `initialize` inside a batch is answered. Unchanged for
  compatibility; real clients send well-formed requests.
- Cancellation is accepted and has no effect: requests are processed one at
  a time, so a `notifications/cancelled` always arrives after the request
  completed.
- `ttlMs` is the same for built-in and registry content (L-2, open).
- Not verified: the official conformance tooling; real Skills clients
  (Claude Code or others) against `sinter mcp --skills`; the OpenAI Secure
  MCP Tunnel relaying `2026-07-28` requests or the Skills methods. The
  tunnel is documented as legacy-protocol only until verified.
