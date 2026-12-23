# MCP legacy version compatibility: design note (candidate P-1)

- Status: **design only, not implemented, not approved.** It prepares the change so that the Owner can decide after
  the external comparison (E0/E1), which needs the Owner's operations. It is no evidence about any external client:
  the external connection has not succeeded, and the formal CT stays HOLD / NOT-RUN.
- Question: Sinter answers every legacy `initialize` with `2025-03-26` (`src/mcp.rs` `PROTOCOL_VERSION`), and
  `server/discover` lists no later legacy version. A client that insists on `2025-06-18` or `2025-11-25` may treat
  the server as unusable. What would answering with the requested version oblige Sinter to change?

Differences that reach a server that offers only tools over stdio (specification changelogs of both revisions, read
2026-12-23; HTTP, authorization, resources, prompts, sampling, elicitation and tasks do not apply):

| Change | From | Level | Sinter today | Needed for P-1 |
|---|---|---|---|---|
| JSON-RPC batching removed | 2025-06-18 | required | legacy path accepts batches | refuse a batch in a session that negotiated `2025-06-18` or later (`-32600`, as the modern path does); keep accepting it at `2025-03-26` |
| the negotiated version must be respected | 2025-06-18 | required | the version is a constant, not session state | keep the negotiated version per session |
| structured tool output, `outputSchema`, resource links, `title`, `_meta` | 2025-06-18 | optional | text content only on the legacy path | none |
| input validation errors as tool execution errors | 2025-11-25 | recommended | a mix of `-32602` and `isError` results | none for compatibility; list the differences in the conformance document |
| JSON Schema 2020-12 as the default dialect | 2025-11-25 | applies to schema authors | the tool input schemas declare no dialect | a test that every `inputSchema` is valid under 2020-12 |
| `icons`, `description`, tool-name guidance, stderr logging | 2025-11-25 | optional | — | none (the guidance text itself was not read) |

Proposed rule: `initialize` answers `2025-11-25` or `2025-06-18` when exactly that is requested, otherwise
`2025-03-26` as today; the answer to a `2025-03-26` client stays byte for byte the same (ADR 0004). `server/discover`
and `-32022` list the same versions as `initialize` accepts. Tools, their allow-lists, the read-only profile and the
approval rules do not depend on the version.

Tests: requested version x answer matrix; batch accepted at `2025-03-26` and refused later; the fixed-bytes test of
`2025-03-26` unchanged; discover list equals the accepted set; schema validity; the boundary tests in every version;
the new cases fail on the unchanged source.
