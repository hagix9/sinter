---
title: Documentation WebMCP
description: Read-only documentation lookup tools exposed by this site via WebMCP.
---

This documentation site optionally exposes a small set of **read-only
documentation lookup tools** over [WebMCP](https://webmcp.org/) — a browser
API that lets AI agents and agent-enabled browsers call tools hosted by a web
page. These tools are for **documentation only**: they look up reference
material and never execute Sinter, never connect to targets, and never change
anything. Every tool is registered with the WebMCP annotation
`readOnlyHint: true`.

## Availability

The tools are registered only when the browsing environment supports WebMCP
(the `document.modelContext` / `navigator.modelContext` API). In browsers or
clients without it, nothing is registered and the site works as plain
documentation — no action is needed.

The **WebMCP Ready** badge on the top page means only this: the site offers
the tools below to a client that supports WebMCP. The browser or the AI agent
must support WebMCP itself, and WebMCP is still a draft whose details can
change. Whether a client finds the tools, and whether an AI uses them for an
answer, is decided by that client and its settings; it is not guaranteed.

## How to use

1. Open any page of this site in a browser or AI agent that supports WebMCP,
   with that feature turned on if the client has a setting for it.
2. Ask your question as usual, for example "Does Sinter support Rocky Linux
   10?" or "Which parameters does the `file` resource take?". To be explicit,
   name a tool from the table below.
3. Check the answer against the page whose URL the tool returns.

Without such a client, use the site search and the pages as usual, or read
the JSON named below directly.

## Tools

| Tool | Purpose |
|------|---------|
| `sinter_search_docs` | Free-text search over the documentation index; returns page titles, URLs, and summaries. |
| `sinter_list_resources` | Lists all documented recipe resource types with one-line summaries and doc URLs. Types that are on `main` but not in the latest release are marked `UNRELEASED` in their summaries. |
| `sinter_get_resource` | Full parameter reference for one built-in resource type: any of the 24 types `sinter_list_resources` lists (the [Resource Reference](/en/reference/resources/) types; Resource Plugin types are not included). |
| `sinter_get_compatibility` | Supported-platform matrix, acceptance reference (with the last release in which the platform was tested), and managed-target requirements. |
| `sinter_get_installation` | Installation steps for a platform (`linux-x86_64` or `source`; old Ubuntu/Rocky identifiers remain aliases). |

The same machine-readable data is also served directly as JSON at
`/webmcp/en.json` and `/webmcp/ja.json`.

## Locales

Every tool accepts an optional `locale` input: `en` or `ja`. When omitted,
the locale is detected from the page currently being viewed
(`/ja/...` → `ja`, otherwise `en`). An invalid locale fails cleanly
with the supported locales listed, and if a localized payload is unavailable
the tools fall back to the English data rather than failing.

## Scope

This is a **documentation-site feature only**. Sinter's own read-only MCP
server (`sinter mcp`) is a separate, explicitly documented feature: see
[Core MCP](/en/reference/mcp/).

**Not supported through WebMCP:** the tools only read this documentation.
They cannot run `sinter discover`, collect, decrypt or restore secrets, or
read an encrypted collection artifact. Encrypted collection and restore
(`sinter discover --secrets`, `sinter secrets inspect` and `restore-recipe`,
v1.18.0+) are local CLI commands run by an administrator on the
controller; they are not available through Documentation WebMCP, Core MCP,
`sinter serve` or the tunnel (see
[Migration and recovery](/en/guides/migration/)).
