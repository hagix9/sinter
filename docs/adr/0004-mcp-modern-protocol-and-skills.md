# ADR 0004: MCP 2026-07-28 (dual-era), MCP Skills, and the external Skills registry

- Status: **Implemented on the v1.17.0 development line (Phase 1 and 1b,
  independent audits GO 2026-12-01), not released.** §6 records how the
  implementation differs from §3 (the Phase 1 re-scope, audit M-4) and is
  the authoritative text where the two differ; the conformance matrix is
  `docs/design/v1.17.0/mcp-conformance.md`. Earlier status: Proposed —
  design only.
- Date: 2026-11-30
- Baseline: Sinter `92f216e7` (v1.16.0 + RUSTSEC-2026-0620 exception).
- Related: ADR 0002 (tunnel; §19 Skills idea), ADR 0003 (tunnel apply threat
  model), ADR 0005 (tunnel apply W1/W2), ADR 0006 (providers, AWS),
  DESIGN §41, §43.4, §64.
- Research evidence (read-only web research, 2026-11-30):
  `audit-artifacts/v1.17.0-design-2026-11-30/research/A-mcp-skills.md`,
  `G-aws-agent-toolkit.md`. Every external fact below carries the status the
  source gives it; nothing marked Beta, Draft or Proposal is treated as final.

## 1. Question

1. Which MCP protocol revision should Sinter speak, without breaking the
   clients that work today (ChatGPT through the Secure MCP Tunnel, older
   Claude/Codex builds)?
2. How should Sinter publish Skills (its own, administrator Skills, and
   external Skills such as AWS's official Agent Toolkit Skills) through the
   MCP Skills extension, so that an AI client can look up correct procedures
   when it needs them — without Skills ever granting authority?

## 2. Facts (status as stated by the sources)

### 2.1 Protocol revisions

| Revision | Status | Relevance |
|---|---|---|
| `2025-03-26` | Final (past) | What `sinter mcp` answers today (`src/mcp.rs:45`) |
| `2025-06-18` | Final (past) | Removed JSON-RPC batching; structured tool output; OAuth resource-server profile; elicitation |
| `2025-11-25` | Final (past); **last legacy (initialize-based) revision** | URL-mode elicitation; Tasks (experimental, in core); CIMD |
| `2026-07-28` | **Current** | Stateless: no `initialize`, no sessions; per-request `_meta`; mandatory `server/discover`; `resultType`; MRTR replaces server-initiated requests; SSE resumability removed; Tasks moved to an extension; Sampling/Roots/Logging deprecated |
| `draft` | Draft | Minor changes only; not adopted |

### 2.2 Difference table: Sinter today vs Current

| Area | Sinter today (`src/mcp.rs`) | 2026-07-28 (Current) | Plan |
|---|---|---|---|
| Handshake | `initialize` (no gate: requests accepted without it) | none; `server/discover` mandatory; `_meta` `io.modelcontextprotocol/protocolVersion` + `clientCapabilities` required on every request | **Dual-era**: keep legacy path byte-compatible; add modern path selected per request |
| Batching | accepted (`:1146`) | removed since 2025-06-18 | legacy path unchanged (compat); modern path refuses batches |
| `ping` | yes | removed | legacy only |
| Capabilities | `tools` only | `tools`, `resources`, `extensions{...}` | modern: `tools`, `resources`, `extensions.io.modelcontextprotocol/skills` (opt-in) |
| Results | text JSON in `content[0].text` | `resultType` required; `structuredContent` + `outputSchema` available; `ttlMs`/`cacheScope` on discover/list/read | modern: add `resultType`, `structuredContent` (same JSON), cache fields |
| Errors | -32601/-32602 | -32602 for unknown resource (not -32002); -32020/-32021/-32022 partition | modern: follow the partition exactly |
| Progress | none | `_meta.progressToken` + `notifications/progress` on the request's own stream | modern: progress for `sinter_plan_host`/`sinter_audit_host`; never for unrelated runs |
| Cancellation | none | stdio `notifications/cancelled`; cooperative | modern: stop between resources of a read-only run; never interrupts a mutation (none exist on MCP) |
| Long-running work | none (tunnel deadline 120 s, ADR 0002 §12) | `io.modelcontextprotocol/tasks` extension (**Beta**) | not adopted as the mechanism for tunnel apply; ADR 0005 uses durable run records + polling tools; Tasks may wrap them later as opt-in |
| Resumability | n/a | removed (client re-issues) | consistent with ADR 0005: status is always re-read from the run store |
| Elicitation | none | MRTR `InputRequiredResult` | **never an approval** (client-controlled, can be auto-answered); may be used only to collect non-secret parameters |
| Auth | none (stdio child; ADR 0002 §8.4) | OAuth 2.1 profile for HTTP; stdio uses environment credentials | unchanged: stdio only; HTTP listener remains out of scope (FR-047 decision) |
| Transport | stdio (via `tunnel-client` for ChatGPT) | stdio, Streamable HTTP | stdio only |

### 2.3 MCP Skills extension

- SEP-2640 is **Final**; the extension `io.modelcontextprotocol/skills` is at
  stage **Beta** and requires base protocol `2026-07-28` or later. Breaking
  changes are "expected to be rare"; Sinter pins an `ext-skills` commit and
  records it in the release notes.
- Server obligations: declare `resources` and
  `extensions.io.modelcontextprotocol/skills` (`directoryRead` optional) in
  `server/discover`; implement `skills/list` (paginated, entries atomic) and
  `skills/get` (by SKILL.md URI, answers even for unlisted skills); serve every
  file via `resources/read`; optional `resources/directory/read`.
- Entry: `{uri, frontmatter (verbatim), resources: [{uri, digest:
  "sha256:<hex>", size}] | "dynamic"}`; the file list is complete and includes
  `SKILL.md`; limits 512 files and 16 MiB per skill; results carry
  `resultType`, `ttlMs`, `cacheScope`. No version field: any byte change
  changes the manifest and revokes client approval.
- URIs: `skill://<skill-path>/SKILL.md`; the last segment equals
  `frontmatter.name`; identity is (server, URI).
- Client-side rules (not Sinter's to enforce): treat content as untrusted, no
  code execution without per-skill approval, ignore `allowed-tools`, verify
  digests, fetch lazily.

### 2.4 Client support (2026-11-30)

| Client | Modern protocol | Skills extension | Notes |
|---|---|---|---|
| Claude Code | yes (auto negotiation) | public beta (v2.1.331+); needs a 2026-07-28 server; stdio server must start within ~3 s | Tasks supported |
| claude.ai (web) | yes | public beta (plan-dependent) | remote connectors only (Sinter has none) |
| Claude Desktop connectors/extensions | unknown | **not supported** | |
| ChatGPT (developer mode, Secure MCP Tunnel) | not stated | "Partial" in the matrix, but skill import was rolled back in Nov 2026 (status planned) | tunnel relay of `server/discover`/`skills/*` **unverified** |
| OpenAI Codex | not stated | planned | stdio + HTTP |

Server-side support in Sinter is therefore separate from client support: a
Sinter release can implement the extension correctly while ChatGPT, the main
tunnel client, cannot yet use it. Release notes must say so.

## 3. Decision

### 3.1 Dual-era `sinter mcp`

- `sinter mcp` becomes a dual-era server in one process, as the 2026-07-28
  versioning section allows. A request with modern `_meta` is served
  statelessly under 2026-07-28 rules; `initialize` selects legacy semantics for
  the rest of the stdio process, answered exactly as today (`2025-03-26`, eight
  tools, batching accepted). A legacy session never sees `resources`, Skills or
  new tools. (Amended by §6 R-3: the era is chosen per request.)
- `server/discover` is answered; any modern request with missing/mismatched
  `_meta` gets the specified error (-32602 / -32022). Unknown methods keep
  -32601 so that probing clients fall back.
- No HTTP listener, no OAuth: stdio only (unchanged boundary; ADR 0002 §8).
- The eight read-only tools keep their names, schemas and annotations on both
  paths; the modern path adds `structuredContent` with the same JSON.
- MCP type coverage gap (`check_mcp_manifest_authority` refuses 12 newer
  types, `src/mcp.rs:379–520`) is closed for read-only plan/audit in the same phase,
  each type with a boundary test proving no mutating command is sent.
  (Amended by §6 R-2: Phase 1b.)
- Tasks (Beta) and URL elicitation are not adopted in v1.17.0; recorded as
  opt-in candidates.
- Conformance: the official conformance suite / a scripted dual-era client
  test (legacy client, modern client, probing client with fallback) is a phase
  exit criterion. The OpenAI `tunnel-client` relay of modern traffic is a
  real-host verification item (ADR 0002 §14 extended); until verified, the
  tunnel documentation states "legacy protocol only".

### 3.2 Skills served by Sinter

Skills are **reference data**. They never grant a permission, select a target,
approve a change, enable a tool or relax a policy. Every operation an AI
performs after reading a Skill goes through the same tools, plan, approval
(ADR 0005), apply and audit checks as without the Skill.

Sources, in precedence order for display (no silent shadowing: equal names in
different namespaces are both listed under their own namespace):

| Namespace (URI authority) | Content | Origin | Who controls it |
|---|---|---|---|
| `sinter` | Sinter standard Skills, built into the binary | release | Sinter release process |
| `site` | Administrator Skills (organisation policy, constraints) | protected local directory | administrator |
| `ext.<name>` (e.g. `ext.aws`) | External Skills imported and pinned (§3.3) | registry | administrator |

Standard Skills (candidate list; content is generated in part from the code so
it cannot claim unimplemented features — the resource reference is generated
from the model schemas, the AWS operation map from the provider schema):

| Skill | Purpose |
|---|---|
| `sinter-overview` | what Sinter is, the safety model, which tools exist and what they cannot do |
| `sinter-recipe` | recipe format, variables, templates, `when`, `depends_on`, handlers |
| `sinter-bundle` | bundles, nesting, per-host planning, partial runs |
| `sinter-resource-reference` | generated reference of every built-in type and field (en/ja) |
| `sinter-plan` | reading a plan, change/Indeterminate semantics, exit codes |
| `sinter-safe-apply` | the approval workflow (ADR 0005), connection-risk resources, what an AI must never do |
| `sinter-audit` | audit modes, strict audit, drift interpretation |
| `sinter-backup-restore` | what backups are and are not (no automatic restore), recovery procedures |
| `sinter-troubleshooting` | exit codes, SSH/sudo errors, unknown states |
| `sinter-security` | secrets, targets files, trust files, what never to paste into a conversation |
| `sinter-plugin-development` | plugin/catalog format, verification limits, test harness |
| `sinter-aws` | AWS provider resources, profiles, the AWS operation map (§3.4) |
| `sinter-aws-emulator` | emulator mode, its guarantees and its limits (not a substitute for real AWS acceptance) |

Serving rules:

- Built-in Skills are embedded at build time (`build.rs` from
  `skills/builtin/`); their manifest (per-file SHA-256 and size) is computed
  from the exact bytes served and validated with the same rules as imported
  Skills. Each Skill has an English `SKILL.md` and a Japanese
  `references/ja.md`.
- `ttlMs` = long for built-in (content fixed per binary), short for site/ext;
  `cacheScope: "private"` for site/ext (organisation content), `"public"` for
  built-in.
- Pagination: cursor = opaque, HMAC-free index (no authority attached); page
  size ≤ 50 entries.
- `resources/directory/read`: supported (`directoryRead: true`) for all served
  Skills, read from the immutable manifest only.
- Visibility: each Skill has a `scope` set by the administrator:
  `none | local | tunnel`. `sinter mcp` started by `serve` (tunnel) serves only
  `scope = tunnel`; a local stdio client sees `local` and `tunnel`. Built-in
  Skills default to `tunnel`; site and ext default to `none` until published.
- The Skills capability is declared only when the administrator enables it
  (`[skills] enabled = true` in the MCP configuration); default off in the
  first release (Beta extension). (Amended by §6 R-4: `sinter mcp --skills
  local|tunnel`.)

### 3.3 External Skills registry (generic; AWS is the first source)

A local registry managed by `sinter skills` (administrator CLI). It never
updates itself and never contacts the network except in an explicit `fetch`.

| Command | Effect |
|---|---|
| `sinter skills add --git <https-url> --rev <commit-sha> [--path <subdir>] --namespace <ns>` | fetches the exact commit into quarantine under the fetch-time controls below (isolated git, no checkout), validates, writes an immutable snapshot (disabled, scope none) |
| `sinter skills add --dir <path> --namespace <ns>` | **copies** a local directory into an immutable snapshot (offline use, air-gapped import from a reviewed copy); the source directory is never served live |
| `sinter skills list / show <ns>/<name>` | registry contents with source, SHA, digests, license, scope, enabled |
| `sinter skills check-update <ns> [--rev <sha>]` | fetches the candidate into quarantine and prints the file-level diff and new manifest; changes nothing |
| `sinter skills update <ns> --rev <sha>` | promotes a reviewed candidate (interactive `yes` by the administrator); old snapshot kept for rollback |
| `sinter skills enable/disable <ns>[/<name>]` | serving switch |
| `sinter skills scope <ns>[/<name>] none\|local\|tunnel` | publication scope |
| `sinter skills verify` | re-hashes every snapshot against its manifest; fail closed on mismatch |
| `sinter skills remove <ns>` | removes the snapshot (registry record kept in the append-only log) |

Fetch-time controls (Owner decision A-05; apply to every source, AWS
included):

- **Quarantine**: every fetch goes into a fresh directory
  `<registry>/quarantine/<random>/` (0700) on the same filesystem as the
  registry; nothing in quarantine is served; promotion is a rename after
  validation and the administrator's confirmation; failed or abandoned
  quarantines are removed by `sinter skills gc`.
- **Resource limits during the fetch** (defaults, configurable down only):
  wall time 120 s (process group killed at the limit), quarantine size
  64 MiB checked every 250 ms and at the end (fetch killed and quarantine
  removed when exceeded), object count 20,000, then the per-Skill/per-file
  limits below on the selected subtree; free-space precheck (refuse when the
  registry filesystem has less than 1 GiB + the limit free).
- **Git transport and configuration isolation**: the system `git` runs with
  `env -i` plus `PATH=/usr/bin:/bin`, `HOME=<quarantine>/home`,
  `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`,
  `GIT_TERMINAL_PROMPT=0`, `GIT_ASKPASS=/usr/bin/false`,
  `SSH_ASKPASS=/usr/bin/false`, `GIT_ATTR_NOSYSTEM=1`, `GIT_LFS_SKIP_SMUDGE=1`,
  and `-c protocol.allow=never -c protocol.https.allow=always
  -c credential.helper= -c core.hooksPath=/dev/null -c core.fsmonitor=false
  -c submodule.recurse=false -c fetch.recurseSubmodules=false
  -c http.followRedirects=false -c transfer.fsckObjects=true
  -c core.symlinks=false`, `git init --bare --template=` (no templates), a
  memory rlimit on the git process group, and a recorded minimum git version; only `https://`
  URLs are accepted (no `ssh://`, `git://`, `file://`, `ext::`, local paths
  through `--git`; local directories use `add --dir`).
- **No checkout, no filters**: `git init --bare` + `git fetch --depth 1
  <url> <commit-sha>` (the exact SHA; branch or tag names are refused), then
  files are read with `git ls-tree -r -l -z` (sizes checked **before** any
  blob is read: the quarantine cap counts compressed bytes, a blob can expand
  far beyond it) and `git cat-file blob` only; the object count limit is
  checked on the pack index after the fetch. No
  working tree is ever created, so no smudge/clean filters, LFS, hooks,
  attributes or submodules run; the tree entries are validated (mode
  100644/100755 only; 120000 symlinks and 160000 gitlinks refused) before any
  blob is written into the snapshot through the same fd-walk writer.
- **Pinning**: the snapshot records URL, commit SHA, tree SHA, and the
  per-file SHA-256 manifest; `verify` re-hashes; a later fetch of the same SHA
  must produce the same manifest or it is refused.
- **Provenance and license**: LICENSE/NOTICE (and per-Skill `license`) kept
  in the snapshot, listed by `show` and named in each served Skill's origin
  metadata; `origin_label`, URL and SHA shown by
  `show` and carried in served metadata.
- **Activation and updates**: a new namespace starts `enabled = false`,
  `scope = none`; enabling and scoping are explicit administrator commands;
  `check-update` only fetches into quarantine and prints the diff; `update`
  requires interactive confirmation; there is no timer, daemon or automatic
  update path.
- Official sources (AWS Agent Toolkit) get no exception: bundled scripts are
  withheld and never run, the Skills grant nothing, and nothing in them can
  reach real AWS through Sinter (the AWS provider refuses non-emulator modes
  in this development line, ADR 0006).

Storage: `$XDG_DATA_HOME/sinter/skills/<ns>/<sha>/` (0700 dirs, 0400 files),
`registry.toml` (format 1, unknown keys refused), `manifest.json` per snapshot
(`uri`, `sha256`, `size` per file; source URL; commit; fetch time; license
files; NOTICE; `origin_label`), and an append-only hash-chained
`skills-ledger.jsonl` (add, update, enable, scope, remove).

Each namespace entry in `registry.toml` records `manifest_sha256`, the SHA-256
of its snapshot's `manifest.json`, and every read checks the manifest against
it. A registry written before this field existed (development builds of
v1.17.0 only; no release shipped one) is refused with "missing field
`manifest_sha256`" by every `sinter skills` command and by `sinter mcp
--skills`. There is no automatic migration and the digest is never filled in
silently: remove the registry directory and import the namespaces again
(re-review and re-enable them; new imports start disabled with scope `none`).

Validation at import (fail closed; a rejected Skill is not stored):

- Paths: relative, UTF-8, no `..`, no absolute, no NUL/control or look-alike
  confusables in names, max depth 8; **symlinks, hardlinks (nlink>1),
  devices, FIFOs refused**; read with `O_NOFOLLOW` from a directory fd walk
  (same discipline as plugin root protection, DESIGN §38.5).
- Limits: ≤512 files and ≤16 MiB per Skill (extension limits), ≤256 KiB per
  file, ≤ 200 Skills per namespace (configurable down).
- Frontmatter: valid Agent Skills (`name` = directory name, `description`
  ≤1024); unknown top-level keys (e.g. AWS's `version:`) are kept verbatim
  (the extension requires verbatim frontmatter) and reported.
- Secret screening: the project hygiene detector runs over every file; any
  hit, undecodable file, nested encoding or zero-width character fails the
  import (AGENTS hygiene item 11). Findings report file, line and format
  class, never the value.
- License: the snapshot must contain a license file or a `license`
  frontmatter field; LICENSE/NOTICE are kept and served with the Skill;
  missing license → import refused unless the administrator records an
  explicit exception with reason and expiry.
- Executables: files under `scripts/`, files with an executable bit, and any
  `hooks/` or client plugin configuration are stored but **never executed by
  Sinter**, and by default **withheld from publication** (`scripts =
  "withhold"`); `scripts = "publish-as-text"` is an explicit per-namespace
  administrator choice. Skills whose body requires running a bundled script
  are flagged `requires-scripts` in `show` output.

Prompt-injection stance: external Skill text is untrusted input for the model.
Sinter cannot stop a model from following text; it limits what following
the text can do: the MCP tools are read-only or request-only (ADR 0005), there
is no shell tool, targets come from administrator files, and approvals are
outside MCP. Skills are served with `origin_label` metadata
(`_meta.io.modelcontextprotocol.skills/` prefix is reserved; Sinter uses its
own `sinter.dev/origin` key) so clients can show the origin.

### 3.4 AWS official Skills (Agent Toolkit for AWS)

Facts: `aws/agent-toolkit-for-aws` (Apache-2.0) has no tags/releases — pin by
commit SHA only; updates several times a day; Skills are Agent-Skills
compatible (with a non-standard top-level `version`), contain literal AWS CLI
lines and some require bundled Python scripts; AWS delivers them through
ordinary MCP tools of the AWS MCP Server (`aws___retrieve_skill`,
`aws___search_documentation`), not through the Skills extension.

Role split:

| Skills | Role |
|---|---|
| AWS official (`ext.aws`) | AWS semantics, recommended architectures, security and operations knowledge |
| Sinter standard (`sinter`) | how to express a configuration as Sinter recipes/resources and run validate, plan, approval, apply, audit |
| Administrator (`site`) | organisation policy and constraints (allowed regions, tagging, CIDR plans) |

Mapping AWS recommendations to Sinter (the operation map):

- `sinter-aws` contains `references/operation-map.md` (and a JSON twin),
  **generated from the provider schema**: for each AWS operation/CLI command
  a recommendation may contain (`aws ec2 create-vpc`, `CreateVpc`,
  `aws s3api put-bucket-versioning`, ...) it lists the Sinter resource type and
  field that expresses the resulting state, and a status:
  `implemented`, `implemented-emulator-verified`, `not-implemented`,
  `out-of-scope` (imperative, e.g. `run-instances --dry-run` checks,
  waits), or `never` (credentials, IAM escalation patterns).
- The Skill instructs the model: translate the recommended *end state* into
  resources; for a `not-implemented` operation, say so and stop — never
  substitute a shell/CLI call, a `command` resource, or another server's API
  tool. Because the map is generated, an unimplemented resource cannot be
  presented as implemented.
- Verification/wait steps in AWS Skills map to Sinter's own plan/audit
  (observe), not to executed CLI calls.

Relationship to the AWS MCP Server (comparison):

| Option | Description | Pros | Cons | Decision |
|---|---|---|---|---|
| (i) Side by side | client connects to Sinter MCP and AWS MCP Server / Knowledge MCP | zero work; always current | not reproducible; AWS API tools (`aws___run_script`) bypass Sinter's plan/approval if configured with credentials | **Documented only as knowledge-only**: Knowledge MCP (no credentials) or AMS with `--read-only` and an IAM/SCP deny on `aws:ViaAWSMCPService`; never with write credentials next to Sinter |
| (ii) Import pinned | `sinter skills add --git https://github.com/aws/agent-toolkit-for-aws --rev <sha> --path skills --namespace aws` | reproducible, offline, auditable, served via the Skills extension with Sinter-computed digests, operation map stable against the pinned SHA | LICENSE/NOTICE handling; drift from upstream; scripts withheld | **Default** |
| (iii) Relay | Sinter proxies allow-listed `retrieve_skill`/`search_documentation` | one entry point | new outbound network path, rate limits, no upstream digests, AWS site terms | **Not in v1.17.0**; recorded as a later opt-in. API-executing tools are never relayed. |

The emulator integration scenario that uses pinned AWS Skills is in
`docs/design/v1.17.0/aws-provider-and-emulator.md` §6.

## 4. Threats specific to Skills (in addition to ADR 0003 T1–T9)

| # | Threat | Control |
|---|---|---|
| S1 | Skill text instructs the model to run commands / bypass approval | tools offer no such path; approvals outside MCP (ADR 0005); Skill content grants nothing |
| S2 | Malicious or compromised upstream update | pin by SHA; no auto-update; diff review; ledger; `verify` |
| S3 | Path traversal / symlink escape at import or serve | fd-walk, `O_NOFOLLOW`, refuse links/devices; serve only manifest URIs |
| S4 | Secret embedded in a Skill | import-time screening fail closed; site Skills screened on every `verify` |
| S5 | Name collision / shadowing (`sinter-safe-apply` from an external namespace) | namespaces as URI authority; `sinter` namespace reserved; collisions listed, never merged |
| S6 | Oversized/zip-bomb content | per-file and per-Skill limits; no archive extraction except git checkout into quarantine with size accounting |
| S7 | Leakage of site policy through the tunnel | scope default `none`; tunnel serves `scope = tunnel` only |
| S8 | Skill claims a resource is implemented | operation map and resource reference generated from code |
| S9 | Bundled scripts executed by a client | withheld by default; `requires-scripts` flag; documentation |

## 5. Consequences

- Phase 1 of the roadmap implements §3.1–§3.3 (dual-era, built-in Skills,
  registry with local-dir import; git import behind an explicit command).
  §3.4's operation map lands with the AWS provider (Phase 6).
- The tunnel path keeps working on the legacy protocol whatever ChatGPT does;
  Skills become useful to Claude Code immediately and to ChatGPT when OpenAI
  ships client support.
- Independent review boundary: the dual-era dispatcher, the registry import
  validator and the scope filter.

## 6. Implementation record and re-scope (2026-12-01; audit M-4, NV-1)

The Phase 1 implementation (`8b4ff2a8` and later) changed the approved
Phase 1 row of `docs/design/v1.17.0/README.md` and parts of §3. This section
records each change in one place so that it can be reviewed against one
text. It does not claim an Owner decision: the Owner's acceptance of the
re-scope is not recorded in the repository and is requested in the v1.17.0
release review.

| # | Approved text | Implemented | Status |
|---|---|---|---|
| R-1 | Phase 1: "progress + cancellation for read-only tools" | coarse progress (`started`, `finished`) for `tools/call` with a `progressToken`; `notifications/cancelled` accepted with no effect, because requests are processed one at a time | implemented as described; README row updated by `8b4ff2a8` |
| R-2 | §3.1: the MCP type-coverage gap is closed "in the same phase" | moved to Phase 1b; 6 types offered (`nm_connection`, `dnf_repository`, `dnf_module`, `sysctl`, `timezone`, `locale`), 6 still refused with a reason (`systemd_timer`, `file_merge`, `crypto_policy`, `hostname`, `kernel_module`, `tuned`) | done before the release (REAUDIT2-PHASE1B GO) |
| R-3 | §3.1: "`initialize` selects legacy semantics for the rest of the stdio process" | the era is chosen per request: modern `_meta` → modern, everything else (including `initialize`) → legacy; a modern request after `initialize` is still served as modern. The 2026-07-28 text allows a dual-era server to serve both eras concurrently in one process. A legacy request never sees `resources`, Skills or new tools (unchanged) | amended (audit L-1) |
| R-4 | §3.2: Skills enabled by `[skills] enabled = true` in the MCP configuration | `sinter mcp --skills local\|tunnel` (the audience is the trust boundary); `sinter serve` accepts `[mcp] skills = "tunnel"\|"none"` only and passes `--skills tunnel` (audit M-3) | amended |
| R-5 | §3.2: `ttlMs` long for built-in, short for site/ext | 1 h for every result | open (audit L-2) |
| R-6 | §3.1: "the official conformance suite / a scripted dual-era client test" is a phase exit criterion | `tests/mcp_conformance.rs`: legacy, modern and probing client programs, the Skills host behaviour, error codes and the method boundary, written from the specification text (`mcp-conformance.md` §2). The official MCP conformance tooling was not run | scripted client tests done (NV-1); official tooling NOT VERIFIED |
| R-7 | §3.3 storage `<ns>/<sha>/`; manifest with fetch time, license, `origin_label`; "a later fetch of the same SHA must produce the same manifest" | `snapshots/<ns>/<random>/`, manifest bound by `manifest_sha256` in `registry.toml`; the other fields and the re-fetch comparison are not implemented | open (audit L-4) |
| R-8 | §2.3: Sinter pins an `ext-skills` commit | not pinned yet; the matrix names the specification pages compared | at release (release notes) |
| R-10 | §3.3: `sinter skills add --git … --namespace <ns>`; `enable/disable/scope <ns>[/<name>]` | the namespace is positional (`sinter skills add <ns> --dir DIR` or `--git URL --rev SHA [--path SUBDIR]`); `enable`, `disable` and `scope` act on a whole namespace (no per-Skill switch) | amended; per-Skill switches not implemented |
| R-9 | malformed JSON-RPC (not an object, no string `method`) | `-32600` on both eras (before: no answer, or `-32601`); a modern request with a `null` id → `-32600` | changed with the conformance suite; valid requests unchanged |
