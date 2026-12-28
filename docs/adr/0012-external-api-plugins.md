# ADR 0012: External HTTPS API operations for third-party Resource Plugins

- **Stage 2a (reading) accepted** (Owner, 2026-12-26, v1.25.0: B-1, B-3, B-4 and
  B-5 of `docs/design/v1.25.0/external-api-stage2.md`; Cloudflare, reading only, as
  a cargo feature that is off by default). Implemented as DESIGN §77; not yet
  independently audited. Writing, AWS in the product and any contact with a real
  service stay unapproved.
- **Writing to an AWS Emulator on the same machine accepted** (Owner, 2026-12-27, v1.25.0
  R2), S3 buckets only, in a build of its own (cargo feature `api-emulator-write`, off by
  default). Implemented as DESIGN §77.9, design `docs/design/v1.25.0/r2-cloud.md`; not yet
  independently audited. The emulator is not AWS: AWS stays unapproved, as does every
  write to a real service.
- Status: **Accepted for Stage 1 only** (Owner, 2026-12-23, v1.22.0 Phase 3-A:
  OD-X1, X3, X5 and X7). Stage 1 reads, checks, describes, installs and
  verifies format-2 files and sends nothing. **Stages 2-4 stay Proposed**: the
  trust boundary "Sinter sends authenticated HTTPS requests that plugin data
  describes" needs an independent audit of this record and of the companion
  design, and the open Owner decisions OD-X2, X4, X6 and X8 (§7,
  `docs/design/v1.22.0/external-api-stage2-readiness.md`).
- Files of Stage 1: `docs/design/v1.22.0/external-api-stage1-spec.md`
  (normative where it differs from §4 or the design).
- Date: 2026-12-21
- Supersedes: nothing. If accepted, it amends ADR 0009 §2.1 (no translation
  of cloud resources into plugin data) and §2.2 (provider code in plugins) as
  §5 states, narrows ADR 0011 OD-G6 (third-party plugins are format 1 only)
  for one new catalog kind, and adds one Core capability under ADR 0008
  decision 2 ("Core grows by generic capabilities"). Everything else in
  ADR 0005, 0006, 0008, 0009, 0010 and 0011 stays in force.
- Related: DESIGN §38 (Resource Plugins), §43 (connection risk); ADR 0005
  (approved execution), ADR 0006 (providers, emulator boundary), ADR 0008
  (data-only plugin platform), ADR 0009 (AWS, mutation retry rule), ADR 0011
  (third-party plugins); `docs/design/v1.18.0/provider-execution-model.md`
  §8; register §51.1 (short-lived AWS credentials), §60.2 (TP-1…TP-4), §62.3.
- Companion design: `docs/design/v1.22.0/external-api-plugins.md` (options,
  schema draft, threat model, dependency comparison, contract test plan,
  examples).
- Decision document for the Owner (2026-12-23): `docs/design/v1.22.0/external-api-approval-package.md`
  (proposed rules for §9, a recommendation for each OD-X, sizes, tests).

## 要約（日本語）

第三者プラグインで AWS や Cloudflare のような HTTPS API の資源を管理したい。
今の第三者プラグイン（format 1）は、対象ホストの `/usr/bin`・`/usr/sbin` 直下の
許可されたプログラムを固定 argv と型付き operand（`ident`、`port_spec`、
`port_single`、`enum`、`ifname`、`cidr`、`ifaddr`）で動かすだけで、外部 API を
**安全かつ公式に**扱う共通の仕組みがない（対象ホストに置いた CLI を経由する
形は書けるが、認証情報・アカウント・応答の分類を Sinter が扱えない）。

提案は **案 A：コントローラ側で Core が実行する宣言型の HTTPS 操作クラス**。
プラグインはデータのまま（コード・プログラム・任意 URL を持たない）。カタログに
固定のホスト・メソッド・パステンプレート・型付き slot・状態コード表・応答からの
値の抽出を書き、Core の固定 HTTPS クライアント（TLS 検証必須、リダイレクト・
プロキシなし、DNS の結果を検査して固定）が送る。認証（Bearer、AWS SigV4 と
STS AssumeRole / AssumeRoleWithWebIdentity）はコントローラ側の認証プロファイル
にだけあり、プラグインからは見えない。plan・audit は observe 操作だけを送り、
mutate 操作は既存の mutation permit を持つ apply だけが送る。承認は送る API
要求そのもの（メソッド、ホスト、パス、本文の digest、アカウント、リージョン、
ゾーン）に結び付け、apply で再計算して一致しなければ送らない。結果が不明な
mutate は再送せず Indeterminate にする。

provider crate（ADR 0006/0009、案 B）は本体の版に縛られて独立開発に向かず、
外部プロセス（案 C）は第三者コードをコントローラの権限で動かすので退ける。
推奨依存は `ureq` 3 + `rustls` 0.23（`ring`）+ `webpki-roots`（新規 13 crate と
重複 1、最小プログラムで約 +1.4 MB、既定 off の機能として）。独立監査と
Owner 判断（§7）の後でなければ製品実装しない。

**Owner の判断に必要な内容は `docs/design/v1.22.0/external-api-approval-package.md` に 1 つにまとめた（2026-12-23）。** §9 の 8 点の規則案と OD-X1〜X8 の推奨・理由・採否の結果・未検証事項はそこにある。2026-12-23 に段階 1（形式の検査だけで、何も送信しない）が承認された。段階 2 以降は未承認である。

§9（P1-F04）に、設計を固める前に決める 8 点（状態コードと本文による成功判定、読み取りの保証、POST による読み取り、エンドポイント・認証情報・アカウント・リージョンの結び付け、承認した操作と実際の要求の一致、結果不明時の再送禁止、認証情報の漏えい防止、既存プラグインとの互換）を、現在の案・未決事項・閉じるための証拠として整理した。どれも未決定・未実装で、この節は信頼境界を承認しない。

## 1. Question

Third-party authors want Resource Plugins that manage resources behind
HTTPS APIs (first targets: Cloudflare zone settings, AWS S3 buckets and SQS
queues), distributed and updated independently of Sinter releases
(register §62.3). What is the smallest Core change that lets Sinter run such
operations safely, keeps plugins data-only and keeps format 1 working?

## 2. Context: what format 1 can and cannot do (corrected, P0-F02)

Verified in code at `2b271e6e` (companion design §1 has the line references):

- A catalog operation runs `program` (directly under `/usr/bin/` or
  `/usr/sbin/`, not in a fixed denylist that includes shells, interpreters,
  `curl`, `wget`, `nc`, `socat`, `ssh`) with a fixed `argv` on the **target**
  (over SSH, or locally for a local target), with the environment `PATH`,
  `LANG`, `LC_ALL`, `HOME` and no standard input.
- Field kinds of format-1 types are `ident`, `port_spec`, `port_single`,
  `enum`, `ifname`, `cidr` and `ifaddr`; slot classes are `ident`,
  `port_spec`, `ifname`, `cidr` and `ifaddr`. Only an `enum` field can be a
  facet's wanted value (`want = "field:<name>"`).
- Observation reads the exit status and, optionally, the whole trimmed
  standard output against a closed template map; standard error is never
  read.

So external communication is **not impossible**: a catalog may run a
permitted program that itself talks to an API (for example a cloud CLI
installed under `/usr/bin` on the target). What is missing is a **common,
official and safe mechanism** for HTTPS API operations: Sinter cannot see
or bind the endpoint, account or region; it has no way to hand a credential
to the program except files the program reads by itself; argv would expose
secrets; exit codes of CLIs do not separate "absent", "forbidden" and
"throttled"; and values other than closed states cannot be compared.

## 3. Options

| # | Option | Independent of Sinter releases | Trust boundary | Core change | Verdict |
|---|---|---|---|---|---|
| A | **Declarative HTTPS operation class** in a catalog, run by Core on the controller | yes (data package, signed as today) | unchanged in kind: data only; Core owns transport, auth and classification | medium: HTTPS client, two auth schemes, JSON/XML extraction, a few field kinds | **Adopt (proposed)** |
| B | Provider crate per service (ADR 0006 §3.2, ADR 0009 §2.2) | no (service code ships with Sinter) | strong (reviewed Rust per service) | large per service | Keep for first-party deep integrations; not the third-party mechanism |
| C | External-process provider (plugin ships an executable, JSON protocol) | yes | **broken**: third-party code runs as the controller user, which can read SSH keys, the agent, approval keys and secrets (ADR 0008 D5) | small | **Reject** |
| D | Status quo: a target-side CLI through format 1 | yes | unchanged | none | PoC only; not a supported way (§2) |

## 4. Decision (proposed)

1. **Plugins stay data.** A new catalog kind declares HTTPS operations:
   fixed host set, method, path template with typed whole-segment slots,
   query, a closed set of headers, a body template (JSON, or a literal XML
   template), a status map, an error-code map and value extraction (JSON
   Pointer, or a minimal XML element path). No URL, host, scheme, port,
   header name, credential or program comes from a recipe value.
2. **Core runs it on the controller**, through one HTTPS client that only
   Core constructs: HTTPS on port 443 only, certificate verification always
   on, no redirects, no proxies (environment ignored), no compression, no
   cookies, HTTP/1.1, bounded response size and time. The host must be in
   the catalog's host set and in the API profile's host set; every resolved
   address must be a global unicast address and is the only address
   connected to (no re-resolution).
3. **A separate execution domain.** An API resource runs against a named
   **API profile** (controller-side), never against an SSH or local target
   and never falling back to one (ADR 0009 §2.1 rule, extended). A run is
   either host resources or API resources, not both (first version).
4. **Credentials live only in Core.** Auth profiles (`bearer` from the
   existing age secret store; `aws-sigv4` from STS `AssumeRole` or
   `AssumeRoleWithWebIdentity` with an OIDC token file; a long-lived static
   key only when explicitly allowed) are referenced by name. Core adds the
   `Authorization` (or SigV4) headers only to requests whose host is in the
   profile's host set. Credentials are short-lived, kept in memory
   (zeroized), refreshed before expiry, never logged, never in plan, audit,
   approval records, evidence, errors or argv. STS endpoints are Core-owned
   and cannot be named by a catalog.
5. **Structural observe/mutate separation is kept.** Plan and audit build
   only observe calls (no permit); mutate calls need the `MutationPermit`
   (apply only). Observe methods are `GET`/`HEAD`; `POST` reads (AWS JSON
   protocol) are allowed only when the operation declares it and the user
   attests it at install, like any observe operation today.
6. **Approval content equals the API operations sent.** Every mutate call is
   rendered before approval into a canonical request record (profile,
   account, region, host, method, path, query, body SHA-256, operation
   definition digest); the approval binds their digest, and apply renders
   again and refuses before sending if any record differs. Mutate grants
   (L3) keep binding to the operation definition digest, which now covers
   host, method, path, headers and body templates.
7. **Unknown outcomes are never re-sent.** A mutate request whose outcome
   is unknown (timeout or connection loss after sending, 3xx, 5xx, 429, an
   unreadable or oversized response, a 2xx whose body fails the success
   predicate, or any 4xx the catalog does not list as `rejected`) is
   Indeterminate; Sinter re-observes for the report, never retries it and
   sends no further mutate request in that run. Only a listed `rejected`
   status or `status:code` is a rejection: failed, not retried. (Corrected
   2026-12-23: the first draft took every unlisted 4xx for a rejection, but
   408, 429 and throttling answers with 400 or 403 do not show that.) A
   failure before the request is sent
   (rule, address check, DNS, connect, TLS handshake) is "not sent". Observe requests
   may retry 429/502/503/504 and connect failures a bounded number of times.
8. **Minimal types.** Reuse the format-2 field kinds of `fields.rs` (`int`,
   `bool`, `name`), add a bounded `text` kind and a lowercase-hex `hex`
   kind for service ids (no `list`, `map` or secret fields in the first
   version); `want =
   "field:<name>"` extends to scalar fields compared with an extracted value
   ("value facets"). No maps, no outputs across resources in the first
   version.
9. **Distribution and trust are reused unchanged**: signed package,
   `third-party.toml`, L1/L2/L3, `def_sha256`, `--keep-mutate`, revoke,
   rotate, tombstones. Install and describe show every host and every
   method/path. MCP, the tunnel, `serve` and the runner refuse API plugins.
10. **Compatibility.** Format-1 catalogs and plugins are unchanged. The new
    catalog kind uses a format value that older Sinter refuses before
    anything runs (exit 2; run against today's build, approval package §4).
    `requires_core` is a second check for Sinter versions that know the kind
    but not the capability: today's third-party path is format 1 only and
    refuses before it reads `requires_core`.
11. **Not a generic HTTP mechanism.** No arbitrary URL, host, header,
    method, scheme, port or program; no request whose target a recipe value
    can choose beyond typed path segments and allow-listed scope values.
12. **Dependency (OD-X2):** `ureq` 3 (no default features) with `rustls`
    0.23 (`ring` provider) and `webpki-roots`, plus `roxmltree` for XML,
    behind a cargo feature that is off by default until audit and
    acceptance. JSON uses the existing `serde_json`; SigV4 uses the existing
    HMAC-SHA256 (`risk::approval::hmac_sha256`) and `sha2`.

## 5. Changes to earlier decisions (if accepted)

- ADR 0009 §2.1 says an `aws.*` resource is never turned into "a plugin
  command". API operations of this ADR are not commands: nothing runs on a
  host. They are plugin-described API requests, executed by Core with the
  same guard properties §2.4–§2.5 require (closed operation set per
  catalog, read-only client in plan/audit, no blind retry of mutations).
  The ADR 0006/0009 provider crate stays possible for first-party work.
- ADR 0009 §2.2 rejected "provider code in plugins". This ADR adds no code
  to plugins.
- ADR 0011 OD-G6 (format 1 only) is narrowed for the new catalog kind and
  the plugin capability it needs; validators, expansion, publication and
  sensitive slots stay unavailable to third parties.
- ADR 0008 D5 (external processes) stays rejected.

## 6. Consequences

- One new trust boundary: the controller makes outbound authenticated
  HTTPS requests. It needs its own threat model (design §6), tests against a
  mock HTTPS server for every threat (design §8), an independent audit, and
  later a real-service acceptance with Owner approval (cost, accounts).
- New dependencies (13 new crates and 1 semver-duplicate for the HTTPS
  stack, 1 for XML) and a binary size increase of about 1.4 MB measured on a
  minimal program (design §7).
- The plugin repositories (Cloudflare, AWS) can write catalogs and contract
  tests against the draft schema before Core implements execution.
- Limits stay: no pagination beyond one page, no outputs to other
  resources, no virtual-hosted S3 addressing, no async waiters beyond a
  bounded re-observe; these are documented and refused, not emulated.

## 7. Owner decisions required

Decided 2026-12-23 (Stage 1): **OD-X1** option A adopted; **OD-X3** catalog
`format = 2` with `transport = "https"`; **OD-X5** `POST` reads admitted under
an explicit contract, where neither the HTTP method nor the author's own
statement counts as proof of a safe read; **OD-X7** `aws` and `cloudflare`
reserved. Open for the next stage: OD-X2, OD-X4, OD-X6, OD-X8.

| Id | Decision |
|---|---|
| OD-X1 | Adopt option A as the mechanism for third-party API plugins (and keep option B for first-party only), amending ADR 0009 §2.1/§2.2 and ADR 0011 OD-G6 as §5 says. |
| OD-X2 | Add the HTTPS/TLS dependencies of §4.12; feature off by default until audit and acceptance; whether it becomes default later. |
| OD-X3 | Name and number of the new catalog kind (the plugin file format 2 of first-party plugins already exists; the catalog file format is a separate counter). |
| OD-X4 | Root store: compiled-in `webpki-roots` (proposed) or the OS store. |
| OD-X5 | Whether `POST` reads (AWS JSON protocol) are admitted with explicit attestation, or AWS waits for a first-party design. |
| OD-X6 | Whether a long-lived static AWS key is allowed at all (proposed: refused unless the profile sets an explicit opt-in, shown on every run). |
| OD-X7 | Plugin ids and namespaces: `aws` and `cloudflare` as third-party ids would collide with ADR 0006 `aws.*` provider types; reserve them or not. |
| OD-X8 | Real Cloudflare / AWS acceptance: timing, accounts, budget, credentials handling (paid; separate approval). |

## 8. Verification required before this ADR is called implemented

- Independent audit of this ADR, the design and the threat model.
- Core tests of design §8 (verifier, rendering, network policy, auth,
  execution semantics, approval binding, redaction, compatibility) against
  an in-process mock HTTPS server, every negative test included.
- Dependency review by the existing advisory procedure (lockfile diff,
  licences, `unsafe`, `build.rs`).
- Real-service acceptance only after OD-X8.

## 9. Points to settle before the design is fixed (P1-F04)

Added 2026-12-21 after the Phase 1 audit. Nothing here is decided or
implemented: each row states the current proposal, what is still open and
the evidence that would close it. **2026-12-23:** concrete proposed rules
and tests for all eight points are in `docs/design/v1.22.0/external-api-approval-package.md` §3; where they differ from the
"Current proposal" column below, that document is the newer proposal. The trust boundary stays unapproved until
the independent audit of this ADR and the Owner decisions of §7; no product
code follows from this section.

| # | Point | Current proposal | Still open | Closed by |
|---|---|---|---|---|
| F04-1 | Success is judged by HTTP status **and** body | §4.1 status map and error-code map; §4.7 outcome classes | A 2xx whose body is an API error (Cloudflare `success: false`, an AWS error document in a 200) must not count as success. Proposal: an operation declares a body success predicate (JSON Pointer equals literal, or XML element absent); without it, a 2xx with a body that does not parse as the declared format is Indeterminate for mutate and an error for observe. | Mock-server tests: 2xx + error body, 2xx + unparseable body, 2xx + empty body, for observe and mutate. |
| F04-2 | What "read" guarantees | §4.5 observe methods `GET`/`HEAD`; observe built without permit | The guarantee is structural (no permit, no mutate operation reachable), not a promise of the remote API. Record per operation `observe_safe = "method"` (GET/HEAD) or `"attested"` (POST read); plan and audit report which kind each call was. A remote side effect of a GET is outside what Sinter can prove and is stated as a limit. | Test that plan/audit cannot send a mutate request (structure plus the run-time permit check; `MutationPermit` is not a compile-time proof, corrected 2026-12-23); report shows the observe kind. |
| F04-3 | `POST` reads (AWS JSON protocol) | §4.5: allowed only when declared and attested at install (OD-X5) | Whether to allow them at all is the Owner decision OD-X5. If allowed: an allow-list of action names per catalog, the action appears in install/describe, a POST read is never retried after the request was sent, and its body is bound like a mutate body in the evidence. If refused: AWS JSON services wait for a first-party design. | OD-X5; then tests that an unlisted action is refused before sending. |
| F04-4 | Binding of endpoint, credential, account and region | §4.2 host sets; §4.4 auth profiles by name; §4.6 canonical request record | The account/zone/region of the profile must be checked against what the credential actually is before any mutate: AWS `sts:GetCallerIdentity` account equals the profile's account; Cloudflare token verify scope covers the zone; the SigV4 signing region equals the region in the host name. A mismatch refuses before sending. The checks themselves are observe calls with the same client rules. | Mock tests: wrong account, wrong zone, region/host mismatch, each refused before any mutate request. |
| F04-5 | The approved operation equals the request sent | §4.6 canonical request record digest, re-rendered at apply | The record must also cover the resolved address family policy, the auth profile name and the credential identity checked in F04-4 (not the secret), so that a changed profile or credential invalidates the approval. Requests that depend on an observed value (an id read at apply) must be pinned in the approval or refused. | Tests: each record field changed between approval and apply refuses before sending; an unpinned observed id refuses. |
| F04-6 | No resend when the outcome is unknown | §4.7: Indeterminate, re-observe for the report only | The client must not retry at the transport level either (no automatic retry inside the HTTP library; connection reuse never replays a sent request). An Indeterminate mutate blocks further mutates of that run (2026-12-23: the whole run, not only the same resource). | Mock tests: timeout after send, connection reset after send, 5xx, 429, oversized body: exactly one request each, Indeterminate. |
| F04-7 | Credentials never leak | §4.4: memory only, zeroized, never in plan/audit/approval/evidence/errors/argv; auth headers only to hosts of the profile | Add: no credential in HTTP library debug logs (logging off and not configurable); redirect-free client so no header can follow a 3xx; response bodies echoed by an API (some echo the request) pass the existing redaction before any output; a canary token test across every output channel. | Canary tests over stdout, stderr, JSON, evidence and error paths; a mock that echoes headers. |
| F04-8 | Compatibility with existing plugins | §4.9, §4.10: format 1 unchanged; new catalog kind refused by older Sinter | Installed format-1 and first-party plugins must keep their digests, grants and behaviour byte for byte; an API plugin must not be loadable through any format-1 path. The `aws` / `cloudflare` id question is OD-X7. | Existing plugin test suites unchanged and passing; a format-1 loader refusal test for the new kind; OD-X7. |
