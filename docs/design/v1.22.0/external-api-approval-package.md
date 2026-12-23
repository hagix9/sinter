# 外部 HTTPS API プラグイン：Owner 判断資料（ADR 0012）

Status: **Stage 1 approved by the Owner on 2026-12-23 (OD-X1, X3, X5, X7); everything else is PROPOSED.**
The files of Stage 1 are specified in [external-api-stage1-spec.md](external-api-stage1-spec.md); the open
decisions are updated in [external-api-stage2-readiness.md](external-api-stage2-readiness.md). The text below is
kept as it was presented (v1.22.0 Phase 2-D-R1). This is the one decision document for
[ADR 0012](../../adr/0012-external-api-plugins.md); details are in the
[design](external-api-plugins.md). Where they differ, this document is the
newer proposal. No code in `src/` and no dependency changed with it.

## 1. 要約（日本語）

**お願いしたい判断**：Sinter 本体に「第三者プラグインが書いた HTTPS API 操作を、
Core が決まった規則で送る」共通の仕組みを 1 つ加えてよいか（OD-X1）。AWS や
Cloudflare 固有の処理は本体に入れない。

**推奨**：条件付きで承認する。最初に承認するのは「形式の検査だけで何も送信しない
段階 1」とし、送信する段階 2 以降は、この文書と脅威モデルの独立監査の後にする。

| ID | 判断すること | 推奨 |
|---|---|---|
| OD-X1 | 宣言型の HTTPS 操作（案 A）を採用するか | **採用** |
| OD-X2 | HTTPS/TLS の依存を加えるか | **加える。監査と受入が済むまで既定では無効** |
| OD-X3 | 新しいカタログ形式の番号と名前 | **catalog `format = 2` + `transport = "https"`** |
| OD-X4 | ルート証明書の置き場所 | **組み込み（`webpki-roots`）** |
| OD-X5 | POST による読み取り（AWS SQS など）を認めるか | **操作名の一覧と利用者の表明を条件に認める** |
| OD-X6 | 長期の静的 AWS キーを認めるか | **既定は拒否。明示した場合だけ、毎回警告して使う** |
| OD-X7 | プラグイン ID `aws`・`cloudflare` を予約するか | **予約する** |
| OD-X8 | 実際の AWS・Cloudflare での受入試験 | **今は承認しない。段階 3 の後に費用を示して別に依頼** |

**承認しない場合**：第三者プラグインは今の形式 1（対象ホスト上のプログラムを動かす
もの）のままで、既存の機能には影響しない。2 つのプラグイン用リポジトリは仕様と
模擬試験だけの状態で残る。

**確かめたこと**：規則案は 2 つのプラグイン用リポジトリの参照モデル（試験用の
Python）と模擬サーバーで試し、今の Sinter が新形式を実行前に拒否することは実際の
バイナリで確かめた。**確かめていないこと**：Core での実装、実際の AWS・Cloudflare の
応答、Linux でのバイナリの増加量、独立監査（§8）。

## 2. Who owns what

| Common API (Core, once) | Plugin (data, per service) |
|---|---|
| HTTPS client, TLS, address policy, limits | Host names, methods, path/query/body templates |
| Auth schemes `bearer` and `aws-sigv4`, STS, credential memory | Which scheme and AWS service name it needs |
| Outcome classes, no re-send, halt, re-observe | Status map, `success`, `rejected`, `absent` lists |
| Identity check execution and enforcement | Which observe operation answers "who am I" |
| Plan, approval digest, audit, redaction | Resource types, fields, facets |
| Signature, trust, install, permit, revoke | Its version, its tests, its release date |

**Test of the separation:** a new service that uses `bearer` or `aws-sigv4`,
JSON or simple XML needs no Sinter change and no Sinter release. A new auth
scheme, body format or slot kind does; that is a generic Core capability, not
service code.

## 3. Proposed rules for F04-1 … F04-8

"Model" = checked in the reference models of the two plugin repositories
against loopback mocks. The model is test code, not Core: it shows that the
rule is consistent and testable, not that Sinter does it.

| # | Rule | Core tests to write | Model |
|---|---|---|---|
| F04-1 | Every operation declares `success`: `empty`, `json_equals {pointer, value}`, `json_object {has, without, empty_ok}` or `xml_root {name}`. Missing `success` = catalog refused. A 2xx that fails it is an error (observe) or Indeterminate (mutate). | 2xx with an error body, an unparseable body, an empty body; observe and mutate | yes |
| F04-2 | Plan and audit can only send observe operations: structure plus the run-time permit gate. It is **not** a promise about the remote API. The report says per call `observe_safe = "method"` (GET/HEAD) or `"attested"` (POST read). | Plan/audit against a recording mock: zero writes; a read-only engine hands out no permit; report field | partly (zero writes) |
| F04-3 | A POST read needs `read_post = true` and its exact action name; install and describe show it; the user attests it. It is not repeated once it was sent. Depends on OD-X5. | Unlisted action refused before sending; 429, 503 or a lost answer → exactly one request | yes |
| F04-4 | Core checks identity before anything else, and again whenever the credential changes: AWS account = profile account, signing region = region in the host; Cloudflare token active and zone id, name and status = profile. A plugin with mutate operations and no identity operation is refused. | Wrong account, region, zone: refused, zero further requests; refreshed credential with another identity: refused before the next write | yes |
| F04-5 | The approval digest covers every rendered write: profile name, auth profile name, account/region/zone, address policy, method, host, path, query, headers without credentials, body SHA-256 and the operation definition. Apply renders again and refuses on any difference. An id observed during plan is part of the rendered request, so it is pinned; an id that exists only after a create needs a second plan. | Change each field in turn → refused before sending; observed id changed → refused | yes, except auth profile name and address policy |
| F04-6 | "Not applied" is only a status or `status:code` listed as `rejected`. Everything else that is not success is Indeterminate: never re-sent, not by the HTTP library either, and **no further write in that run**. | Timeout, reset, 3xx, 5xx, 408, 429, unlisted 400/403, oversized body: exactly one request, Indeterminate, no later write | yes |
| F04-7 | No HTTP debug log. An answer containing a credential value is dropped; a request that would carry one outside the auth header is refused. Exact and URL-encoded forms are detected; **other encodings are not**. | Canary token over stdout, stderr, JSON, approval, evidence, errors; echoing mock | yes (model outputs only) |
| F04-8 | Format-1 files, digests and grants stay byte-identical: API operations use their own digest domain (`sinter-api-op-def/1`). The format-1 loader refuses an API catalog and the reverse. | Existing suites unchanged; digest fixtures; both refusals | refusal by today's build: run (§4) |

**Corrections to the first draft** (made in the ADR and the design):

- An unlisted 4xx was classed as "rejected, nothing applied". 408, 429 and
  AWS throttling with 400/403 contradict that, so it is now Indeterminate.
- `MutationPermit` was described as a compile-time guarantee. In
  `src/targetfs.rs` it is structure plus a run-time gate.
- `requires_core` was named as what makes an older Sinter refuse. Today's
  third-party path refuses earlier, on the format number (§4).
- No plugin id is reserved in the code today; only ids of existing
  first-party plugins are refused (`src/plugin/tier.rs`). See OD-X7.

**Gap found in the plugin drafts:** two draft types need a value observed by
one operation in the next request of the same resource (Cloudflare DNS record
id; SQS `QueueUrl`). The design has no such slot; it builds the queue URL from
the profile. Proposal: add an `observed` slot in stage 3 under the F04-5
pinning rule; until then a DNS record type is not possible.

## 4. Versions: what a plugin declares and who refuses it

| Declared where | Key | Meaning |
|---|---|---|
| `sinter-plugin.toml` | `format = 1` | manifest layout (unchanged) |
| | `[compat] sinter` | Sinter versions the author supports |
| | `[compat] plugin_format = 2` | the package needs the new kind |
| catalog | `format = 2`, `transport = "https"` | the operation kind |
| plugin | `requires_core = ["api.https@1", "api.auth.bearer@1"]` | capabilities and their versions |

- **Old Sinter, API plugin** — refused before anything is stored or run.
  Really run on 2026-12-23 with a build of this branch (it calls itself
  1.21.1), `describe` and `install --unsigned`, all exit 2:

  | Changed in the sample | Message |
  |---|---|
  | catalog `format = 2` | `unsupported format 2 (this Sinter reads format 1)` |
  | `compat.plugin_format = 2` | `compat.plugin_format 2 is not supported: third-party plugins are format 1 only` |
  | manifest `format = 2` | `manifest format 2 needs a newer Sinter (this Sinter reads format 1)` |
  | catalog `format = 1` with `transport` | ``unknown field `transport` `` |
  | `compat.sinter` above this version | `is for Sinter >=1.30.0, <2.0.0; this is 1.21.1` (only this one can be overridden, with `--ignore-compat`) |

- **New Sinter, format-1 plugin** — unchanged, no new prompt, same digests.
- **New Sinter, unknown capability or `@2`** — refused, exit 2, naming it.
- **New Sinter built without the feature** — refused, exit 2, naming the
  feature; the plugin files stay installed.
- A capability version goes up only for an incompatible change; additions get
  a new capability name.

## 5. Decisions

**OD-X1 — adopt option A.** *Recommended: yes.*
Reason: plugins stay data, so installing one runs no third-party code on the
controller, and people outside the core team can add a service without a
Sinter release. Yes: one new trust boundary (authenticated outbound HTTPS)
that Sinter must maintain; ADR 0009 §2.1/§2.2 and ADR 0011 OD-G6 are amended.
No: third-party plugins stay format 1; cloud services need first-party code
(option B) or are not managed. Unverified: Core implementation, audit.

**OD-X2 — dependencies.** *Recommended: yes, feature off by default until the
audit and acceptance pass.*
`ureq` 3, `rustls` 0.23 (`ring`), `webpki-roots`, `roxmltree`, exact-pinned.
Reason: smallest measured set that needs no hand-written HTTP or TLS. Yes: 13
new crates, 1 duplicate and `roxmltree`; about +1.4 MB on a minimal macOS
program; a new licence (CDLA-Permissive-2.0) and TLS advisories to follow. No:
stage 1 is still possible, sending is not. Unverified: size of the Linux
release binary; advisories at the time of adoption must be read again.

**OD-X3 — name.** *Recommended: catalog `format = 2` with
`transport = "https"`.*
Reason: today's Sinter already refuses it cleanly (§4). The number is separate
from the plugin file's format 2. No (a new file type): same refusal, but a
second package layout. Unverified: nothing further.

**OD-X4 — root certificates.** *Recommended: compiled-in `webpki-roots`.*
Reason: the same result on every controller, and no other crate. Yes: root
changes reach users with a Sinter release; a company TLS-inspecting proxy does
not work. No (OS store): follows the OS, but adds a crate and lets a local CA
read the traffic. Unverified: how many users need a private CA.

**OD-X5 — POST reads.** *Recommended: yes, with F04-3.*
Reason: every SQS call is a POST; the HTTP method cannot show that it reads.
Yes: the user attests read-only behaviour, as for observe operations today.
No: S3 and Cloudflare stay possible, SQS does not. Unverified: nothing can
prove that a remote call has no side effect.

**OD-X6 — long-lived static AWS keys.** *Recommended: refused by default;
allowed with `allow_long_lived_key = true` in the profile and a warning on
every run.*
Reason: short-lived STS credentials limit the damage of a leak, but a full ban
would block administrators without an identity provider (DESIGN §1.5). Yes:
the administrator takes a named risk. No (total ban): those users cannot use
AWS plugins. Unverified: STS paths against real AWS.

**OD-X7 — ids `aws` and `cloudflare`.** *Recommended: reserve both; the
plugins keep `aws_api` and `cloudflare_api`.*
Reason: `aws.*` is the planned name of first-party types (ADR 0006), and a
bare service name looks official. Yes: a small refusal in the loader and
installer; a third-party plugin that already uses such an id would stop
loading, so the release note must say so. No: a later first-party plugin would
collide. Unverified: whether anyone already uses these ids.

**OD-X8 — acceptance on real services.** *Recommended: not now.*
Reason: nothing exists to test before stage 3. Yes now: accounts and cost
without a benefit. Later: a separate request with accounts, budget, cleanup
and credential handling. Until then every AWS and Cloudflare answer format is
documentation-based only.

## 6. The rest of the contract

- **Credentials.** Controller only, in named auth profiles; Bearer from the
  existing age secret store, AWS from STS. Never in a plugin, recipe, plan,
  approval, log or error; environment variables and `~/.aws` are not read. The
  plugin cannot name an STS host.
- **Plan / apply / audit.** Plan: identity, observe, list every request it
  would send. Apply: identity, observe, compare with the approval, send once,
  observe again; success only when the observation matches. Audit: identity
  and observe only.
- **Signature, trust, install, remove.** The format-1 commands and records
  are reused: publisher key (L1), catalog approval (L2), permit per mutate
  operation (L3), revoke, rotate, remove. `describe` and `install` also show
  every host, method, path and POST read. `remove` deletes the local plugin
  only, never a cloud resource. MCP, tunnel, `serve` and the runner refuse API
  plugins.
- **Developing without changing Sinter.** Today: format 1 completely
  ([quick start](../../../docs-site/src/content/docs/en/guides/plugin-quickstart.md)).
  API plugins: specification, model and mock tests in the plugin's own
  repository, which both draft repositories do. From stage 1: real schema
  checks with `sinter plugin describe`. From stage 2: plan and apply against
  the author's loopback mock (`mode = "mock"`).

### Local checks offered by the services (read 2026-12-23)

| Means | Official | Account | Our calls | Cost |
|---|---|---|---|---|
| [AWS Emulator](https://docs.aws.amazon.com/emulator/latest/userguide/what-is-service.html) | yes | no, local | documented scope: APIs with a public AWS API model (S3, SQS and STS concluded from that, not named on the page); per-operation result NOT VERIFIED; sends anonymous usage data unless turned off; no account/region separation, no real IAM evaluation | no service fee |
| S3 / SQS / STS dry run | – | – | no such parameter on the pages read | – |
| [EC2 `DryRun`](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RunInstances.html) | yes | yes | no, EC2 only | not stated |
| [IAM policy simulator](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html) | yes | yes | permission of the action only | not stated |
| [Access Analyzer validation](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html) | yes | yes | policy text only | free; [custom checks paid](https://aws.amazon.com/iam/access-analyzer/pricing/) |
| [Change sets](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-updating-stacks-changesets.html), [Cloud Control API](https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/what-is-cloudcontrolapi.html) | yes | yes | no, other APIs | not stated |
| DynamoDB local, Step Functions Local, SAM local | yes | no | no, other services | not compared |
| [Moto](https://docs.getmoto.org/en/latest/docs/services/s3.html) | third party | no | lists the S3 and SQS calls as implemented | not stated |
| [LocalStack](https://docs.localstack.cloud/aws/licensing/) | third party | licence token | excluded by ADR 0009 §2.6 | paid for commercial use |
| [Wrangler / Miniflare](https://developers.cloudflare.com/workers/development-testing/) | yes | no | no: Workers only, not DNS or zone settings | not stated |
| [Cloudflare OpenAPI schema](https://github.com/cloudflare/api-schemas) + generic mock | schema yes, mock third party | no | request and answer shape only | not stated |

Recommended order: own mock tests → AWS Emulator (primary) and Moto
(secondary) as "emulator, not AWS" → real service after OD-X8. For Cloudflare
the free mock tests stay the main check. Nothing was installed or called.
Full tables: `SPEC.md` of each plugin repository.

## 7. Implementation outline (only after approval)

Line counts are **estimates**, made by comparison with today's modules
(`verify.rs` 1,697 lines, `v2.rs` 1,933, `run.rs` 2,125), not measurements.

| Stage | Contents | Code | Tests | Gate |
|---|---|---|---|---|
| 1 | Schema and verifier; `describe`, `install`, `verify` show API operations; ids reserved. **Sends nothing, no new dependency** | ~1,500 | ~1,500 | OD-X1, X3, X5, X7 |
| 2 | HTTPS channel, address policy, bearer auth, identity, approval digest, outcome classes, halt, redaction, mock mode | ~2,500 | ~3,500 | stage 1, OD-X2, X4, independent audit of this design |
| 3 | SigV4, STS, XML, POST reads, `observed` slot | ~1,500 | ~2,000 | stage 2, OD-X6 |
| 4 | Real services | – | runbook | independent audit of the code, OD-X8 |

Tests: the lists of design §8 — verifier XV-01…26, rendering XR-01…04,
network XN-01…27, auth XA-01…12, execution XE-01…23, approval XP-01…06,
secrets XS-01…08, compatibility XC/XT — plus the "Core tests" column of §3.
Each refusal test has a control that passes when the offending element is
removed. All run on loopback without an account. All existing plugin suites
must pass unchanged.

## 8. Not verified

- Everything in Core: no code exists. The models are Python test code.
- Any real AWS or Cloudflare answer; AWS Emulator was not run.
- Size of a Linux release binary with the dependencies.
- Independent audit of ADR 0012, the threat model and this document.
- Service documentation can change after the date read.

## 9. What stays forbidden, also after approval

- Code, scripts or executables in a plugin; external-process providers.
- A URL, host, port, scheme, header name or credential from a recipe or
  plugin field; plain HTTP; disabled certificate checks; redirects; proxies.
- Re-sending a write whose outcome is unknown.
- API plugins through MCP, the tunnel, `serve` or the runner; an AI granting
  or widening a permission.
- AWS- or Cloudflare-specific code in Sinter's Core.

Until the Owner approves: no product code, no dependency, no real cloud call,
and no text that presents external API plugins as available.
