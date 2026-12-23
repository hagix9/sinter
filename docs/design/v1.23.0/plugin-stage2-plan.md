# v1.23.0 candidate: shared mechanism for API plugins (Stage 2 and later)

Status: **plan, not approved for implementation.** 2026-12-23, v1.22.0 Phase 3-B. Owner decisions:
[`../v1.22.0/external-api-stage2-readiness.md`](../v1.22.0/external-api-stage2-readiness.md) §1.1.

## 要約（日本語）

- v1.22.0 では、形式 2 のプラグインは検査・署名・導入・配布準備までで、実行できない。
- 実際に API へ送る共通機構（段階 2 以降）は v1.23.0 の候補とする。着手には、設計の独立監査と Owner の承認が要る。
- AWS と Cloudflare は、それぞれ独立したリポジトリで開発を続ける。本体の公開を待たせず、本体にも待たされない。
- 本体に足すのは、どのサービスにも使える機能だけとする。サービス固有の処理は入れない。

## Order

| # | Step | Needs |
|---|---|---|
| 1 | Threat model and design of Stage 2: HTTPS boundary, certificate roots **with in-house CA files**, credentials, approval binding, unknown outcome | nothing; can start after v1.22.0 is audited |
| 2 | Choice of the HTTPS/TLS crates with licence, advisory and size check | 1 |
| 3 | Independent audit of the design; Owner approval to implement | 1, 2 |
| 4 | Stage 2 against a local mock; Cloudflare `zone_setting` as the first user | 3 |
| 5 | Stage 3: AWS request signing and short-lived credentials (long-lived keys off by default); S3 and SQS against the mock and the local emulator | 4 audited |
| 6 | Real services | separate Owner approval with account, budget and cleanup |

## The ten requests of the two plugins

Text and reasons: `external-api-stage2-readiness.md` §6. All are generic. Proposed place:

| Stage 2 | Stage 3 |
|---|---|
| R-2 guards on further values, R-4 values mapped in data, R-6 one write shared by facets, R-7 short wait and re-read, R-10 alternative identity operations | R-1 ownership marker (**required before any real use**), R-3 observed value in a later request, R-5 integer as string, R-8 body that depends on a binding, R-9 response header as a value; R-7 long wait |

## What the plugin repositories can do meanwhile

Keep their packages valid against the released Core, extend the declarations and mock contract tests, and record new
needs as requests with a reason and a compatibility note. They do not change Sinter.
