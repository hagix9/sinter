# External API plugins: decisions and acceptance conditions for Stages 2-4

Status: **PROPOSED. No code of these stages exists and none is approved.** 2026-12-23, v1.22.0 Phase 3-A.
Owner decisions of Phase 3-B (2026-12-23) are in §1.1. They set the direction for a later release (v1.23.0 is the
candidate, `../v1.23.0/plugin-stage2-plan.md`); they start no implementation.
Based on [ADR 0012](../../adr/0012-external-api-plugins.md), the [design](external-api-plugins.md) and the
[Stage 1 specification](external-api-stage1-spec.md).

## 1. 要約（日本語）

段階 1 で、第三者プラグインの形式 2 を「読む・検査する・表示する・導入する」ところまで承認された。実際に API へ送信する
のは段階 2 からで、ここで初めて Sinter が認証付きの HTTPS 要求を外部へ送る。新しい信頼境界なので、次の順に進める。

1. この文書と脅威モデルの独立監査
2. OD-X2・OD-X4 の決定
3. 段階 2 の実装（Bearer 認証、模擬サーバーだけで試験）
4. OD-X6 の決定、段階 3 の実装（AWS の署名と STS）
5. コードの独立監査、OD-X8（実サービスでの受入）の決定

| ID | 判断すること | 推奨 | いつまでに |
|---|---|---|---|
| OD-X2 | HTTPS/TLS の依存（`ureq` 3・`rustls` 0.23 など新規 13 crate と重複 1）を加えるか | 加える。監査と受入が済むまで既定では無効 | 段階 2 の開始前 |
| OD-X4 | ルート証明書を組み込むか、OS のものを使うか | 組み込み（`webpki-roots`）。社内 CA は利用者がファイルを明示する方式を後で検討 | 段階 2 の開始前 |
| OD-X6 | 長期の静的 AWS キーを認めるか | 既定は拒否。プロファイルで明示した場合だけ、毎回警告して使う | 段階 3 の開始前 |
| OD-X8 | 実際の AWS・Cloudflare での受入試験 | 段階 3 の後に、アカウント・費用・後片付けを示して別に依頼 | 段階 4 の開始前 |
| OD-X9（新） | 無人運用での承認を、ホスト用の操作と同じ規則にするか（§3） | 同じにする。API だけの追加の承認は設けない | 段階 2 の開始前 |

### 1.1 Owner 決定（2026-12-23、Phase 3-B）

| ID | 決定 | 次期開発で確認すること |
|---|---|---|
| OD-X2 | HTTPS/TLS の依存を加える方針を承認 | どの crate を使うか、実装方法。§1 の crate 名は候補のまま |
| OD-X4 | 社内 CA を利用する環境も考慮する | ルート証明書の持ち方（組み込み・OS・利用者がファイルを指定）。社内 CA を後回しにする §1 の推奨は採らず、段階 2 の設計に含める |
| OD-X6 | AWS は短期認証を優先し、長期認証は既定で無効 | 明示して有効にする方法と警告 |
| OD-X8 | 実クラウドの利用は別途承認 | アカウント、費用、後片付けを示して依頼する |
| OD-X9 | 無人運用には既存のホスト操作と同じ承認規則を適用し、API プラグインだけの手作業を加えない | — |

段階 2 以降の本体側共通機構は v1.23.0 の候補とする。v1.22.0 には含めない。

## 2. Rules and what proves them

Each row is a gate: Stage 2 is not complete while its evidence is missing. All tests use a loopback HTTPS mock with a
test CA. No account is needed.

| Topic | Rule | Evidence |
|---|---|---|
| HTTPS boundary | One client, built only by Core. `https`, port 443, host in the catalog **and** the profile. No redirect, proxy, cookie, compression. Addresses are checked once and the checked address is used | A mock that redirects; DNS answers with private, loopback, metadata and mixed addresses; proxy variables set; each refused, zero requests elsewhere |
| TLS | TLS 1.2 or later, chain and name always checked, no switch to turn it off | Expired, wrong name, unknown CA, self-signed: "not sent" |
| Credentials | Only in Core memory, from a named auth profile (age store or STS). Never from `~/.aws`, environment or plugin | Canary token in every output channel: absent; `Debug` output; process arguments; a mock that echoes headers |
| Reading | Plan and audit cannot build a mutate request. The administrator attests each observe operation, bound to its digest, in Stage 2; Stage 1 records none | Recording mock: zero writes in plan and audit; attestation missing or for another digest: refused |
| Permission | A mutate operation needs its own grant (L3), bound to the digest | Not granted: refused before contact |
| Plan = apply | The approval covers the rendered request (method, host, path, query, body SHA-256, bindings, profile and auth-profile name, address policy, operation digest). Apply renders again and compares | Each item changed in turn: refused, zero writes |
| Identity | Checked first, and after every credential refresh | Wrong account, region or zone; identity changes at refresh: zero writes |
| Unknown outcome | Timeout after sending, reset, 3xx, 5xx, 408, 429, a 4xx not listed under `rejected`, a 2xx that fails `success`: Indeterminate. Never sent again, also not by the library; no further write in the run; observe again for the report | One request counted in each case; exit code and report say "unknown" |
| Errors and time | Bounded connect, total time, header and body size. Reads may be repeated (GET, HEAD only) at most 3 times with back-off | Slow, endless, oversized answers; `Retry-After` |
| No secrets shown | Only operation id, method, host, path, status, sizes, time. Error text of a service is never shown, only a short code | Canary tests; sensitive binding values |
| Idempotency | Observe, write only a difference, observe again. A second apply writes nothing | Second apply: zero writes, for every type |
| Audit | Observes only; a value that cannot be read is "not determined", never "compliant" | 403, 5xx, unparseable body in audit |
| Format 1 | Unchanged | Existing suites; fixed digests |

## 3. Use without a person present

The mechanism must not need manual steps for ordinary, repeated work (DESIGN §1.5, §1.6).

- Setup is done once by the administrator: install, attest the reads, permit the writes, write the API profile. These
  are bound to digests, so a plugin update that changes nothing in an operation asks for nothing (`--keep-mutate` rule).
- After that, `plan`, `apply` and `audit` run without a prompt under the same approval rules as host resources. An
  extra approval only because a resource is an API resource adds a step and no safety (proposal OD-X9).
- Credentials for unattended runs: AWS web identity (the CI system's short-lived token file); a bearer token from the age
  store with the key file the scheduled job already uses.
- An Indeterminate result ends with its own exit code and names the request, so that a job can stop and report. The next
  run observes first; it needs no manual reset.
- Expired credential, throttling on a read and a changed identity have distinct messages and never end as success.
- MCP, tunnel, `serve` and the runner stay closed to API plugins, and no AI path can attest, permit or change a profile.

## 4. Stage contents

| Stage | Contents | Starts after | Done when |
|---|---|---|---|
| 2 | HTTPS client, address policy, `bearer`, profile file, identity, attestation, approval binding, outcome classes, mock mode, plan/apply/audit for state and value facets | independent audit of the design; OD-X2, X4, X9 | §2 complete; Cloudflare `zone_setting` runs fully against the mock |
| 3 | `aws-sigv4`, STS (`AssumeRole`, web identity), XML answers, POST reads, `api.observed`; then maps for tags if still wanted | Stage 2 audited; OD-X6 | S3 and SQS run against the mock and, as "emulator, not AWS", against AWS's emulator if it supports them; Cloudflare `dns_record` against the mock |
| 4 | Real services | code audit; OD-X8 with budget | A runbook run with cleanup proven |

Each stage can ship by itself. Until Stage 4, a release describes API plugins as not available for managing a service.

## 5. Points from the Stage 1 work to settle in Stage 2

- `effect = "documented"` reads: show them in every plan, or only when attesting? Proposal: only when attesting.
- An API profile that lacks a binding the plugin needs: refuse at `validate`, before a credential is read.
- `rejected` lists are the author's claim, too. A wrong entry can only make Sinter say "not applied" wrongly; it cannot
  cause a second write in the run. The report must name the code and the claim.

## 6. What the two plugins need from Core (requests of the independent repositories)

Collected 2026-12-23 from real format-2 packages (`cloudflare_api@0.1.0`, `aws_api@0.0.2`). None is implemented. Every
one is generic; each optional key comes with a capability name, so that an older Sinter refuses it by name.

| # | Request | Why | Compatibility | Proposed stage |
|---|---|---|---|---|
| R-1 | **Ownership marker** for resources found under the wanted name (needs a map value, or a declared marker) | Without tags, `aws_api` would manage an existing bucket or queue of that name without knowing whose it is | additive | before any real use (3) |
| R-2 | Guards on further values of the same answer: equal to a literal, `{bind.x}` or `{slot}` | Cloudflare `editable`, `id`; SQS `QueueUrl`, `QueueArn` | additive | 2 |
| R-3 | `api.observed`: an observed value in a later request, pinned in the approval | Cloudflare DNS records can be changed only by id; there is no official way without it | additive | 3 |
| R-4 | Values that are not state names (`1.2`), mapped in data | Users should write `1.2`, not `tls1_2` | additive | 2 |
| R-5 | An integer sent and read as a JSON string | SQS attributes; `digits` has no range check | additive | 3 |
| R-6 | One write shared by several facets is sent once | S3 public access block: one PUT serves four facets | execution rule | 2 |
| R-7 | A bounded wait and re-read after a write, declared per operation | SQS documents up to 60 s for attributes and 15 min for retention | additive | 2 (short), 3 (long: report "not settled") |
| R-8 | A body that depends on a binding | S3 bucket creation in `us-east-1` must leave out the location | additive | 3 |
| R-9 | A response header as a value | `x-amz-bucket-region` | additive | 3 |
| R-10 | Alternative identity operations | Cloudflare tokens owned by an account use another check | additive | 2 |

Cloudflare documents no 4xx code that proves "nothing was applied" for these calls, so its package lists no `rejected`
code: every failed write there is "unknown". Stage 2 must make that outcome easy to continue from (§3).

AWS's local emulator: built from its official source with S3, SQS and STS on macOS (a platform AWS does not support for
it), without an account, telemetry off, network limited to loopback. All 19 operations of the package work there;
differences are in the plugin repository, `SPEC.md` §8. It is "emulator, not AWS": for example it accepts a write without
the required checksum.
