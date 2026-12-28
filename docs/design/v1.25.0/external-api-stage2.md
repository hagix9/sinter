# External API plugins, Stage 2: HTTPS client and credentials (decision paper)

Status: **B-1, B-3, B-4 and B-5 approved by the Owner on 2026-12-26 for reading only (slice 2a, with DNS records), as a
cargo feature that is off by default; implemented in [r1-b.md](r1-b.md) and DESIGN §77. Everything else is still a
proposal.** It asked for the decisions that
[the readiness paper](../v1.22.0/external-api-stage2-readiness.md) left open and replaces its §1 where they differ.
Base: [ADR 0012](../../adr/0012-external-api-plugins.md), [design](../v1.22.0/external-api-plugins.md),
[plan](../v1.23.0/plugin-stage2-plan.md). State of the plugins and tools: [b-cloud.md](b-cloud.md).

## 1. 要約（日本語）

Sinter は今、API プラグインを検査・署名確認・導入できるが、何も送信できない。送信するには、本体に認証付き HTTPS という
新しい信頼境界と、新しい依存が要る。この文書はその選択肢と推奨をまとめ、承認をお願いするものである。

| ID | お願いしたい判断 | 推奨 |
|---|---|---|
| B-1 | HTTPS/TLS の依存 | `ureq` 3.6 + `rustls` 0.23（`ring`）+ `webpki-roots`。新規 13 crate、macOS の最小プログラムで +1.38 MB |
| B-2 | 最初の範囲 | **読み取りだけ**（plan と audit）を先に出す。書き込み（apply）は、その監査の後に加える |
| B-3 | 社内 CA | API プロファイルに `ca_file` を書いた場合、その接続先では**そのファイルだけ**を信頼する。検証を切る設定は作らない |
| B-4 | 企業プロキシ | 段階 2 では対応しない。環境変数も読まない |
| B-5 | 資格情報 | Cloudflare は対象ゾーンに限定した API トークンを age 保管。AWS は OIDC → STS を第一とし、長期キーは既定で拒否 |
| B-6 | 提供の仕方 | ビルド機能として加え、監査と受入が済むまで配布物では無効 |

承認しない場合：今と同じく検査と導入だけが使える。既存の SSH による管理には影響しない。

## 2. What is there and what is missing

Read in the code of v1.24.0 (`src/plugin/api/`), 2026-12-26:

| Part | State |
|---|---|
| Format 2: parse, check, describe, install, verify, remove | done (v1.22.0) |
| Capability table, `execution: false` for all; recipes refused before any contact | done; measured again with v1.24.0 by the tests of both plugin repositories |
| Operation digest (`sinter-api-op-def/1`) | done |
| Rendering a request; request digest | missing, pure |
| Judging an answer: status map, `success`, `rejected`, `extract` | missing, pure |
| API profile file; attestation of reads; permit of API writes | missing |
| HTTPS client, address policy, CA files | missing, **new trust boundary and dependency** |
| Credentials: bearer from the age store; STS and SigV4 (Stage 3) | missing, **new trust boundary** |
| Plan, apply, audit, approval binding, exit codes for these resources | missing |

The two pure rows need no network, but the approved design covers Stage 1 only, so they were not written into
the product. Their expected results now exist as data in the plugin repositories (`conformance/vectors.json`).

## 3. Smallest useful scope

**Slice 2a, read only.** `cloudflare_api` zone settings: `plan` and `audit` say which settings of a zone differ from
the recipe. Useful alone (a scheduled drift report over many zones) and it needs only a token with `Zone Settings Read`.
Sinter has no code path that can send a write.

**Slice 2b, write.** The same types with `apply`, after 2a is audited.

| Topic | 2a | 2b |
|---|---|---|
| Plan | reads identity, then each setting; shows `ssl: flexible -> strict` | also binds the rendered `PATCH` (approval digest) |
| Apply | refused: "this Sinter can only read with API plugins" | re-read, compare with the plan, one request per difference, re-read |
| Audit | `compliant`, `drift`, `not determined` | same |
| Idempotence | not applicable | second apply sends no write |
| Drift | reported; unknown value is `not determined`, never "different" | corrected only through a new plan |
| Errors | distinct: not sent, refused by identity, read failed, throttled | same |
| Unknown result | cannot occur | stop, no re-send, own exit code, next plan reads again |

A setting always exists, so 2a and 2b need no creation, no ownership marker (R-1) and no observed id (R-3). Of the ten
requests, 2a needs none; R-2 (`editable`) and R-4 (write `1.2` instead of `tls1_2`) are improvements for 2b. R-6, R-7
and R-10 can wait for a plugin that needs them, although the readiness paper places them in Stage 2.

**First AWS scope (Stage 3), also read only:** audit of versioning and public access block of existing buckets through
OIDC and STS. Creating anything needs R-1 first.

**Not a goal:** a state file, a dependency graph across clouds, import, deletion, or a type for every service. Sinter
checks and sets a small number of declared settings beside the hosts it manages. Terraform and OpenTofu stay the tools
for building infrastructure.

## 4. Dependency for HTTPS and TLS (B-1)

Sizes: measured in v1.22.0 with a minimal program on macOS arm64. **Linux size NOT VERIFIED.** Versions and advisories:
crates.io and rustsec.org, read 2026-12-26. `Cargo.lock` of the product has 201 packages and none of these; it has
OpenSSL only as `openssl-sys` for libssh2.

| Option | New crates | Size | Own code | Judgement |
|---|---|---|---|---|
| **`ureq` 3.6.0 + `rustls` 0.23.49 (`ring`) + `webpki-roots` 1.0.12** | 13, 1 duplicate | +1.38 MB | address policy, limits | **recommended** |
| `hyper` 1 + `hyper-rustls` + `tokio` | 25 | +1.49 MB | connector, limits, async bridge | more code for the same result |
| `reqwest` 0.13 | 58 | +2.02 MB | little | async runtime and features Sinter must switch off |
| `rustls` + own HTTP/1.1 | 6 | +1.04 MB | an HTTP parser | rejected: hand-written parser on hostile input |
| `openssl` crate + own HTTP/1.1 | 4 | +0.02 MB, dynamic | an HTTP parser | rejected: also depends on the OpenSSL and CA paths of each distribution |
| `curl` program on the controller | 0 | 0 | arguments, output | rejected: version and options vary, token handling through a child process |

**Is it already in the project?** Only in `gateway/`, a separate program with its own lock file: `rustls` 0.23.46, `ring`
0.17.14, `rustls-webpki` 0.103.16, `webpki-roots` 1.0.10, `reqwest` 0.12.28. The product cannot link that, and `sinter`
must not send its requests through the gateway. What carries over is the review of `rustls` and `ring`.

**Licences.** `ureq` MIT or Apache-2.0; `rustls` Apache-2.0, ISC or MIT; `ring` Apache-2.0 and ISC; `rustls-webpki` ISC;
`webpki-roots` CDLA-Permissive-2.0 (**new for the project**: the licence text goes into the notices). All permissive.

**Advisories.** `ureq`: none listed. The ones that matter for a client:

| Advisory | Crate | Fixed in |
|---|---|---|
| RUSTSEC-2026-0285, wrong encryption level accepted | `rustls` | 0.23.45 |
| RUSTSEC-2026-0346 ... 0349 (`Debug` shows session secrets; ECH; Brotli; key exchange) | `rustls` | 0.23.46 |
| RUSTSEC-2026-0382, distrusted emSign intermediates accepted | `rustls-webpki` | 0.103.16 |
| RUSTSEC-2026-0381, distrusted emSign root included | `webpki-roots` | 1.0.10 |
| RUSTSEC-2025-0009, panic in QUIC code | `ring` | 0.17.12 |

The versions above are newer than every fix. The list is also the cost of this decision: rustsec.org shows eleven
advisories in 2026 for `rustls`, `rustls-webpki` and `webpki-roots` together (the other four in `rustls-webpki` concern
revocation lists and name constraints); each can need a Sinter release. `osv-scanner` already runs over the lock file; `rustls` advisories must block a
release. Read the advisories again on the day of adoption.

**Settings that must be fixed in code, not left to defaults:** no proxy from the environment, zero redirects, no cookies,
no compression, no connection reuse after an error, no retry in the library, `https` only, TLS 1.2 or later. The resolver
interface of `ureq` is marked `unversioned`: pin the exact version, and keep it behind one small module.

## 5. Certificate roots and company CAs (B-3, OD-X4)

| Option | For | Against |
|---|---|---|
| Built-in roots only | same on every controller | no company CA; a distrusted root needs a Sinter release |
| Roots of the operating system | company CA works by itself | differs per machine; one more crate; anyone who adds a root to the OS can read the token |
| **Built-in, or a file named in the profile** | explicit, per service, visible | the administrator maintains the file |

Recommended rules:

- Without `ca_file`: the built-in roots.
- With `ca_file` (PEM, absolute path): **only** its certificates count for the hosts of that profile. Adding it to the
  built-in roots would be weaker and hide which one was used.
- The file must belong to the user or root and not be writable by others, as for other Sinter files. Its SHA-256 is
  part of the approval, so a changed CA needs a new plan.
- `plan` names the file once. Where a company device opens TLS, that device can read the token: documentation says so.
- There is no "do not verify" switch. An expired or wrong certificate is "not sent".

A proxy that must be used explicitly (HTTP `CONNECT`) is left out of Stage 2 (B-4). If a user needs it, it becomes a
profile key with its own review, never an environment variable.

## 6. Threat model

Protected: the credential; the cloud account; the truth of the report. Trusted: the administrator, the controller
account, Sinter itself, the API service behind verified TLS. Not trusted: recipes from others, plugin authors, DNS and the
network, the content of answers, AI and remote callers.

| # | Threat | Measure | Remains |
|---|---|---|---|
| T1 | A plugin sends the credential elsewhere | host fixed in the signed catalog **and** named in the profile; auth header only from Core; no URL from recipe or answer | a malicious plugin can still misuse the permitted service |
| T2 | DNS or redirect leads to an internal address (SSRF, metadata service) | all addresses checked, private, loopback, link-local and metadata refused, the checked address is the one used; no redirect | services on private addresses are not reachable (accepted) |
| T3 | A man in the middle | TLS always verified; §5 | a company CA the user names |
| T4 | A write is called a read | GET and HEAD by rule; POST reads by exact action name plus attestation by the administrator (Stage 3) | the author's claim about the service |
| T5 | Wrong account or zone | identity read first and after every new credential; part of the approval | — |
| T6 | Plan and apply differ | digest of the complete rendered request; apply renders again and compares | change by someone else between re-read and write |
| T7 | A write is sent twice or its failure is hidden | one attempt; everything not proven is "unknown"; run stops | the user must read the next plan |
| T8 | The credential appears in output, logs, evidence, `Debug` | secret type, no HTTP debug log, canary tests, service error texts never shown | encodings the canary check does not know |
| T9 | A hostile answer (size, slowness, nested JSON, XML entities) | limits for header, body, depth and total time; no DTD | — |
| T10 | An AI or remote path uses the credential | MCP, tunnel, `serve` and runner refuse API plugins; they cannot attest, permit or edit a profile | — |
| T11 | A stolen token | least privilege, one zone, separate read and write tokens, short life where the service offers it | §7 |
| T12 | A faulty dependency | exact versions, few crates, scanner blocks a release | time between report and release |

The new risk compared with today: `sinter` itself sends an authenticated request to the Internet. Today it only starts
SSH connections to hosts the user names.

## 7. Credentials (B-5, OD-X6)

A profile names **where** a credential comes from, never its value. Recipe, plugin, command line and environment cannot
supply one. Sketch, not a format:

```toml
[api.example-zone]
plugin = "cloudflare_api"
hosts = ["api.cloudflare.com"]
bind = { zone_id = "<ZONE_ID>", zone_name = "example.com" }
auth = { kind = "bearer", read = "secret:cf-read", write = "secret:cf-write" }
# ca_file = "/etc/pki/company-ca.pem"
```

| Service | First choice | Allowed | Refused |
|---|---|---|---|
| Cloudflare | API token for one zone, `Zone Settings Read` for plan and audit, a second token with `Write` for apply; with an expiry date; in the age store | one token for both, with a note in plan | Global API Key |
| AWS, unattended | OIDC token file of the CI system → `AssumeRoleWithWebIdentity` | — | keys in CI variables |
| AWS, a person | short-lived session → `AssumeRole` into a role made for Sinter | taking the session from a named file (to be designed; AWS IAM Identity Center needs a browser sign-in outside Sinter) | reading `~/.aws` or the environment silently |
| AWS, controller in EC2 or ECS | instance or task role | later: needs one exact exception to T2 | — |
| AWS, long-lived key | **off** | only with an explicit key in the profile and a warning in every run | as a default or fallback |

Rules: roles are separate for reading and writing; session names say `sinter` and the run id, so that CloudTrail shows
them; sessions of 15 minutes, renewed before the end, and the identity is checked again; a failed renewal stops the run
and never falls back to another source. Core keeps credentials in memory only and clears them. OIDC removes the stored
secret, so it is preferred over every key that must be rotated.

## 8. Work and tests

Size is a rough estimate from the reference models and similar modules, not a measurement.

| Step | Content | Rust lines, without tests |
|---|---|---|
| 0 | Independent audit of this paper; decisions B-1 to B-6 | — |
| 1 | Pure: render, request digest, judge an answer, extract. Must reproduce `conformance/vectors.json` | ~700 |
| 2 | HTTPS module: resolver, address policy, `ca_file`, limits | ~500 |
| 3 | Profile file, bearer from the age store, identity, attestation | ~700 |
| 4 | Plan and audit, output, documentation → **2a** | ~600 |
| 5 | Permit, approval binding, apply, unknown outcome → **2b** | ~600 |

Tests, all on loopback with a test CA made at test time, no account:

- **TLS:** expired, wrong name, unknown CA, self-signed, TLS 1.1; `ca_file` replaces the built-in roots; file with bad
  permissions; file changed after plan.
- **Boundary:** redirect; answers of DNS with private, loopback, metadata and mixed addresses; proxy variables set; each
  time zero requests elsewhere.
- **Requests and outcomes:** the vectors of both plugins; each fault (time limit, reset, 3xx, 4xx, 429, 5xx, undeclared
  2xx, oversize) causes exactly one write request.
- **Reads only (2a):** a recording mock sees no method but GET; the binary has no path to a write.
- **Secrets:** a canary token in every output, evidence file, error and `Debug`; an answer that echoes it.
- **Cycle (2b):** plan, apply, plan with 0 changes, audit; drift; stale plan; changed request; second use of an approval.
- **Unchanged:** format 1 suites and fixed digests; MCP, tunnel, `serve` and runner refuse.
- **Platforms:** Linux x86_64 and aarch64, macOS; size of the release binary with and without the feature.

The mock is not Cloudflare. For AWS, the official AWS Emulator is a second check in Stage 3; its results are "emulator,
not AWS". Cloudflare offers no such tool for these settings. Real services stay a separate approval (OD-X8) with
account, cost and cleanup.

## 9. Order proposed

1. Owner: B-1 to B-6. 2. Independent audit of this paper. 3. Slice 2a. 4. Audit of the code. 5. Slice 2b. 6. Stage 3 for
AWS, read only first. 7. OD-X8 before any real call.

If only one thing is approved now, approve step 1 of §8 (pure functions, no dependency, sends nothing): it can be written
and tested at once and does not commit to B-1.
