# v1.25.0 Track B: AWS and Cloudflare

Status: development record, 2026-12-26. Nothing in the product's `src/`, `Cargo.toml` or lock files changed.
Decision paper: [external-api-stage2.md](external-api-stage2.md).
What came after it (reading with Cloudflare, the AWS Emulator in a VM): [r1-b.md](r1-b.md).

## 1. 要約（日本語）

- **今できること**：AWS・Cloudflare 用プラグインの検査、署名確認、導入、削除。**クラウドの管理はまだできない。**
- **今回進めたこと**：Cloudflare の設定を 4 種類から 7 種類に増やした（HTTP/3、TLS 1.3、Opportunistic Encryption）。
  両プラグインに「送るべき要求」と「応答の判定」をデータとして用意した。AWS の署名計算が AWS 公開の例 4 件と一致する
  ことを確かめた。
- **公式のローカル環境**：AWS には公式の「AWS Emulator」がある。Cloudflare の公式ローカル環境は Workers 用で、**DNS と
  ゾーン設定を模擬する公式のものは、読んだ範囲に存在しない**。
- **SSH を使わない AWS SSM 経由の管理**：プラグインではなく接続方式（transport）として扱うのがよい。今回は実装していない。
- **お願いしたい判断**：§6。

## 2. Official local tools

### 2.1 What the official pages say (read 2026-12-26)

| | AWS | Cloudflare |
|---|---|---|
| Name | AWS Emulator | Wrangler (`wrangler dev`), the newer `cf` command line (`cf dev`), the Vite plugin; below them Miniflare and the runtime `workerd` |
| Source | https://github.com/aws/aws-emulator | https://github.com/cloudflare/workers-sdk |
| Newest version seen | v1.0.1394, 2026-12-26; several releases a day | Wrangler 4.177.0 (2026-12-22), Miniflare 5.20261217.1 |
| Availability | public, no account, no service fee. The pages read call it neither preview nor generally available | public |
| Licence | CC0-1.0, `vendor/` Apache-2.0 | Apache-2.0 or MIT |
| Runs on | Linux x86_64 and aarch64; macOS and Windows through Docker | not compared |
| Usage data | on by default, can be turned off | not compared |
| Covers | operations of APIs with a public AWS model; a missing one answers 501 `NotImplemented`; fidelity differs per service | Workers and their bindings (KV, R2, D1, Queues, Durable Objects, Workflows) |
| Does not cover | IAM and resource policies as AWS judges them, separation of accounts and Regions, load, security; checked by AWS in us-west-2 only; memory only | Workers AI, Vectorize and others run remotely; **DNS records and zone settings are not part of it** |

AWS pages: [what is](https://docs.aws.amazon.com/emulator/latest/userguide/what-is-service.html),
[fidelity](https://docs.aws.amazon.com/emulator/latest/userguide/fidelity.html),
[security](https://docs.aws.amazon.com/emulator/latest/userguide/security.html),
[versions](https://docs.aws.amazon.com/emulator/latest/userguide/versioning.html),
[releases](https://github.com/aws/aws-emulator/releases). Cloudflare pages:
[development and testing](https://developers.cloudflare.com/workers/development-testing/),
[Wrangler commands](https://developers.cloudflare.com/workers/wrangler/commands/),
[releases](https://github.com/cloudflare/workers-sdk/releases), [API schemas](https://github.com/cloudflare/api-schemas).

**Cloudflare DNS and zone settings: no official local simulation was found.** The Wrangler command list has no command for
them, and the repository of the official API schemas (BSD-3-Clause) offers no mock. "Not found on these pages" is not
proof that none exists. Mocks by others exist and were not used. So the checks are our own mock plus the official schema.

### 2.2 What we measured

| Check | Result |
|---|---|
| AWS Emulator v1.0.1358, 2026-12-23 (earlier work, plugin repository `aws`, `SPEC.md` §8) | all 19 operations and `GetCallerIdentity` answered. Built from source on macOS, which AWS does not support. "Emulator, not AWS": it accepted a write without the required checksum |
| AWS Emulator, today | **not run**: the earlier copy is gone, and installing or downloading one was not allowed |
| Cloudflare requests and answers against the official schema of 2026-12-22 (commit `241f92d3`, SHA-256 verified) | pass, for all 7 settings |
| Cloudflare tools | none installed or run |
| Real AWS or Cloudflare | never contacted |

## 3. Plugin repositories (local, branch `work/v1.25.0`, not pushed)

| Repository | Change | Tests with Sinter 1.24.0 |
|---|---|---|
| `cloudflare`, `cloudflare_api` 0.2.0 | types `zone_http3`, `zone_tls_1_3`, `zone_opportunistic_encryption`; drift test; `conformance/` | 99 passed, 0 failed, 0 skipped |
| `aws`, `aws_api` 0.0.2 (package unchanged) | signing checked against the four examples AWS publishes for S3; `conformance/`; one fault of the reference model fixed | 95 passed, 0 failed, 0 skipped |

- `zone_tls_1_3` has three values, because Cloudflare couples it with 0-RTT: `on` where the zone has `zrt` turns 0-RTT
  off. Plan shows this as a change.
- `conformance/vectors.json` holds each expected request and hand-written answers with their outcome. A Core written in
  Rust can be tested with them without the Python model.
- Writing them found that the AWS model counted a write answered with an undeclared success status (204) as applied. It
  is now an unknown outcome. Only the test model was affected; the package and Sinter were not.
- Shared by both: the vector format and the outcome names. Nothing else was merged; signing, identity and errors differ.

## 4. What the product needs next

See the decision paper §2 (state) and §3 (first scope). In short: rendering, judging of answers, the profile file, HTTPS,
credentials and the plan/apply/audit path are missing. The approved design covers only the reading of files, so none of it
was written. Proposed first step for a user: a **read-only** report on Cloudflare zone settings.

## 5. Management without SSH through AWS SSM

**Earlier conclusions.** The v1.20.0 record of other requests deferred it until AWS sign-in exists and a real case appears
where SSH cannot be opened; it would be another connection path for which host verification, `sudo` and approvals must
be designed again. The v1.18.0 execution model (§6.5) and the v1.19.0 AWS design (§10.6) allow direct connections only.
Nothing was implemented, and `ProxyCommand` and `ProxyJump` in an SSH configuration are refused today.

**Facts from AWS documentation (read 2026-12-26).**

| Way | Property |
|---|---|
| SSH through Session Manager (`AWS-StartSSHSession`) | no open inbound port; needs the SSM Agent, IAM rights and, on the controller, the AWS CLI with its Session Manager plugin. `sshd` and an SSH key are still needed; SSM is only the tunnel and does not log the session content |
| Run Command (`SendCommand`) | no `sshd` needed; no idempotency token in the request; the result is read later and may lag; output is cut (24,000 characters, errors 8,000) |

**Conclusion: a transport, not a plugin.**

- A plugin of format 2 describes a cloud object by a few HTTPS operations. Managing a host needs file transfer, `sudo` and
  exact exit codes for every existing resource type. Only a transport gives them to all types at once.
- **SSH through the tunnel** fits best: host key check, `sudo`, approvals and all resource types stay as they are. Only the
  way the bytes travel changes.
- **Run Command** fits badly: cut output, late results and no protection against a second execution contradict the
  unknown-outcome rule.

**Open:** starting outside programs or an own WebSocket client; where the AWS sign-in comes from (Stage 3); how the host
key is first learned; which instance a name means (account, Region and instance id belong in the approval); cost. This is a
new trust boundary, so it is described only. Until then a user can reach such hosts through a VPN or a private network.

## 6. Owner decisions open

1. B-1 to B-6 of the decision paper (dependency, read-only first, company CA, proxy, credentials, feature off by default).
2. May the pure functions (render a request, judge an answer) be written before B-1 is decided? Recommended: yes.
3. SSM: keep deferred until AWS sign-in exists (recommended), then design "SSH through Session Manager" as a transport.
4. OD-X8 (real cloud) stays closed; nothing here needs it.

## 7. NOT VERIFIED

- Behaviour of real AWS and Cloudflare, including which error answers they give and whether AWS accepts our signatures.
- Signing with a session token and for SQS and STS: AWS publishes no example on the page used.
- AWS Emulator newer than v1.0.1358. SSM: documentation only, nothing was run.
- Linux: size of the binary with an HTTPS client; the plugin tests of this version (run on macOS arm64 only).
- No independent audit. The review of this work was done by its author.

## 8. Linux tests to run later

On an x86_64 and an aarch64 host, with this branch built and both plugin repositories copied. `<DIR>` is a directory whose
parents nobody else can write; `<SCHEMA>` is `openapi.json` of the commit in §2.2.

```sh
cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked
SINTER_BIN=<sinter> SINTER_TEST_DIR=<DIR>  timeout 900 python3 -I -B -m unittest discover -s tests -t .   # in aws
SINTER_BIN=<sinter> SINTER_TEST_BASE=<DIR> CLOUDFLARE_OPENAPI=<SCHEMA> \
    timeout 900 python3 -I -B -m unittest discover -s tests -t .                                          # in cloudflare
```

Expected with Python 3.11 or newer: 95 and 99 passed, none skipped. With the AWS Emulator, if the Owner allows it on an
isolated Linux host (telemetry off, loopback only): `python3 -I -B tools/emulator_check.py --port <P> --files <DIR>` in `aws`.
