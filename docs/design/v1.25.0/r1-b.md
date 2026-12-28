# v1.25.0 R1, Track B: Cloudflare read only over HTTPS; the official AWS Emulator

Three things are kept apart in this record: the **mock** (a server of our own tests), the **AWS Emulator** (AWS's own
program, run in a disposable VM) and the **real services** (never contacted; no account, no token).

## 1. 要約（日本語）

- cargo の機能 `api`（既定では無効）を付けてビルドした Sinter は、外部 API プラグインで**読み取り、比較**できる
  （`validate`、`plan`、`audit` に `--api PROFILE`）。Cloudflare のゾーン設定と DNS レコード（A、AAAA、CNAME）が対象。
- 送れるのは `GET` だけ。書き込みを送るコードはなく、`apply` は拒否する。MCP、トンネル、`serve`、runner も拒否のまま。
- 配布する既定のプログラムと依存関係には、HTTPS のコードは入らない（Linux で確認、§4）。
- 途中までの一覧、複数の候補、読めない値は「判定できない」とし、「違いなし」とは決して言わない。
- 公式の AWS Emulator を使い捨ての VM で動かし、外部の AWS プラグインの全操作と、作成、更新、削除、繰り返し、エラーを確認した（§6）。
- 同じ機能で、Sinter 本体が、同じマシンの AWS Emulator から S3 バケット（有無とバージョニング）を読み取り、宣言と比較できる（§9）。
  AWS には接続できない作りにした。
- 本物の Cloudflare と AWS では何も確認していない。

## 2. What is there

| Part | Where |
|---|---|
| Pure: request from the catalog, judging of an answer, lists | `src/plugin/api/answer.rs` |
| The one module that contacts anything; one function, GET | `src/plugin/api/net.rs` |
| Profile `api.toml`, `ca_file`, attestation of the reads | `src/plugin/api/profile.rs` |
| Order of a run, identity, retries, comparison, output | `src/plugin/api/run.rs` |
| `--api` and its refusals | `src/api_cli.rs` |
| Format 2: `extract.list`, `read_only`, `within` | `format.rs`, `verify.rs`, `digest.rs`; digests of existing operations are unchanged |
| Plugin `cloudflare_dns_read` 0.1.0; vectors; a test with the real program | plugin repository `cloudflare`, `packages/dns_read/`, `tests/test_read_run.py` |
| Deletion, Region, account and IAM checks for the Emulator | plugin repository `aws`, `tools/emulator_check.py` |

The rules are DESIGN §77. User documentation: "Plugins for External HTTPS APIs" in English and Japanese.

## 3. Decisions taken inside the approved scope

1. **Loopback in tests.** The address policy has no switch. In unit tests a field of the resolver, which exists only under
   `cfg(test)`, gives the answer of DNS that a test wants (the policy judges it) and the mock that stands for it. The real
   program was tested in a VM in which the name of the API leads to a public-range address on `lo` and a packet filter
   drops everything else.
2. **`attest_reads`** in the profile is the SHA-256 of the whole catalog, not a list of operations: one line, printed by
   the refusal, and a new catalog needs a new look.
3. **DNS in a package of its own.** `cloudflare_api` stays installable from 1.22.0. A recipe has one API plugin.
4. **`read_only`** types: the DNS package has no write operation at all, so nothing of it could be sent later by mistake.
5. **`within`**: a record name outside the zone of the profile would always be "absent". It is refused instead.
6. **Not offered:** TXT (how Cloudflare returns quotes was not measured), several records per name and type, more than one
   page, IPv6-only networks with NAT64, a date in `Retry-After` (the run stops asking and says so).
7. A connection that broke after the request may have been a received request. It is not repeated, although a GET could be.
8. A token that is not available ends with exit 5, as every secret in Sinter does.

## 4. Dependencies (approved: B-1)

`ureq` 3.6.0 and `rustls` 0.23.49 with `ring` 0.17.14, exact versions, optional. The feature adds 14 crates to the tree
of `x86_64-unknown-linux-gnu`: bytes, getrandom 0.2, http, httparse, percent-encoding, ring, rustls, rustls-pki-types,
rustls-webpki, untrusted, ureq, ureq-proto, utf8-zero, webpki-roots. Licences: MIT, Apache-2.0, ISC, and
CDLA-Permissive-2.0 for the list of roots; texts in `release/third-party/THIRD-PARTY-LICENSES-feature-api` (generated and
checked by `gen_api_feature.py`, a step of `verify-local.sh`). The notices of the release archive do not change except
for the digest of `Cargo.lock`.

**For the Owner to know:** rustls marks its `ring` provider as deprecated in 0.23.49, because it has no post-quantum key
exchange. It works and is maintained. The other provider, `aws-lc-rs`, needs a C and assembler build and was not
approved. One `#[allow(deprecated)]` says so in the code.

`osv-scanner` 2.6.0 found nothing in the three lock files. Release build on Rocky Linux 9, x86_64, of commit `64f53c1e`:

| | without the feature (default) | with `--features api` |
|---|---|---|
| Size | 24,898,744 bytes | 28,781,704 bytes |
| Stripped | 20,509,840 bytes | 23,519,168 bytes |
| Crates in the tree | 179, none for HTTPS | 193 |
| Shared libraries, newest glibc symbol | OpenSSL 3 and glibc, 2.34 | the same |

## 5. Tests

| Where | What | passed / failed / ignored |
|---|---|---|
| macOS, feature on | lib `plugin::` | 573 / 0 / 1 |
| macOS, feature on | `plugin_cli`; `mcp` | 32 / 0 / 0; 46 / 0 / 0 |
| macOS, default | lib, API part | 48 / 0 / 0 |
| Rocky Linux 9 VM, feature on | lib `plugin::`; `plugin_cli`; `mcp` | 561 / 0 / 1; 33 / 0 / 0; 46 / 0 / 0 |
| Rocky Linux 9 VM, default | lib `plugin::api`; `plugin_cli` | 48 / 0 / 0; 33 / 0 / 0 |
| Rocky Linux 9 VM, the release program against our own **mock** | `cloudflare/tests/test_read_run.py` | 8 / 0 / 0 |

The last row covers settings and DNS records with the exit codes of plan and audit, 429 with a short and a long wait,
a redirect, 403, an oversized answer, an answer that repeats the token, a server with an unknown CA or another name, TLS
1.0 to 1.3, and proxy variables. Every request that the mock saw was a GET. The unit tests cover the rest: malformed
answers, broken connections, time limits, the address policy and incomplete lists.

Clippy with `-D warnings` was clean with and without the feature. The whole suite was not run here.

Failures on the way, all in our own test tools: a packet filter file with a syntax error, a missing `/usr/bin/time`, a
mock that kept its port on Linux, a helper that read stderr as JSON, and an Emulator run spoiled by the leftovers of the
run before it. Each was corrected and repeated; no expected value of the product was changed for it.
Two new release files were missing in `release/acceptance-impact.toml`; the test showed it only once they were tracked, and
they were added to the group that needs the full acceptance.

## 6. The AWS Emulator (not AWS)

Source, versions, hashes, guard and all results: plugin repository `aws`, `SPEC.md` §8.1. In short, version 1.0.1400 on
Rocky Linux 9 in a disposable VM:

- Every operation of the AWS plugin was answered: read, compare, create, change, delete, repeat, error cases. 124 steps
  in each of two Regions, 79 as expected, 3 different, 42 only recorded.
- Regions are separate, contrary to its documentation. Only one account could be used.
- IAM is judged for some operations only. It accepted S3 changes from a user without any permission. It proves nothing
  about permissions.
- `sqs_get_queue_url` of a user without permission says "does not exist", which the catalog reads as `absent`. This
  needs a decision before that package ever writes.

**These requests came from the test tool of the plugin, not from Sinter.** What Sinter itself reads from the Emulator is
in §9. AWS over SSM stays a design (`b-cloud.md`).

## 7. NOT VERIFIED

- Anything with real Cloudflare or real AWS, including whether `total_count` of Cloudflare counts only the matches (if it
  does not, the result is "not determined", never "no difference").
- aarch64 builds and other distributions than Rocky Linux 9 with the feature.
- The AWS Emulator on aarch64 and from the DEB package.
- The whole test suite, and an independent audit.

## 8. Hand-over

1. `cloudflare_dns_read` says `compat = ">=1.24.0"`, because the development program calls itself 1.24.0. Set it to
   1.25.0 when the version changes, then update its manifest and the copies in `src/plugin/api/testdata/`.
2. The release archive is built without the feature. If a build with it is ever published, it needs
   `THIRD-PARTY-LICENSES-feature-api` and an SBOM of its own; the SBOM was not made.
3. Before any contact with the real Cloudflare: an Owner decision on the account, a read-only token and its scope.

**Open for the Owner:** whether `ring` without post-quantum key exchange is acceptable for longer (§4); the licence of
the plugin repositories is still undecided.

## 9. Sinter itself reads S3 from the AWS Emulator (second part of the track)

| Part | Where |
|---|---|
| Signature (SigV4, HMAC on the existing `sha2`), time | `src/plugin/api/sigv4.rs` |
| XML reader | `src/plugin/api/xml.rs` |
| Endpoint, second kind of client | `net.rs` (`Endpoint`, `Client::emulator`, `get_signed`) |
| Profile rules, key file, account check | `profile.rs`, `run.rs` |
| Tests with a mock on loopback | `aws_tests.rs` |
| Plugin `aws_s3_read` 0.1.0; the test with the real program | plugin repository `aws`, `packages/s3_read/`, `tools/emulator_read.py` |

No new dependency. The rules are DESIGN §77.7 and §77.8. Decisions inside the scope:

1. **One endpoint, no name.** Only `127.x.x.x:PORT` is accepted. `localhost` and `[::1]` are refused too: a name would need a
   resolver, and the Emulator listens on IPv4.
2. **Two kinds of client** instead of a switch: one cannot sign, the other cannot leave loopback.
3. **Three independent guards** against an AWS key: the endpoint, the account `000000000000`, the `EMULATOR` key id.
4. **One request per bucket.** Existence and versioning come from `GetBucketVersioning`; `HEAD` is not sent, because its
   answer cannot say why.
5. **Left out:** tags (names and values in a list: a new part of the format), SQS (a `GET` form exists only in the older query
   protocol with the same kind of list, and it cannot tell "missing" from "not permitted"). The rule that such an answer is
   "not determined" is in the plugin's `SPEC.md` §8.2.
6. `aws_api` stays "not available": it needs `api.read_post@1`.

Results for commit `984eb597`:

| Where | What | passed / failed / ignored |
|---|---|---|
| macOS, feature on | lib `plugin::`; `plugin_cli`; `mcp` | 586 / 0 / 1; 32 / 0 / 0; 46 / 0 / 0 |
| macOS, default | lib `plugin::api`; `plugin_cli`; `plugin_quickstart_docs` | 48 / 0 / 0; 32 / 0 / 0; 2 / 0 / 0 |
| Rocky Linux 9 VM, feature on | lib `plugin::` | 574 / 0 / 1 |
| Rocky Linux 9 VM, the release program against the **AWS Emulator** 1.0.1401 | `aws/tools/emulator_read.py`, in `us-west-2` and in `eu-central-1` | 24 / 0 / 0 each |

The last row, each with the exit code: bucket absent, made (versioning never set), as declared, another value, deleted; asked in
another Region ("not determined"); wrong key and unknown key (exit 3, nothing read); the CA missing; `http` to the TLS port;
endpoints that are AWS, another address or a name (exit 2); another account; `apply`. A packet filter dropped everything
that was not loopback or the test's own SSH answers. Its counter for the account that ran Sinter stayed at 0 packets.
Release program with the feature: 29,182,512 bytes. Clippy with and without the feature, fmt, the version inventory, the
third-party notices and the site checks were clean.

Failures on the way: two clippy findings in the new tests. `plugin_quickstart_docs` failed because a code block of the
Japanese guide, written in the **first** part of this track and already merged, differed from the English one. That test
had not been run then. The page was corrected, not the test.

**NOT VERIFIED here:** a 403 for one bucket was seen only from our mock, because the Emulator does not judge that read
by permission. Real AWS is out of reach by design. `aws_s3_read` says `compat = ">=1.24.0"` for the same reason as in
§8, item 1; set it together with the other one.
