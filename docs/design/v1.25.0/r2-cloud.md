# v1.25.0 R2: Sinter writes S3 buckets of an AWS Emulator (design); Cloudflare writes (sketch)

Written before the code. It amends ADR 0012 (status) and DESIGN §77. The Owner approved this step for the **AWS Emulator
on the same machine only**: no AWS, no real key, no Cloudflare write.

## 1. 要約（日本語）

- cargo の機能 `api-emulator-write`（既定では無効。`api` を含む）を付けたビルドだけが、`sinter apply --api PROFILE` で、
  同じマシンの AWS Emulator に S3 バケットを作り、バージョニングを変え、消せる。
- 本物の AWS には送れない。書き込みを送る部品は、127.x.x.x の 1 つの番地だけに接続する作りで、ほかへ接続できる部品には GET しかない。
- 先に計画を示し、承認モードに従って聞く。書き込みの直前と直後に状態を読み直し、計画の時と違えば止まる。
- 削除は、「ない」と宣言する型を使い、かつ管理者がプロファイルに `allow_delete = true` と書いた場合だけ。中身のあるバケットは消さない。
- 応答が失われた書き込みは繰り返さない。状態を読み直して報告し、その実行では以後何も書かない。

## 2. What can be sent

Three requests, a closed list in the code. A catalog that describes any other write is refused before anything is contacted.

| Request | For |
|---|---|
| `PUT /BUCKET` with an optional XML body | create |
| `PUT /BUCKET?versioning=` with an XML body | versioning enabled or suspended |
| `DELETE /BUCKET` | delete |

`BUCKET` must be one slot, so it is always a value that the recipe states in that resource. Nothing is listed or searched, and no
write names a bucket that came from an answer. Two resources for one bucket are refused.

**Left out:** tags (a list of names and values: a new part of the plugin format), public access block, policies, objects, SQS.

## 3. Trust boundary

1. A cargo feature of its own. A build with only `api` has no code that writes, and the default build has no HTTPS at all.
2. `net.rs` has the client of R1; it still has GET and nothing else, for every address. The writer (`write.rs`) is a separate type. It is
   made from an `Endpoint`, which can only be a literal 127.x.x.x address with a port, and its resolver gives back that address and nothing else.
3. The other guards of R1 stay: account `000000000000`, key id `EMULATOR…`, `sts:GetCallerIdentity` before anything else, service `s3` only.
4. `api.toml` (the administrator's file, checked for owner and mode) must have `attest_writes` with the SHA-256 of the catalog. `attest_reads` alone
   does not allow a write. `allow_delete = true` is needed for a delete. With `auth.kind = "bearer"` both keys are refused.
5. MCP, tunnel, `serve` and the runner have no way to give `--api` and go on refusing the plugin.

## 4. A run of `sinter apply --api PROFILE`

1. All checks without contact; then the **lock**: one such apply at a time for this account of this machine (a file in Sinter's state directory; no
   waiting). There is no target host, so the host lock does not apply. Another account or another tool is not excluded; step 4 covers that.
2. Identity, then the **plan**: every facet is read. If one is not determined, nothing is written at all (exit 4). For a delete,
   Sinter itself, not the plugin, asks for the first object version, delete marker, object and unfinished upload; if there is one, the plan refuses.
3. The plan with every request (method, path, SHA-256 of the body) and a digest over all of them is shown. The **approval mode** decides who answers, as for
   every other question of Sinter: `confirm` asks yes or no, and for a delete it asks for a code; `strict` asks for the digest; `auto` asks nothing. Without a terminal
   only `auto` works. The digest binds program version, profile, endpoint, account, region, catalog, resource, what was read and each rendered request.
4. For each write in the order of the recipe: read again. Already as declared: nothing is sent. Not as in the plan: stop. Otherwise render
   again, compare with the approved request, for a delete ask again whether the bucket is empty, record "sending", send **once**, record the outcome, read again.
5. The outcome is one of:

| Outcome | When | Then |
|---|---|---|
| applied | the declared success, and the read after it shows the declared state | next write |
| failed | no connection was made; or the answer is in the catalog's `rejected` list (a 4xx with its code); or the state after it is not the declared one | stop, exit 5 |
| unknown | everything else: no answer, a broken answer, 5xx, 429, a redirect, a code that is not listed | read once for the report, never send again, stop, exit 6 |

A second apply reads first, so it sends nothing when everything is as declared.

**Records.** The ledger of the approval store (append-only, hash chain) gets `api_apply_start`, `api_write_sending`, `api_write_result`
and `api_apply_end`. A `sending` without a `result` means that Sinter was stopped in between; the next plan reads the truth. No key, signature or
text of an answer is recorded.

## 5. Deleting

A bucket is deleted only when all of this is true: the recipe has a resource of a type whose only facet wants `absent`; the profile has
`allow_delete = true`; the catalog is attested for writes; the approval of the mode was given; and the bucket was empty in the plan and directly before the
request. S3 itself also refuses to delete a bucket with content (409 `BucketNotEmpty`), which covers an object that arrives in the moment between.
Sinter never empties a bucket. A recipe that no longer names a bucket never deletes it.

## 6. The plugin

`aws_s3` 0.1.0, a third package in the plugin repository `aws`: `aws_s3.bucket` (`bucket`, `versioning`) and
`aws_s3.bucket_absent` (`bucket`). It uses the existing plugin format 2; nothing of the format changes. `aws_s3_read` stays.

## 7. Threats looked at

| Threat | Answer |
|---|---|
| A profile or plugin leads a write to AWS | endpoint type, resolver, account and key id each prevent it alone |
| A program that is not the emulator listens on the port | with `https` its certificate must fit `ca_file`; with `http` it can lie. It gets a signature that is valid only for the emulator's own key |
| An emulator with content that someone needs | versioning is reversible; a delete needs §5 |
| The catalog calls something dangerous "create" | the closed list of §2 is in the code |
| A write is repeated | one attempt, no retry in the library, no reuse of connections; a new run reads first |
| The state changes between plan and write | read again directly before; the small rest cannot be closed with these S3 requests |

## 8. Not decided here

AWS itself. It needs an account, credentials for a session, permissions, costs and an independent audit. Nothing here prepares for it by a switch: the
writer would have to be written differently.

## 9. Cloudflare writes: sketch only, no code

Smallest useful step: `PATCH /zones/ZONE/settings/NAME` for the seven settings that are read today. A setting always exists, so there is no create,
no delete and no search. The run is that of §4. What is different:

- **Destination.** It leaves the machine. The writer needs the address policy and TLS rules of the client that reads, with a method of its own.
- **Tokens.** A second token with `Zone Settings Write` in `auth.write`, opened only after the approval. The one for reading stays without rights to write.
- **Rejections.** Cloudflare documents no code that proves "not applied". Every answer but the declared success is *unknown*, and the read after it tells.
- **Effect.** `ssl`, `always_use_https` and `min_tls_version` can make a site unreachable. The approval should always ask for a code there.
- **DNS** comes later: records have an id that must be pinned in the approval, and creating one twice makes two.

Before it: the results of the reading check with the real service, an audit of §77, an Owner decision on a test zone.
