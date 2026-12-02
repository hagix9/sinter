# v1.19.0 design: AWS configuration management and emulator isolation

Status: **DESIGN — not implemented, not approved.** 2026-12-03, revision r2
(same day) after the independent audit `AUDIT-AWS-EMULATOR` (CONDITIONAL GO:
H-1, H-2, M-1..M-7, L-1..L-6, N-1, N-2); every change is listed in §15.
Pre-design for v1.19.0 written on the v1.18.0 development line. Decisions are
in ADR 0009 (which continues ADR 0006). Nothing here changes released
behaviour.

**Every measured result in this document is "emulator (not AWS)".** No real
AWS endpoint, account, credential or API call was used. A result on AWS
Emulator or Moto is never evidence that the same call works on AWS.

Evidence: `audit-artifacts/v1.18.0-design-2026-12-02/aws-poc/`
(with `SHA256SUMS`): web research (`research/`), SDK measurements
(`logs/mac-measure/`), the first S3/SQS PoC on two emulators and the
network-namespace isolation test (`logs/vm-isolated.log`,
`logs/canary-analysis.txt`, `logs/vm-run/`), PoC source (`source/`).
Revision r2 (audit remediation, re-run): `aws-poc/r2/` with its own
`SHA256SUMS` (`logs/vm-guarded.log`, `logs/vm-selftest.log`,
`logs/canary-analysis.txt`, `logs/mac-unit-tests.log`, `source/`). Where r1
and r2 differ, r2 is authoritative.

Contents: 1 scope · 2 separation of domains · 3 AWS SDK for Rust · 4 emulators
· 5 resource candidates · 6 idempotency model · 7 preventing connections to
real AWS · 8 threat model · 9 Terraform, OpenTofu, Ansible · 10 shared provider
model (KVM task) · 11 test plan · 12 implementation order · 13 Owner decisions
· 14 verification status · 15 audit remediation (r2).

## 1. Scope and relation to earlier decisions

- ADR 0006 (v1.17.0) decided the provider architecture: provider profiles in
  the targets file, a `Provider` trait and `ProviderEngine` beside the SSH
  `Engine`, optional crates, identity by natural key and ownership tags, no
  state file, and a mandatory emulator safety boundary (guarded connector,
  loopback IP literal, explicit static credentials, emulator-CA-only TLS,
  STS account preflight).
- The shared provider execution model
  (`docs/design/v1.18.0/provider-execution-model.md`, KVM task) adds the
  execution graph, `Known`/`Unknown` values, deferred nodes, `HostBinding`,
  staged approvals and recovery classes for all providers.
- This document keeps both and adds what v1.19.0 needs for AWS: the domain
  separation (§2), measured SDK costs and behaviour (§3), an
  emulator-neutral test strategy (§4), the first resources (§5), the
  idempotency model (§6), network-level isolation (§7), a threat model (§8),
  the position against Terraform/OpenTofu/Ansible (§9) and the AWS answers
  to the shared model (§10). ADR 0009 §4 lists the five places where an
  ADR 0006 decision is changed, each with its reason.

## 2. Separation of the three configuration domains

| | SSH OS configuration | local configuration | AWS API configuration |
|---|---|---|---|
| target | inventory host / `--host` | the controller host (local target, DESIGN §39) | provider profile (`[[provider]]`, `kind = "aws"`) |
| transport | Sinter SSH engine, pinned host key, `env -i`, no shell | local executor | AWS SDK for Rust through the guarded connector (§7) |
| resources | built-in types, plugins (`file`, `package`, …) | same types | `aws.*` types only |
| identity in approvals | `host_key_sha256` | local target | `{mode, kind, version, account, region, endpoint digest}` |
| engine | `Engine` | `Engine` | `ProviderEngine` |
| builds | default | default | cargo feature `aws` (default off) |

Rules:

1. **No translation.** An `aws.*` resource is never executed as a shell
   command, an `aws` CLI call, an SSH command, a plugin command or a local
   command. A host resource never calls an AWS API. There is no generic
   "run this AWS CLI on the host" resource.
2. **No fallback between domains.** A provider recipe without a provider
   profile is an error; it is never run against the local target or an SSH
   host. A host recipe in a bundle never inherits provider credentials.
3. **Typed hand-over only.** Values cross from the AWS domain to the SSH
   domain only as provider outputs through `HostBinding` (shared model §6;
   AWS specifics in §10). Nothing flows the other way.
4. **Separate credentials.** AWS credentials live only in the per-run
   directory of the emulator Sinter launched (§3.4) and are never passed to
   hosts, plugins, MCP output, approvals or run records.
5. **Separate locks.** Provider runs take the provider identity lock
   (emulator mode: endpoint digest; future real AWS: pinned account +
   region; §10.2, shared model §8.1); host stages take host locks.
6. **A host that happens to be an EC2 instance** is still configured only
   over SSH. Instance-level AWS settings (security groups, instance profile)
   are provider resources; OS settings are host resources.

## 3. AWS SDK for Rust

### 3.1 Versions used (crates.io, 2026-12-02)

`aws-sdk-sts 1.130.0`, `aws-sdk-s3 1.163.0`, `aws-sdk-sqs 1.123.0`,
`aws-types 1.7.0`, `aws-credential-types`, `aws-smithy-runtime 1.16.4`,
`aws-smithy-runtime-api 1.22.1`, `aws-smithy-types 1.9.5`, `aws-sigv4 1.6.6`,
`hyper 1.13.0`, `hyper-rustls 0.27.10`, `rustls 0.23.47` with `ring 0.17.14`,
`tokio 1.54.1`. MSRV of the SDK: Rust 1.94.1 (Sinter builds with 1.98.1).
The SDK publishes several releases a week; the lockfile pins exact versions
and advisories run on the `aws` lockfile state as well.

### 3.2 Size, build time, dependencies (measured, emulator-independent)

Standalone PoC binaries, `cargo build --release --locked`, cold target
directory each, macOS aarch64 developer machine (8 cores), rustc 1.98.1.
**The host was under heavy concurrent load from other work (load average
17–33 on 8 cores), so build times are indicative only** (the `s3` build
taking longer than `all` is load noise).

| Build | cold build | binary | stripped | unique normal deps | crates not in Sinter's tree |
|---|---:|---:|---:|---:|---:|
| PoC: STS only | 97 s | 6.04 MB | 4.25 MB | 93 | 73 |
| PoC: STS + S3 | 165 s | 11.07 MB | 6.59 MB | 133 | 109 |
| PoC: STS + SQS | 82 s | 8.39 MB | 5.64 MB | 94 | 74 |
| PoC: STS + S3 + SQS | 136 s | 13.36 MB | 7.93 MB | 134 | 110 |
| Sinter (`work/v1.18.0` @ 729164f, default features) | 104 s | 11.54 MB | 9.54 MB | 174 | — |

Linux aarch64 (Lima `vz`, 4 vCPU, 6 GiB, native): guarded PoC (STS+S3+SQS)
cold build 87 s, 16.25 MB unstripped, 134 unique deps; control build with
`aws-config` 93 s, 21.64 MB. PoC runtime maximum RSS **10.3 MiB** (whole
S3+SQS scenario, Linux).

Findings:

- S3 is the expensive crate (checksums: `crc-fast`, `md-5`, `sha1`, `sha2`;
  `aws-smithy-xml`, `aws-smithy-eventstream`); SQS (awsJson) is cheap.
- The SDK brings tokio, hyper 1, hyper-rustls, rustls + ring, `http`/`url`
  (+ the ICU stack through `idna`) that Sinter does not have today: about
  110 extra crate versions for STS+S3+SQS.
- A Sinter build with the provider linked was **not measured**; the
  standalone PoC numbers (which include their own tokio/hyper/rustls) are an
  upper bound for the increase.
- The guarded build contains none of `aws-config`, `aws-lc-rs`,
  `aws-lc-sys`, `aws-smithy-http-client`, `rustls-native-certs`,
  `openssl-sys`, `native-tls`, `hyper-tls`, `s2n-tls` (checked on macOS and
  Linux). No C toolchain beyond `ring`'s is needed.

### 3.3 Packaging options (users who do not use AWS pay nothing)

| Option | Default binary cost | Isolation | Release/test cost | Verdict |
|---|---|---|---|---|
| A. Feature `aws` in the `sinter` crate | none when off | none (same process) | one more feature combination | acceptable, but mixes provider code into the core crate |
| B. Workspace crate `sinter-provider-aws` behind feature `aws` (ADR 0006) | none when off | none (same process) | separate artefact `sinter` + `aws` variant; advisories on both lock states | **recommended** |
| C. Separate binary `sinter-aws` driven over a JSON protocol | none | process boundary: credentials and SDK never in the main process | protocol, versioning, approval/permit passing, second artefact | later option if process isolation of credentials is required |
| D. Plugin | none | plugin sandbox is for command catalogs | plugins cannot carry Rust SDK code (ADR 0004/0006) | rejected |

### 3.4 Authentication and the per-run credential location (H-1: ADR 0006 §5 kept)

ADR 0006 §5 stays exactly: credentials and CA come **only** from the
emulator's per-run directory `<isolated HOME>/.aws/emulator/<port>/`, mode
0600, owned by the user. r1 had weakened this (operator-chosen `run_dir`,
no owner check, HOME from the environment; the audit reproduced
`run_dir=$HOME` accepting the real `~/.aws/credentials`). r2 restores and
sharpens it:

- **Sinter launches the emulator.** The profile names the emulator `kind`,
  the binary and a Sinter-owned `base_dir`; it has no `run_dir`,
  `credentials_file`, `ca_file` or account key (unknown keys are refused).
  The launcher creates a **fresh** private HOME (`create_dir`, 0700, fails if
  it exists) under `base_dir` for every launch, starts the emulator with an
  empty environment (`PATH`, `HOME`, `EMULATOR_TELEMETRY=off` only), and keeps
  the child process. A client can only be built from that in-memory
  `Launched` handle (no public constructor), while the child is alive.
- **Fixed layout only.** The per-run directory is derived, never configured:
  `<launch HOME>/.aws/emulator/<port>/` with the endpoint's port. The launch
  HOME and the run directory must be directories owned by the running uid
  with mode 0700; `emulator_credentials` and `ca.pem` regular files owned by
  the uid with mode 0600; no symlink anywhere (`symlink_metadata`); every
  entry modified no earlier than the launch.
- **`base_dir` rules.** Absolute, canonical (no symlink component), owned by
  the uid, mode 0700, and not `/`, not the account's home, not an ancestor
  of it, not at or under its `~/.aws`. The home is taken from
  `getpwuid_r(getuid())`; the `HOME` variable is never trusted.
- **Credentials file.** Only the emulator section (`[default]`, as AWS
  Emulator 1.0.1020 writes it) is read. Refused: no section, any other
  section, a repeated section, `aws_session_token`, any unknown key, a
  missing value. Values are never logged.
- **Moto and the fake server** write no credentials themselves; Sinter's
  launcher creates the same layout in the launch HOME it just created
  (random synthetic keys, a copy of the test CA), so the same checks apply.
- No `aws-config`: no environment, profile, SSO, `credential_process`,
  web-identity, ECS or IMDS provider is linked. AssumeRole is not used.

Measured (emulator not AWS): unit tests on macOS and Linux (`h1_*`, 4 tests)
and, in the namespace run, `launch` refused for `base_dir` = the real home,
`/`, the parent of home and `~/.aws` with `HOME` set to a decoy; profiles with
`credentials_file`, `run_dir`, `expected_account` refused.

### 3.5 Endpoint

`endpoint_url` set explicitly on the shared config (all service clients);
S3 `force_path_style(true)`. The SDK's endpoint rules still run: without an
endpoint they resolve `sts.<region>.amazonaws.com` etc. (measured: the
guarded connector refuses them before DNS, §7). The profile must name the
endpoint; there is no default.

### 3.6 Error classification (used by plan/apply)

| `SdkError` variant | Meaning for Sinter | Outcome of a mutation |
|---|---|---|
| `ConstructionFailure` (incl. the read-only guard) | request not built | not applied |
| `DispatchFailure` with `is_user()` (guard refusal, TLS failure **while connecting**) | not sent | not applied |
| `DispatchFailure` io / other (incl. a TLS failure after the connection was established, M-2) | may have been sent | **unknown** → Indeterminate, re-observe |
| `TimeoutError` | may have been processed | **unknown** → Indeterminate, re-observe |
| `ResponseError` (unparsable) | processed, response lost | **unknown** |
| `ServiceError` 4xx (except 429) | rejected by the service | not applied |
| `ServiceError` 5xx and 429 (M-2) | may have been processed | **unknown** → Indeterminate, re-observe |

An unknown outcome is recorded as `indeterminate` in the ledger (ADR 0005),
never as `failed`; the resource is re-observed and the next plan decides.
A code may move to "rejected" only when AWS documentation states the request
was not processed (one row per code in the expectation table, §4.4).

Request IDs (`RequestId::request_id()`, S3 extended id) were present on every
service response and error of both emulators and are recorded in run records
(never secret). Error codes are compared as strings; the provider keeps an
expectation table from AWS documentation (§4.4).

### 3.7 Retries, timeouts, rate limits

- Reads (read-only client): standard retry mode, 3 attempts (measured on the
  fake server: `503 SlowDown`, `500` and a hanging server each produced
  exactly 3 requests; a hanging read ended after the 30 s operation timeout).
- Mutations (read-write client): retries **disabled**. Measured in r2 on the
  fake server and asserted as CHECKs: exactly one request each for `503`,
  `500`, a connection closed after the request, and a hang (10 s attempt
  timeout); all four classified **unknown**; for `500` and the dropped
  connection the full converge path re-observed the bucket and returned
  `Indeterminate`. Reason: ADR 0009 §2.5.
- Timeouts per client: connect 5 s, attempt 10 s, operation 30 s (profile-
  configurable within a maximum). Throttling on reads is absorbed by the
  standard retry; sustained throttling makes the node Indeterminate. No
  adaptive (client-side rate limiting) mode in the first release.
- Redirects are never followed (measured: `307` with a `Location` to an AWS
  host and `301 PermanentRedirect` each produced one request and an error;
  no connection to any other socket).

### 3.8 Eventual consistency, pagination

- After apply, the provider re-observes with bounded backoff (PoC: 5 rounds,
  0.2–3.2 s) until the plan is empty; otherwise Indeterminate. Real AWS
  propagation delays cannot be reproduced on the emulators (both were
  immediately consistent) → NOT VERIFIED.
- Paginators for every list API; observation uses id / name lookups
  (`HeadBucket`, `GetQueueUrl`) rather than listing.

### 3.9 Region, account, identifiers, tags, drift

- One provider profile = one account + one region. The preflight
  `GetCallerIdentity` binds the account into the approval. AWS Emulator does
  not separate resources by region or account (research A1): multi-region
  tests use one emulator per region.
- Identifiers: S3 bucket name (global namespace on AWS, natural key); SQS
  queue name within account+region (natural key), queue URL as observed id
  (shape on both emulators: `https://127.0.0.1:<port>/<account>/<name>`).
- Tags `sinter:id = <recipe>/<resource>` and `sinter:owner =
  <profile>/<scope>`; S3 via `PutBucketTagging` (replaces the whole set),
  SQS via `CreateQueue` tags / `TagQueue` / `UntagQueue`.
- Drift = difference between desired managed fields and observed fields;
  fields the recipe does not manage are reported, not changed (S3 tag sets
  are the exception, §6.3).

## 4. Emulators

### 4.1 Comparison (official sources as of 2026-12-02; "measured" = this PoC)

| | AWS Emulator | LocalStack | Moto Server | MinIO | ElasticMQ | DynamoDB Local |
|---|---|---|---|---|---|---|
| scope | all services with an AWS model; unimplemented → `501 NotImplemented` | many services | many services (Python mocks) | S3 only | SQS only | DynamoDB only |
| licence | CC0-1.0 (`vendor/` Apache-2.0) | code Apache-2.0 (repo archived 2026-03-23) + EULA | Apache-2.0 | AGPLv3 | Apache-2.0 | proprietary AWS licence (terms UNCONFIRMED) |
| free scope | everything, no fee | Hobby: free, **account required, non-commercial only**; Base $39/mo, Ultimate $89/mo (annual) | everything | source only | everything | free download |
| account / token | none | **account + auth token for every current release** (since 2026-03-23) | none | none | none | none (dummy keys) |
| commercial use | no restriction found | paid plan needed | permitted (Apache-2.0) | AGPL obligations | permitted | per licence (UNCONFIRMED) |
| arch / OS | Linux RPM/DEB x86_64 + aarch64; macOS/Windows only via self-built Docker image | Docker (arm64 UNCONFIRMED) | any Python ≥ 3.10; Docker images | build yourself (archived 2026-04-25, unmaintained) | JVM; native Docker amd64/arm64 | JRE 17+; Docker |
| dependencies | none (static package) | Docker | Python venv (`moto[server]`: Flask, Werkzeug, boto3, cryptography …) | Go toolchain | JVM or Docker | JVM |
| memory (measured, Linux aarch64) | RSS 350 MiB at start, 387 MiB after the scenario | not run | RSS 51–53 MiB at start, 85–87 MiB after the scenario | not run | not run | not run |
| start → healthy (measured) | 210–420 ms (4 runs) | not run | 232–352 ms (4 runs) | — | — | — |
| disk (measured) | RPM 201 MB, extracted 1.2 GiB | — | venv 287 MB + wheels 52 MB | — | — | — |
| persistence / init | in memory only, per process/port; restart = clean | paid feature | in memory; `/moto-api/reset`; recorder/replay | disk | HOCON + H2 | `-inMemory` / `-dbPath` |
| TLS | HTTPS only, per-run CA | — | `--ssl` or `-c/-k` (used with a per-run test CA) | — | — | — |
| auth | SigV4 with its per-run keys, required by default | token for the product itself | any key accepted | own keys | none | any |
| IAM / policy realism | not evaluated like AWS; never denies its own key; no bucket/KMS policies | paid (basic / advanced) | opt-in, "very basic" | own policy model | none | none |
| network realism | resources may get extra loopback endpoints; VPC realism UNCONFIRMED | EC2/Route 53 in the free plan UNCONFIRMED | none | — | — | — |
| error fidelity | stated aim: same errors as AWS; per-release fidelity scores | not checked | partial (see §4.3) | — | partial (JSON protocol support UNCONFIRMED) | — |
| maintenance | v1.0.1020 (2026-12-02), many releases a day, fixes only in latest | v2026.11 (2026-11-25), monthly | 5.2.6 (2026-11-23) | **archived, unmaintained** | 2.0.0-rc1 / 1.7.1 | 3.3.2 (2026-10-15) |
| telemetry | on by default; off with `--telemetry off` / `EMULATOR_TELEMETRY=off` (verified in log) | on by default (incl. auth token) | no statement found | — | — | since 2.1.0, opt-out UNCONFIRMED |
| used in this PoC | **yes** (primary) | **no** (account/token; stop condition) | **yes** (secondary) | no | no (needs JVM; not installed) | no |

Others found (official repos, not run): Floci (MIT, no account, many services,
EC2 through Docker), MiniStack (MIT, Python), fakecloud (AGPL-3.0, Rust,
opt-in SigV4/IAM checks), S3Proxy, Garage, SeaweedFS, GoAws. None is needed
for the first resources; each would need its own pin and divergence record.

### 4.2 Free versus paid

- Free with no account and no restriction found: AWS Emulator, Moto,
  ElasticMQ; free download with a proprietary licence: DynamoDB Local.
- LocalStack: every current release needs an account and an auth token; the
  free Hobby plan is non-commercial; persistence and IAM enforcement are
  paid. **Not used; no account was created** (task stop condition). Older
  unauthenticated images get no security fixes and are not considered.
- MinIO: archived and unmaintained; not used.

### 4.3 Measured divergence (S3 + SQS scenario, Linux aarch64, emulator not AWS)

| Probe | AWS documentation says | AWS Emulator 1.0.1020 | Moto 5.2.6 |
|---|---|---|---|
| `CreateBucket` again by owner (us-east-1) | 200 (legacy) / `BucketAlreadyOwnedByYou` elsewhere | 200 | 200 |
| `HeadBucket` missing | 404 | 404 `NotFound` | 404 `NotFound` |
| `GetBucketVersioning` missing | `NoSuchBucket` | 404 `NoSuchBucket` | 404 `NoSuchBucket` |
| `CreateBucket` invalid name (`Invalid_Bucket_Name`) | `InvalidBucketName` | 400 `InvalidBucketName` | **accepted** |
| `PutObject` with the SDK's default CRC32 checksum | accepted, checksum returned | ok, CRC32 returned | ok, CRC32 returned |
| `DeleteBucket` non-empty | 409 `BucketNotEmpty` | 409 `BucketNotEmpty` | 409 `BucketNotEmpty` |
| `DeleteObject` without version id on a versioned bucket | adds a delete marker | versions=1, markers=1 | versions=1, markers=1 |
| `DeleteBucket` with only a delete marker left | `BucketNotEmpty` | `BucketNotEmpty` (run 2) | **deleted** (run 2, see §14) |
| `CreateQueue` same name, same attributes | same URL | same URL | same URL |
| `CreateQueue` same name, different attributes | `QueueAlreadyExists` | 400 `QueueAlreadyExists` | 400 `QueueAlreadyExists` |
| `GetQueueUrl` missing | `AWS.SimpleQueueService.NonExistentQueue` | same | same |
| `SetQueueAttributes VisibilityTimeout=999999` | `InvalidAttributeValue` (max 43200) | 400 `InvalidAttributeValue` | **accepted** |
| `CreateQueue` right after `DeleteQueue` | `QueueDeletedRecently` (60 s) | 400 `QueueDeletedRecently` | **accepted** |
| connection reuse | — | 2 TCP connections for the scenario | 101 (closes connections) |

AWS Emulator matched the documented AWS behaviour on every probe; Moto
diverged on four. Neither result says anything about real AWS behaviour
beyond the documentation column.

### 4.4 Emulator-independent verification

1. **Sinter properties on every emulator** (guard, read-only plan with the
   exact observe allow-list, read-write clients limited to the approved write
   set, idempotent second run, drift detection, ownership refusal including
   another scope and foreign-tool markers, import adoption applied and
   followed by a no-op, purge bound to the approved set, explicit delete) are
   asserted as CHECKs. r2 result: 40 scenario CHECKs (14 of them the
   per-converge "plan used only the observe allow-list" check) and 24 negative
   CHECKs on each of AWS Emulator and Moto, all PASS. (r1 claimed "unknown outcome
   handling" here: that was wrong — r1 had no CHECK for it and did not
   re-observe, audit M-7.)
2. **Unknown outcomes** are tested only on the fake server (the emulators
   cannot produce them): 7 CHECKs in the PoC plus 10 request-count CHECKs in
   the analysis script (`source/scripts/analyze.py`, which now computes the
   counts that r1 only reported).
3. **AWS semantics** (error codes, delete rules, quotas) come from an
   expectation table written from AWS documentation, one row per operation
   and error the provider depends on. Emulators are scored against it; a
   divergence is recorded and the provider must stay safe under either
   behaviour (e.g. the provider never relies on `QueueDeletedRecently` or on
   name validation by the service: it validates bucket names and attribute
   ranges itself before planning).
4. **Faults the emulators cannot produce** (redirects, throttling, 5xx,
   dropped connections, hangs, a hostile `QueueUrl`) come from a fake TLS
   server with scripted responses, launched through the same launcher.
5. Each result records emulator kind, version, commit/wheel hashes and the
   label "emulator (not AWS)".

## 5. Resource candidates

| Service | Candidate type | Difficulty | Identity | Key risks | AWS Emulator | Moto | v1.19.0 |
|---|---|---|---|---|---|---|---|
| S3 | `aws.s3_bucket` (versioning, public access block, default encryption, tags) | low–medium | bucket name (global) + tags | global names, delete loses data, policies not emulated | measured (v1.17.0 + this PoC) | measured | **implement first** |
| SQS | `aws.sqs_queue` (standard queue attributes, tags; FIFO later) | low | name in account/region + tags | 60 s delete/recreate rule, attribute ranges, redrive references | measured | measured | **implement first** |
| SNS | `aws.sns_topic`, subscriptions | medium | name; subscription confirmation | subscriptions to external endpoints | not measured | documented, not measured | design later |
| DynamoDB | `aws.dynamodb_table` | medium–high | table name | capacity modes, GSIs are slow async updates, data loss on replace | not measured | documented, not measured | design later (DynamoDB Local as third reference) |
| SSM Parameter Store | `aws.ssm_parameter` (String/StringList) | low–medium | name | SecureString = secret handling (KMS) | not measured | documented, not measured | design; SecureString only with the secrets design |
| Secrets Manager | `aws.secret` | high (secret material) | name/ARN | secret values in plans, logs, MCP; rotation | not measured | documented, not measured | **design only** |
| IAM | role, policy, attachment, instance profile (ADR 0006 §4.1) | high (privilege) | name + tags | privilege escalation, policies not evaluated by emulators | measured (v1.17.0 probes) | documented, not measured | **design only** |
| EC2 | instance, volume, key pair | high | tags; `ClientToken` | cost, immutable fields, host hand-over (§10) | measured (v1.17.0 probes) | documented, not measured | **design only** |
| VPC / networking | vpc, subnet, IGW, route table, SG + rules | high | tags | default egress rule gap (v1.17.0), reachability | measured (v1.17.0 probes) | documented, not measured | **design only** |
| Route 53 | hosted zone, record sets | medium–high | zone + name + type | public DNS changes, change batches | not measured | documented, not measured | design later |
| CloudWatch | log group, alarm | medium | name | alarm actions referencing other resources | not measured | documented, not measured | design later |

"documented, not measured" = Moto documents a backend for the service; no
probe was run in this task.

### 5.1 `aws.s3_bucket` (first)

Fields: `name` (immutable), `versioning: enabled|suspended|unversioned`
(`unversioned` only at create; AWS cannot return to it), `public_access_block`
(4 flags), `encryption: sse-s3|sse-kms{key}` (KMS only after a KMS design),
`tags` (managed set incl. ownership), `state: present|absent`,
`allow_destroy`, `import`. Region is the profile's. Delete: only owned and
`allow_destroy: true`; refuses non-empty buckets unless
`purge_objects: true` (high class, irreversible). Purge (M-5): the plan lists
every version and delete marker (paginated) and puts their count and a
SHA-256 digest of the exact set into the approval; apply refuses buckets with
Object Lock (and fails closed when the lock state cannot be read), re-lists
the set and stops with Indeterminate when the digest differs (data added or
removed after approval is never deleted under the old approval), counts every
delete result and does not delete the bucket when any delete failed.
Measured r2 (emulator not AWS): an object added between plan and apply →
Indeterminate, bucket kept; re-plan → purge → bucket gone, on both emulators.
MFA Delete and replication: refused in v1.19.0 (observed configuration must
be off).

### 5.2 `aws.sqs_queue` (first)

Fields: `name` (immutable; `.fifo` suffix and `fifo: true` immutable),
`attributes` (managed subset: `VisibilityTimeout`, `MessageRetentionPeriod`,
`DelaySeconds`, `MaximumMessageSize`, `ReceiveMessageWaitTimeSeconds`,
`SqsManagedSseEnabled`; `RedrivePolicy` after references exist), `tags`,
`state`, `allow_destroy`, `import`. Attribute values validated by Sinter
against documented ranges before planning. Delete: high class; a recreate of
the same name within 60 s is planned as "wait" (AWS rule), never retried in a
loop.

## 6. Idempotency model

### 6.1 Cycle

```
observe (read-only client) → diff (pure, managed fields only) → plan
  → approval (ADR 0005 body + provider identity) → apply only approved steps
    (read-write client, mutation permit) → re-observe (bounded) → audit
      → second run: plan empty, zero mutating calls
```

Measured on both emulators: first converge S3 3 steps
(`CreateBucket`, `PutBucketTagging`, `PutBucketVersioning`), SQS 1 step
(`CreateQueue` with attributes and tags); second converge 0 steps and 0
mutating calls; attribute change 1 step then 0; out-of-band drift
(versioning suspended, visibility timeout changed) detected by audit,
repaired with 1 step, then 0.

### 6.2 API calls allowed in plan, audit and apply (M-3)

- Every operation the provider may send is a member of a closed type (`Op`).
  The client interceptor maps the operation metadata to `Op`; anything else
  is refused before serialization. No prefix rule.
- **Read-only client** (plan, audit, re-observation): exactly the observe
  list — STS `GetCallerIdentity`; S3 `HeadBucket`, `GetBucketVersioning`,
  `GetBucketTagging`, `ListObjectVersions`, `GetObjectLockConfiguration`
  (+ `GetPublicAccessBlock`, `GetBucketEncryption` when those fields are
  implemented); SQS `GetQueueUrl`, `GetQueueAttributes`, `ListQueueTags`.
  Read-named operations with side effects or secret/data output
  (`GetSessionToken`, `GetFederationToken`, `AssumeRole`, S3 `GetObject`,
  `GetSecretValue`, EC2 `GetPasswordData`, SQS `ReceiveMessage`) are not
  members and are refused (unit tests; runtime CHECKs for `GetSessionToken`
  and `GetObject`).
- **Read-write client**: created per apply with exactly the write operations
  derived from the approved steps (e.g. a plan `[PutBucketVersioning]` gives
  a client that can send only that). Measured: a client approved for
  `PutBucketTagging` refused `DeleteBucket` before sending.
- **No unguarded client.** The SDK config never leaves the guard module; the
  only accessor exists behind a test-only feature (`negative-tests`) used by
  the L7 negative demonstrations. Product builds: a compile-fail test that
  no public API returns an `SdkConfig` or an SDK client without the
  interceptor (planned for A1; not in the PoC).
- The plan records the operations it made; measured lists are in the CHECK
  lines.

### 6.3 Managed, unmanaged, import, drift

- A resource found by natural key without this scope's `sinter:owner` tag
  is **refused** (measured: "not managed by this owner; refusing (import
  required)"). `import: <name>` plans an explicit `Adopt` step (high class)
  that writes the ownership tags (measured).
- Ownership classes (M-4), decided in the plan for every type:
  this scope's `sinter:owner` → managed; no owner marker → refused unless
  `import` (then an explicit `Adopt` step, high class); **another scope's
  owner, or a foreign-tool marker** (`aws:cloudformation:*`, or a configured
  marker such as `managed-by=terraform|opentofu|pulumi`) → refused **even
  with `import`**; a foreign marker wins over our own owner tag. Measured r2
  on both emulators for S3 and SQS: unowned refused, import applied and
  followed by a no-op, other scope refused, `managed-by=terraform` refused
  (`aws:` tag keys are reserved by AWS and cannot be set by users, so the
  CloudFormation case is a unit test).
- Managed fields: only fields present in the recipe. S3 tags are one set
  (`PutBucketTagging` replaces all), so for buckets the tag set is managed as
  a whole and foreign tags are shown in the plan as removals (or the recipe
  lists them); SQS tags are managed per key.
- Audit = observe + diff; it reports drift, unmanaged extra fields and
  "not auditable" (observation failed). It never mutates.

### 6.4 Several regions and accounts, dependencies, tags

- One profile per account/region; a bundle may reference several profiles.
  The approval lists every provider identity. Identity lock per endpoint
  digest in emulator mode (an emulator does not separate regions or
  accounts, so two "regions" on one emulator share one lock), per pinned
  account + region in a future real-AWS mode (§10.2).
- References between provider resources (e.g. a queue's redrive target ARN,
  a bucket notification to a queue) are graph edges with `Known`/`Unknown`
  outputs (shared model §4); cross-profile references are allowed only for
  values that are not credentials.
- Tags identify ownership; they are not trusted alone for deletion: delete
  also needs the natural key from the recipe and `allow_destroy`.

### 6.5 Immutable attributes, replacement, destructive changes

- Immutable fields (bucket name, region, queue name, FIFO) changing → plan
  shows `replace` = delete + create; refused unless `allow_replace: true`;
  always high class; for S3 a replace loses data and additionally needs
  `purge_objects: true`.
- Deletes: explicit `state: absent` + `allow_destroy: true`; never implicit.
- High-class steps show their rollback class (§6.7) in the approval.

### 6.6 Partial failure, timeouts, idempotency tokens, consistency

- Steps run in dependency order; the first failure stops the run
  (fail-fast). Completed steps stay; nothing is rolled back automatically.
- A mutating call with an unknown outcome (timeout, I/O or TLS failure
  after the connection was established, unparsable response, 5xx, 429) is
  **not re-sent**. The provider re-observes the resource with the read-only
  client, records the observation, and the node ends **Indeterminate**
  (ledger `indeterminate`); the next plan shows the real state. Measured r2
  on the fake server (CHECKs): one request per mutating call; `500` and a
  dropped connection went through observe → plan → apply → unknown →
  re-observe → `Indeterminate { reobserved: true }`.
- Idempotency tokens where the API has them (EC2 `ClientToken` = digest of
  approval id + node id, ADR 0006 §3.4); S3/SQS rely on natural-key
  semantics (`CreateQueue` with identical attributes returns the same URL;
  `CreateBucket` by the owner returns 200 in us-east-1 or
  `BucketAlreadyOwnedByYou`), which the provider treats as "exists, re-observe",
  never as success of a different desired state.
- Eventual consistency: bounded re-observation after apply (§3.8); a
  read-after-write mismatch at the deadline is Indeterminate, not failure,
  not success.

### 6.7 Rollback classes

| Class | Meaning | Examples |
|---|---|---|
| recoverable | the previous state can be restored exactly by another API call | versioning Enabled↔Suspended (but never back to unversioned), tag changes, queue attribute changes, public access block flags |
| compensating only | a later call can produce an equivalent state, not the same object | delete + recreate a queue (same name and URL, but a new queue: messages and the 60 s recreate wait), recreate an empty bucket (same name only if still available) |
| irrecoverable | data or identity is lost | delete a non-empty bucket (`purge_objects`), delete a queue with messages, enabling versioning (cannot return to unversioned), releasing a globally unique bucket name |

Sinter never executes a compensating or irrecoverable step automatically as a
consequence of another step's failure.

## 7. Preventing connections to real AWS

### 7.1 Controls

| Layer | Control | PoC evidence r2 (emulator not AWS) |
|---|---|---|
| P0 profile | `mode` must be `emulator`; endpoint mandatory (no default, no fallback); `kind` only from the fixed table; unknown keys refused (`profile`, `expected_account`, `credentials_file`, `run_dir`, …) | 12 profile-refusal CHECKs per emulator; unit tests |
| P0 account (H-2) | the accepted account is fixed per `kind` in code (`aws-emulator` → `000000000000`, `moto` → `123456789012`); the profile cannot choose it; `MOTO_ACCOUNT_ID` removed by the launcher's empty environment | preflight CHECK on both emulators with `MOTO_ACCOUNT_ID=111122223333` in the hostile environment; unit tests |
| P0 launch + files (H-1) | Sinter launches the emulator with a fresh HOME under a checked `base_dir`; only the fixed layout of that launch, owned, 0700/0600, no symlink, created after the launch; HOME from `getpwuid_r` | 4 launch-refusal CHECKs per emulator (HOME env = decoy); 4 unit tests |
| L0 endpoint | `https://` + loopback IP literal only | unit tests + profile CHECKs |
| L7 connector | request authority must equal the allowed socket, checked before any resolution | SDK clients with no endpoint (STS, S3, SQS), virtual-hosted `bucket.localhost`, another loopback port: refused, not sent |
| L4 TCP | connects only to the allowed `SocketAddr`; no resolver; no proxy code | unit test; SYN capture shows only allowed sockets |
| TLS | per-run CA only (the test CA carries `nameConstraints` `IP:127.0.0.1/32`, L-6); handshake failure = not sent, non-retryable; failure after connect = unknown (M-2) | empty root store → refused as policy error, 1 attempt |
| API (M-3) | exact allow-lists: read-only = observe list; read-write = approved write set; no public unguarded client | CHECKs `GetSessionToken`, `GetObject`, `CreateBucket`, `CreateQueue` refused on read-only clients; `DeleteBucket` refused on a client approved for tagging; unit tests |
| SDK | `aws-config` not linked; credentials, region, endpoint never read from env/files; `AWS_*` / proxy variable **names** reported, values ignored (L-4) | hostile environment without effect; NOTE lists 26 ignored names |
| process | emulator started by Sinter with an empty environment, isolated HOME, telemetry off, loopback bind, version checked against the pin (AWS Emulator `--version`) | launch log, emulator log |
| network | emulator + client inside a user/net/mount namespace with only `lo` (§7.3) | r2: 0 canary events in the whole guarded namespace (fail-closed analysis) |
| logs / evidence | no headers, bodies or credential values logged | r2: exact-value scan of the launch's credential values over the evidence before the emulator stopped: 0 hits (N-1); pattern scan: key names and a GPG fingerprint only |

### 7.2 Hostile environment used in every guarded run

`HOME` pointing at a canary home whose `~/.aws/credentials` and
`~/.aws/config` contain synthetic keys, a `default` profile with
`endpoint_url = https://sts.amazonaws.com`, a `credential_process` that
writes a marker, an AssumeRole profile, an SSO profile; and
`AWS_ACCESS_KEY_ID/SECRET/SESSION_TOKEN`, `AWS_PROFILE`, `AWS_REGION`,
`AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_S3/STS/SQS` (real AWS hostnames),
`AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`,
`AWS_CONTAINER_CREDENTIALS_FULL_URI` (ECS address), `AWS_EC2_METADATA_*`,
`AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ROLE_ARN`, `AWS_CA_BUNDLE`,
`SSL_CERT_FILE`, `AWS_USE_FIPS_ENDPOINT`, `AWS_USE_DUALSTACK_ENDPOINT`,
`HTTP(S)_PROXY`, `ALL_PROXY`. All values are synthetic.

### 7.3 Network-level isolation test (Linux aarch64 VM, unprivileged; r2)

Two separate `unshare -rnm` (user + network + mount) namespaces (M-1):

- **guarded**: the PoC launches AWS Emulator, Moto and the fake server
  itself; the guarded client runs as the original uid in a nested user
  namespace (so `getuid()`/`getpwuid()` see the real account); canaries.
  **Every canary event in this namespace is a FAIL**, in any phase
  (including setup, launch and teardown) and when it cannot be attributed.
- **selftest**: canaries, detector self-tests and the unguarded control
  client; no emulator. Each phase must trigger its own expected detector.

Both namespaces: only `lo`; `169.254.169.254` (IMDS) and `169.254.170.2`
(ECS) on `lo` with HTTP canaries; a global-scope IPv6 source address
(`fd00:5137::1/128`) so IPv6 attempts produce packets; default routes (v4,
v6) to `lo`; an AF_PACKET capture of `lo`; a canary DNS server on
`127.0.0.53` bind-mounted as `/etc/resolv.conf`; `/etc/nsswitch.conf` bound to
`hosts: files dns`; `/run` replaced by an empty tmpfs (hides D-Bus, nscd and
resolved sockets of the root namespace); a proxy canary on `127.0.0.9:3128`;
an inotify watch on the hostile `~/.aws`. Phases are attributed by event time
against recorded boundary times (not by reading a phase file at event time).

Result r2 (`aws-poc/r2/logs/canary-analysis.txt`, 29 CHECKs, 0 FAIL):

| Check | Result |
|---|---|
| guarded: canary events in any phase | 0 |
| guarded: `credential_process` executions | 0 |
| guarded: TCP SYN targets | only 127.0.0.1:19297, :15000, :18443 |
| fake server request counts (10 CHECKs) | read 503/500/hang ×3, redirects ×1, mutating 500/drop/503/hang ×1, re-observation after unknown outcome |

Two attribution problems were found and are recorded, not hidden:

- **r1 run 3** (audit M-1): the analysis showed `selftest-file` and
  `control-env` as NO DETECTION; one file-open event carried an empty phase
  and another was attributed to the next phase (`selftest-dns`), because the
  phase file was written non-atomically and read at event time. r1's final
  run fixed the write (atomic rename, dwell), but the r1 analysis still
  dropped unknown-phase events silently (fail-open). r2 attributes by time
  and fails closed.
- **r2 run 1**: the fail-closed analysis reported 11 events in the guarded
  phase `guarded-end`: directory reads of the hostile `~/.aws` and its
  `sso/cache`. Cause established from the VM journal: `systemd-tmpfiles-clean`
  of the root namespace started at the same second and walks `/var/tmp`
  (inotify is not namespace-scoped). No file was opened. The harness moved
  the hostile home out of `/var/tmp`; run 2 had 0 events. Run 1 stays in the
  evidence (`r2/logs/vm-run/run1/`, `canary-analysis-run1.txt`).

### 7.4 Detector self-test and control (each detector fires in its own phase)

| Phase | What ran | Expected detector (all fired in r2) |
|---|---|---|
| selftest-file | `open()+read()` of `~/.aws/credentials` | file |
| selftest-dns | `getent hosts sts.amazonaws.com` | DNS |
| selftest-imds | `curl` to 169.254.169.254 | IMDS |
| selftest-egress4 | `curl` to `203.0.113.10` | non-loopback IPv4 packet (the SYN) |
| selftest-egress6 | `curl -6` to `[2001:db8::1]` | non-loopback IPv6 packet — **indirect**: the capture saw the kernel's ICMPv6 unreachable from the namespace's own v6 source, not the SYN itself |
| selftest-proxy | `curl -x http://127.0.0.9:3128` | proxy (M-6) |
| selftest-egress-name | `curl https://sts.amazonaws.com` | DNS |
| control-env | unguarded default chain, hostile env | `~/.aws` read; env credentials used; then "FIPS and custom endpoint are not supported" |
| control-env-endpoint | same, FIPS off | DNS `sts.amazonaws.com` |
| control-credential-process | `AWS_PROFILE=canary-process` | process executed, DNS `sts.eu-west-3.amazonaws.com` |
| control-assume-role | `AWS_PROFILE=canary-assume` | DNS |
| control-sso | `AWS_PROFILE=canary-sso` | `~/.aws` read, SSO cache lookup |
| control-ecs | ECS full URI | `GET /creds` on 169.254.170.2 |
| control-imds | no credentials | `PUT /latest/api/token` on 169.254.169.254 |

The control binary is a test-only build (`--features control`) run only in
the selftest namespace.

### 7.5 Not covered by the namespace test

- **Non-IP paths** (M-6): the mount namespace shares the file system, so
  Unix-domain sockets that are files remain reachable; `/run` is replaced by
  an empty tmpfs, which hides the usual ones (D-Bus, nscd, systemd-resolved
  varlink), but sockets elsewhere (e.g. under `/var` or `/tmp`) are not
  covered, and abstract Unix sockets belong to the network namespace (so they
  are isolated). `AF_VSOCK` (Lima `vz`) is outside network namespaces and not
  restricted. Neither the guarded client nor the SDK uses these paths; the
  emulators' use of them is not proven absent. A seccomp filter denying
  `connect` on `AF_UNIX` (except allow-listed paths) and `socket(AF_VSOCK)`
  for the emulator and client processes is the A2 hardening step.
- macOS developer runs (no namespace): the in-process guard only.
- The SDK's behaviour with real AWS responses (never contacted).
- The IPv6 detector fired only indirectly (ICMPv6 unreachable); a direct
  capture of the v6 SYN is not shown.

## 8. Threat model

Assets: real AWS accounts and their resources and bills; credentials on the
operator's machine (`~/.aws`, env, SSO caches, IMDS on cloud hosts); data in
buckets/queues; approval integrity; evidence integrity.

| # | Threat | Mitigation | Residual |
|---|---|---|---|
| T1 | default SDK chain picks up real credentials or IMDS/ECS and reaches AWS | `aws-config` not linked; static credentials from the per-run file of an emulator Sinter launched; connector refuses non-allowed sockets; namespace in formal runs | developer error writing a new client outside the constructor → the SDK config never leaves the guard module (M-3), compile-fail test (A1), dependency test |
| T2 | recipe, bundle, MCP or tunnel request supplies an endpoint, credentials or a profile path | recipes/requests name profiles only (ADR 0006 §3.1, shared model §7.4); profile parser refuses unknown keys | an administrator's profile edit is trusted, but it can no longer name a credentials file, a run directory or an account |
| T2a | real credentials reach a loopback service that is not the emulator (another local process, a TLS-terminating forwarder to AWS) (audit H-1) | profile cannot point at any credentials file; only the launch's own per-run layout is read; `base_dir` refuses HOME, `/`, ancestors, `~/.aws` (HOME via `getpwuid`); fixed `[default]` section only, no session tokens | a local process of the same uid can still race the launch directory; per-run files are checked for owner/mode/age |
| T2b | an operator "fixes" a failing preflight by entering a real account (audit H-2) | accepted account fixed per `kind` in code; no profile key for it; `MOTO_ACCOUNT_ID` removed | — |
| T3 | environment / config-file override (`AWS_ENDPOINT_URL*`, `AWS_PROFILE`, proxies, CA bundle) | loaders never built; verified with a hostile environment | — |
| T4 | DNS, redirect, proxy, virtual-hosted S3 or host-prefixed operation changes the authority | IP literal only, no resolver, no proxy code, path style, redirects not followed, L7/L4 checks | — |
| T5 | emulator itself egresses (telemetry, updates, Lambda-like code execution) | telemetry off, isolated HOME, loopback bind, namespace without route out in formal runs; code-executing services not used | developer runs outside the namespace |
| T6 | malicious or buggy emulator response (queue URL or `Location` pointing elsewhere, huge bodies) | outputs never become connection targets (r2 CHECK: a `QueueUrl` pointing at an AWS host was sent only as data to the allowed socket); endpoint from profile only; read timeouts; response body limit in the connector (A1: 10 MiB for control-plane responses, streaming bodies excluded; not in the PoC, L-6); test CA with `nameConstraints IP:127.0.0.1/32` | parser bugs in SDK crates |
| T7 | credentials in logs, plans, approvals, MCP output, evidence | values never logged; attempt log has sockets and op names only; exact-value scan of the evidence while the emulator still runs (N-1, r2: 0 hits) plus a pattern scan | emulator log format may change → scan stays in the harness |
| T8 | supply chain: emulator released many times a day; PyPI packages; SDK crates | emulator RPM signature verified against the pinned fingerprint, version/commit recorded, lock file proposal (v1.17.0 §3); Moto wheels hashed; SDK in `Cargo.lock` + advisories | emulator runs native code from AWS; Moto runs many Python packages: both only inside the namespace for formal runs |
| T9 | an approval made against an emulator is replayed against real AWS | provider identity (mode, kind, version, account, region, endpoint digest) in the approval digest; `mode = aws` not buildable | — |
| T10 | destructive change to an unmanaged or foreign resource | ownership classes (§6.3: other scope and foreign tools refused even with `import`), explicit delete flags, purge bound to the approved set digest (§5.1), high class | tags can be forged by anyone with tag permission in a real account → real-AWS design must add IAM guidance |
| T11 | duplicate or racing mutations after an unknown outcome | no SDK retries on mutations; 5xx/429/post-connect TLS = unknown; Indeterminate + re-observe (r2 CHECKs); tokens where available | concurrent controllers without a provider-side lock (§10.2) |
| T12 | emulator success mistaken for AWS success | every result labelled "emulator (not AWS)"; expectation table separates documented AWS semantics | — |

## 9. Terraform, OpenTofu, Ansible

| | Terraform | OpenTofu | Ansible `amazon.aws` | Sinter (this design) |
|---|---|---|---|---|
| licence | BSL 1.1 (≥ 1.6), licensor IBM | MPL-2.0, Linux Foundation / CNCF Sandbox | GPL-3.0-or-later collection | Apache-2.0 / MIT |
| state | state file (local/remote backend, locking) | same | none (modules query AWS) | none: natural keys + ownership tags; run record = evidence only |
| plan | yes | yes | check mode per module | yes, read-only client, approval-bound |
| approvals | external (CI, Terraform Cloud) | external | external | built-in signed approvals (ADR 0005) |
| AWS coverage | very large | same provider | large | two resources first |
| custom endpoints / emulators | `endpoints {}`, env, "best effort", tested only against AWS | same | `endpoint_url`, tested only against AWS | mandatory emulator mode with guard and namespace isolation |
| hosts | via provisioners / other tools | same | yes (SSH) | yes (SSH, existing core) |

Sinter does **not** reimplement Terraform state. What Sinter keeps:

1. no persistent state; the source of truth is AWS (observed) plus the recipe;
2. ownership tags and natural keys for identity;
3. per-run records of outputs and request ids for evidence;
4. the provider identity lock during a run.

Coexistence options (no lock-in either way):

- **Terraform/OpenTofu for AWS, Sinter for hosts**: Sinter reads a
  read-only JSON file of values produced by `terraform output -json`
  (operator-supplied path, schema-checked, values never credentials) as an
  inventory input. Sinter never reads `.tfstate`.
- **Sinter audit of resources managed elsewhere**: read-only observation of
  named resources, reported as "unmanaged (owner: other)"; never changed.
- **Foreign-marker refusal**: resources tagged by CloudFormation
  (`aws:cloudformation:*`) or by an administrator-configured tag
  (e.g. `managed-by=terraform`) are refused even with `import`.
- **Ansible**: Sinter does not call Ansible modules; the comparison stays in
  the Ansible gap backlog.

## 10. Shared provider model: AWS requirements and answers (for the KVM task)

AWS accepts the shared model (`docs/design/v1.18.0/provider-execution-model.md`)
and answers its "[AWS to confirm]" points:

1. **Provider identity** in approvals (H-2 resolved): `{profile, kind:
   "aws", mode, emulator kind, emulator version (checked against the pin at
   launch: AWS Emulator `--version`; Moto from the pinned wheel), account,
   region, endpoint digest}`. In emulator mode the account is the fixed
   value of the kind (`000000000000` / `123456789012`), known at plan and
   confirmed by the preflight; a mismatch stops the run before any other
   call. Changing any field changes the approval digest.
2. **Locks (§8.1, audit L-3)**: emulator mode keys the provider identity lock
   on the **endpoint digest** (AWS Emulator does not separate regions or
   accounts, and every emulator shares the same fixed account, so
   `account/region` would both under- and over-serialize). A future real-AWS
   mode keys it on the profile's pinned account + region at claim time and
   compares it with the preflight result. Provider-side lock: none in the
   first release; concurrency is controlled by the controller identity lock,
   ownership tags, natural keys / `ClientToken`, and re-observation before
   every mutation. Two controllers on different machines can still race →
   documented limitation; a lock object (S3 conditional write or DynamoDB
   conditional put) is a later option with its own design.
3. **Outputs and known-at** (shared model §4.1): `aws.s3_bucket`: `name`,
   `arn` (plan); `aws.sqs_queue`: `name` (plan), `url`, `arn` (apply or
   observe). For EC2 (design only): `instance_id` (apply), `private_ip`
   (plan if declared on the ENI as a fixed private IP = `reserved`, else
   apply), `public_ip` (apply, never a binding source unless an Elastic IP
   owned by the run), `az` (plan when the subnet is known).
4. **EC2 address trust** (shared model §6.3 terms): `reserved` = a private
   IP declared on the primary ENI in an owned subnet (assigned by EC2);
   `lease:provider-api` = the ENI's private IP read from `DescribeInstances`
   for the instance id created in this run, authenticated by the provider
   identity. Public IPs and DNS names are display-only unless the binding
   names an Elastic IP owned by the run. As in the shared model, "assigned by
   the provider" is not anti-spoofing inside the subnet: the host key is the
   final check.
5. **EC2 host key (audit L-1, aligned with the shared model's `HostBinding`
   `generated` / `pinned`)**: both `generated` and `pinned` deliver the host
   private key through user data, which every principal with
   `ec2:DescribeInstanceAttribute` in the account can read — a wider set than
   libvirt's "root on the host". The shared model's trust argument ("the
   seed reader is inside the provider identity's trust boundary") therefore
   holds for AWS only if the approver accepts that set as trusted; the
   approval shows this as a notice. AWS rules:
   - `rotate_on_first_contact = true` is **mandatory** for `generated` and
     `pinned` (as the shared model now states for AWS);
   - **rotation does not protect the first contact**: someone who read the
     user data before the first session and can answer on the bound address
     can impersonate the instance and the "rotated" key is theirs. AWS
     therefore additionally requires the `console` fingerprint
     (`GetConsoleOutput` over the authenticated provider channel) to match
     the expected key before the first session, as a **cross-check** (never as
     the sole source, as in the shared model), **or** a first contact from a
     runner inside an owned private subnet; otherwise the binding is refused;
   - the residual risk (user-data readers who can also spoof the address
     inside the subnet) is stated in the approval notice;
   - TOFU, `ssh-keyscan`, `accept-new` never.
   EC2 stays design-only; these rules are settled before EC2 is scheduled.
6. **Reachability**: `direct` only (no `via_provider_host` for AWS in the
   first design; SSM Session Manager or a bastion would be new transports and
   are out of scope).
7. **Emulator mode**: emulator instances do not boot an OS; `from_provider`
   bindings are refused unless they map to Sinter's fake target (ADR 0006
   §5 M-6.1); an emulator-returned IP is never dialled.
8. **Recovery classes**: AWS step tables use §6.7; `RunInstances` is
   "compensating only" (terminate), `TerminateInstances` and volume delete
   are irreversible.
9. **Timeouts / waits**: provider waits (instance `running`, status checks)
   are bounded; timeout = Indeterminate, as in the shared model §8.2.

## 11. Test plan (no real AWS anywhere)

| Level | Content | Where | Pass criterion |
|---|---|---|---|
| unit | profile parser (kind table, no account/credentials/run_dir keys), launcher `base_dir` rules with an injected home, per-run layout (owner, mode, symlink, age), credentials section parser, fixed accounts, exact operation allow-lists (read-only and read-write), ownership classes, endpoint validator, L4 guard, TLS error detection through io wrappers, pure diff/plan per type, attribute range validation | any OS, no network | all pass (r2: 14 unit tests on macOS and Linux) |
| compile-fail | no public API returns an `SdkConfig` or an SDK client without the operation guard (M-3) | any OS | does not compile |
| dependency (L-2) | the control client lives in a separate `publish = false` crate outside the product workspace; the absence of `aws-config`, `aws-lc-*`, `aws-smithy-http-client`, `rustls-native-certs`, `openssl-sys`, `native-tls`, `hyper-tls`, `s2n-tls` is checked with the release build's exact command, features and `--target` (`cargo tree -p sinter --features aws -e normal,build`), and the release binary has no `aws_config` symbol | Linux + macOS | assertion (PoC r2: absent in the product feature set; 0 `aws_config` strings in the binary) |
| conformance | the S3/SQS scenario (converge, no-op rerun, drift, ownership classes, import applied, purge digest, errors, delete) on AWS Emulator (pinned) and Moto (pinned), each launched by Sinter | Linux VM, guarded namespace | Sinter CHECKs pass on both; divergences recorded against the expectation table |
| fault injection | fake TLS server: redirects, throttling, 5xx, dropped connection, hang, hostile `QueueUrl`; read vs mutating request counts; unknown outcome → re-observe → Indeterminate; a TLS alert after connect (planned) | guarded namespace | read: 3 attempts; mutating: 1; Indeterminate; redirects not followed; counts asserted by the analysis script |
| isolation (M-1, M-6) | guarded namespace with the hostile environment (every event = FAIL, time-based attribution); separate selftest namespace where each detector (file, DNS, IMDS, ECS, proxy, IPv4, IPv6) must fire in its own phase; unguarded control | Linux VM | guarded: zero events; selftest: every detector fires |
| secrets in evidence (N-1) | exact-value scan of the launch's credential values over the evidence before the emulator stops (values in memory only) | guarded namespace | 0 hits |
| approvals | provider identity (incl. fixed account and verified emulator version) in the digest; an emulator approval refused for a different identity; `mode = aws` refused | unit + integration | assertion |
| CLI/MCP | plan/audit through MCP read-only; apply request-only | fake provider + emulator | boundary review before enabling |
| release | `aws` artefact built separately; advisories on both lockfiles | gate | — |

Evidence for every emulator run (L-5): emulator kind, the version read from
the binary and checked against the pin, package hash and signature result (or
wheel hashes), the label "emulator (not AWS)", the raw build logs, canary
analysis, attempt logs; web research saved with retrieval time and a digest
of each page.

## 12. Implementation order (proposal)

| Step | Content | Depends on |
|---|---|---|
| A0 | this design + ADR 0009; independent audit | — |
| A1 | crate `sinter-provider-aws` (feature `aws`, default off): guarded constructor, profile parser, error classification, read-only/read-write clients, dependency test — ported from the PoC | shared model E1 (graph with fake provider) |
| A2 | conformance harness: namespace runner, canaries, fake server, emulator pins (AWS Emulator RPM + signature, Moto wheels), expectation table | A1 |
| A3 | `aws.sqs_queue` end to end (plan, approval, apply, audit) | A1, A2, ADR 0005 provider approvals |
| A4 | `aws.s3_bucket` (versioning, PAB, encryption SSE-S3, tags; delete rules) | A3 |
| A5 | MCP read-only plan/audit for providers (boundary review) | A3 |
| later | IAM, EC2 (+ `HostBinding`), VPC, secrets — design reviews first; real AWS only after a separate Owner approval | shared model E2 |

## 13. Owner decisions

| ID | Question | Recommendation |
|---|---|---|
| AWS-D1 | Packaging: option B (workspace crate behind `aws`, separate artefact) or C (separate binary)? | B now, C as a later option |
| AWS-D2 | First resources `aws.sqs_queue` then `aws.s3_bucket`; IAM/EC2/VPC/secrets design-only in v1.19.0? | yes |
| AWS-D3 | Emulators for conformance: AWS Emulator (primary) + Moto (secondary); LocalStack and MinIO not used? | yes; any LocalStack use needs an account and a paid plan for commercial use → separate Owner decision with cost |
| AWS-D4 | Mutating calls without SDK retries (unknown outcome → Indeterminate + re-observe), amending ADR 0006 §3.4? | yes |
| AWS-D5 | Formal emulator runs only inside the user/net/mount namespace on Linux; macOS runs are developer-only? | yes |
| AWS-D6 | Emulator pin policy given daily releases (fixes only in latest): pin per development step and update deliberately, or track latest? | pin per step; update when a step starts or a security fix is announced |
| AWS-D7 | Provider-side lock for AWS: none in the first release (identity lock + tags), documented multi-controller limitation? | yes |
| AWS-D8 | EC2 host key: `generated`/`pinned` with mandatory rotation on first contact **and** a `console` cross-check (or a first contact from an owned private subnet), with the user-data-reader residual risk shown in the approval (§10.5)? | yes (design only until EC2 is scheduled) |
| AWS-D12 | The fixed emulator account table (`aws-emulator` → `000000000000`, `moto` → `123456789012`) is changed only by a reviewed code change (H-2)? | yes |
| AWS-D13 | Sinter (not the operator) launches the emulator for every formal run, with a fresh HOME under a checked `base_dir`; attaching to an emulator started by someone else is not supported (H-1)? | yes |
| AWS-D14 | Emulator-mode lock key = endpoint digest; real-AWS mode (future) = pinned account + region (L-3)? | yes |
| AWS-D9 | Foreign-tool marker refusal list default (`aws:cloudformation:*`) and an administrator-configurable list? | yes |
| AWS-D10 | Terraform/OpenTofu coexistence through a read-only `terraform output -json` inventory input (no state parsing)? | yes, as a later item |
| AWS-D11 | Any real-AWS stage (feature `aws-real`): separate ADR, budget, account and acceptance — not requested now | keep refused |

## 14. Verification status

Independent audit `AUDIT-AWS-EMULATOR` (2026-12-03): **CONDITIONAL GO**, no
BLOCKER; findings H-1, H-2, M-1..M-7, L-1..L-6, N-1, N-2. Revision r2 (§15) is
implementation self-review of the remediation; it has **not** been
re-audited. Environment of the measured PoC (r1 and r2): the existing local
Sinter build VM (Rocky Linux 10.2, aarch64, Lima `vz` native virtualization,
4 vCPU, 6 GiB) on the main development machine; VM state Stopped → started →
Stopped for each revision. AWS Emulator 1.0.1020 (RPM 1.0.1020.1, sha256
`f48cfa42…403c` in both revisions, commit `7898aa9c…`, signature VALIDSIG with
the pinned fingerprint, version checked by the launcher in r2) and Moto 5.2.6
(PyPI wheels hashed). Every result: emulator (not AWS).

r1 defects found and fixed during the PoC (self-review), each re-run:

1. run 1: the operation guard read the operation name in
   `read_before_execution`, before the operation config was applied → every
   operation looked unknown and was refused. Fixed: `read_before_serialization`.
2. run 1: the run-dir rule refused AWS Emulator 1.0.1020's own `config` file.
   r1 "fixed" this by refusing only `.aws` directories and dirs with a shared
   `credentials` file — which the audit showed to be too weak (H-1). r2
   replaced the whole rule (§3.4).
3. run 2: the S3 purge issued a `DeleteObject` without version id after
   purging versions, which adds a delete marker → `BucketNotEmpty` on AWS
   Emulator (correct AWS behaviour). Moto deleted the bucket anyway
   (divergence recorded in §4.3). Fixed: purge versions and markers only.
4. run 2: TLS failures (empty root store) were classified as retryable I/O
   (3 attempts) because `io::Error::source()` skips the wrapped error.
   Fixed: recursive unwrapping; unit test with nested io errors.

NOT VERIFIED after r2 (does not block this design; blocks any real-AWS claim):

- any behaviour on real AWS (never contacted);
- real eventual-consistency delays and real throttling;
- IAM / bucket policy evaluation (emulators do not evaluate them);
- a direct capture of an IPv6 SYN (the IPv6 detector fired through the
  ICMPv6 unreachable only);
- non-IP paths: Unix sockets outside `/run`, `AF_VSOCK` (§7.5; seccomp is A2);
- a TLS alert after the connection was established (classified unknown by
  code; no fake-server case yet);
- the response body size limit (design only, not in the PoC);
- the compile-fail test for unguarded clients (A1);
- the exact-value secret scan covers the files present while the emulator
  ran; logs written after the emulator stopped are covered by the pattern
  scan only;
- the `base_dir = ~/.aws` refusal at runtime was reached through "no such
  directory" in the VM (no `~/.aws` there); the rule itself is covered by a
  unit test with an injected home;
- a Sinter build with the provider linked (only standalone PoC sizes);
- build times on an idle host (r1 host load 17–33);
- LocalStack, ElasticMQ, DynamoDB Local, MinIO (not run);
- SNS, DynamoDB, SSM, Secrets Manager, IAM, EC2, Route 53, CloudWatch on Moto;
- x86_64 (all runs aarch64);
- an independent re-audit of r2.

## 15. Revision r2: remediation of `AUDIT-AWS-EMULATOR`

PoC r2 source and evidence: `aws-poc/r2/` (the r1 copies are unchanged).
macOS: 14 unit tests pass (no network). Linux VM, guarded namespace: 135
CHECKs PASS (AWS Emulator 40 + 24, Moto 40 + 24, fake server 7); fail-closed
analysis 29 CHECKs PASS, 0 FAIL (run 2; run 1 found the tmpfiles event of
§7.3).

| Finding | Change (design / ADR / PoC) | Verified (emulator not AWS) |
|---|---|---|
| H-1 credentials location | ADR 0006 §5 kept and sharpened: Sinter launches the emulator; fixed layout of that launch only; owner/mode/symlink/age checks; `base_dir` refuses `/`, HOME, ancestors, `~/.aws`, HOME from `getpwuid_r`; fixed `[default]` section; no credentials/run_dir/CA keys in profiles (§3.4; ADR 0009 §2.6) | 4 unit tests; 4 launch-refusal + 2 profile-refusal CHECKs per emulator |
| H-2 account sentinel | account fixed per `kind` in code; no profile key; Moto's `MOTO_ACCOUNT_ID` removed by the empty launch environment; emulator version checked at launch and part of the identity (§7.1, §10.1; ADR 0009 §2.6) | 2 unit tests; preflight CHECKs with a hostile `MOTO_ACCOUNT_ID`; 3 profile-refusal CHECKs per emulator |
| M-1 fail-open analysis | two namespaces; guarded: any event = FAIL incl. setup/teardown/unattributable; time-based attribution; per-detector CHECKs in the selftest namespace; r1 run 3 misattribution recorded (§7.3) | `canary-analysis.txt` r2 |
| M-2 outcome classification | 5xx/429 and post-connect TLS failures = unknown; re-observe → Indeterminate implemented in converge; ledger `indeterminate` (§3.6, §6.6) | 4 fake-server CHECKs + 10 count CHECKs |
| M-3 operation guard | closed `Op` type; exact observe list; read-write clients carry the approved write set; `SdkConfig` private, test accessor behind a test-only feature; compile-fail test planned (§6.2) | 2 unit tests; 5 runtime refusal CHECKs |
| M-4 import and ownership | other scope and foreign-tool markers refused even with `import`; SQS import; adopt applied, then no-op (§6.3) | 1 unit test; 5 CHECKs per type per emulator |
| M-5 purge | paginated version listing; approved count + digest; re-list and compare at apply; Object Lock refused, unknown lock state refused; failures counted, bucket kept (§5.1) | 2 CHECKs per emulator |
| M-6 detectors and non-IP paths | proxy and IPv6 self-tests; global v6 source; nsswitch `files dns`; `/run` tmpfs; Unix socket / vsock limits stated, seccomp planned (§7.3–§7.5) | selftest CHECKs (IPv6 indirect) |
| M-7 evidence wording | §4.4 corrected; request counts computed and asserted by `analyze.py` in `source/` | 10 count CHECKs |
| L-1 EC2 host key | aligned with the shared `HostBinding`: rotation mandatory but not protecting the first contact; `console` cross-check or owned private subnet required; notice (§10.5) | design only |
| L-2 dependency test | separate control crate; release-equivalent `cargo tree`; symbol check (§11) | PoC r2: product feature set without `aws-config`; 0 `aws_config` strings |
| L-3 lock key | emulator mode: endpoint digest; real AWS (future): pinned account + region (§10.2) | design only |
| L-4 `AWS_*` report | ADR 0006 §3.5 item 3 kept: names of `AWS_*` and proxy variables reported, values ignored | NOTE in every PoC run (26 names) |
| L-5 provenance | raw build logs kept (r2); emulator version checked against the pin at launch; web pages to be saved with time and digest (§11) | `r2/logs/vm/r2-build/` |
| L-6 responses | body limit in the connector (A1, not in the PoC); hostile `QueueUrl` test; test CA with `nameConstraints` | 1 CHECK; `vm-setup.log` shows the constraint |
| N-1 secret scan | exact-value scan while the emulator runs | 1 CHECK per emulator, 0 hits |
| N-2 IPv6/proxy/Unix | see M-6 | partly (see §14) |
| shared model (KVM) | identity fields with the fixed account (§10.1) unblock the shared model's pending H-2 note; `lease:provider-api` and AWS rotation rules agree with shared model §6.3; lock key per L-3 | design |
