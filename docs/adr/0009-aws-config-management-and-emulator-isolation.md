# ADR 0009: AWS configuration management (v1.19.0) and emulator isolation

- Status: **Proposed — design only (v1.19.0 pre-design, written on the
  v1.18.0 development line).** No product code exists or changes. Real AWS is
  **not approved**: no real AWS account, credential, endpoint or API call is
  used in development or tests. Every result this ADR cites is
  **"emulator (not AWS)"**; emulator success is never reported as real-AWS
  success. Using real AWS needs a separate Owner approval and its own
  acceptance.
- Date: 2026-12-03; revision r2 the same day after the independent audit
  `AUDIT-AWS-EMULATOR` (CONDITIONAL GO). r2 changes: §2.4–§2.7, §2.9,
  §2.10, §4, §5.
- Continues: ADR 0006 (provider targets, `Provider` trait, ownership tags,
  emulator safety boundary). Decisions of ADR 0006 stay in force unless §4 of
  this ADR names them and gives the reason.
- Related: ADR 0005 (signed approvals, runner), ADR 0010 and
  `docs/design/v1.18.0/provider-execution-model.md` (shared provider model,
  written by the KVM/libvirt design task), register §12 and §18.
- Design: `docs/design/v1.19.0/aws-config-management.md`.
- Evidence: `audit-artifacts/v1.18.0-design-2026-12-02/aws-poc/` (web
  research, SDK measurements, S3/SQS PoC on two emulators, network-namespace
  isolation test; `SHA256SUMS`); r2 re-run in `aws-poc/r2/` (own
  `SHA256SUMS`). The independent audit (`independent-audit/AUDIT-AWS-EMULATOR.md`)
  covered r1; r2 is implementation self-review and has not been re-audited.

## 1. Question

How does Sinter manage a first small set of AWS resources declaratively
(plan, approval, apply, audit, second run without change) while

- keeping AWS API management separate from SSH and local OS configuration,
- costing nothing for users who do not use AWS,
- never reaching real AWS by accident during development and tests, and
- not depending on one emulator behaving exactly like AWS?

## 2. Decisions

### 2.1 Three execution domains, no translation between them

| Domain | Transport | Engine | Target identity in approvals |
|---|---|---|---|
| OS configuration over SSH | Sinter SSH engine | `Engine` (existing) | `host_key_sha256` |
| local configuration | local executor (no SSH) | `Engine` (existing local target) | local target |
| AWS API (cloud configuration) | AWS SDK for Rust through the contained connector | `ProviderEngine` (ADR 0006 §3.2) | provider identity `{mode, kind, account, region, endpoint digest}` |

- An `aws.*` resource is never turned into a shell command, an AWS CLI call,
  an SSH command or a plugin command, and a host resource never calls an AWS
  API. Data crosses domains only as typed provider outputs through the shared
  `HostBinding` (provider execution model §6).
- A provider recipe without a provider profile is an error. It never falls
  back to the local target or to an SSH host (the existing "never fall back
  to the local target" rule, DESIGN §39, extended to providers).

### 2.2 Packaging: optional crate, default off, no `aws-config`

ADR 0006 §3.2 stays: a workspace crate `sinter-provider-aws` behind cargo
feature `aws` (default off), a separate release artefact if ever released.
Confirmed and sharpened by measurement (design §3):

- The guarded build links `aws-types`, `aws-credential-types` and the
  service crates with `default-features = false`; **`aws-config` is not in
  the dependency tree** (no environment, profile, SSO, credential_process,
  web-identity, ECS or IMDS provider code exists in the binary). A build test
  asserts the absence of `aws-config`, `aws-lc-rs`, `aws-lc-sys`,
  `aws-smithy-http-client`, `rustls-native-certs`, `openssl-sys`,
  `native-tls`, `hyper-tls`, `s2n-tls`.
- `aws-config` is allowed only in a test-only control binary that proves the
  isolation canaries work (design §7.4); it is never part of a product build.
- Rejected for v1.19.0: a separate helper binary over a JSON protocol
  (process isolation of credentials is attractive, but it duplicates the
  approval/permit plumbing; kept as a later option), provider code in plugins
  (ADR 0006 §3.2 reason unchanged).

### 2.3 First resources: `aws.s3_bucket` and `aws.sqs_queue`

The first implemented provider resources are an S3 bucket (versioning,
public access block, default encryption, tags) and an SQS queue (standard
queue attributes, tags). IAM, EC2, VPC/network and secrets (Secrets Manager,
SSM SecureString, key pairs) continue as **design only**; their
implementation scope is not widened in v1.19.0.

### 2.4 Plan and audit cannot mutate; apply can send only approved operations

Every provider run uses clients built only by the guarded constructor:

- Every operation the provider may send is a member of a closed type; the
  client interceptor refuses anything else **before serialization** (no byte
  is sent). There is no prefix rule (r1's `Get*`/`Head*`/`List*`/`Describe*`
  rule let `GetSessionToken`, `GetObject` and similar through; audit M-3).
- A **read-only client** (observe, plan, audit, re-observation) allows exactly
  the observe list of the implemented types (e.g. STS `GetCallerIdentity`, S3
  `HeadBucket`, `GetBucketVersioning`, `GetBucketTagging`,
  `ListObjectVersions`, `GetObjectLockConfiguration`; SQS `GetQueueUrl`,
  `GetQueueAttributes`, `ListQueueTags`).
- A **read-write client** is created per apply, under a mutation permit
  (ADR 0005), with exactly the write operations derived from the approved
  steps.
- The SDK configuration never leaves the guard module; no public API returns
  an SDK client without the interceptor (compile-fail test in A1). The only
  escape hatch is a test-only feature used by negative tests.

### 2.5 Mutations are never re-sent blindly

- Read-only clients use the SDK standard retry mode (3 attempts).
- Read-write clients have SDK retries **disabled**. A mutating call that ends
  in a timeout, an I/O or TLS failure after the connection was established, an
  unparsable response, an HTTP 5xx or a 429 has an **unknown outcome** (audit
  M-2: r1 had classified 5xx and all TLS failures as "not applied"): the
  provider re-observes, the node becomes Indeterminate (ledger
  `indeterminate`, never `failed`), and the next plan decides. Only 4xx
  service errors and failures before sending (guard refusal, TLS handshake
  failure while connecting) are "not applied". A code may be treated as
  "not processed" only where AWS documentation says so. This
  amends ADR 0006 §3.4 ("SDK standard retry mode for throttling and transient
  errors"), because a retried non-idempotent mutation after an unknown
  outcome can apply twice or race with eventual consistency. Throttling on a
  mutating call is reported as unknown, not retried inside the call.
- Idempotency tokens are used where the API has them (EC2 `ClientToken`,
  ADR 0006 §3.4); S3 and SQS creates have none and rely on natural-key
  idempotency plus re-observation.

### 2.6 Emulator neutrality, the account sentinel and the credential location

- **Account sentinel (audit H-2).** The accepted preflight account is fixed
  per emulator `kind` **in code**: `aws-emulator` → `000000000000`, `moto` →
  `123456789012`. The profile can only name a `kind` from that table; it has
  no account field, and unknown kinds are refused. The launcher starts every
  emulator with an empty environment (so `MOTO_ACCOUNT_ID` cannot change
  Moto's account). The table changes only by a reviewed code change. This
  keeps ADR 0006 §3.5 item 5's purpose (a value that proves the responder is
  not real AWS) and extends it from one fixed value to a fixed table (§4).
  r1 had made the account a free profile value, which removed the sentinel.
- **Credential location (audit H-1): ADR 0006 §5 is kept, not changed.**
  Credentials and CA come only from the per-run directory of an emulator
  that Sinter launched itself: `<fresh launch HOME>/.aws/emulator/<port>/`,
  owned by the user, directories 0700, files 0600, no symlinks, created after
  the launch, read only while that process runs. The launch HOME is created
  fresh under a Sinter-owned `base_dir` that must not be `/`, the account's
  home, an ancestor of it or at/under its `~/.aws`; the home comes from
  `getpwuid`, never from `HOME`. Only the emulator section of
  `emulator_credentials` is read (no other section, no session token). For
  emulators that write no credentials (Moto), Sinter's launcher writes the
  same layout. Profiles have no credentials, CA or run-directory field. r1
  had replaced this with an operator-chosen `run_dir` (the audit reproduced
  `run_dir=$HOME` accepting the real `~/.aws/credentials`); that was an
  undeclared change and is withdrawn.
- **Environment report.** ADR 0006 §3.5 item 3 is kept: the names (never the
  values) of `AWS_*` and proxy variables present are reported; they are
  ignored.
- The conformance suite runs the same scenario against **at least two free
  emulators** (AWS Emulator primary, Moto Server secondary) plus a fake TLS
  server for faults the emulators cannot produce (redirects, throttling,
  5xx, dropped connections, hangs, hostile response URLs), launched by the
  same launcher. Sinter-side properties (guard, idempotency, ownership, no-op second
  run, read-only plan) must pass on every emulator; AWS-semantic details
  (error codes, delete semantics) are checked against an expectation table
  taken from AWS documentation, and differences are recorded as emulator
  divergence, never as AWS behaviour.
- TLS is mandatory for every emulator (Moto runs with a per-run test CA); no
  plain-HTTP exception.
- Not used: LocalStack (every current release needs an account and an auth
  token; the free Hobby plan prohibits commercial use), MinIO (repository
  archived, unmaintained). Re-evaluation is an Owner decision.

### 2.7 Isolation of formal emulator runs

Formal emulator runs (conformance and acceptance) use two unprivileged
**user + network + mount namespaces** with only `lo` (audit M-1):

- the **guarded** namespace runs the emulators (launched by Sinter), the
  Sinter client (as the original uid in a nested user namespace) and the
  canaries; **every canary event in it is a FAIL**, in any phase and when it
  cannot be attributed;
- the **selftest** namespace runs the canaries, detector self-tests and an
  unguarded default-chain control client; each detector (file, DNS, IMDS,
  ECS, proxy, IPv4, IPv6) must fire in its own phase.

Both have default routes (v4 and v6, with a global v6 source address) to
`lo`, an AF_PACKET capture, a canary DNS server bound through `resolv.conf`,
`nsswitch` `hosts: files dns`, an empty tmpfs over `/run`, canary listeners
on the IMDS, ECS and proxy addresses and an inotify watch on a hostile
`~/.aws`. Events are attributed by time against recorded phase boundaries.
This removes the ADR 0006 §5 limitation "emulator egress not restricted" for
IP traffic on Linux. **Not covered** (audit M-6): Unix-domain sockets that
are files outside `/run`, and `AF_VSOCK`; a seccomp filter for the emulator
and client processes is the A2 hardening step. Developer runs on macOS keep
the in-process guard only and are not formal evidence.

### 2.8 Real AWS stays refused

`mode = "aws"` is refused by the profile parser of every v1.19.0 build. The
guard (ADR 0006 §3.5, transport table) is unchanged and extended by §2.4–§2.7.
A future `aws-real` feature needs its own ADR, threat review, Owner approval,
budget and acceptance.

### 2.9 No state file; coexistence with Terraform, OpenTofu and Ansible

ADR 0006 §3.3 stays (identity by natural key and ownership tags; run records
keep outputs as evidence, not as truth). Sinter does not read or write
Terraform/OpenTofu state. Ownership is decided in the plan (audit M-4): this
scope's owner tag → managed; no owner tag → refused unless `import`
(explicit high-class adoption); **another Sinter scope's owner tag or another
tool's marker** (configurable list, default `aws:cloudformation:*`, and e.g.
`managed-by=terraform`) → refused even with `import`, and a foreign marker
wins over our own owner tag. Destructive purges are bound to the approved
set (count + digest, re-checked at apply; Object Lock refused; audit M-5); resources Sinter does not own can be **audited
read-only** (report only). Teams can keep Terraform/OpenTofu for AWS and use
Sinter for hosts, handing values over through a read-only inventory input
(design §9).

### 2.10 Shared provider model (KVM/libvirt task)

The AWS side accepts the shared model (graph, `Known`/`Unknown`, deferred
nodes, `HostBinding`, staged approvals) and answers its AWS points in design
§10:

- provider identity: `{profile, kind, mode, emulator kind, emulator version
  (checked at launch), account (the fixed value of the kind, confirmed by
  the preflight), region, endpoint digest}`;
- locks (audit L-3): in emulator mode the identity lock is keyed on the
  endpoint digest (emulators do not separate regions/accounts and share the
  fixed accounts); a future real-AWS mode keys it on the pinned account and
  region at claim time and checks the preflight against it; no provider-side
  lock in the first release;
- EC2 addresses use the shared classes `reserved` and `lease:provider-api`;
- EC2 host keys (audit L-1) use the shared `HostBinding` sources `generated`
  and `pinned`. Because user data is readable by every principal with
  `ec2:DescribeInstanceAttribute`, rotation on first contact is mandatory but
  is **not** treated as protecting the first contact: a matching `console`
  fingerprint (cross-check only, never sole source) or a first contact from
  an owned private subnet is also required, and the residual risk is shown
  in the approval.

## 3. Consequences

- Default builds and non-AWS users see no change.
- The provider has a measurable dependency cost (design §3) that only `aws`
  builds pay.
- Conformance needs two emulators and a fake server; tests run on Linux
  (namespace isolation) and record which emulator and version produced each
  result.
- Some AWS behaviours cannot be verified locally at all (IAM evaluation,
  real eventual consistency, real throttling, cross-account and cross-Region
  semantics); they stay NOT VERIFIED until an Owner-approved real-AWS stage.

## 4. Changes to ADR 0006 decisions (with reasons)

| ADR 0006 | Change | Reason |
|---|---|---|
| §3.2 crate list (`sts`, `ec2`, `s3`, `iam`); §4 / design §4.1 first stage (VPC … EC2, IAM) | first implemented stage is `sts` + `s3` + `sqs` with `aws.s3_bucket` and `aws.sqs_queue`; EC2/IAM/VPC move to design-only | Owner instruction (Track B 2026-12-02); smaller blast radius and dependency cost; EC2 alone was the largest crate in the v1.17.0 PoC |
| §3.4 retries | standard retry for reads only; no SDK retry for mutations; 5xx, 429, post-connect TLS failures and timeouts = unknown outcome → re-observe → Indeterminate | avoid duplicate or racing mutations and wrong ledger records; r2 CHECKs on the fake server (design §3.7, §6.6) |
| §3.5 item 5 (`expected_account = 000000000000`) | the single fixed value becomes a **fixed table in code** per emulator kind (`aws-emulator` → `000000000000`, `moto` → `123456789012`); the profile cannot set an account | a second emulator (Moto) is needed for emulator neutrality; the sentinel property is kept by the fixed table (r1's free profile value is withdrawn, audit H-2) |
| §5 "Emulator egress" limitation | formal runs inside loopback-only namespaces with fail-closed canary analysis (IP traffic); Unix sockets outside `/run` and vsock stated as not covered | r2: zero canary events in the guarded namespace; every detector fired in the selftest namespace (design §7) |
| §5 "prefer aws-types over aws-config" | now a hard rule with a dependency test | measured: `aws-config` absent from the guarded tree |

Explicitly **not changed** (kept from ADR 0006; r1 of this ADR had weakened
the first two without declaring it):

- ADR 0006 §5 per-run credential and CA location (`<isolated HOME>/.aws/emulator/<port>/`,
  0600, owned by the user) — kept and sharpened (§2.6; audit H-1);
- ADR 0006 §3.5 item 3, reporting present `AWS_*` variables (names only) —
  kept (§2.6; audit L-4);
- provider profiles, recipes without endpoints, the `Provider` trait,
  ownership/import/delete rules (sharpened in §2.9), transport containment,
  TLS root store, telemetry off, EC2 → host bridge rules.

## 5. Revision r2 (audit remediation)

The independent audit of r1 (`AUDIT-AWS-EMULATOR`, CONDITIONAL GO, no
BLOCKER) is answered finding by finding in design §15. Summary: H-1 (credential
location) and H-2 (account sentinel) are fixed in this ADR and in the PoC;
M-1..M-7 and L-1..L-6 are reflected in the design, and M-1..M-5, L-4, L-6 (test
part) and N-1 are implemented and re-tested in the PoC r2 (emulator not AWS:
14 unit tests on macOS and Linux, 135 PoC CHECKs and 29 analysis CHECKs in
the Linux namespaces, all PASS). Remaining NOT VERIFIED items are listed in
design §14. r2 has not been independently re-audited.
