# ADR 0006: API providers alongside SSH hosts — the AWS provider and the emulator boundary

- Status: **Proposed — design only (v1.17.0 development line).** No AWS code
  exists. Real AWS is **not approved**: no real AWS account, credential,
  endpoint or API call is used in development or tests; emulator success is
  never reported as real-AWS acceptance. Real-AWS use needs a separate Owner
  approval and its own acceptance.
- Date: 2026-11-30
- Related: ADR 0004 (Skills, AWS official Skills), ADR 0005 (approved
  execution), `docs/design/v1.17.0/aws-provider-and-emulator.md` (emulator
  status table, resource plan, integration scenario), register §12.
- Evidence: `audit-artifacts/v1.17.0-design-2026-11-30/research/B-aws-emulator.md`
  (web research) and `.../emulator-smoke/` (local smoke test of AWS Emulator
  1.0.888.1 on the existing Lima VM, 2026-11-30).

## 1. Question

How can Sinter manage AWS resources declaratively with the same recipe,
plan, approval, apply and audit model it uses for hosts, with recipes that
are identical for the emulator and (later) real AWS, without making AWS a
mandatory dependency or rewriting the core for every new provider?

## 2. Constraints from the current code

- A resource is a data record `FrozenResource { type_: String, with: Map }`
  dispatched by a string `match` in `Engine::dispatch_resource`
  (`src/engine.rs:1092–1124`); an Engine owns one SSH session per
  (recipe × host) execution; executions run sequentially (`src/main.rs:3667`).
- Core has no HTTP client, TLS stack or async runtime (Cargo.toml); release
  binary 9.4 MB (7.7 MB stripped). Non-AWS users must not pay for AWS.
- Approvals (§43.4) bind a host content digest that includes the SSH host key.

## 3. Decision

### 3.1 Targets become "host targets" or "provider targets"

- The targets file gains provider profiles:

  ```toml
  [[provider]]
  name = "lab-emu"            # what recipes and bundles refer to
  kind = "aws"
  mode = "emulator"           # "emulator" | "aws" (aws refused in v1.17.0 builds)
  region = "us-east-1"
  endpoint = "https://127.0.0.1:9297"
  ca_file = "/path/to/emulator/ca.pem"          # used only by this client
  credentials_file = "/path/to/emulator/emulator_credentials"
  expected_account = "000000000000"
  ```

- A recipe declares `provider: aws` at the top (or per resource set) and
  uses resource types in the `aws.` namespace (`aws.vpc`, `aws.s3_bucket`, …).
  The run selects the profile by name (`--provider lab-emu` or a bundle
  entry); recipes never contain endpoints, accounts or credentials.
  Identical recipes run against emulator and (future) real profiles.
- Host recipes and provider recipes can be combined in one bundle; the
  bundle orders provider recipes before host recipes that depend on their
  outputs (§3.6).

### 3.2 A narrow provider interface in core, providers as optional crates

- Core gets a `Provider` trait used by a `ProviderEngine` parallel to the SSH
  `Engine`, sharing the planner, result types (`ResourceResult`, change /
  Indeterminate semantics), output, exit codes, approvals and ledger:

  ```rust
  trait Provider {
      fn schema(&self) -> &ProviderSchema;              // typed fields per resource type
      fn preflight(&mut self, profile: &Profile) -> Result<Identity, ProviderError>;
      fn observe(&mut self, r: &ResourceRef) -> Result<Observed, ProviderError>;
      fn plan(&self, desired: &Desired, observed: &Observed) -> Plan;  // pure
      fn apply(&mut self, step: &PlanStep, permit: &MutationPermit) -> Result<Outcome, ProviderError>;
  }
  ```

  `observe`/`plan`/`apply` are per resource; dependency ordering, `when`,
  `depends_on`, outputs, approval digests and the mutation permit stay in
  core. Diff is computed from typed fields in core (generic), so a provider
  only maps fields to API calls.
- `sinter-provider-aws` is a workspace crate behind cargo feature `aws`
  (**default off**); it uses only the needed AWS SDK for Rust crates
  (`aws-sdk-sts`, `-ec2`, `-s3`, `-iam`) with a current-thread tokio runtime
  confined to the provider. Release artefacts: the default binary stays
  AWS-free; an `aws` build is a separate artefact once released. Dependency
  advisories cover both lockfile states.
- Adding a provider (OpenStack, Hagistack, other clouds) means a new crate
  implementing `Provider` + schema; core changes only if a new primitive is
  needed. No plugin data format for providers in v1.17.0 (API semantics differ
  too much from command catalogs; ADR 0004/Resource Plugin design keeps them
  separate on purpose).

### 3.3 Identity, ownership, import, delete

- No state file. Resource identity is found by:
  1. a natural key where AWS has one (S3 bucket name, IAM role/policy/profile
     name, security group name within a VPC), or
  2. tags `sinter:id = <recipe>/<resource-id>` and `sinter:owner =
     <provider-profile>/<ownership-scope>` on taggable resources (VPC,
     subnet, IGW, route table, SG, instance, volume).
- Ownership: Sinter changes or deletes only resources that carry its
  ownership tag (or, for natural-key resources, an ownership tag where the
  service supports tags: S3, IAM roles/policies). A resource found by natural
  key without the ownership tag is **adopted** only with an explicit
  `import: <aws-id or name>` field in the recipe and an approval that shows
  the adoption.
- Delete is explicit: `state: absent` on an owned resource; never implicit
  for resources missing from a recipe; dependency order reversed; deletes are
  a high-risk class for approvals.
- Ambiguity (two resources with the same `sinter:id`) → error, no change.

### 3.4 Plan, apply and API semantics

- Pagination everywhere through SDK paginators; observe uses filters by tag
  or id, never "list everything" except where the API offers nothing else.
- Idempotency tokens (`ClientToken`) on create calls that support them
  (RunInstances, CreateVolume, …), derived from the approval digest +
  resource id, so a retried call cannot create a duplicate (verified on the
  emulator: same token → same instance id).
- Eventual consistency: after create/modify, the provider re-observes with
  bounded backoff until the desired state is visible or a timeout → result
  `possible`/Indeterminate (never assumed done).
- Retries: SDK standard retry mode for throttling and transient errors, max
  attempts and total deadline per operation; non-retryable errors fail the
  resource (fail-fast, like hosts).
- Partial failure: a dependency chain stops at the first failure; created
  resources stay owned and visible to the next plan; nothing is rolled back
  automatically.
- Waiters (instance `pending`→`running`, volume `creating`→`available`):
  bounded; a timeout is Indeterminate.
- Audit: `sinter audit` against a provider profile is observe-only (drift
  report); emulator-only in v1.17.0.
- Approvals: provider runs use the same request/approve/runner flow
  (ADR 0005) with a provider content digest `{profile name, mode, account
  from preflight, region, endpoint digest, resources[...] }` instead of the
  SSH host key.

### 3.5 Safety boundary for the emulator (mandatory in v1.17.0)

A provider client is built only through one constructor that enforces, before
any request:

1. `mode = "emulator"` is the only mode accepted by v1.17.0 builds (`aws`
   mode is a compile-time `refuse` until a later approval adds feature
   `aws-real`).
2. Endpoint must be `https://127.0.0.1:<port>` or `https://[::1]:<port>`
   (or the in-process embedded emulator, test-only). Any hostname, any
   `amazonaws.com`/`api.aws` domain, any non-loopback address → refused.
3. The SDK's default endpoint resolver, environment credential chain,
   profile files, IMDS and SSO providers are **not used**: endpoint and
   credentials are injected explicitly from the profile; `AWS_*` environment
   variables are ignored (the loaders that read them are never built) and
   their presence is reported.
   There is no code path that resolves a regional AWS endpoint, so there is
   nothing to fall back to when the emulator is down (connection refused →
   error, no retry to another endpoint).
4. TLS: the root store of this client contains **only** the emulator CA
   (`ca_file`) — no native roots, no global `SSL_CERT_FILE`, no disabled
   verification; IP-SAN verification stays on; TLS/handshake failures are
   non-retryable.
5. Preflight `sts:GetCallerIdentity` must return `expected_account`
   (`000000000000`); otherwise no further call is made.
6. Credentials file must be the emulator's per-run file; its values are
   never logged, printed, put into evidence, approval records or JSON output.
7. Emulator telemetry is disabled by the test harness
   (`--telemetry off`/`EMULATOR_TELEMETRY=off`; verified in the smoke test log).
8. Output and evidence label every emulator result "AWS Emulator (not AWS)".

Transport-level containment (Owner decision A-02). Checking the configured
endpoint is not enough; every byte the SDK sends must be unable to reach
anything but the allowed socket:

| Path | Control |
|---|---|
| SDK HTTP transport | Sinter supplies its own HTTP client to the SDK (`http_client(...)`); its connector **resolves nothing**: it accepts only a target whose host is the IP literal of the allowed socket and whose port matches, and connects to exactly that `SocketAddr`; any other host/port (service-specific endpoints, `bucket.<host>` virtual-hosted S3, STS regional endpoints, redirects, retries to another node) fails at the connector with a fail-closed error before any DNS lookup or socket |
| DNS | no resolver is used at all (IP literal only); `localhost` is refused because it resolves |
| Loopback check | `127.0.0.0/8` and `::1` only, after parsing; IPv4-mapped IPv6 (`::ffff:127.0.0.1`), shortened/hex/decimal IPv4 forms, link-local, unspecified (`0.0.0.0`, `::`) and LAN addresses are refused |
| Proxies | the connector never reads `HTTP(S)_PROXY`/`ALL_PROXY`/`NO_PROXY`; proxy support is not compiled into the client |
| Redirects | SDK-level redirects are not followed for AWS protocols; any redirect target still passes through the connector check |
| Retries | standard retry mode with bounded attempts; every attempt goes through the same connector (same socket) |
| Endpoint resolution | `endpoint_url` is set explicitly on every service client; S3 uses `force_path_style(true)`; S3 Control, S3 Express and other host-prefixed operations are not used (host prefix would change the authority and is refused by the connector anyway) |
| Credentials | static credentials provider built from the emulator's per-run credentials file only; `aws_config::load_defaults`, environment, profile/config files, SSO, web identity, ECS/IMDS providers are never constructed; `AWS_*` variables present in the environment are reported and ignored |
| STS | the preflight `GetCallerIdentity` goes to the same endpoint through the same connector; account must equal `000000000000` |
| TLS | rustls root store containing only the emulator CA from `ca_file`; no native roots; certificate and IP-SAN verification stay on |
| Config overrides | SDK config files and env (`AWS_ENDPOINT_URL*`, `AWS_CA_BUNDLE`, `AWS_USE_FIPS_ENDPOINT`, `AWS_USE_DUALSTACK_ENDPOINT`, `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`) cannot influence the client because the loaders that read them are never called |
| Logging | the connector logs each attempt's target socket (for evidence) and never logs headers or bodies |

A provider build without this connector does not exist: the `aws` feature
exposes only the constructor that installs it. The PoC that demonstrates
these controls against the emulator is recorded in
`audit-artifacts/v1.17.0-design-2026-11-30/aws-sdk-poc/` (see §5).

The AWS Emulator itself states it is for building and testing, not for
production workloads or security testing; IAM, bucket and KMS policies are
not evaluated as in AWS. Sinter documentation repeats this.

### 3.6 EC2 instances → existing OS configuration management

- `aws.ec2_instance` exposes outputs (instance id, private/public IP, AZ).
- A bundle can declare a host recipe whose target is
  `from_provider: { resource: <id>, address: private_ip|public_ip, user:
  <name>, known_host_key: <source> }`. Host key handling never trusts on
  first use: the key must come from (a) a key pair Sinter generated and
  injected through user data with the host key pre-generated (preferred), or
  (b) the instance console output fingerprint read through the API and
  matched, or (c) an administrator-supplied known_hosts entry. Without one
  of these the host recipe is refused.
- Approval for such a bundle covers the provider plan; the host part is
  planned after the instance exists and needs its own approval (its plan
  cannot be known beforehand).
- On the emulator, instances do not boot an OS reachable by SSH; the host
  half of the scenario is tested with Sinter's fake target only.

## 4. Consequences

- Phase 5 builds the trait, profiles, the safety constructor and one
  resource family end to end on the emulator; Phase 6 adds the first-stage
  resource set and the EC2 → host bridge (design doc §4–§6).
- Default users see no change in binary size or dependencies.
- Independent review boundary: the safety constructor (§3.5), ownership and
  delete logic (§3.3), approval digest for providers.

## 5. Hardening from independent audit R2 and the SDK PoC (2026-11-30)

- **No non-loopback path through the EC2→host bridge (M-6.1).** In
  `mode = emulator` the bundle refuses `from_provider` host targets unless
  they map to Sinter's fake target; an emulator-returned IP is never dialled.
  Negative test required.
- **Dependencies.** Prefer `aws-types` over `aws-config` so no profile/IMDS
  code is linked; all SDK crates `default-features = false`; a test asserts
  that no default HTTP client crate (`aws-smithy-http-client`,
  `rustls-native-certs`, `aws-lc-rs`, `native-tls`, `openssl-sys`) is in the
  dependency tree (PoC `absent-crates.txt` pattern).
- **Credential and CA files** are accepted only from the emulator's per-run
  directory (`<isolated HOME>/.aws/emulator/<port>/`, mode 0600, owned by the
  user); `~/.aws/credentials` and any path outside that directory are refused;
  the emulator always runs with an isolated HOME.
- **Emulator egress.** Formal emulator runs execute the emulator inside a VM
  (the Lima VM) with outbound network restricted to the controller forward
  where feasible; until that restriction is implemented, the limitation is
  recorded in the evidence (telemetry is disabled by flag; Lambda and other
  code-executing services are not used).
- **PoC result** (`audit-artifacts/v1.17.0-design-2026-11-30/aws-sdk-poc/REPORT.md`):
  connector-level exact-socket allow-list, no resolver, no proxy, static
  credentials from the per-run file, CA-only root store, STS account check,
  hostile environment without effect, real-AWS endpoints refused before DNS;
  every TCP connection went to the allowed socket. Not verified: 5xx/throttling
  retries, redirects (inspection only), OS-level packet proof, positive `[::1]`
  path, Linux build. The PoC is self-reviewed and was reviewed in audit R2 §4.
