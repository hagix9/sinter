# v1.17.0 design: AWS provider resources and the AWS Emulator

Status: DESIGN, 2026-11-30. Decisions and the safety boundary are in ADR 0006;
this document holds the emulator facts, the resource plan and the
integration scenario. Real AWS is not approved; every result here is
"AWS Emulator (not AWS)".

## 1. AWS Emulator facts (pinned)

| Item | Value | Status |
|---|---|---|
| Distribution | Linux RPM/DEB (x86_64, aarch64); **no native macOS build, no published container image**; `aws-emulator-embedded` crate (git rev) for Rust tests | web research |
| Version used | **1.0.888.1** (LTS stream, `x-amz-meta-package-version`), binary `Version: 1.0.888`, commit `4ac1a57c07a08ace1df0d580b532146ad5ccc77a` | measured |
| Artefact | `aws-emulator-aarch64.rpm`, 206,410,621 bytes, sha256 `cc3efbd9e4a78aa3edf658e3cb71ea030ffbf115c28cd78bf8de88736aff8d0d`; `.sig` sha256 `9d4defe8…02d03` | measured |
| Integrity | detached GPG signature, key `98BC F336 A3BE 53B7 34E9 67C5 2E5B F49B D940 F624` (SSM Publishing): **Good signature** (isolated keyring) | measured |
| Size installed | 1.2 GiB extracted (`/opt/aws-emulator`) | measured |
| Memory | RSS ≈ 406 MiB after the probe run (docs: ~160 MiB idle, cap 2 GiB) | measured |
| Endpoint / TLS | HTTPS only, default `127.0.0.1:9297`, per-run self-signed CA + SigV4 key written to `$HOME/.aws/emulator/<port>/` (0600) | measured |
| Telemetry | on by default; `EMULATOR_TELEMETRY=off` + `--telemetry off` → log "telemetry: disabled" | measured |
| State | in memory only; restart = clean; one account `000000000000`; isolation per port/process | web + measured (STS account) |
| Release cadence | many releases per day; security fixes only in latest | web |
| License | CC0-1.0 (vendor/ Apache-2.0) | web |
| Build from source | ≥100 GB for `target/`, Linux only → **not used** | web |
| Intended use | building and testing only; not production; not security testing; IAM/bucket/KMS policies not evaluated like AWS | web |

Local smoke test method (2026-11-30): on the existing Sinter Lima VM
`rocky10-build` (aarch64, disk on the external SSD; state recorded Stopped →
started → returned to Stopped), the RPM was downloaded from the official
endpoint, signature-verified, **extracted without installation**
(`rpm2cpio | cpio`), run as the unprivileged user with an isolated HOME under
`/var/tmp`, bound to `127.0.0.1`, auth on, telemetry off, idle timeout 900 s,
then killed and the directory removed. Requests used `curl --aws-sigv4`
with the emulator's own per-run key (never printed). No real AWS endpoint or
credential was used.

## 2. API probe results (emulator 1.0.888, measured)

| Operation | Result | Semantics observed |
|---|---|---|
| STS GetCallerIdentity | 200 | account `000000000000`, ARN `…:user/emulator` → usable as the preflight guard |
| EC2 CreateVpc / DescribeVpcs | 200 | `vpc-…`; Describe by id; NotFound → `InvalidVpcID.NotFound` |
| CreateSubnet | 200 | duplicate CIDR → `InvalidSubnet.Conflict`; outside VPC CIDR → `InvalidSubnet.Range` |
| CreateSecurityGroup | 200 | duplicate name → `InvalidGroup.Duplicate`; name `sg-*` refused (AWS rule) |
| AuthorizeSecurityGroupIngress / Revoke | 200 | duplicate → `InvalidPermission.Duplicate`; rule id `sgr-…` |
| DescribeSecurityGroupRules | 200 | **returned 1 rule (the ingress); the default egress rule AWS creates was not listed** → fidelity gap to handle in tests |
| CreateInternetGateway / Attach | 200 | |
| CreateRouteTable / CreateRoute / AssociateRouteTable | 200 | identical CreateRoute repeated → 200 (idempotent) |
| DescribeImages (owner amazon) | 200 | paginated (`nextToken`) |
| RunInstances DryRun | 412 `DryRunOperation` | |
| RunInstances (ClientToken) | 200 | state `pending`; **same ClientToken → same instance id** (idempotent create); `running` within 2 s |
| CreateVolume / AttachVolume | 200 | `creating` state reported |
| CreateTags / DescribeVpcs by tag filter | 200 | tag lookup works → identity by `sinter:id` tag feasible |
| DeleteVpc with dependencies | 400 `DependencyViolation` | dependency ordering on delete must be explicit |
| TerminateInstances | 200 | |
| S3 CreateBucket (twice) | 200 / 200 | repeat create by owner returns 200 (us-east-1 semantics) |
| S3 Put/GetBucketVersioning | 200 | `Enabled` round-trips |
| S3 Put/GetPublicAccessBlock | 200 | 4 flags round-trip |
| S3 Put/GetBucketEncryption | 200 | AES256, `BucketKeyEnabled=false` |
| S3 DeleteBucket / HeadBucket | 204 / 404 | |
| IAM CreateRole (twice) | 200 / 409 `EntityAlreadyExists` | |
| IAM CreatePolicy / AttachRolePolicy / ListAttachedRolePolicies | 200 | |
| IAM CreateInstanceProfile / AddRoleToInstanceProfile | 200 | |
| EC2 CreateTransitGateway, CloudFormation ListStacks, SQS ListQueues | 200 | exist; not in Sinter's first stage |

Not measured: per-service fidelity scores (`scores.json.gz` not downloaded),
NAT gateway, EIP, Route 53, SSM, ELB, RDS, Lambda, eventual-consistency delays
under load, the AWS SDK for Rust against the emulator (probes used curl
SigV4; the Rust client is a Phase 5 PoC item).

## 3. How tests run the emulator

| Use | Method | Notes |
|---|---|---|
| Developer Mac (arm64) | existing Lima VM (aarch64 RPM extracted, as in §1) or a container runtime with a self-built image whose RPM is pinned and GPG-verified on the host (never `ADD …/latest/`) | VM/container disks on the external SSD |
| Linux CI / test host | DEB/RPM pinned by version + sha256 + signature; run as unprivileged user, isolated HOME, loopback, telemetry off, `--idle-timeout`, `MemoryMax=2G` | one emulator per test job/port; clean state per run |
| Rust unit/integration tests | **not** `aws-emulator-embedded` in v1.17.0 (cold build ≥100 GB class; large git dependency graph in `Cargo.lock` scope) | revisit when a lighter per-service embedding exists |

Pinning record (kept in `release/aws-emulator.lock`, proposed):
`version`, `arch`, `url`, `sha256`, `sig_sha256`, `gpg_fingerprint`,
`commit`. Updating the pin is a reviewed change; tests refuse an emulator
whose `--version` commit differs from the lock.

## 4. Resource plan

### 4.1 First stage (Phase 6 target; all emulator-verified at the API level above)

| Sinter type | AWS API | Identity | Notes |
|---|---|---|---|
| `aws.vpc` | CreateVpc, ModifyVpcAttribute (dns), DeleteVpc | tag `sinter:id` | |
| `aws.subnet` | CreateSubnet, DeleteSubnet | tag | CIDR within VPC; AZ explicit |
| `aws.internet_gateway` | Create/Attach/Detach/DeleteInternetGateway | tag | attachment as field `vpc` |
| `aws.route_table` | Create/Delete RouteTable, CreateRoute/DeleteRoute, Associate/Disassociate | tag | routes and associations as managed sets (exact for owned tables) |
| `aws.security_group` | Create/DeleteSecurityGroup | name within VPC + tag | |
| `aws.security_group_rule` | Authorize/Revoke Ingress/Egress, DescribeSecurityGroupRules | (group, proto, ports, cidr/sg) | default egress handled explicitly (emulator gap noted) |
| `aws.s3_bucket` | CreateBucket, PutBucketVersioning, PutPublicAccessBlock, PutBucketEncryption, PutBucketTagging, DeleteBucket | bucket name + ownership tag | versioning/PAB/encryption as fields of the bucket (one resource, three facets); delete only empty owned buckets |
| `aws.iam_role` | CreateRole, UpdateAssumeRolePolicy, TagRole, DeleteRole | name + tag | trust policy canonicalised JSON |
| `aws.iam_policy` | CreatePolicy, CreatePolicyVersion (+ prune oldest non-default), DeletePolicy | name + tag | |
| `aws.iam_role_policy_attachment` | Attach/DetachRolePolicy | (role, policy arn) | |
| `aws.iam_instance_profile` | Create/DeleteInstanceProfile, Add/RemoveRoleToInstanceProfile | name | |
| `aws.ec2_instance` | RunInstances (ClientToken), DescribeInstances, Stop/Start, TerminateInstances | tag | immutable fields (AMI, subnet) change → plan shows replace, which requires `allow_replace: true` + approval |
| `aws.ebs_volume` | Create/Attach/Detach/DeleteVolume | tag | attachment as field |

IAM safety rules in the provider (independent of AWS evaluation, which the
emulator does not reproduce): policies containing `iam:*`, `iam:PassRole` on
`*`, `sts:AssumeRole` on `*`, or `"Action": "*"` are refused unless the target
policy allows them explicitly; this is a Sinter-side lint, documented as such.

### 4.2 Later (not v1.17.0 unless time allows; each needs its own emulator check)

Elastic IP, NAT Gateway (verified as implemented by source reading, not
measured), EC2 Key Pair (private key handling = secret → needs a design),
Route 53 records, SSM Parameter (SecureString = secret path), CloudWatch
alarms/log groups, ELBv2, RDS, SQS, SNS, Lambda (runs code unisolated in the
emulator → excluded from local tests).

## 5. EC2 → OS configuration bridge

See ADR 0006 §3.6. Test plan: provider half on the emulator; host half on the
fake target with a generated inventory entry and a pre-pinned host key; the
bundle refuses to proceed without a pinned key (negative test).

## 6. Integration scenario with AWS official Skills (design)

1. Administrator pins AWS Skills: `sinter skills add --git
   https://github.com/aws/agent-toolkit-for-aws --rev <sha> --path skills
   --namespace aws`; scope `local`; scripts withheld (ADR 0004 §3.3). The
   registry records the SHA, manifest and license.
2. Administrator starts the emulator from the pinned lock (§3), creates the
   provider profile `lab-emu` (ADR 0006 §3.1).
3. In Claude Code (Skills-capable client) with `sinter mcp` (local stdio,
   modern protocol): the user asks for "a production-style VPC with a web
   security group and an S3 bucket with versioning and encryption".
4. The model reads `ext.aws/creating-production-vpc-multi-az`,
   `ext.aws/securing-s3-buckets` (knowledge) and `sinter/sinter-aws` (operation
   map). It writes a recipe using only `implemented` types; NAT gateway and
   flow logs map to `not-implemented` → reported to the user, not emulated by
   other means.
5. `sinter_validate_manifest` → `sinter_plan_host`-equivalent for providers
   (`sinter_plan` with `provider: lab-emu`) → `sinter_request_apply` → the
   Owner approves on the terminal → `sinter runner` applies to the emulator.
6. Re-apply: plan shows no changes (idempotency); audit: no drift.
7. Drift test: the harness changes versioning to `Suspended` directly on the
   emulator; audit reports drift; plan proposes the fix.
8. Unsupported API path: a resource whose API returns 501 `NotImplemented` →
   Sinter reports "not implemented by the emulator" (no fallback, no retry
   elsewhere).
9. Evidence: emulator lock, Skills registry snapshot SHA and manifest digest,
   recipe, plan/apply/audit JSON, ledger excerpt — labelled "AWS Emulator (not
   AWS)".

## 7. Cost and resources for CI

Per job: ~0.5–2 GiB RAM, 1.2 GiB disk for the extracted package (+ download
200 MB, cacheable by sha256), no service fee. Emulator tests are a separate
job (or workflow_dispatch job) so ordinary CI time is unaffected
(see performance-ci-acceptance.md §2).
