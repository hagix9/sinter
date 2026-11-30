---
name: sinter-aws-emulator
description: "The planned AWS Emulator mode of Sinter. Nothing here is implemented in the current release (v1.16.0). Explains that the AWS Emulator is not AWS and not a security test, the planned emulator-only safety boundary (loopback endpoint, emulator CA only, emulator credentials only, expected account check, no fallback to real AWS), how emulator results must be labelled, and what emulator success does and does not prove. Use when someone asks about testing Sinter against AWS, the AWS Emulator, or whether an emulator result means something works on AWS."
license: Apache-2.0 OR MIT
---

# AWS Emulator mode (planned)

Japanese: [references/ja.md](references/ja.md).

## Status

- **Not implemented in the current release (v1.16.0).** Sinter has no AWS
  provider and no emulator mode today. Everything in this Skill is the
  planned design (ADR 0006, `docs/design/v1.17.0/aws-provider-and-emulator.md`,
  status Proposed). See `sinter-aws` for the overall picture.
- **Real AWS is not supported.** No real AWS account, credential, endpoint or
  API call is used by the planned provider; a real-AWS mode would need a
  separate decision and its own acceptance.

## What the AWS Emulator is

- A local program published by AWS for **building and testing** against
  AWS-like APIs over HTTPS on a loopback port, with state in memory only and
  one fixed account (`000000000000`).
- **It is not AWS.** Behaviour, error codes and completeness differ from AWS
  (for example, a measured probe did not list the default egress rule of a
  security group). Some APIs are not implemented and answer
  `NotImplemented`.
- **It is not a security test.** IAM, bucket and KMS policies are not
  evaluated as in AWS. A permission result on the emulator says nothing about
  permissions on AWS.
- It is not for production workloads.

## Planned safety boundary (mandatory in the design)

A provider client would be built only through one constructor that enforces,
before any request:

1. `mode = "emulator"` is the only accepted mode.
2. The endpoint is an HTTPS IP literal on loopback (`127.0.0.0/8` or `::1`)
   with a port; host names (including `localhost`), AWS domains and
   non-loopback addresses are refused. No DNS resolution, no proxies.
3. Endpoint and credentials come only from the provider profile; the SDK's
   default credential chain, profile files, environment variables (`AWS_*`),
   IMDS and SSO are never used, so there is nothing to fall back to.
4. TLS trusts only the emulator CA; certificate verification stays on.
5. A preflight `sts:GetCallerIdentity` must return the expected account
   `000000000000`, otherwise no further call is made.
6. Credentials from the emulator's per-run file are never logged, printed or
   put into evidence, approvals or JSON.
7. Emulator telemetry is turned off by the test harness.
8. Every result is labelled **"AWS Emulator (not AWS)"**.

If the emulator is down, the planned behaviour is an error, with no retry
against another endpoint.

## How to talk about emulator results (once they exist)

- Always keep the label "AWS Emulator (not AWS)".
- An emulator pass shows that a recipe parses, plans, applies idempotently and
  audits against the emulator's API behaviour. It does **not** show that it
  works on AWS, that policies are correct, or that a design is secure.
- A `NotImplemented` answer from the emulator is reported as "not implemented
  by the emulator": no fallback, no retry elsewhere, no workaround.
- Never suggest pointing the configuration at a real AWS endpoint, adding real
  credentials, or using AWS CLI / SDK calls or another server's AWS tools to
  "complete" what the emulator or Sinter lacks.

## Today

There is nothing to run. If asked to test AWS resources with Sinter now,
answer that AWS support (including emulator mode) is not implemented in the
current release, and offer what exists: managing the OS of reachable Linux
instances with the ordinary recipe, plan, apply and audit model.
