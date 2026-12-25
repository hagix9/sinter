# Acceptance evidence retention (v1.0.0 candidates onward)

This document defines how release acceptance evidence (`RELEASE.md` steps 4 and 6–12) is captured, published, and kept verifiable. It applies to every release candidate from v1.0.0 on.

The goal is that an independent auditor, without access to any maintainer machine, can confirm:
- which source commit the artifact was built from;
- that the mandatory Linux validation gate passed on that commit before acceptance;
- which exact artifact was accepted;
- on which operating systems it was accepted;
- how many checks ran, and with what result.

Releases up to and including v0.5.1 predate this contract. Their acceptance record is the summary in each GitHub Release and in `README.md`. Their raw logs were not published and are **not** reconstructed.

## What is published

Every release that claims target acceptance publishes three additional GitHub Release assets next to the artifact and `SHA256SUMS`.

| Asset | Contents |
|---|---|
| `sinter-v${VERSION}-acceptance-manifest.json` | The Evidence Manifest (schema below). |
| `sinter-v${VERSION}-acceptance-evidence.tar.gz` | The raw evidence bundle (layout below). |
| `sinter-v${VERSION}-acceptance-SHA256SUMS` | SHA-256 of the two files above. |

`SHA256SUMS` keeps listing only the installable artifacts, so the installer and the documented `sha256sum -c SHA256SUMS` check are unchanged.

After publication, a copy of the manifest is committed to `release/evidence/v${VERSION}/acceptance-manifest.json`. That copy must be byte-identical to the published asset. It keeps the record discoverable from the repository even without the release page.

**Published evidence is immutable.**
- Never delete, replace, or re-upload an evidence asset.
- If an error is found later, publish a separate `sinter-v${VERSION}-acceptance-erratum.md` asset that explains it. Do not edit the original.

## Evidence bundle layout

```text
sinter-v${VERSION}-acceptance-evidence/
  acceptance-manifest.json      # byte-identical to the published manifest asset
  harness/                      # the exact acceptance harness files that ran
  harness/PROVENANCE.json       # runtime SHA-256 and bundle form of every harness file (see below)
  harness/publication-copy/     # redacted copies of executed files that cannot be published verbatim
  logs/<target-label>.log       # one raw, sanitized log per target
  validation/linux-gate.log     # full output of the step-4 Linux validation gate
```

Every harness file that ran is hashed in the manifest and included verbatim, except for the publication copies described under "Harness scope and provenance". The run can then be tied to the exact harness code whether the harness lives outside this repository or in it.

### Harness scope and provenance

Which files belong in `harness/` is decided by what executed, not by what was copied or by an earlier release:

- A file *ran* when steps 7–9 executed it on a target or on the operator host, or read it as an input that decides a verdict (such as an expected check-id list), or when step 9 used it to produce `logs/<label>.log`. The primary evidence is the runtime record: the driver's per-run copy of each harness file with its SHA-256, written at the start of every target run. All runs of one candidate must carry the same record.
- A file that ran and passes the sensitive-data rules below is included **verbatim**: its bundle SHA-256 equals its runtime SHA-256.
- A file that ran but contains values this document excludes (cloud project or instance identifiers, machine-specific or home-directory paths, credentials) is included as a **publication copy** under `harness/publication-copy/`. A publication copy replaces each excluded span with `<redacted>` and changes nothing else: same lines, same order, same bytes outside the redacted spans. It is not the executed file and is never presented as one; its SHA-256 differs from the runtime SHA-256.
- A tool that ran during steps 7–9 outside the repository's harness, such as a tool that records each target's cloud image identity at acceptance time, is a harness file like any other. It is included verbatim when it passes the sensitive-data rules, under `harness/<tool-dir>/`, and listed in `harness/PROVENANCE.json` under `acceptance_time_tools` with the SHA-256 from its own runtime record; its executed bytes are the bundled bytes.
- Files in the runtime record that did not run, and tools used only after acceptance (evidence collectors, approval helpers), are not placed in `harness/`.
- `harness/PROVENANCE.json` (schema `sinter-harness-provenance/1`) lists every file of the runtime record with its role, where it executed, its runtime SHA-256, its path at `candidate.source_commit` when the harness is kept in this repository, its bundle form (`verbatim`, `publication-copy` or `not-included`), its bundle path, and for a publication copy its own SHA-256 and the redacted line numbers. When a post-acceptance collector was used, it also records that collector's SHA-256s and results, a failed first result included, and the SHA-256 of the collector record's `SHA256SUMS` (see `RELEASE.md` step 13).
- `harness.files` lists `harness/PROVENANCE.json` and every bundled harness file. All bundle rules below still apply.

From v1.5.1 the harness in `release/acceptance-harness/` takes every environment-specific value from the environment, so every executed file is published **verbatim** and nothing else runs: a v1.5.1 or later bundle has no publication copies and no `acceptance_time_tools`, and `release/verify_approval_set.py` refuses either. In `harness/PROVENANCE.json` each `files` entry has `name`, `runtime_sha256`, `source_path` (`release/acceptance-harness/<name>`), `bundle_form` (`verbatim`, or `not-included` only for `collect-evidence.py`, `finalize-verdict.sh` and `derive-expected-checks.sh`) and `bundle_path`; `runtime_record.sha256` is the SHA-256 of the runs' `scripts/SHA256SUMS`; and `post_acceptance_collector` is the object `release/make_approval_set.py --collector-fragment` prints (`sha256`, `results`, `evidence_digest`, `collector_record_sha256sums_sha256`).

When the harness is kept in this repository, the executed bytes of every harness file can be checked against `candidate.source_commit`, the commit the tag points at. A failed post-acceptance collection is never deleted or rewritten; a corrected collector is recorded as a post-acceptance tool, never as part of the run.

The bundle must be exactly this set, nothing more:
- Only regular files and directories. No symlinks, hardlinks, devices, FIFOs, sockets, or setuid/setgid files.
- Every path is relative, normalized, and stays inside the bundle: no absolute paths, drive letters, backslashes, `.` or `..` components, or characters outside `A-Z a-z 0-9 . _ / -`.
- Every file is referenced by the manifest (harness files, target logs, Linux gate log) or is the manifest copy. An unreferenced file — including a hidden one such as `.env` — is an error.
- No two paths may be equal ignoring case, and no path may be both a file and a directory.
- Tar headers carry no user names: owner and group `root`, uid and gid 0, and no extended (pax) headers. Where the archiving tool records the local account by default, set them explicitly (bsdtar: `--uid 0 --gid 0 --uname root --gname root`).
- The archive has a single top-level directory named after the bundle, and is created with:

```sh
tar -czf sinter-v${VERSION}-acceptance-evidence.tar.gz sinter-v${VERSION}-acceptance-evidence
```

## Evidence Manifest

The manifest is a JSON object with schema id `sinter-acceptance-manifest/1` (releases up to v1.14.x) or `sinter-acceptance-manifest/2` (from v1.15.0; see below). `release/acceptance-manifest.template.json` shows every `/1` field with placeholders, `release/acceptance-manifest.v2.template.json` every `/2` field. Published `/1` manifests stay verifiable with the same checker.

Top-level fields:

| Field | Meaning |
|---|---|
| `schema` | `"sinter-acceptance-manifest/1"` |
| `candidate.version` | Candidate version (`X.Y.Z`) |
| `candidate.tag` | Release tag (`vX.Y.Z`) |
| `candidate.source_commit` | 40-hex commit the artifact was built from (the RC commit) |
| `candidate.artifact` | `filename`, `sha256`, `size_bytes` of the release tarball |
| `candidate.executable_sha256` | SHA-256 of the frozen `sinter` executable inside the tarball |
| `candidate.build` | `baseline` (build OS/arch), `rustc`, `cargo`, `max_glibc` |
| `harness.name` | Harness name |
| `harness.version` | Harness version or commit |
| `harness.files` | List of `{path, sha256}` for the harness files in the bundle |
| `harness.runner` | The command or runner used, with placeholders for target labels (no hostnames or IPs) |
| `harness.operator` | Role of the person or agent who ran it (not a personal name) |
| `run.started_at`, `run.finished_at` | RFC 3339 UTC timestamps of the whole run |
| `linux_validation` | The step-4 Linux validation gate record (fields below) |
| `targets` | One entry per target (fields below) |
| `totals` | Sums over all targets: `targets`, `total`, `passed`, `failed`, `skipped` |
| `verdict` | `"GO"` or `"NO-GO"` |
| `evidence_bundle` | File name of the evidence bundle asset |
| `sanitization.allowed_literals` | Optional. Exact literals a reviewer cleared as false positives (see below) |

Fields of `linux_validation`:

| Field | Meaning |
|---|---|
| `os_name`, `os_version`, `arch` | The gate host. `arch` must be `x86_64`; a non-Linux host is never a substitute. |
| `source_commit` | Must equal `candidate.source_commit` |
| `rustc`, `cargo` | Toolchain versions on the gate host |
| `started_at`, `finished_at` | RFC 3339 UTC; the gate must finish before `run.started_at` |
| `linux_only_suites` | The `tests/<name>.rs` suites gated by `#![cfg(target_os = "linux")]` |
| `steps` | One `{name, command, result, passed, failed, ignored}` per required step: `root-fmt`, `root-clippy`, `root-test`, `installer-test`, `checker-test`, `gateway-fmt`, `gateway-clippy`, `gateway-test`. Commands are pinned (see `RELEASE.md` step 4). `root-test` is `env SINTER_TEST_STRICT=1 SINTER_TEST_LOCAL_SSHD=1 cargo test --locked --all-targets --all-features` (strict mode and the local-sshd suites, see `RELEASE.md` step 4); evidence for v1.1.1 and earlier was pinned to `cargo test --locked --all-targets --all-features` and is checked against that command. |
| `verdict` | `"PASS"` |
| `log` | `{path, sha256}` of `validation/linux-gate.log` |

Fields for each entry in `targets`:

| Field | Meaning |
|---|---|
| `label` | One of the eight supported-target labels: `ubuntu2404`, `ubuntu2604`, `rocky9`, `rocky10`, `rhel9`, `rhel10`, `alma9`, `alma10` (never a hostname) |
| `os_name`, `os_version`, `arch` | Values from the target's `/etc/os-release` and `uname -m`, e.g. `Rocky Linux`, `9.8`, `x86_64`. They must match the label's distribution and major version; `arch` must be `x86_64`. |
| `image` | Public image identity (vendor image family and version). Never a project, instance, or account ID. |
| `started_at`, `finished_at` | RFC 3339 UTC |
| `artifact_sha256` | SHA-256 of the tarball as observed **on the target**. It must equal `candidate.artifact.sha256`. |
| `executable_sha256` | SHA-256 of the extracted `sinter` as observed on the target. It must equal `candidate.executable_sha256`. |
| `version_output` | `sinter --version` output on the target. It must equal `sinter ${VERSION}`. |
| `checks` | `total`, `passed`, `failed`, `skipped`, with `passed + failed + skipped = total` |
| `verdict` | `"PASS"` when `failed = 0` and `total > 0`; otherwise `"FAIL"` |
| `log` | `{path, sha256}` of the raw log inside the bundle; `path` must be `logs/<label>.log` |

**Consistency rules** (enforced by `release/check_acceptance_manifest.py`):
- Every target observed the same artifact and executable hashes as the candidate.
- All eight supported targets are present exactly once (schema `/1`; schema `/2`: exactly the `required_targets`); labels are unique.
- Per-target counts add up, and a target is `PASS` only with `failed = 0` and `total > 0`.
- `totals` equals the sum over all targets.
- `verdict` is `GO` only when every target is `PASS`. A `NO-GO` manifest never passes the checker, because it cannot support a release.
- Timestamps are ordered: Linux gate before the run, each target inside the run.
- The Linux gate record has every required step with its pinned command, all `PASS` with no failures, test steps with at least one passed test, and each Linux-only suite shows executed tests in `validation/linux-gate.log`.
- The log's `root-test` section (from `== step root-test start` to `== step root-test rc=0 end`, starting with the pinned command) shows every test harness of the root crate at `candidate.source_commit`, each passing; their pass and ignore counts add up to the recorded `root-test` counts; and `linux_only_suites` names exactly the Linux-only suites at that commit. Both lists come from the repository (git and cargo), not from the manifest, so a partial run cannot be recorded as the full suite.
- Every referenced file exists in the bundle as a regular file and matches its SHA-256; the bundle's `acceptance-manifest.json` is byte-identical to the manifest being checked.
- The artifact given to the checker has the recorded name, size, and SHA-256, and its `sinter-v${VERSION}-linux-x86_64/sinter` has the recorded executable SHA-256.
- With `--sums`, the acceptance checksum file lists exactly the manifest and bundle assets, with matching hashes.

## Schema `/2`: acceptance tier and NOT APPLICABLE (v1.15.0 onward)

`/2` keeps every `/1` field and rule and adds:

| Field | Rule |
|---|---|
| `acceptance_scope` | `full` (Tier F), `representative` (Tier R, v1.17.0, below) or `patch` (Tier P), as approved at `RELEASE.md` step 2 |
| `required_targets` | full: at least `ubuntu2404`, `ubuntu2604`, `rocky9`, `rocky10`, plus every added target (from v1.23.0; before: exactly the eight supported targets). patch (never all eight): `ubuntu2404`, `rocky9`, at least one of `ubuntu2604`, `rocky10`, `rhel10`, `alma10`, plus the T-3 targets; a subset of the eight |
| `not_required_targets` | full from v1.23.0 only, and only when a supported target is left out: one `{label, reason}` for exactly every supported target outside `required_targets`, with the checker's fixed reason (NOT-RUN under the Owner ruling of 2026-12-25). Never PASS, never NOT APPLICABLE, never in `targets`. It does not change the verdict; `not_run_targets` (below) stays for a *required* target that did not run |
| `abi` | `{dt_needed, max_glibc, max_openssl}` measured on the frozen executable: `dt_needed` a sorted list of distinct library names, `max_glibc` `GLIBC_x.y`, `max_openssl` `OPENSSL_x.y.z` or `none`; the checker measures it again from the executable in `--artifact` and fails on any difference |
| `full_reference` | patch only (refused for full): `{version, manifest_sha256, finished_at, releases_since}`, with at most two `releases_since` entries |
| `targets[].checks.not_applicable` | integer; `passed + failed + skipped + not_applicable = total` |
| `targets[].not_applicable_checks` | one `{id, reason}` per not-applicable check |
| `totals.not_applicable` | sum over the targets |

Rules added for `/2` (enforced by the checker; any FAIL stops the release):
- Exactly the `required_targets` are present, once each; a missing or extra target is a FAIL.
- `skipped = 0` on every target; a target is `PASS` only with `failed = 0`, `skipped = 0`, `total > 0` and every not-applicable check allowed and proven. `verdict` is `GO` only when every required target is `PASS`.
- NOT APPLICABLE is never counted as passed. A check is not applicable only for a (check, target, reason) listed in `release/acceptance-harness/applicability.json` (schema `sinter-acceptance-applicability/1`); the bundle carries that table as `harness/applicability.json`, byte-identical to the table at `candidate.source_commit`. In v1.15.0 the table allows one pair: `nm-profile-crud` with reason `NM_NOT_INSTALLED` on `ubuntu2404` and `ubuntu2604`. v1.16.0 adds `NOT_DNF_HOST` (`v116-pg-*`, Ubuntu), `NO_MODULE_STREAMS` (`v116-dnf-module`, EL 10), `TUNED_NOT_AVAILABLE` (`v116-tuned-*`, Ubuntu) and `MODULE_UNAVAILABLE` (`v116-kernel-module`, every target); see `release/acceptance-harness/README.md`.
- The raw log proves each not-applicable check: exactly one observation line of the reason's kind in its fixed form (for `NM_NOT_INSTALLED`: `== observe nm-presence nmcli=<present|absent> service=<active|inactive|not-found>` with `nmcli=absent`; the v1.16.0 reasons: the `proof` of their table entries, checked by the same rules in `raw-verdict.py` and `check_acceptance_manifest.py`), and the line `== check <id> NOT_APPLICABLE <reason>`. An installed NetworkManager that is stopped (`nmcli=present`) is never NOT APPLICABLE: the check runs and fails. The log's NOT_APPLICABLE lines equal `not_applicable_checks`, and its end line `== acceptance end … passed= failed= skipped= not_applicable=` equals the recorded counts. The harness's raw verdict applies the same table and proof on the target side.
- A patch manifest needs `--full-reference <reference manifest>`. The checker does not trust the option: the file's SHA-256 must equal `full_reference.manifest_sha256`, it must be a valid full-scope `/2` `GO` manifest with the recorded `version` and `finished_at`, this run must start after it and at most 60 days later, and its `abi` must equal this manifest's `abi`. Without a patch scope the option is refused.

A Tier P release's notes name the reference Tier F (or Tier R) release and its manifest SHA-256 and list every supported target that was not run as NOT RUN. NOT RUN targets do not appear in the manifest and are never reported as PASS.

### Tier R, environment and Owner exceptions (v1.17.0, still `/2`)

`RELEASE.md` §Acceptance tier. Added fields:

| Field | Rule |
|---|---|
| `acceptance_scope` | also `representative` (Tier R) |
| `required_targets` | representative: exactly the eight supported targets |
| `target_levels` | representative only: exactly `rocky9`, `rocky10`, `ubuntu2404`, `ubuntu2604` → `full`; `alma9`, `alma10`, `rhel9`, `rhel10` → `compat` (the checker's fixed table) |
| `compat_profile` | representative only: `{version, sha256}` of the bundled `harness/compat-profiles.json` (listed in `harness.files`), byte-identical to the file at `candidate.source_commit` |
| `targets[].level` | representative only: `full` or `compat`; never below the matrix level (a compat label may carry a full run) |
| `targets[].profile` | compat level only: `{name, version, sha256}`; `name` is the label's (`compat-alma` / `compat-rhel`), version and sha256 equal `compat_profile` |
| `targets[].checks.not_run` | representative only: `0` for a full run, the profile's NOT_RUN count for a compat run; `passed + failed + skipped + not_applicable + not_run = total` |
| `targets[].verdict` | `PASS` (full) or `PASS_PROFILE` (compat) |
| `targets[].environment` | `{execution: native|emulated, driver: gce|lima-vz|lima-qemu|qemu-tcg|ssh}`; required in Tier R and whenever the log carries the platform observation |
| `totals.not_run` | representative only: sum over the targets |
| `not_run_targets` | full or representative only: `[{label, reason}]` of required targets that did not run (absent from `targets`) |
| `owner_exceptions` | with `not_run_targets` only: `{path: "owner/owner-exceptions.json", sha256}` |
| `verdict` | `GO_WITH_OWNER_EXCEPTIONS` when `not_run_targets` is non-empty and everything else would be `GO` |

Rules: each Tier R log is the label's own (exactly one `== acceptance start … label=<label>` and one `OS_NAME=… OS_VERSION=… ARCH=x86_64` line matching the label and the manifest); a full run's `ok` and NOT APPLICABLE checks are exactly the expected set derived from the pinned profile file, a compat run's exactly the profile's `run_checks`, with exactly one profile line naming the pinned name, version, SHA-256 and blocks, and the profile's `NOT_RUN` checks; a profile log outside Tier R is a FAIL. The log's `== observe platform arch=<a> virt=<v> cpu_tcg=<yes|no>` line (`virt=qemu` or `cpu_tcg=yes` = emulated; `virt=unknown` is not accepted) must agree with `environment.execution`, and the driver must allow it (`gce`/`lima-vz` native, `lima-qemu`/`qemu-tcg` emulated). The bundled Owner decision (`sinter-acceptance-owner-exceptions/1`) must name the same candidate version, source commit, artifact SHA-256, scope and NOT-RUN targets with their reasons, `decided_by: "Owner"`, an RFC 3339 `decided_at` and the checker's fixed statement; the checker accepts it only with `--owner-exceptions-sha256 <sha256>` and then exits 3 (`verdict GO_WITH_OWNER_EXCEPTIONS`), never 0.

## How raw logs are tied to the claim

The chain of hashes runs as follows:

1. Release `SHA256SUMS` → artifact.
2. The manifest records that artifact hash, and the observed hash on each target.
3. The manifest records each log's hash.
4. `sinter-v${VERSION}-acceptance-SHA256SUMS` covers the manifest and the bundle.
5. The tag points at `candidate.source_commit`.

An auditor downloads the three acceptance assets and the artifact, verifies both checksum files, and runs the checker in full mode. The bundle archive is inspected in memory; nothing is extracted:

```sh
python3 release/check_acceptance_manifest.py \
  sinter-v${VERSION}-acceptance-manifest.json \
  --bundle-archive sinter-v${VERSION}-acceptance-evidence.tar.gz \
  --artifact sinter-v${VERSION}-linux-x86_64.tar.gz \
  --sums sinter-v${VERSION}-acceptance-SHA256SUMS
  # a Tier P (patch) manifest also: --full-reference <reference Tier F or Tier R manifest>
  # NOT-RUN targets under an Owner decision also: --owner-exceptions-sha256 <sha256> (exit 3)
```

`--bundle <dir>` checks an already extracted bundle directory instead of the archive, with the same rules. The checker needs `git`, `cargo` and a clone of the repository that contains `candidate.source_commit`: by default the checkout it runs from, otherwise `--repo <dir>`. Exit 0 means valid and `GO`; exit 1 prints one `FAIL` line per problem; exit 2 is a usage error; exit 3 means valid with the verdict `GO_WITH_OWNER_EXCEPTIONS` (never `GO`).

The checker's own threat-model tests run with `python3 -m unittest discover -s release/tests` (offline, synthetic fixtures only; they need `git` and `cargo`).

## Sensitive-data exclusion

The manifest and the bundle are public. Before staging, sanitize the logs.

They must **not** contain:
- secrets, passwords, tokens, API keys, client secrets, private keys, SSH identity material, `Authorization` or `Cookie` values, or JWTs;
- IP addresses (IPv4 or IPv6, public or private), hostnames, FQDNs, or internal DNS names;
- cloud project, instance, account, or subscription IDs;
- user names, home-directory paths (`/home/…`, `/Users/…`, `C:\Users\…`), or other machine-specific paths (`/Volumes/…`, `/private/…`, `/var/folders/…`, UNC paths).

Refer to targets only by their `label`, and run the gate and harness from paths outside home directories.

The checker scans the manifest, every bundle file, and the bundle paths. It reports the file, line, and category of each finding, never the value. Every file must be UTF-8 text. A finding is a STOP: fix the sanitization and rebuild the bundle. Do not edit a published asset.

Values that are never findings: loopback and unspecified addresses, the documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, and `2001:db8::/32`, the reserved names `example.com`/`.org`/`.net`, `*.example`, `*.test`, `*.invalid`, `localhost`, public project and distribution domains (`github.com`, `sinter.fulltrust.co.jp`, `rust-lang.org`, `crates.io`, the supported distributions' vendor domains), public image projects in `projects/<name>` paths, default system accounts (`root`, `nobody`, `sinter`, and the image default users), target labels, and redaction markers such as `[redacted]` or `<redacted>`. Two public values are recognised only in one written form (`PUBLIC_VALUES` in the checker): `download.postgresql.org` in an `https://download.postgresql.org/pub/repos/yum/` URL, and `postgres` as `owner: postgres` on a YAML line of its own; in any other form both are findings.

`sanitization.allowed_literals` lets a reviewer clear a specific false positive, such as a four-part package version that looks like an IPv4 address. Rules:
- Each entry is one exact literal (3–253 characters of `A-Z a-z 0-9 . _ : -`).
- It clears only IP address, hostname, username, cloud resource ID, and environment-specific path findings.
- Private keys, access tokens, JWTs, email addresses, internal DNS names, home-directory paths, and credential values can never be cleared, with one exception: a credential value that contains `synthetic`. The harness uses such a declared synthetic value to prove redaction.
- The list is public and part of the human review.

## Procedure

The numbers refer to the `RELEASE.md` state machine.

1. **Step 4, Linux gate** — on supported Linux x86_64, at `RC_COMMIT`, run the pinned gate commands. Keep the full output as `validation/linux-gate.log` and record the `linux_validation` fields. Any FAIL stops the release before a build.
2. **Step 6, freeze** — record the artifact name, size, and SHA-256, and the executable SHA-256.
3. **Steps 7–9, acceptance** — run the harness against that frozen, extracted artifact on every required target of the approved tier at its level (Tier F: the approved list, at least Rocky Linux 9/10 and Ubuntu 24.04/26.04; Tier R: all eight). Re-check both hashes on each target first. Capture one raw, sanitized log per target and record the fields above as they are produced, including `image`, observed from the target's boot disk while the acceptance runs (never filled in afterwards).
4. **Steps 10–11, assemble** — generate the manifest from the recorded values only, never from memory or estimates. Build the bundle directory and archive, and write `sinter-v${VERSION}-acceptance-SHA256SUMS`.
5. **Step 12, validate** — run the full-mode checker (above) on the exact files to be staged. It must print `OK … (verdict GO)`.
6. **Step 12b, docs commit** (from v1.15.0) — the local docs commit `D` (parent `RC_COMMIT`) carries the manifest copy `release/evidence/v${VERSION}/acceptance-manifest.json`, byte-identical to the staged manifest; `D` is part of the approval set `/3` and is not pushed before the Release exists.
7. **Steps 13a–13c, staging, draft and approval** — stage the three acceptance assets with the artifact (13a); with the Owner's go-ahead for the draft, attach them to the draft Release and compare them (13b); after the independent audit the reviewer checks the manifest, its Linux gate record, the checker output, and `RELEASE_MANIFEST.md`. The Owner approves the approval-set digest that covers these assets (`RELEASE.md` step 13c).
8. **Steps 14–16, publish** — re-verify the approval set against the approved digest, push the tag only, then publish the draft Release of step 13b, which already holds the three acceptance assets, the artifact and `SHA256SUMS`, compared byte by byte with the staged files.
9. **Step 17, post-publish** — 17a: download the acceptance assets, verify `sinter-v${VERSION}-acceptance-SHA256SUMS`, check that each download's SHA-256 equals its entry in the approved approval set, re-run the full-mode checker on the downloads, and check that the manifest copy in `D` is byte-identical to the downloaded manifest. 17b: push `D` to a work branch, and after CI and Start pass fast-forward `main` to `D` without force. 17c: record the results. 17d (v1.23.0 only, mandatory): in the first commit on `main` after 17b, delete the v1.23.0 PGDG record from `SCREENING_EXCEPTIONS` in `release/check_acceptance_manifest.py` and adjust its tests and the harness README; the record's own date (2027-01-31 UTC) is only the automatic fail-closed end and does not replace this removal. (Up to v1.14.x the manifest copy was committed after publication; those copies are unchanged.)
