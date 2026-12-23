# v1.22.0 Phase 2-A: implementation order and grouped acceptance plan

- Status: **PLAN r1 (Phase 2-A, 2026-12-21). Nothing implemented. Needs independent audit and Owner
  approval.**
- Candidate details (purpose, sources, current status with evidence, minimal change, affected code,
  safety, compatibility, tests, real-host need, converter impact) are in
  `audit-artifacts/v1.22.0-phase2a/classification/gaps.md` (V1220-P2A-01 to -36). This plan only orders
  them and groups the tests.
- Designs: `package-install-weak-deps.md` (P2A-01, -07), `safe-system-config-edit.md` (P2A-02, -03, APT).

## 1. Proposed scope for v1.22.0 (Owner decides)

| Priority | Items |
|---|---|
| P0 (must) | P2A-01 `install_weak_deps` + `--install-weak-deps`; P2A-02 key-level rule for `/etc/dnf` (and the five doc corrections D-1..D-5); M-1 merge the published v1.21.1 docs commit D (`cb1a1ee5`, now `main`) into `work/v1.22.0` before the RC; Phase 1 items already in scope (basic-toml done, ADR 0012 after audit, MCP formal CT decision, Track H base) |
| P1-a (recommended, small, local tests mostly) | P2A-05 `service` `masked`; P2A-04 `user` `comment` and lock/aging without `password_hash`; P2A-07 APT `install_recommends` (if OD-W1); P2A-30..33 converter mappings (copy `src`/validate/backup, lineinfile/blockinfile → `file_merge`, file touch/absent, sysctl absent, INI without sections, hostname/timezone/kernel_module/dnf_repository/dnf_module/cron.d as data types) plus mappings for P2A-01/-02 |
| P1-b (recommended only if time allows; each needs its own real-host proof) | P2A-08 APT list refresh without `command` (touches the "no metadata refresh" rule of DESIGN §27: design first); P2A-14 SELinux boolean and port; P2A-16 `nm_connection` mtu and zone; whole-file weakening warning (OD-S3) |
| P2 / EXISTING (future, registered) | P2A-03, -06, -09..-13, -15, -17..-29, -34 |
| REJECTED | P2A-35 partial-edit opt-in to switch signature checks off (whole-file route stays; OD-S2) |
| NOT VERIFIED | P2A-36 (apt install that would remove packages; install waiting on a held dnf lock): check during the VM pre-check |

Not a goal: Ansible conversion rate. Converter work is limited to mappings whose Sinter side exists.

## 2. Order and parallel tracks

```
M-1 merge main (D) into work/v1.22.0  ──┬─> Track P  (package: P2A-01, -07)      src/platform.rs, package parts of src/resources.rs, src/model.rs keys, src/main.rs TargetArgs, src/approved_plan.rs
                                        ├─> Track G2 (config: P2A-02, docs D-1..D-5, OD-S3 warning)   src/model/file_merge.rs, src/ini_file.rs, src/model/ini_file.rs, docs
                                        ├─> Track R  (P2A-04 user, P2A-05 service)  src/accounts.rs, service parts of src/resources.rs, audit.rs
                                        └─> Track F2 (converter P2A-30..33)         src/convert/**, tests/fixtures/ansible
Track F2 last step: mappings for P2A-01/-02 after P and G2 are merged.
Existing tracks continue independently: C (ADR 0012, after audit GO), B (MCP), D/E (plugins, separate repos), H (acceptance kit).
```

- P and R both touch `src/resources.rs` (different functions): R rebases on P before integration.
- Each track: unit + integration tests on macOS (fake EL/APT hosts), `cargo test` of affected tests, fmt,
  clippy (pinned 1.98.1 at the RC gate), self-review, then integration on `work/v1.22.0`, then one full
  `cargo test` and release unit tests on the integration HEAD (not per track).
- Independent audit after integration (one audit for Phase 2-B), not per track.

## 3. Grouped real-host plan (minimise builds and VM starts; no check skipped)

Principle: one build artifact per candidate HEAD, reused for every VM of that HEAD (provenance + SHA-256
check after transfer); one VM boot per OS covers every check for that OS; checks that need the same OS run
in the same VM session in a fixed order; destructive checks last.

### 3.1 Stage V0: development pre-check (before the RC, catches design errors early)

- Hosts: one local shared verification host (KVM or Hyper-V), chosen by availability per the shared
  rules; Incus is not used for these checks (they need a full OS). Cost 0.
- Build: one Linux x86_64 dev build of the integration HEAD on the chosen host (reused for every VM).
- VMs, one at a time, 4 vCPU / 8 GiB, time limit 60 min each:

| VM | OS | Checks (same session, this order) |
|---|---|---|
| V0-EL10 | Rocky/Alma 10 | P2A-01: `--setopt` present in dry run, download and install; a package with Recommends installed with `false` (weak deps absent) and `true` (present); second apply no-op; CLI overrides recipe; approval mismatch with another flag; P2A-02: `ini_file` `install_weak_deps=False` in `dnf.conf`, SELinux label kept, plan/apply/audit; refused keys refused; P2A-05 mask/unmask; P2A-04 comment; P2A-36 dnf lock wait |
| V0-EL9 | Rocky/Alma 9 | same as V0-EL10 for P2A-01/-02 (DNF 4.14 vs 4.20 output differences) |
| V0-EL8 | Rocky 8 (SSH target only) | P2A-01 on DNF 4.7 (target only: controller runs elsewhere) |
| V0-UB24 | Ubuntu 24.04 | P2A-01 refusal in recipe / note for CLI; P2A-07 if adopted; P2A-05; P2A-04; P2A-36 apt removal case |

- Output: a dev record (not formal acceptance). Failures go back to the tracks before the RC.

### 3.2 Stage V1: formal acceptance of the RC (existing 8-target kit, one boot per target)

- The new checks are added to the existing kit as one new check group (VERSION-ADAPT), so the formal
  run stays one VM per target: Rocky 9, Rocky 10, Alma 9, Alma 10, RHEL 9, RHEL 10, Ubuntu 24.04,
  Ubuntu 26.04 (current matrix). EL8 stays an SSH-target check outside the 8-target matrix, recorded as
  such (not PASS of the matrix).
- The V0 checks become formal checks; they are not repeated outside the kit.
- MCP formal CT: separate Owner decision (the v1.21.0/v1.21.1 exceptions do not carry over).
- DNF 5 (C-029): only if a DNF 5 target enters the matrix; otherwise NOT-RUN with the reason.

### 3.3 What stays macOS-only (no VM)

Load/schema refusals, argv construction, digests and approval binding, converter, MCP/tunnel refusals,
docs. These are unit/integration tests with the fake hosts.

## 4. Stop conditions and limits

- No paid service; no cloud; Incus not used for these checks; shared-host reservation and storage
  restrictions per the shared rules.
- A V0 failure caused by the design returns to Phase 2-B design, not to an ad-hoc fix on the host.
