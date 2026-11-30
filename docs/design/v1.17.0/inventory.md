# v1.17.0 design: inventory of unimplemented and future features

Status: INVENTORY, 2026-11-30. Every item of `SINTER_FUTURE_FEATURE_REGISTER.md`
(local register, §1–§16), the R8 improvement register (CG/AC/HK) and the
Ansible-gap backlog was checked against the code at `92f216e7`. Sections 0–12
below are the full per-item table (state verified in code, existing design,
relation to the v1.17.0 themes, value, size, risk, test cost, prerequisites,
researcher recommendation). Section 13 is the **v1.17.0 decision** that the
roadmap (`README.md`) uses; where it differs from the researcher
recommendation in §0–§12, §13 wins.

Value/size/risk columns are estimates, not Owner decisions.

## 0. Key findings (read first)

### 0.1 Register says pending, code shows implemented (do NOT re-plan)

| Item | Register says | Code / evidence |
|---|---|---|
| PTY ONLCR test fix (§14) | commit `d20645a1` on local branch, "not pushed, not integrated; integrate after v1.16.0" | Already on main as cherry-pick `e8acd4f` (ancestor of HEAD; contained in `work/v1.16.0-rc4`, tag v1.16.0). `tests/progress_cli_output.rs:70` has `RAW_NEWLINES = "stty -onlcr \|\| exit 125"`; file identical to `d20645a`. Only NB-1 (exit status not compared, `:104`) and NB-2 (`from_utf8_lossy`, `:59`, `:138`) remain. Linux run: CI only compiles tests (`ci.yml:55 --no-run`); a Linux run would have come from the v1.16.0 p3 test gate (not re-verified here). |
| FR-033 `parents: true`, FR-034 template undefined vars, `creates_accounts`, bundle plan carry, nested bundles, partial-run backups, `file_merge`, `dnf_repository`, `dnf_module`, `crypto_policy`, `sysctl`, `hostname`, `tuned`, `timezone`, `locale`, `kernel_module`, `allow_writable_parents`, `secrets keygen` (§13) | "implemented (unreleased)" | Released in v1.16.0 (CHANGELOG [1.16.0] - 2026-11-28; acceptance checks `v116-*` in `release/acceptance-harness/expected-check-ids.txt`). |
| B-1 release verifier permanent fix (§13 "FR-063 part") | "implemented (unreleased)" | Released: `release/verify_approval_set.py:94-102` accepts ` not_applicable=<n>`; CHANGELOG [1.16.0] Fixed; tests `release/tests/test_verify_approval_set.py`. Closed. |
| FR-047 `sinter serve` (HTTP/Option B) | DEFERRED (§6) | `sinter serve` (tunnel-client launcher, Option B) released v1.14.0 (DESIGN §41, `src/serve.rs`). The HTTP-listener variant is still not built (by design: "Opens no listener"). |
| FR-044 approval-based apply | DEFERRED (§6) | Local approval primitive released v1.15.0: `plan --approval-request`, `sinter approve`, `apply --approval`, ledger (DESIGN §43.4, `src/risk/approval.rs`). Tunnel-side apply (W1/W2) still not built. |
| FR-054 plugin acceptance suite | PARTIAL, "no real firewalld rule application" (§11) | Harness now applies firewalld 0.3.0 on real hosts: `fw03-zone/interface/source/reload/no-residue` + `risk-approved-apply` (`acceptance-target.sh:2239ff`), on all 8 labels (no fw03 entry in `applicability.json`). Port/service/protocol real apply is still not a harness check. |
| FR-057 firewalld on the other 5 labels | PROPOSED (§10, §11) | fw03-* runs on all 8 labels since v1.15.0 (zone/interface/source/reload). Coverage of 0.2.0 `port`/`service` per label not shown. Largely superseded. |
| FR-052 plugin provenance as structured JSON | PROPOSED | Partial: plugin handler results carry a JSON `provenance` key (`src/result.rs:189`, `src/output.rs:491-494`); resource results still carry it in `notes`/`reason` (DESIGN §38.11 text). |
| FR-031 harness checks for handler / strict audit / progress | PROPOSED (§4) | Mostly done: `audit-strict-not-auditable`, `package-progress-*` (4), handler runs via `fw03-reload` (plugin handler) and PG bundle `restart_pg`/`reload_pg` in `v116-pg-*`. No dedicated service/ca_trust/command handler check id. |
| FR-030, FR-032, FR-021, FR-058, FR-072..074, FR-023, FR-024 (Ethernet), FR-053, FR-055 | various | Confirmed implemented/released as the register's later tables (§10, §11, §13) say; the early §1–§6 rows still show the old status. |

### 0.2 Other status inconsistencies

- DESIGN.md §49, §50, §51, §59 ("Types added after v1.15.0 (not released)"), §56 ("Nothing here is released"), §63 and §65 headings still say "next release; NOT RELEASED" although all shipped in v1.16.0. Docs-only correction candidate for v1.17.0.
- Register §6 FR-040 (RW-009 credential/Tunnel/VM cleanup, "deadline ~11-04") is still BLOCKED in the register; per project memory all GCE VMs were deleted 2026-10-28 (static IP + uptime check remained). Not verifiable from code; needs an Owner/infra status refresh.
- Register §4 FR-064 says deadline 2026-12-21; `osv-scanner.toml` now has three exceptions (RUSTSEC-2026-0374, 0387, 0620) all `ignoreUntil = 2027-01-31` (review 2027-01-24, §16).
- Register §4 FR-036 ("unreleased secrets" docs heading) is still PROPOSED and still true: `docs-site/src/content/docs/en/compatibility/platforms.md:182` "## Real-host acceptance of the unreleased secrets features" (secrets released long ago). Small docs fix.
- FR-001 "推奨版" history: register note says 2026-11-01 recommended v1.9.0; product still has no `audit` key (`src/model.rs:4231-4242` `COMMAND_FIELDS`).
- Windows operating client: **no record exists** in the register, DESIGN, GOALS, README or ADRs (only unrelated "Windows build" mentions in old reports). Controller support is macOS + Linux x86_64 only (`docs-site/.../platforms.md:171-180`); `src/` uses `std::os::unix` in 25 files and has no `cfg(windows)`. It is a new idea to be registered, not a pending item.
- FR-075..078 (audit-only SSH identity, aggregate JSON lost on CI timeout, etc.) remain unregistered (Owner decision D-9 open since 2026-11-04).
- `docs/ansible-core-resource-gap-backlog.md` exists only in the project root (untracked/local), not in the worktree.

## 1. Command Audit (register §1)

| ID | Title | Register status | Actual state (verified) | Existing design | v1.17 theme | Value | Size | Sec risk | Test cost | Prerequisites | Recommendation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| FR-001 | Command Audit stage 1: typed expected state `audit:` on `command` (file/directory/service) | DESIGN READY, product impl NOT STARTED, version undecided | Not implemented: `COMMAND_FIELDS` has no `audit` (`src/model.rs:4231`); commands stay NotAuditable (`src/audit.rs`) | `SINTER_COMMAND_AUDIT_DESIGN.md` (R-D), PoC 4/4; DESIGN §56.2 "not taken" | CI (audit-only CI value) | H | M | M (freezing refactor in model.rs) | M | Owner decision on U-1, U-3..U-8; model.rs freeze extraction | Candidate for v1.17.0 if Owner wants audit coverage; otherwise later. Best-prepared Command Audit item |
| FR-002 | Stage 2: Core-fixed Probes (sysctl etc.) | PROPOSED | Not implemented. Note: `sysctl` is now a native type (v1.16.0), removing a main use case | Command Audit design | — | L | M | M-H | M | FR-001 | Later (partly obsolete via native types) |
| FR-003 | Verify expected state right after apply | PROPOSED | Not implemented | design U-5 | — | M | M | M | M | FR-001 | Later |
| FR-004 | Scoped, time-limited audit waivers | PROPOSED | Not implemented (only `--audit-policy strict`) | — | CI | M | S-M | L-M | L | format decision | Later (small; pair with FR-001) |
| FR-005 | Scheduled audit / jobs / notifications | SUPERSEDED (external tools) | Not implemented, by decision | — | — | — | — | — | — | — | Do not plan |
| FR-006 | Content comparison in Command Audit (content/source/secret) | PROPOSED | Not implemented | design §2.4 | — | M | M | M (secret content) | M | FR-001 | Later |
| FR-007 | More expected-state types (link, package, user, group) | PROPOSED | Not implemented | design §2.4 | — | M | S-M per type | L-M | M | FR-001 | Later (with or after FR-001) |
| FR-008 | Plugin types as expected state | PROPOSED | Not implemented | design §3.4 | RP | L | M | M | M | FR-001, plugin maturity | Later |

## 2. Resource Plugin (register §2, §15)

| ID | Title | Register status | Actual state (verified) | Existing design | v1.17 theme | Value | Size | Sec risk | Test cost | Prerequisites | Recommendation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| FR-010 | Internal type registry | DEFERRED | Not implemented; types still dispatched by `match` in model/engine/audit (`src/model.rs:1447`, `:2944`) | Plugin design §4.3 | RP, PERF (maintainability) | M | L | M (wide regression) | M | none | Later, unless §15 platform work needs it first |
| FR-011 | Plugin API v1 as P3 Core adapter | DEFERRED (E3-H chosen) | Superseded in practice by FR-018 | Plugin design | RP | — | — | — | — | — | Do not plan (fallback only) |
| FR-012 | External definition file `--plugin-file` + sha256 | PROPOSED | Not implemented; FR-018 trust file covers pinning | §38 | RP | L | M | M-H | M | FR-017 | Later |
| FR-017 | Core observation vocabulary | PROPOSED | Generalised into FR-018 observe/mutate channels | §38 | RP | L | — | — | — | — | Fold into §15 design |
| FR-018 | E3-H data-only Resource Plugin + catalog | APPROVED, steps 1–2 IMPLEMENTED | Implemented and released (v1.9.0+): `src/plugin/*`, firewalld 0.1.0/0.2.0/0.3.0 (`src/plugin/bundle.rs:45-65`) | DESIGN §38, §44 | RP | — | — | — | — | — | Done (base for §15) |
| FR-019 | Stronger trust (signatures) | PROPOSED | Not implemented: no signature code in `src/plugin/` | ext. research X-U9 | RP | M | M | M | M | key management design | Later; prerequisite for FR-051 |
| FR-051 | Third-party catalogs officially supported | BLOCKED | Not implemented; non-first-party catalogs refused (DESIGN §38.4) | §38.4 | RP | M | L | H | H | FR-019, safety review | Later |
| FR-052 | Structured JSON provenance key | PROPOSED | PARTIAL: handler `provenance` key exists; resources still use notes/reason | §38.11, §44.2 | RP, CI | L | S | L | L | JSON contract decision | Optional small v1.17.0 add-on if JSON contract touched |
| FR-053 | Linux trust-file protection checks | VERIFIED | Verified (2026-11-01) | §38 | RP | — | — | — | — | — | Done |
| FR-054 | Plugin acceptance suite | PARTIAL | More than register says: 14 `plugin-*` checks + 5 `fw03-*` real firewalld applies on 8 labels | release harness | RP, CI | L | S | L | M | — | Treat as done; add port/service apply only if §15 needs |
| FR-055 | Candidate build with first-party catalog | IMPLEMENTED | Historical; superseded by released bundles | — | — | — | — | — | — | — | Done |
| FR-056 | FW-10b real-host Indeterminate via Sinter timeout | PROPOSED | Unit-tested only (`src/plugin/run_tests.rs:640`, `exec.rs:164,196`) | Step 4 §11 | RP, CI | L | S | L | M (needs process kill on host) | Owner approval for PID kill | Later |
| FR-057 | firewalld on the other 5 labels | PROPOSED | Largely satisfied by fw03-* on 8 labels (0.3.0 types) | — | CI | L | — | — | — | — | Close/superseded (confirm with Owner) |
| FR-058 | First-party plugin file distribution | IMPLEMENTED (v1.12.0) | `sinter plugin list/verify/install/remove` (`src/main.rs:180-216`, `src/plugin/install.rs`) | §38.15, §38.16 | RP | — | — | — | — | — | Done |
| FR-028 | WASM plugin computation | DEFERRED (NO-GO) | Not implemented | ext. research §3.2 | RP | L | XL | H (supply chain) | H | dependency review | Later (v2+) |
| FR-029 | Observe through non-mutating identity (polkit/D-Bus) | PROPOSED | Not implemented | ext. research §8 | RP | M | L | M | H | real-host per-distro | Later |
| FR-013 | Plugin types over MCP | BLOCKED | MCP refuses plugin types (DESIGN §38.12, `src/mcp.rs`) | §38.12 | TA, RP | M | M | H | M | caller identity, approval-based apply | Later (after W1) |
| FR-014 | Structured output parsing | PROPOSED | Not implemented (facets: exit-code table / closed stdout map only) | P-U2 | RP | M | M | M | M | §15 design | Fold into §15 |
| FR-015 | Separate-process plugins | DEFERRED (NO-GO) | Not implemented | §3 | RP | L | XL | H | H | OS isolation | Do not plan |
| FR-016 | Rust-crate extensions | Rejected | — | — | — | — | — | — | — | — | Do not plan |
| §15 | Resource Plugin platform strengthening (Samba, Apache, Nginx, MariaDB; INI/hierarchical config, partial update, syntax check, typed SQL, 5th product w/o Rust change) | IDEA / NOT DESIGNED | Nothing implemented; existing building blocks: `src/inifile.rs` (dnf_repository-only closed INI parser), `file_merge` (line/block/key_value), plugin handler op (§44.2), operand classes (§44.1) | DESIGN §66 (direction only) | RP | H | XL | H (must not become arbitrary exec/SQL) | H | own design, Owner approval, independent audit, real-host acceptance | v1.17.0: design + maybe one product PoC (e.g. INI-style Samba) only; full platform later |

## 3. firewalld, network, collector/import (register §3)

| ID | Title | Register status | Actual state (verified) | Existing design | v1.17 theme | Value | Size | Sec risk | Test cost | Prerequisites | Recommendation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| FR-020 | `firewalld.service` present | DESIGN READY (old row) | Released (0.1.0 v1.9.0; 0.3.0 current) | §38.1, §44.3 | RP | — | — | — | — | — | Done |
| FR-021 | `firewalld.service` absent | IMPLEMENTED (v1.12.0) | Confirmed (0.2.0/0.3.0 plugin toml) | §38.1 | RP | — | — | — | — | — | Done |
| FR-022 | `firewalld.port` + `rich_rule` (firewalld extension) | PARTIAL | port/port_range/protocol exist; **no rich_rule** (`grep rich` = 0 in 0.3.0 catalog) | §44.5 (strict conditions: structured fields, Core-composed string, exit-status observe, measured per version) | RP | M | M | M-H (SSH lockout) | H (all versions × fields) | §44.5 measurements | Later, or v1.17.0 only if Owner prioritises firewalld extensions |
| FR-023 | zone / interface / source | PROPOSED (old) | Released in firewalld 0.3.0 (v1.15.0), real-host fw03-* | §44.3, §44.6 | RP | — | — | — | — | — | Done (stale register row) |
| (firewalld ext.) | further firewalld types: masquerade, forward-port, ipset, service definitions, ssh-path guarded removal | not registered individually | Not implemented (0.3.0 types: service, port, port_range, protocol, interface, source, zone) | §44 | RP | M | M per type | M-H | M | §15 or catalog 0.4.0 | Later; good §15 test vehicle |
| FR-024 | nmcli / NetworkManager | PROPOSED, v2+ (old) | `nm_connection` Ethernet released v1.15.0 (`src/nm.rs`); VLAN/bond/bridge not | §45, §45.9 | — | M | L | H | H | FR-027 guard | Later for VLAN/bond/bridge |
| FR-025 | Collector (config / diagnostics / forensics) | PROPOSED / NOT IMPLEMENTED (old) | PARTIAL: `sinter discover` (v1.15.0), 4 collectors, one host, Debian manual packages only; RPM user-installed query unsupported (`src/discover.rs:531-538`); no multi-host collection, manifest, comparison, forensics | §46, §1.4, register §3.1 | — | M | L-XL | H (secret collection) | M-H | own design | Later; small "RPM packages in discover" increment possible |
| FR-026 | Value facet + operand types | PROPOSED (old) | PARTIAL: `ifname`/`cidr`/`ifaddr` operand classes (§44.1) | §44.1 | RP | M | M | M | M | §15 | Fold into §15 |
| FR-027 | Guarded apply (disconnect detection, rollback) | PROPOSED (old) | PARTIAL: connection-risk control + NM checkpoint (§43, §45.7) | §43, §45.7 | TA (W2 needs it) | M | L | H | H | — | Later |
| FR-067 | Recipe import from existing hosts | PROPOSED (old) | PARTIAL: `sinter discover` writes candidate recipe + provenance JSON (`src/main.rs` Discover, DESIGN §46.4–46.5); no RPM, no multi-host common/host-specific split | §46, register §3.2 | — | M | L | M-H | M | FR-025 | Later (incremental) |

## 4. Legacy remaining items (register §4, RW/LED/N151)

| ID | Title (RW/LED/N151) | Register status | Actual state (verified) | Existing design | v1.17 theme | Value | Size | Sec risk | Test cost | Prerequisites | Recommendation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| FR-030 | handler real-host verification (H4) | IMPLEMENTED | Handlers service/ca_trust/command/plugin (`src/document.rs:694`) | §18, §44.2 | — | — | — | — | — | — | Done |
| FR-031 | Harness checks: handler, strict audit, progress (NEW-B2/B3) | PROPOSED | Mostly done (see §0.1) | release harness | CI | L | S | L | L | — | Optional: add explicit service/command handler check |
| FR-032 | No raw stderr in observe errors (N151-03) | PROPOSED (old) | Implemented v1.10.0 (register §13) | — | — | — | — | — | — | — | Done |
| FR-033 | `directory parents: true` (RW-071/LED-047) | PROPOSED (old) / impl unreleased (§13) | Released v1.16.0 | §49.3 | — | — | — | — | — | — | Done |
| FR-034 | Template undefined variable handling (RW-014) | PROPOSED (old) / impl unreleased (§13) | Released v1.16.0: undeclared `vars.*` / undefined `template.*` refused at validate (exit 2) (CHANGELOG [1.16.0] Changed) | §49.5 | — | — | — | — | — | — | Done. Residual idea (defaults/filters for undefined, `default()`): not registered |
| FR-035 | DNF5 removal path docs/scope (NEW-B1) | PROPOSED | DNF 5 stated NOT APPLICABLE / unsupported in DESIGN §48 and §51 (`DESIGN.md:3566,3804`); no dedicated docs section verified | §48 | — | L | S | L | L | — | Later (docs) |
| FR-036 | Docs "unreleased secrets" heading (RW-087) | PROPOSED | Still present (`platforms.md:182`) | — | — | L | S | L | L | — | v1.17.0 include (trivial docs fix) |
| FR-037 | Read-only commands allowed in plan (LED-053) | PROPOSED (design v2) | Not implemented: no plan-time command field in `COMMAND_FIELDS` | — | — | M | M | M-H (plan must stay non-mutating) | M | design | Later |
| FR-038 | Persisted handler notifications (LED-054) | PROPOSED | Not implemented (DESIGN §56.2) | handler design U-3(c) | — | M | M-L | M | M | state/recovery contract | Later |
| FR-039 | `--resume`, `--continue-on-error`, `--parallel` | PROPOSED | Not implemented: none in `src/main.rs`; DESIGN §40.9 "Parallel execution: not added" (deferred, own WP) | §40.9, §56.2 | PERF | H (multi-host speed) | L (parallel) / M (continue) / L (resume) | M | H | output buffering, fail-fast semantics, per-target `ssh -G` review | Later as a dedicated performance WP; `--continue-on-error` is the smallest slice |
| FR-060 | SELinux, version pinning, checksum fetch, assert, DB types (RW-024/025/026, N151-25/26) | PROPOSED | Not implemented: no selinux/checksum/assert resource (`src/` grep); package has no version (`PACKAGE_FIELDS` `src/model.rs:4243`). SELinux listed as plugin candidate (DESIGN §1.4) | §1.4, §56.2 | RP | M | L | M | H | per-part designs | Later; SELinux via §15 |
| FR-061 | Secrets in templates and vars (N151-22) | PROPOSED | Not implemented: secrets only in `file.content`, `user.password_hash`, `postgresql_role.password_verifier` (`src/secret_source.rs`) | §56.2 | — | H | M | H | M | redaction design across template render | Later (security-heavy) |
| FR-062 | Display ADR: colour, recap, host names (RW-011/012/059) = progress/recap/host display | DEFERRED | Not implemented: progress lines carry no host (`src/progress_plain.rs:36`); NO_COLOR handling exists (`src/style.rs`) | ADR 0001, §56.2, `SINTER_STATUS_COLOR_SEMANTICS_FUTURE_DESIGN_2026-11-02.md` (§8) | PERF (UX of multi-host runs) | M | M | L | M (every output contract test) | output ADR revision | Later, or v1.17.0 if multi-host UX prioritised; touches every output test |
| FR-063 | Release tooling (Step 17, manifest generator, wrapper versioning; RW-041, LED-086, NEW-F1) | PROPOSED; part impl (§13) | PARTIAL: verifier end-line fix released; `make_approval_set.py`, `check_acceptance_manifest.py` exist; Step 17 still manual (RELEASE.md:854ff) | RELEASE.md | CI | M | M | L | M | — | v1.17.0 candidate under CI/acceptance theme |
| FR-064 | OSV exception re-evaluation | PROPOSED, deadline 12-21 (old) | 3 exceptions until 2027-01-31, review 2027-01-24 (`osv-scanner.toml:35-46`) | — | CI | H (time-bound) | S | M | L | upstream age / x25519-dalek | Track (see §16 row) |
| B-1 | Release verifier permanent fix (`not_applicable=`) | "fix next version" | Released v1.16.0 (see §0.1) | — | CI | — | — | — | — | — | Done, do not re-plan |
| (COM-04/LED-049/RW-076) | package-created accounts | impl unreleased (§13) | Released v1.16.0 `creates_accounts` | §49.2 | — | — | — | — | — | — | Done |

## 5. Ansible-gap native resource candidates (register §13, backlog doc, DESIGN §56.2, §58)

| ID | Title | Register status | Actual state (verified) | Existing design | v1.17 theme | Value | Size | Sec risk | Test cost | Prerequisites | Recommendation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| kernel_args | Kernel command-line arguments | DESIGN ONLY (PROPOSED) | Not implemented (no `kernel_args`/`reboot_required` in `src/`) | DESIGN §58.1, §58.2, §58.4 (boot-risk approval class, backup store, grubby/update-grub, protected names) | CI (needs reboot acceptance) | M | L | H (unbootable host) | H (BIOS+UEFI × 8 OS, reboots, GCE budget) | §58.4 measurements, boot-risk approval class, disposable hosts | Later unless Owner funds reboot acceptance; if chosen, do kernel_args+grub together |
| grub | GRUB timeout / timeout_style | DESIGN ONLY | Not implemented | DESIGN §58.3 | CI | L | M | H | H | same as kernel_args | Later (with kernel_args) |
| package multi | Several names in one `package` | not taken | Not implemented (`name` scalar; loop documented as substitute) | §56.2, §27 | PERF (one transaction) | M | M | M (transaction parser) | H (apt+dnf real hosts) | transaction-check design | Later; loop works today |
| package version | Version pinning / `latest` / update | not taken | Not implemented (`PACKAGE_FIELDS = name,state,env,creates_accounts`) | §56.2 | — | H | M-L | M | H | `name-version` parser design per backend | v1.17.0 candidate only with design approval; high user value |
| mount | `mount` resource (fstab, UUID) | not taken | Not implemented (only appears as a systemd unit suffix in `src/timer.rs:28`, `src/manager.rs:34`) | §56.2 | — | M | L | H (destructive unmount) | H (disposable hosts) | fstab identity + in-use design | Later |
| cron | per-user crontab type | not taken | Not implemented; `systemd_timer` (§42), `file` in `/etc/cron.d`, `file_merge` substitute | §56.2 | — | L | M | L-M | M | `crontab -u` design | Later (low need) |
| archive | Safe extraction | not taken | Not implemented | §56.2 | — | M | M | H (traversal, links, ownership) | M | own design approved first | Later |
| download | HTTPS download w/ mandatory checksum | not taken | Not implemented | §56.2, FR-060 | — | M | M | M-H (network boundary) | M | own design (checksum, size limit) | Later; most self-contained of the three if one is wanted |
| git | git checkout | not taken | Not implemented | §56.2 | — | M | M-L | H (credentials, network) | M | own design | Later |
| file_merge structured | YAML/JSON/TOML merges, INI sections in `file_merge` | not taken | Not implemented (`src/inifile.rs` serves dnf_repository only) | §56.2 | RP (§15 INI need) | M | M | M | M | §15 design | Fold into §15 |
| dnf_module profiles / stream switch, DNF 5 | — | not taken | Not implemented (refuses stream switch, no profiles, DNF 4 only) | §52, §48 | — | L | M | M | H | real-host DNF5 | Later |
| bundle-wide host setting conflict check | two recipes setting `hostname`/`tuned`/... differently not detected | recorded in §59 | Not implemented (§59 says "not detected") | §59 | — | M | S | L | L | — | v1.17.0 candidate (small, safety-improving) |
| writable-parent staging dir cleanup | empty staging dir left per publication | Owner decision (§13) | Not fixed (CHANGELOG [1.16.0] "leaves an empty staging directory behind") | §63 | — | L | S-M | M (staging script change) | M (real-host re-verify) | Owner decision | Later or small v1.17.0 item |

## 6. Backup / restore

| ID | Title | Register status | Actual state (verified) | Existing design | v1.17 theme | Value | Size | Sec risk | Test cost | Prerequisites | Recommendation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| backup-1 | Restore command / rollback from backup store | not registered as FR | Not implemented **by design**: "A backup is not a rollback. Sinter never restores, prunes, or reads back backups" (`DESIGN.md:436`); §36 prohibits adding automatic rollback/restore (`DESIGN.md:2563`) | §4.12, §36, §40.6, §40.7 | SK (ADR 0002 §19 lists "backups and recovery" as a Skill topic) | M | M-L | M-H | M | GOALS/DESIGN §36 change by Owner | Later; needs a policy decision first. A Skill/doc on manual recovery is the cheap alternative |
| backup-2 | Backup pruning / retention | not registered | Not implemented (by §4.12 text) | §40.6 | — | L | S-M | M | L | Owner decision | Later |
| backup-3 | Partial-run backups follow what runs | impl unreleased (§13) | Released v1.16.0 (§49.6, `resources:` on `backup.paths`) | §49.6 | — | — | — | — | — | — | Done |

## 7. OpenStack / Hagistack (register §5)

| ID | Title | Register status | Actual state (verified) | Existing design | v1.17 theme | Value | Size | Sec risk | Test cost | Prerequisites | Recommendation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| FR-070 | OpenStack recipe improvements (command handler, checksum, RDO pin; LED-124/127, N151-22/25) | DEFERRED (waiting for Hagistack) | Recipes exist (`examples/openstack`, `tests/openstack_*.rs`); improvements not done | register §5, tutorial pin `b058d66` | — | L-M | M | M | H (OpenStack real host) | 5 resume conditions (Hagistack fix, pin, diff, Owner, real-host) | Later (blocked externally) |
| FR-071 | Re-verify OpenStack recipes with release binary | DEFERRED | Not done | — | CI | L | M | L | H | same as FR-070 | Later |

## 8. MCP / ChatGPT / Tunnel (register §6, §13)

| ID | Title | Register status | Actual state (verified) | Existing design | v1.17 theme | Value | Size | Sec risk | Test cost | Prerequisites | Recommendation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| FR-040 | Experiment credentials / Tunnel / VM cleanup (RW-009) | BLOCKED | Not code; infra memory says all GCE VMs deleted 2026-10-28 | — | TA | — | — | — | — | Owner status refresh | Refresh register status |
| FR-041 | P4 plan C-1..C-7 and resume | BLOCKED | Superseded by Option B `sinter serve` (v1.14.0)? not verifiable here | ADR 0002 | TA | — | — | — | — | Owner | Reassess/close |
| FR-042 | ChatGPT plan/audit on real host | BLOCKED | Not verified (ADR 0002 §14 real-host tunnel verification open) | ADR 0002 §14 | TA, SK | H | M | M | H (ChatGPT + tunnel + host) | tunnel access | v1.17.0 prerequisite for any TA/SK work |
| FR-043 | Caller identity, target scope, permissions (RW-001) | PROPOSED | Not implemented (T6 unresolved; ADR 0003 §6) | ADR 0002 §8.4, ADR 0003 | TA | H (W2 precondition) | L | H | H | protocol/tunnel identity facts | Later (W2) |
| FR-044 | Approval-based apply (RW-002) | DEFERRED | Local primitive released v1.15.0 (§43.4); tunnel path not | §43.4, ADR 0003 §5 | TA | H | — | — | — | — | Base exists; see W1 |
| FR-045 | Operation evidence trail | PROPOSED | Partial: approval ledger hash-chained (ADR 0003 §5.5) | ADR 0003 §5.5 | TA | M | M | M | M | W1 | With W1 |
| FR-046 | Double-execution prevention, disconnect recovery (N-1 R4) | PROPOSED | Partial: approval single-use, marked used before contact (§43.4) | ADR 0003 §5.4, §8.2 | TA | H for W2 | M | H | H | W2 design | With W2 |
| FR-047 | `sinter serve` (HTTP) (RW-005) | DEFERRED | Tunnel launcher released v1.14.0 (§41); HTTP listener not (by design) | §41 | TA | — | — | — | — | — | Done for Option B; HTTP do not plan |
| FR-048 | MCP Events / notifications (RW-006) | DEFERRED | Not implemented | — | — | L | M | M | M | — | Later |
| FR-049 | Public multi-tenant Gateway (RW-007) | DEFERRED (FROZEN) | `gateway/` exists, frozen; production VM stopped | — | — | L | XL | H | H | — | Do not plan |
| FR-050 | Docker distribution / provider mechanism (RW-079/080) | DEFERRED | Not implemented | — | AWS (provider mechanism) | L | L | M | M | — | Later |
| W1 | Tunnel change proposals (proposal process, queue, approve on controller) | PROPOSED, not implemented | Not implemented; MCP tool list fixed at 8 read-only tools (`src/mcp.rs:925-932`); approval primitive exists | ADR 0003 §5.1, §5.3, §6, §8 | TA | H | L | H | H | independent ADR 0003 review, approval records by another local account / tamper-resistant, Owner W1 approval, FR-042 | v1.17.0 main-theme candidate: do ADR review + design + separate-account approval store first; implement only after those gates |
| W2 | Remote execution of approved apply | Undecided | Not implemented | ADR 0003 §5.2, §8.2 | TA | H | XL | H | H | W1, FR-043, FR-046, FR-027 | Later (separate decision) |
| W-req | Progress, result retrieval, continue after disconnect, reconnect state, no double run, plugin mapping | requirements only | Not implemented | ADR 0003 §8.2 | TA | M | L | H | H | W1/W2 | Design input only |
| MCP Skills | `io.modelcontextprotocol/skills` extension | IDEA, record only | Not implemented: no `skills` in `src/`; server answers protocol `2025-03-26` (`src/mcp.rs:45`) and offers only tools; spec needs `2026-07-28`+ | ADR 0002 §19, DESIGN §64 | SK | M-H | M-L | M (prompt-injection surface; protocol revision change is a boundary change) | M-H (tunnel relay of `skills/*` unmeasured; ChatGPT "Partial") | measurement that the tunnel relays `server/discover`/`skills/*`/`resources/*`; protocol-revision review | v1.17.0 main-theme candidate: measurement + design + first-party built-in Skills; keep 8 tools unchanged as fallback |
| FR-075..078 | Audit-only SSH identity, CI partial JSON, etc. | unregistered (D-9) | Not implemented (aggregate JSON only at end) | `SINTER_CLI_USABILITY_AND_CI_AUDIT_INVENTORY_2026-11-04.md` | CI | M | S-M each | L-M | M | Owner D-9 | Register first, then decide |

## 9. AWS (register §12) and new ideas

| ID | Title | Register status | Actual state (verified) | Existing design | v1.17 theme | Value | Size | Sec risk | Test cost | Prerequisites | Recommendation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AWS-1 | AWS resources (S3, Security Group first; then VPC/Subnet/EC2/RDS) plan / approved apply / audit | IDEA / DEFERRED / NOT DESIGNED | Not implemented (only `AWS_*` env names in serve.rs allow/deny-list tests) | register §12 only (no DESIGN §) | AWS | H (strategic) | XL | H (IAM, real cloud spend, deletion) | H (aws-emulator + real AWS) | audit of plugin boundary and recipe contract; state/drift, IAM, partial-failure design; Owner approval; real-AWS apply explicitly not approved | v1.17.0: read-only PoC design on AWS emulator (S3/SG observe + plan) at most; apply later |
| AWS-2 | Architecture diagram generation from config (declared/planned/observed/unverified) | IDEA | Not implemented | register §12 | AWS | M | L | L-M (no external upload) | M | AWS-1 model | Later (after AWS-1 model) |
| AWS-3 | aws-emulator for local/CI | IDEA | Not investigated in repo | register §12 | AWS, CI | M | M | L | M | license/version research | With AWS-1 PoC |
| WIN-1 | Windows operating client (controller on Windows) | **not recorded anywhere** | Not supported: controller macOS/Linux only; 25 files use `std::os::unix`, no `cfg(windows)`; safety model relies on POSIX modes, `ssh -G`, `/dev/tty`, fd checks | none | — | M | XL | H (re-proving every POSIX trust check) | H | register entry, feasibility study (WSL2 vs native) | Later; register as IDEA first. WSL2 controller is the cheap interim answer to document |

## 10. Test code / CI / acceptance (register §14, §16, R8 register)

| ID | Title | Register status | Actual state (verified) | Existing design | v1.17 theme | Value | Size | Sec risk | Test cost | Prerequisites | Recommendation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| §14 ONLCR | PTY ONLCR fix `d20645a1` | "integration pending" | **Already on main** (`e8acd4f`), see §0.1 | register §14 | CI | — | — | — | — | — | Close in register; do not re-plan |
| §14 NB-1 | PTY test: compare exit status of PTY vs pipe run | PROPOSED | Not done (`tests/progress_cli_output.rs:104`) | register §14 | CI | L | S | L | L | — | v1.17.0 include (tiny test fix) |
| §14 NB-2 | PTY test: exact byte comparison (no lossy UTF-8) | PROPOSED | Not done (`:59`, `:138`) | register §14 | CI | L | S | L | L | — | v1.17.0 include (tiny) |
| §16-1 | Track age / crypto deps (RUSTSEC-0374/0387/0620 via age 0.12.1) | IDEA | 3 exceptions until 2027-01-31 (`osv-scanner.toml`) | register §16 | CI | H (time-bound) | S | M | L | upstream age release | v1.17.0: monitor; mandatory review by 2027-01-24 |
| §16-2 | CI 30-min limit vs release unittest (~24 min) | IDEA | Unchanged: `ci.yml:29 timeout-minutes: 30`, `:57 python3 -m unittest discover -s release/tests` in same job | register §16 | CI, PERF | M | S-M | L | L | Owner choice: raise limit vs split/speed up | v1.17.0 include (split job or speed up harness tests) |
| §16-3 | Standardise kit-14 per-OS acceptance flow | IDEA | Kit 14 lives in audit-artifacts (not in repo `release/`); RELEASE.md not updated | register §16, R8 CG-4/AC-2/AC-3 | CI | H (cost, reliability) | M | L | M | R8 next revision | v1.17.0 include (codify in RELEASE.md / runner) |
| CG-1 | Separate spent cost vs reserved cost for remaining stages | record only | Not in repo (runner kit outside repo) | R8 register | CI | M | M | L | M | R8 revision | v1.17.0 with R8 revision |
| CG-2 | Per-stage remaining budget display | record only | Not in repo | R8 register | CI | M | S | L | L | CG-1 | With CG-1 |
| CG-3 | Pre-start completion feasibility check (from kit 13.1 p5-feasibility) | record only | Exists only as kit 13.1 tool, not permanent | R8 register | CI | H | S-M | L | L | — | v1.17.0 include |
| CG-4 | Reduce concurrently running VMs | record only | Achieved in practice by kit 14 per-OS flow | R8 register | CI, PERF | H | — | L | — | §16-3 | Merge with §16-3 |
| CG-5 | Cost-plan boundary tests | record only | Not in repo | R8 register | CI | M | S | L | L | CG-1 | v1.17.0 include with CG-1 |
| CG-6 | Automatic quota pre-check (CPU global/regional, pending ops) | record only | Manual (kit 13.2) | R8 register | CI | M | S | L | L | gcloud read-only rights | v1.17.0 include |
| AC-1 | EL9/EL10 family grouping: full checks on representative OS, compat checks elsewhere | record only | Not done (8 labels run everything) | R8 register | CI, PERF | H (cost/time) | M | M (coverage reduction must be justified) | M | Owner approval of acceptance contract change | v1.17.0 candidate with Owner decision |
| AC-2 | Simplify the acceptance system overall | record only | Not done | R8 register | CI | M | L | L | M | — | Partial in v1.17.0 (scope with AC-1/§16-3) |
| AC-3 | Start only the needed VMs | record only | Not done | R8 register | CI | M | M | L | M | AC-1 | With AC-1 |
| HK-1 | Permanent OS-common host-key recovery | record only | Temporary in kit 13.3 | R8 register | CI | M | S-M | M (host-key trust) | M | — | v1.17.0 include |
| HK-2 | Host-key verification with less serial-console reliance | record only | Not done | R8 register | CI | M | M | M | M | — | Later / study |

## 11. Display, CLI, misc (register §8, §9)

| ID | Title | Register status | Actual state (verified) | Existing design | v1.17 theme | Value | Size | Sec risk | Test cost | Prerequisites | Recommendation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| §8 colour | Status colour semantics redesign | PROPOSED / DESIGN ONLY | Not implemented (= FR-062 part) | `SINTER_STATUS_COLOR_SEMANTICS_FUTURE_DESIGN_2026-11-02.md` | — | L | M | L | M | ADR 0001 revision | Later (with FR-062) |
| FR-072 | CLI selector arguments | IMPLEMENTED v1.10.0 | Confirmed (`tests/cli_selector.rs`) | §39 | — | — | — | — | — | — | Done (Linux real-host acceptance never run) |
| FR-073 | hosts.yaml auto-detection | IMPLEMENTED v1.10.0 | Confirmed (`src/inventory_detect.rs`) | §39.3 | — | — | — | — | — | — | Done |
| FR-074 | Short options | IMPLEMENTED v1.10.0 | Confirmed | §39.5 | — | — | — | — | — | — | Done |
| §40 / SR-2 / recipe_vars / C1 | project file, recipe search, layered vars, backup store, partial runs, recipe_vars, partial mutate | released (no FR number) | Released v1.10.0–v1.12.0 | §40, §38.4 | — | — | — | — | — | — | Done |

## 12. Mapping to v1.17.0 main themes (summary)

- Tunnel apply: W1 (gates: ADR 0003 independent review, cross-account approval store, Owner approval), FR-042 real-host tunnel verification first; FR-043/045/046/W2 later.
- MCP Skills: measurement that the tunnel relays the extension, protocol revision decision (`2025-03-26` -> `2026-07-28`+), first-party built-in Skills; no write path.
- AWS provider: §12 only; no design exists. A read-only emulator PoC design is the largest safe step.
- Resource Plugin: §15/DESIGN §66 direction only; FR-014/017/026/file_merge-INI fold into it; FR-022 rich_rule and further firewalld types are natural test vehicles; FR-019/051 remain later.
- Performance: FR-039 (parallel/continue/resume) is the only engine-performance item and is a large separate WP (§40.9); CI time (§16-2) and acceptance cost (CG/AC) are the practical performance items.
- CI/acceptance: §16-2, §16-3, CG-1/3/5/6, HK-1, AC-1 (Owner), FR-063 Step 17, ONLCR NB-1/NB-2, DESIGN "NOT RELEASED" label cleanup, FR-036 docs heading.

## 13. v1.17.0 decision (used by the roadmap)

| Item | Decision | Phase | Reason |
|---|---|---|---|
| Tunnel W1 + W2 (FR-043/045/046 territory) | **include** | 2 | main theme; ADR 0005 |
| MCP dual-era + Skills + external Skills registry | **include** | 1 | main theme; ADR 0004 |
| MCP type coverage gap (12 newer types refused on MCP) | **include** | 1 | needed for useful plan/audit through MCP |
| AWS provider (emulator only) | **include** | 5–6 | main theme; ADR 0006 |
| Resource Plugin foundation + 4 plugins + Squid proof | **include** | 3–4 | main theme |
| Command Audit FR-001 (`audit:` on `command`) | **include (FR-001 only)** | 7 | DESIGN READY; makes `command` auditable, which tunnel policy and MCP audit benefit from; FR-002..008 later |
| FR-039 parallel plan/audit across hosts | **include (read-only paths only)** | 7 | biggest latency win for MCP plan/audit; apply stays sequential |
| FR-039 continue/resume | **include as "continue = new approved request"** | 2 | ADR 0005 §4.4; no automatic resume |
| collector FR-025 / import FR-067 (`sinter discover`) | **later**, except multi-host discover (read-only) | 7 (optional) | relates to MCP but not required; RPM package collection still missing |
| package multiple names + version pinning | **include (design + implementation of `names:` list and `version:` pin for apt/dnf)** | 7 | high user value, contained; latest/upgrade later |
| mount, cron, archive, download, git | **later** | — | §56.2 deferred; no theme relation; download/git have supply-chain risk needing design |
| template undefined variable | done (v1.16.0) | — | do not re-plan |
| handlers | done (service/ca_trust/command/plugin); validation-bound reload added by plugin foundation | 3 | |
| FR-038 handler notification persistence | **include in runner** (notifications recorded in run store) | 2 | needed for cancel/indeterminate reporting |
| firewalld rich rules / extensions | **later** (natural test vehicle for format 2 after Phase 3) | — | |
| backup/restore improvements | **include: backup listing in run store; no automatic restore** | 2 | DESIGN §36 forbids restore; restore needs Owner policy change |
| release verifier permanent fix (B-1) | done (v1.16.0) | — | |
| progress/recap/host display FR-062 | **include host name in progress lines + run-store progress** | 2/7 | needed for runner progress views |
| kernel_args / grub (§58) | **later** | — | boot-risk; needs reboot acceptance on 8 OS (GCE) |
| OpenStack / Hagistack FR-070/071 | **later** (provider trait keeps the door open) | — | waits on Hagistack |
| Windows operating client | **register as IDEA** | — | no record existed; controller is Unix-only (25 files use `std::os::unix`); an MCP client on Windows needs nothing from Sinter |
| Parse-once (recipe parsed 3×) | **include** | 0/7 | measured 62% of validate CPU on large recipes; low risk |
| Connection reuse across bundle recipes and approval re-plan | **include** | 7 | fixes DESIGN §43.4 vs code mismatch (two connections) |
| Batched read-only observation | **design + measured prototype** | 7 | −80–95% commands for plan/audit; security review needed |
| DNF snapshot per package | **investigate on Linux** | 7 | likely largest apply cost on EL; needs Linux measurement |
| ONLCR NB-1 / NB-2 | **include** | 0 | small test hardening |
| DESIGN "NOT RELEASED" labels, FR-036 docs heading, register status refresh | **include** | 0 | docs hygiene |
| CI split / caching, kit 14 standardisation, CG-1/3/5/6, HK-1, AC-1 | **include (design + CI changes; acceptance changes applied at the next acceptance)** | 8 | performance-ci-acceptance.md |
| FR-075..078 | **Owner decision (D-9 still open)** | — | |
| FR-040/041 status (GCE deleted 2026-10-28) | **Owner refresh** | — | |
| FR-042 (real-host tunnel verification) | **Phase 2 exit item**, not a prerequisite of Phase 1 (Skills and the dual-era server do not need it) | 2 | supersedes the researcher row in §8 |
| FR-043 (caller identity) / W2 precondition | **not needed for authority** (ADR 0005 §2: authority comes only from out-of-band signatures); caller metadata is recorded as information only | 2 | supersedes the researcher rows in §8 |
