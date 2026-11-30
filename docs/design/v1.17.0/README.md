# v1.17.0 (working name) — next development: overall design and roadmap

Status: **DESIGN, 2026-11-30 — approved with corrections (A-01..A-06); Phase 1 starts after the corrected design passes independent audit.** Progress note 2026-12-01: Phase 2 (tunnel apply W1 + W2) is implemented locally on `work/v1.17.0` and awaits independent audit (ADR 0005 §12); not released.
Base: `origin/main` `92f216e7` (v1.16.0 + RUSTSEC-2026-0620 exception),
branch `work/v1.17.0` (local only). No feature implementation has started;
real AWS, GCE, paid APIs, push, tag and Release are not approved for this
step.

## 1. Documents (one place per topic)

| Topic | Document |
|---|---|
| Overall design, roadmap, scope split, test plan, risks, Owner decisions | this file |
| MCP 2026-07-28 dual-era, difference table, MCP Skills, external Skills registry, AWS official Skills | `docs/adr/0004-mcp-modern-protocol-and-skills.md` |
| MCP conformance matrix: targeted revisions, formal vs extension (Beta) features, error codes, tests | `mcp-conformance.md` |
| Tunnel apply security design, approvals, asynchronous execution, reconnect, cancellation | `docs/adr/0005-tunnel-apply-approved-execution.md` (refines ADR 0003) |
| Tunnel apply configuration, `sinter runner init`, operation (Phase 2 implementation, not released) | `tunnel-apply-operations.md` |
| Provider architecture, AWS safety boundary | `docs/adr/0006-provider-architecture-aws.md` |
| AWS Emulator status table, AWS resource plan, emulator integration scenario | `aws-provider-and-emulator.md` |
| Resource Plugin foundation, 4 proof plugins, Squid extensibility test | `resource-plugin-foundation.md` |
| Performance baseline and candidates; CI improvement | `performance-ci-acceptance.md` |
| SSH observation batching for plan/audit (S1; implemented, not released) | `ssh-observation-batching.md` |
| Formal acceptance model (Rocky representative, local VMs, Mac mini, impact-based scope, GCE conditions) | `acceptance-model.md` |
| Inventory of every unimplemented/future item and the v1.17.0 decision | `inventory.md` |
| Research evidence (read-only, not in the repository) | `audit-artifacts/v1.17.0-design-2026-11-30/` (project records) |

## 2. Design principles kept

Rust-centred; Japanese-first with English; CLI and recipe compatibility;
usable without AI; light when Plugins/AWS/MCP are not used (AWS behind a
default-off cargo feature, Skills/operate profiles off by default);
on-premises and closed networks (no mandatory outbound calls; external Skills
importable from a local directory; emulator offline); idempotent declarative
plan/apply/audit; secrets never exposed; fail closed; auditable; Linux
targets; macOS development. No core rewrite; the provider trait and plugin
format 2 are the only new extension points.

## 3. Scope of the development line and version proposal

The requested scope is larger than one release can carry with Sinter's
acceptance model (8-OS real-host acceptance per release). Proposal (Owner
decision OD-1):

| Release | Content | Why this cut |
|---|---|---|
| **v1.17.0** | Phase 0, 1, 2, 7 (selected small items), 8 for these: dual-era MCP + built-in Skills + Skills registry (local dir + pinned git); tunnel apply W1 + W2 (`--profile operate`, approvals with signatures, `sinter runner`, run store); parse-once and connection reuse; CI split | the tunnel/MCP boundary change gets one focused independent security review and acceptance |
| **v1.18.0** | Phase 3, 4: plugin foundation (format 2, editors, validate hook, SQL channel, third-party trust), Samba/Apache/Nginx/MariaDB, Squid proof | new Core capabilities that touch config files on real hosts need their own real-host acceptance per OS |
| **v1.19.0** (or "experimental AWS" in v1.18.x) | Phase 5, 6: provider trait, AWS provider (emulator only), first-stage resources, EC2→host bridge, AWS Skills operation map | independent of the others; ships as a separate `aws` build; real-AWS acceptance is a later approval |

Phases can be developed in parallel where independent (§4); releases follow
the cut above unless the Owner prefers one larger release.

## 4. Phases

Estimates are person-days of implementation and tests by agents, excluding
Owner wait time and independent audits.

| Phase | Scope | Start condition | Done condition | Depends on | Est. |
|---|---|---|---|---|---|
| **0 Restart prep** (this step, done) | environment cleanup, PTY status, inventory, baseline, design | Owner instruction 2026-11-30 | this document set audited | — | done |
| **1 MCP modern + Skills** | dual-era dispatcher; `server/discover`; `resultType`, `structuredContent`, cache fields; coarse progress (cancellation accepted, no effect: requests are serial); built-in Skills (13 candidates, en/ja, generated references); Skills extension (`skills/list|get`, `resources/read`, `resources/directory/read`) opt-in; `sinter skills` registry (local dir + pinned git), scopes, ledger, import validator | design audit GO + Owner approval | legacy/modern/probing client tests; conformance suite; registry negative tests (traversal, symlink, size, secret, license); boundary tests unchanged; independent review of dispatcher + import validator | — | 15–20 |
| **1b MCP type coverage** | close the gap that `sinter mcp` refuses 12 newer types (`systemd_timer`, `nm_connection`, `file_merge`, `dnf_repository`, `dnf_module`, `crypto_policy`, `sysctl`, `hostname`, `timezone`, `locale`, `kernel_module`, `tuned`) for read-only plan/audit, each with a boundary test; before the v1.17.0 release | Phase 1 | per type boundary test proving no mutating command | 1 | 4–6 |
| **2 Approval base, async execution, tunnel apply** | operate profile tools; request queue; approval digest v2 (bundles, multi-host, executor, policy); approval signatures (`ssh-keygen -Y`, made on the controller terminal or detached; FIDO2 policy; never HMAC); `sinter runner` (separate account, systemd), run store, progress, result, history, cancel, startup sweep; policy file; ledger extensions; backup listing; host names in progress | Phase 1 dispatcher (tools on both paths) ; ADR 0005 independent review GO; Owner approval of W2 | §9 tests of ADR 0005; fault injection; permission tests; mutation testing on approval/claim (≤5 mutants); real-host tunnel relay verification (ADR 0002 §14) | 1 (partially) | 20–28 |
| **3 Plugin foundation** | editors (`config.ini`, `config.directive`, `config.block` Apache/Nginx), managed publication + validate hook, include-aware read, typed SQL channel, OS profiles, slot classes, format 2, third-party trust flow, `sinter plugin test` | design audit GO | fuzzed round-trip; unmanaged content preserved byte-for-byte; validator failure leaves live file; trust flow tests; negative tests of resource-plugin-foundation.md §2.2 (exec-class directives, includes outside roots, wrapper-sourced files, `#!` validator, validator in plan/MCP, unit outside the list, publication paths outside roots) | — (parallel with 1/2) | 35–45 |
| **4 Four plugins + Squid** | samba, apache, nginx, mariadb plugins with fixtures; Squid as data only | Phase 3 | fixtures green; Squid added with zero Rust diff; real-host measurement plan | 3 | 13–18 |
| **5 Provider base + emulator** | `Provider` trait, ProviderEngine, profiles, safety constructor (ADR 0006 §3.5), STS preflight, `aws` feature crate, emulator lock + harness; one family end-to-end (S3 bucket) | design audit GO; emulator pin approved | guard negative tests (non-loopback, AWS domain, env creds present, wrong account, emulator down → no fallback); S3 plan/apply/re-apply/audit on emulator | — (parallel) | 15–20 |
| **6 AWS resources + bridge** | first-stage resources (aws-provider-and-emulator.md §4.1), dependencies, ownership/import/delete, EC2→host bridge, operation map + `sinter-aws` Skills, integration scenario §6 | Phase 5 | scenario §6 green on emulator incl. drift and 501 handling; labelled "not AWS" | 5, 1 (Skills) | 20–28 |
| **7 Related features + performance** | parse-once; connection reuse (bundle recipes, approval re-plan); parallel read-only plan/audit across hosts; batched observation prototype; FR-001 command audit; package `names:` + `version:`; DNF snapshot investigation on Linux; ONLCR NB-1/NB-2 | per item; small items can start in Phase 1/2 | same-condition before/after measurements (performance-ci-acceptance.md §1.4); no safety check removed | — | 15–22 |
| **8 Integration, security audit, acceptance infra** | CI split + caching; kit 14 standardised into `release/`; EL representative/compat model; acceptance plan for the release | phases of the release done | independent audit GO; acceptance plan approved | all of the release | 8–12 |
| **9 Publication prep** | release notes, docs site, acceptance run (GCE, separately approved), Steps 10–17 | 8 | RELEASE.md | 8 | per release |

Parallelism: 1 → 2 is sequential for the operate tools; 3/4 and 5/6 are
independent of 1/2 and of each other; Phase 7 small items attach to whichever
release is current.

## 5. In this development line vs later

Included: see `inventory.md` §13 ("include" rows). Left for later, with
reason: `kernel_args`/`grub` (boot risk, reboot acceptance), mount/cron/
archive/download/git (no theme relation; supply-chain design for download/
git), Command Audit FR-002..008, collector/import beyond multi-host read-only
discover, firewalld rich rules, automatic restore (DESIGN §36), OpenStack/
Hagistack provider (waits on Hagistack), Windows operating client (IDEA),
real AWS (separate approval), MCP Tasks/URL elicitation (Beta/may change),
Skills relay of AWS MCP Server (iii), Gateway lane (frozen).

## 6. Test plan (summary; details in each ADR/design)

| Level | What | Where |
|---|---|---|
| Unit/property | digests, signatures, editors round-trip, SQL escaping, policy, guards | `cargo test` (macOS + Linux) |
| Fake target | engine/runner/plugins/providers against `FakeTarget` and recorded fixtures; fault injection | `cargo test` |
| Protocol | legacy/modern/probing MCP clients; conformance suite; Skills manifest verification as a client would | test binaries |
| Emulator | AWS provider scenarios on pinned AWS Emulator | separate CI job / local Lima VM |
| Real host | per-release 8-OS acceptance (kit 14 model; EL representative + compat proposal) | GCE, separately approved |
| Security | independent audits at: dual-era dispatcher + Skills import; ADR 0005 + runner; plugin trust + SQL channel; AWS guard + ownership/delete | per phase |
| Mutation | only for stated hypotheses at approval/claim and AWS guard boundaries (≤5 mutants each, AGENTS limits) | local |

## 7. Risk list

| # | Risk | Level | Mitigation |
|---|---|---|---|
| R1 | Tunnel apply bypass (prompt injection, forged approval, replay) | HIGH (inherent) | ADR 0005: authority only from out-of-band signatures; separate accounts; exact-set execution; independent review |
| R2 | ChatGPT/tunnel does not relay the modern protocol or Skills | MEDIUM | dual-era keeps legacy working; verify in Phase 2 real-host step; document client support separately |
| R3 | Skills extension (Beta) changes | MEDIUM | pin ext-skills commit; opt-in; revision string |
| R4 | External Skills supply chain (AWS Skills change daily, contain scripts) | MEDIUM | SHA pin, quarantine diff, scripts withheld, screening, ledger |
| R5 | AWS Emulator fidelity gaps (e.g. default egress rule missing) and daily releases | MEDIUM | pinned version + sha; tests note known gaps; never claim AWS acceptance |
| R6 | Accidental real-AWS call | HIGH (consequence) | compile-time refusal of `aws` mode; loopback-only endpoint; no default resolver/credential chain; STS account check; negative tests |
| R7 | Config editors corrupt files | MEDIUM | validate hook, atomic publish, backup, fuzzed round-trip, unmanaged content preserved |
| R8 | Plugin foundation becomes a generic exec path | HIGH (if done wrong) | no shell; programs allow-list; staged_path only Core-generated; review |
| R9 | Performance changes weaken checks (caches, batching) | MEDIUM | no cache across changes without proof; batching only for read-only paths; before/after equivalence tests |
| R10 | CI time over 30 min | MEDIUM | split jobs, caching (performance-ci-acceptance.md §2) |
| R11 | Scope too large for one release | MEDIUM | release cut §3 (OD-1) |
| R12 | Single-user controllers cannot separate accounts | LOW | W1-only mode documented |

## 8. Owner decisions (recorded 2026-11-30, Owner instruction "次期開発設計の承認・限定是正・独立監査・Phase 1開始")

The direct audit of `340929a6` (ChatGPT/WebCodex) was CONDITIONAL GO,
BLOCKER 0, HIGH 3 (A-01..A-03), MEDIUM 3 (A-04..A-06). The decisions below
match the earlier decision table in meaning except OD-9, which the Owner
changed (RHEL → Rocky representative, local VMs, impact-based acceptance).

| ID | Decision | Condition / where reflected |
|---|---|---|
| OD-1 | **Approved**: three releases v1.17.0 / v1.18.0 / v1.19.0 (§3); release units do not serialise development | §3, §4 |
| OD-2 | **Approved**: tunnel apply with independent `sinter runner` | A-01, A-04 corrected in ADR 0005 §4.2, §4.3, §4.5 |
| OD-3 | **Approved**: SSH signatures (`ssh-keygen -Y`), FIDO2 keys, strong-key policy for high risk | ADR 0005 §4.2 |
| OD-4 | **Approved**: external Skills registry and AWS official Skills | A-05 corrected in ADR 0004 §3.3 |
| OD-5 | **Approved**: dual-era MCP | ADR 0004 §3.1 |
| OD-6 | **Approved**: emulator-only AWS provider | A-02 corrected in ADR 0006 §3.5; SDK PoC |
| OD-7 | **Approved**: third-party Resource Plugin foundation | A-03 corrected in resource-plugin-foundation.md §2.1 |
| OD-8 | **Approved**: inventory decisions (`inventory.md` §13) | — |
| OD-9 | **Changed by the Owner**: Rocky Linux is the EL representative (EL9 and EL10 separately); AlmaLinux and RHEL get difference-focused compatibility tests; local VMs (MacBook Air Lima, Mac mini after a separate build approval) are formal acceptance environments when eligible; acceptance scope is chosen by change impact; GCE only when required | `acceptance-model.md` |
| OD-10 | **Approved**: CI split, cache, `workflow_dispatch` default | A-06 in performance-ci-acceptance.md §2 |
| OD-11 | **Approved with condition**: status refresh of old pending items (FR-040/041, FR-075..078) only after checking implementation and evidence | register §17; done item by item when evidence exists |

### Open Owner confirmations (no decision needed to start Phase 1)

- Heavy-workload precedence on the MacBook Air vs "prefer local"
  (acceptance-model.md §11; interim interpretation applied).
- Build approval for the Mac mini acceptance host: APFS reformat of the
  dedicated SSD, QEMU/Lima installation, base image download, pilot run
  (acceptance-model.md §5.9).
- RELEASE.md Tier F and step 17b changes (applied with the first release that
  uses the new model; performance-ci-acceptance.md §2, acceptance-model.md §10).

## 9. Next phase to start

Phase 1 (MCP modern + Skills) and, in parallel, Phase 3 design hardening —
after the corrected design passed independent audit R2 (Phase 1: GO) and its HIGH finding was corrected; OD-1..OD-11 are recorded in §8.
