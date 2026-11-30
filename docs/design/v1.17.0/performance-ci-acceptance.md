# v1.17.0 design: performance baseline, CI and formal acceptance

Status: DESIGN + MEASUREMENT, 2026-11-30. Raw data:
`audit-artifacts/v1.17.0-design-2026-11-30/perf/` (macOS arm64, 8 cores,
rustc 1.98.1, HEAD `92f216e7`), `research/F-perf.md`, `research/E-ci-acceptance.md`.
No optimisation is implemented yet.

## 1. Performance

### 1.1 What was measured, and how

- CLI: Python driver with `os.wait4` (wall, CPU, max RSS), 2 warm-ups, n = 30
  (10–20 for large inputs). hyperfine not installed (nothing installed).
- plan/apply/audit: cannot run locally on macOS (no local transport; SSH to
  real hosts and GCE not approved). Measured in-process with the production
  `Engine`/`run_audit` against `FakeTarget` (Ubuntu 24.04 / Rocky 9 models)
  through an out-of-tree harness; counts of remote commands are exact, wall
  times for SSH are **projections** = measured counts × per-command costs
  recorded in earlier real-SSH reports (2026-10-04/05).

### 1.2 Baseline (MEASURED unless marked)

| Item | Result |
|---|---|
| Release build (cold) | 41.8 s wall, 190 s CPU, peak 1.5 GB |
| Binary | 9,386,416 B; stripped 7,672,704 B (−18 %) |
| `--version` / `--help` | p50 8.7 / 7.9 ms, p95 14.0 / 10.6 ms, RSS 3.2 MB |
| validate shipped examples | p50 10.1–11.0 ms, p95 ≤ 20 ms, RSS ≤ 6 MB; JSON +10–20 % |
| validate generated recipes | ≈ 19–20 µs/resource, linear: 1,000 → 24 ms, 5,000 → 100 ms, 20,000 → 387 ms, 100,000 → 2.17 s and 1.16 GB RSS |
| validate CPU profile (100k) | **62 % is re-parsing the same file three times** (`bundle.rs:288`, `model.rs:618`, `model.rs:696`) |
| remote commands, plan/audit (mixed, compliant) | 1.5 per resource (2.7 in Oct 2026) |
| apply, file create | **21 commands per file** (4 parent walks ×2, file stat ×6, parent stat ×2, stage, publish, verify) |
| apply, apt install | 3 per package (one apt transaction each) |
| apply, dnf install (EL9) | **19 per package**, incl. a private copy of the dnf cache and 5 dnf runs, per package |
| apply after any change | lookup memo cleared → 1,000-resource mixed apply 3,108 commands vs 1,526 for plan |
| connections | one libssh2 session per (recipe × host); a bundle reconnects per recipe; `apply --approval` connects twice per host (`main.rs:3944`, `:3995`) though DESIGN §43.4 says "same connection" |
| controller CPU per remote command | ≤ 0.5 ms |
| per-command cost (RECORDED earlier) | 4.9 ms loopback; 44 / 80 / 149 ms at 10 / 20 / 50 ms RTT |
| projections at 20 ms RTT (INFERRED) | mixed plan 100 res ≈ 14 s, 1,000 res ≈ 121 s; create 100 files ≈ 167 s |

Separation: local-only cost (parse, graph, output) is milliseconds; SSH
round trips dominate everything else; network latency multiplies them.

### 1.3 Candidates and decisions

| # | Candidate | Expected gain | Risk | Decision |
|---|---|---|---|---|
| L1 | Parse each file once | validate −55…60 % CPU on big recipes; < 3 ms on real ones; removes a read-read race | low | **do** (Phase 7, small) |
| S3 | Reuse one session across a bundle's recipes on a host and for the approval re-plan | (R−1)×(80–400 ms connect + 9–12 setup cmds) per host; fixes the §43.4 doc/code mismatch | low-medium (per-execution state must stay per execution; a dead session never reconnects silently during apply) | **do** |
| S6 | Skip `sha256sum` when size already differs | −1 command per changed file | low | **do** |
| N1 | Bounded host-level parallelism for **plan and audit only** | wall ÷ min(hosts, k) | high: DESIGN §40.9 contract change, `!Send` engine/secret prompts → worker processes or engine refactor, ordered output, exit aggregation | **design + implement for read-only paths** after S3; apply stays sequential |
| S1 | Batched read-only observation (multi-operand stat, chunked sha256sum, dpkg-query/rpm -q, systemctl show) | −80…95 % commands for plan/audit; main beneficiary: MCP/tunnel host tools | medium: freshness window, partial-failure parsing, sensitive resources stay single, approval digest must be computed identically in plan and re-plan | **prototype with equivalence tests and security review**; adopt only with measured gain on Linux |
| S2 | DNF: one verified snapshot per run/host, invalidated on any repo/module/other mutation | seconds per package on EL | medium-high (stale snapshot; DESIGN §27 proof) | **measure on Linux first** (needs an approved Linux host); no change before |
| S7 | Batch apt installs | (N−1) apt runs | medium-high (per-name verification, DESIGN `:4189`) | later, with package `names:` design |
| S4/S5 | Keep caches across changes; drop duplicate walks/stats in file create | up to −50 % apply commands | **high**: these are TOCTOU security checkpoints (earlier WP-P2 NO-GO) | **rejected** for v1.17.0 |
| N2 | Pipelined channels | −1 RTT per command | high | rejected |
| N3 | Large-file throughput (≈ 4 MB/s on loopback, recorded) | seconds per MiB | low-medium | investigate on Linux |
| L3 | strip/LTO | −18 % size | release churn | optional, release-pipeline decision |
| AWS | request batching/parallel describe, SDK paginators, standard retry/backoff | — | — | built into the provider from the start (ADR 0006 §3.4) |
| MCP | fewer round trips: `structuredContent`, one `plan_host` returns everything the model needs; Skills fetched lazily | — | — | ADR 0004 |

Never traded for speed: security checks, TOCTOU defences, backups, change
detection, approval verification, audit records, information needed for
recovery, error handling.

### 1.4 Measurement contract for every optimisation

Same machine class, same generated workloads (`perf/gen/gen.py`), same fake
target models, n ≥ 20 with p50/p95, remote command counts, max RSS; for SSH
items additionally a Linux host with controlled RTT (tc netem on a local VM,
or the approved acceptance host) and connect counts. A change whose gain is
not significant (p50 and p95 both better beyond run-to-run spread) is not
merged. Command-count budget tests (already in the suite) are updated only
downward and only with the measurement attached.

## 2. CI

### 2.1 Today (MEASURED from runs 46374733009, 46371038487 and the v1.16.0 tag run)

- One serial job `checks` (ubuntu-24.04, timeout 30 min), no caching,
  triggered on every push, PR and dispatch. Job total 1409 / 1683 / 1602 s;
  **the work-branch run used 1683 of 1800 s**.
- Breakdown: release Python unittest 1082–1310 s (**≈ 78 %**, 322 tests; it
  was 201 s at v1.15.0); root `test --no-run` 104–115 s; gateway tests
  121–134 s; root clippy 41–52 s; gateway clippy 39–50 s; rest ≈ 10 s.
- The release unittest spends its time running sections of
  `acceptance-target.sh` under bash against fakes, one fresh temp world per
  section, each fake tool call a new Python process; defect loops run
  serially (fw03 defect loop alone ≈ 225 s locally).

### 2.2 Design (no test removed, no failure ignored)

1. Split into parallel jobs with their own timeouts: `rust-root` (fmt,
   clippy, test build, root tests that CI runs today), `gateway`, `release-py`
   (sharded), `public-tree`/examples. Advisories unchanged.
2. Shard `release/tests` by module/class into N shards (start N = 4) with a
   coverage guard: a step lists `unittest discover` test ids and fails if the
   union of shards differs from the full list.
3. Inside the suite: run independent sections concurrently (each already has
   its own temp world); make defect loops concurrent per defect (each defect
   still runs alone in its own world and must fail its own check); reuse one
   read-only default-world run for tests that assert different lines of the
   same run; cut fake-tool Python startup (one long-lived fake dispatcher per
   section, or `python3 -S -E`).
4. Caching: pinned `Swatinem/rust-cache` (SHA-pinned like checkout), keys
   per lockfile (root, gateway); no cache for release-py. sccache not needed
   at this size.
5. Separate jobs for new suites: MCP protocol/conformance, Skills registry,
   plugin fixtures, AWS emulator (emulator job only on `workflow_dispatch` or
   when provider files change; downloads pinned by sha256).
6. One shared local verification script (`release/verify-local.sh`) that
   runs the same steps as CI so local and CI do not drift (AGENTS
   test-infrastructure policy B).
7. Triggers: AGENTS policy says test workflows default to
   `workflow_dispatch`; RELEASE.md step 17b currently requires CI on the work
   branch. Changing triggers changes the runbook → Owner decision OD-10;
   the split itself does not depend on it.

Expected: wall time ≈ max(job) ≈ 6–9 min (release-py shards dominate)
instead of 23–28 min; estimate, to be measured after the change.

## 3. Formal acceptance

### 3.1 Reuse kit 14 as the standard

Kit 14 (`audit-artifacts/v1.16.0-r8-rev14-2026-11-29/r8`, audited GO after
the B-1 fix, AUDIT-KIT14-R1) passed 8/8 on the first attempt in v1160r4
(≈ 5.7 h, run cost 1.010 USD; cumulative 7.219 across four runs). Its model
becomes the standard procedure:

- one VM at a time (create → instance identity check → ed25519 host-key pin
  from serial console corroborated by a live strict-SSH proof → harness →
  evidence + manifest → stop read-back → delete → residual check → next OS);
- classes: PRODUCT_FAILURE stops everything; INFRA (create, harness
  prep/cleanup, SSH path) retried on a new VM up to 3 attempts per OS; HOLD
  (host key, identity, unverifiable stop) stops and keeps the VM; anything
  refused before create is never retried automatically;
- passed per-OS evidence is reusable within the same run contract (same RC,
  same harness digest); a later failure on another OS never forces passed
  OSes to rerun unless the failure is classified PRODUCT and its fix changes
  the RC;
- cost: consumed vs reserved kept separate (`cost14.py`), safe stop below the
  cap, conservative allowance for unledgered harness time (measured to be
  4–6× real — keep conservative but calibrate from v1160r4 data, CG-2);
- safe continuation after a stop: per-OS state file + `round-class.env`
  written once before the stop check (B-1 fix).

Work item (Phase 8): move kit 14's ~30 scripts into `release/acceptance-kit/`
with tests, make `cost14.py plan` the permanent feasibility check (CG-3), and
add region + global quota checks (CG-6 remainder).

### 3.2 EL representative + compatibility model (AC-1; Owner decision OD-9)

Evidence (v1160r4 raw logs): Rocky, RHEL and Alma of the same EL major gave
identical verdicts and identical observation lines; verdicts differ only
between EL9 and EL10 (crypto-policies NO-SHA1 only on EL9; DNF module streams
on EL9 only; PGDG module state; sysctl headers). Image differences: RHEL's
slow DNF (metadata warm needed), interface names, alma10 firewalld default
zone `public` and missing `/etc/hostname`. Not compared: SELinux contexts,
subscription, tuned profiles.

Proposal:

| Target | Level |
|---|---|
| Ubuntu 24.04, Ubuntu 26.04 | full (105 checks) |
| EL9 representative: **RHEL 9** | full |
| EL10 representative: **RHEL 10** | full |
| Rocky 9/10, AlmaLinux 9/10 | compatibility subset: platform detection, package manager + parsers (dnf, rpm, repos, modules), firewalld (default zone handling), hostname, crypto_policy, PGDG, SELinux context checks, tuned, network interface naming, plus the release's new types |

Representative = RHEL because it is the reference for compatibility claims,
has the slowest/most particular DNF path (most likely to expose package
defects) and the subscription-specific behaviour; Rocky/Alma track it.
Cost/time: RHEL is the most expensive target; the saving comes from the
smaller subsets on four OSes (estimate −35–45 % harness time).

Full 8-OS run is mandatory when: a release changes package management,
platform detection, SELinux/crypto/firewalld/NM code, the harness core, or the
supported-OS list; a compatibility run shows any difference from its
representative; a new OS minor version is adopted; or every N-th (e.g. 3rd)
minor release regardless. This changes Tier F in RELEASE.md and needs an
independent audit; it rests on one run per OS so far.

## 4. Verification status of this document

| Statement | Status |
|---|---|
| CLI/validate timings, binary size, profile, command counts | measured (macOS, fake target) |
| SSH wall-clock projections | inferred from recorded per-command costs |
| CI step times | measured from GitHub run metadata (read-only) |
| release unittest local timing | partial (some modules not timed) |
| EL comparison | from v1160r4 raw logs (one run per OS) |
| CI split gain | estimate |
