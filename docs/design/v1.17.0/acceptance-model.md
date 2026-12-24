# v1.17.0 design: formal acceptance model — Rocky representative, local VMs, impact-based scope

Status: DESIGN, 2026-11-30 (Owner decision OD-9, changed: Rocky Linux is the
EL representative; local VMs are acceptance environments when eligible;
scope follows change impact; GCE only when required). Replaces the RHEL
representative proposal formerly in `performance-ci-acceptance.md` §3.
**Decided and applied 2026-12-01** (Owner approval of the release-tier
revision; "testing all eight OS with every check on every release is not a
mechanical publication condition"): `RELEASE.md` §Acceptance tier defines
Tier R (this §2.2 matrix) beside Tier F (full 8-OS, kept for the §6.3
triggers, GCE kit 14 kept as a driver) and Tier P; the tooling enforces it
(§10). The Mac mini is built and piloted (§5.10).
Local machine details (host names, users, volume identifiers) are kept in
the Owner's local environment file, never in this repository.
Evidence: `audit-artifacts/v1.17.0-design-2026-11-30/` (`research/H-…`,
`research/I-…`, `research/E-…`, `mac-mini-survey/`).

## 1. Goals

- Keep product quality; stop letting environment problems (cloud quota, VM
  start/stop, host key and serial-console retrieval, time limits, cost gates,
  kit constraints, re-running every OS) block releases.
- Ordinary releases: **zero GCE** when the conditions in §8 hold.
- Never record an unexecuted check as PASS; never treat an emulated or
  reused result as a fresh native one.

## 2. Classification of the 105 checks and the OS matrix

Source: `research/H-acceptance-classification.md` (all 105 checks of the
unchanged kit 14 harness, compared per check across the v1160r4 raw logs of
the 8 OS; log lines with times/IPs/hostnames/hex removed; every remaining
difference quoted there). One run per OS and one image date each.

### 2.1 Classes

| Class | Count | Meaning | Examples |
|---|---:|---|---|
| COMMON | 70 | OS-independent behaviour; Rocky + Ubuntu coverage is sufficient for the code path | file, service, command, audit, secrets, plugin (13), recipe-vars (7), timer, engine checks (bundle, directory parents, template undefined var, writable parents, file_merge, secrets keygen) |
| DISTRO-SPECIFIC | 30 | depends on distro packaging, repositories, image defaults or services | DNF package path (11), discover, NM profile, dnf repository/module, hostname/timezone/locale/kernel-module, PGDG (4), tuned (3), fw03 sequence (6) |
| EL-MAJOR | 3 | differs EL9 vs EL10, identical within a major | crypto-policy (NO-SHA1 only on EL9), sysctl, fw03-reload |
| ARCH-SENSITIVE | 2 | artefact architecture and dynamic linkage | artifact-arch, linkage-resolved |

Distro differences actually seen in v1160r4 (all checks still PASS):
alma10 management NIC zone `public` (others `trusted`); NIC name `ens4` only
on rhel10; `/etc/hostname` absent on alma9 and alma10; EL9 AppStream module
lists/defaults differ between Rocky, Alma and RHEL; RHEL's RHUI is slow
(rhel9 v116 section 1371 s vs 557–680 s elsewhere; PG apply 349 s of a
900 s cap; tuned 236 s of 600 s).

### 2.2 OS matrix (Rocky representative)

| Target | Level | Checks |
|---|---|---:|
| Ubuntu 24.04, Ubuntu 26.04 | full | 105 each |
| Rocky Linux 9 (EL9 representative), Rocky Linux 10 (EL10 representative) | full | 105 each |
| AlmaLinux 9, AlmaLinux 10 | compatibility | 45 each |
| RHEL 9, RHEL 10 | compatibility | 48 each (Alma's 45 + the tuned block) |

Compatibility subset (per major), groups: A integrity + platform (10: sha,
version, artifact-arch, linkage, os-arch, sudo, validate, platform-detect,
ssh-exec); B DNF package path (11); C discover + NetworkManager (3); D dnf
repository + module (2); E crypto-policy, sysctl, hostname, timezone, locale,
kernel-module (6); F PGDG (4); G tuned (3, RHEL mandatory, Alma optional);
H fw03 sequence as one unit incl. risk-approved-apply (6); I residue (2).
Skipped there (recorded `NOT-RUN`): the COMMON checks listed in H §2.

RHEL-specific points that stay: groups B, D, F, G (the only checks driving
dnf against RHEL's own repositories and plugin set); the metadata warm step.
**Not verified in either model**: a `subscription-manager`-registered RHEL
(BYOS) and `subscription-manager release --set` locks — the harness and the
product never touch subscription-manager; if Sinter claims support for them a
new check is needed (recorded as an open item, not added silently).

Prerequisites before the subset can be used (Phase 8 work): a versioned,
digest-pinned compatibility profile (check ids per label); harness block
selection that keeps prerequisites of selected checks; the verifier
(`raw-verdict.py`, which today requires `skipped == 0`) taught to record
`NOT-RUN` per the profile; RELEASE.md Tier F change; independent audit.
State 2026-12-01: profile version 2 (49/52 checks with the v1.17.0 checks),
block selection and `PASS_PROFILE` verification done; the RELEASE.md change is
applied as Tier R (§10); the independent audit of the tier revision is
pending.

## 3. Result vocabulary (every check, every target)

| Result | Meaning |
|---|---|
| `PASS-NATIVE` | executed now on a native-architecture environment (VM with hardware virtualization or a real host) |
| `PASS-EMULATED` | executed now under full-system CPU emulation (x86_64 on Apple Silicon) |
| `PASS-REUSED` | earlier PASS reused under §7 with recorded justification |
| `N/A` | not applicable per the applicability table, with the proving log line |
| `NOT-RUN` | not executed (out of the selected scope or not reached) |
| `INFRA_FAILURE` | environment failed (VM, network, disk, tool); retestable |
| `PRODUCT_FAILURE` | Sinter behaviour wrong; stops the run |
| `HOLD` | security-relevant anomaly (host identity, key, unverifiable state); stop and keep the evidence |

A release record lists, per (OS, architecture), the counts of each result;
`NOT-RUN` and `PASS-REUSED` are visible, never folded into PASS.

## 4. Environments and eligibility

### 4.1 Which environment verifies what

| Environment | Good for | Not sufficient for |
|---|---|---|
| macOS local + unit tests + FakeTarget | parser, planner, engine logic, MCP protocol, Skills, approvals logic, command counts | anything about a real Linux host |
| Lima aarch64 VM on the MacBook Air (native virtualization) | real SSH, systemd, SELinux, firewalld, DNF/APT, kernel modules, reboot, file safety on a real kernel; aarch64 artefacts | x86_64 artefact and ABI; x86_64-only packages |
| x86_64 VM under QEMU TCG on the Mac mini (after build approval) | x86_64 artefact start, ELF/glibc compatibility, RPM/DNF/APT behaviour, systemd, SELinux, firewalld, file operations, plugins, tunnel apply flows — functionally | native x86_64 performance, CPU-feature-dependent code paths (SIMD backends, crypto acceleration), hardware/device specifics, cloud metadata/network/storage |
| Containers | parsers and package-manager behaviour without systemd/kernel needs | systemd, kernel, SELinux, reboot, firewalld |
| AWS Emulator (Lima VM) | AWS provider API semantics (emulated, "not AWS") | real AWS |
| GCE (separate approval) | native x86_64 when §8 requires it; cloud-specific behaviour | — |

### 4.2 Eligibility criteria for a local VM to produce formal acceptance evidence

A local VM run counts as formal evidence only when all of these hold and are
recorded in the evidence:

1. **Image provenance**: official cloud image URL, version, published
   checksum/signature verified (sha256 recorded); immutable base image file
   whose digest matches the record.
2. **Fresh state per run**: the test VM boots from a new copy-on-write
   overlay on top of the base image (qcow2 backing file, or APFS clone of a
   raw image); the overlay is discarded afterwards; no state from earlier runs.
3. **Identity**: per-run cloud-init seed with a generated SSH host key pair
   whose public key is pinned on the controller before boot (no TOFU, no
   serial console needed); instance id = run id in the seed; the harness
   checks both after boot. Evidence connections use the harness's own pinned
   known_hosts and `StrictHostKeyChecking=yes` — never `limactl shell` or
   Lima's generated ssh config (which disables host key checking). Injecting
   a generated host key through Lima's cloud-init is **NOT VERIFIED** until
   the pilot; the plain-QEMU NoCloud wrapper is the fallback.
4. **Platform facts recorded**: architecture, native vs emulated (QEMU
   accelerator in use: `hvf`/`vz` vs `tcg`), CPU model string, kernel,
   systemd version, SELinux mode, filesystem types, network mode, package
   repositories and their metadata timestamps.
5. **Root and services**: real root via sudo in the guest, systemd as PID 1,
   SELinux enforcing on EL (as on the reference images), firewalld per image
   default.
6. **Repositories**: the official distribution mirrors (or a recorded local
   mirror snapshot); the metadata timestamp is part of the evidence.
7. **Isolation**: no shared folders — enforced as `mounts: []` (Lima) or no
   `-virtfs`/9p (QEMU) and **checked from inside the guest** (mount table in
   the environment record), so the guest cannot read the host's `~/.ssh` or
   `~/.aws`; user-mode networking (no bridged LAN). User-mode networking still
   lets the guest reach the host through the NAT gateway and the Internet:
   during a formal run no secret-bearing host service (emulator, tunnel
   client, approval tools) may listen on host loopback, or the gateway is
   restricted; this is checked and recorded. One VM at a time unless measured
   headroom allows more.
8. **Reboot/kernel**: checks that reboot or load modules run only on VMs
   (not containers); a reboot is followed by the same identity check.
9. **Evidence**: the same per-OS evidence layout and manifest as kit 14
   (logs, results, SHA256SUMS), plus the environment record of item 4.

A check whose property the environment cannot show (table 4.1) is
`NOT-RUN` on that environment, not PASS.

Emulation and timing: under TCG (4–75× slower, estimate) harness time caps
(e.g. PG 900 s, tuned 600 s, fw03) may be scaled by a recorded factor without
changing any pass criterion; checks whose verdict depends on timing are
`NOT-RUN` under emulation.

### 4.3 Architecture policy

- The released artefact is `linux-x86_64` (glibc ≥ 2.34). Formal acceptance
  of that artefact needs x86_64 execution: emulated x86_64 is accepted for
  functional checks (recorded `PASS-EMULATED`); native x86_64 is required
  only for the items in §8.
- aarch64 VMs (native) run the same checks with an aarch64 build of the same
  commit to verify OS behaviour quickly; their results support but do not
  replace x86_64 results for the released artefact.
- Code that depends on CPU features (none in Sinter today besides
  dependencies' crypto backends, e.g. curve25519-dalek's backend selection,
  RUSTSEC-2026-0620) is listed in the release record; such changes require
  native x86_64.

## 5. Mac mini and MacBook Air

### 5.1 Survey results (read-only, 2026-11-30; historical — current state in §5.10)

| Item | Result |
|---|---|
| SSH | reachable (one transient "no route to host", retry succeeded), host key checked against the existing known_hosts, no prompt, no change |
| Hardware | Apple Silicon, hypervisor support present (details in the local environment file) |
| Virtualization software | none installed (no Homebrew, QEMU, UTM, Lima, Docker) |
| Internal SSD | enough for runtime only (sizes in the local environment file) |
| HDD volume | HFS+ journaled, USB, owners disabled (sizes in the local environment file) |
| New external SSD | **NTFS, mounted read-only by macOS**, USB 10 Gb/s, empty; **not usable for VM storage as is** → recommended reformat to APFS (needs explicit Owner approval; destructive) |
| Use by others | shared with interactive use (see the local environment file) |

No file was written, nothing installed or changed on the Mac mini or its
disks.

### 5.2 Comparison of virtualization options

Web research, 2026-11-30 (`research/I-virtualization.md`, URLs there);
nothing was installed or measured on the Mac mini.

| Criterion | Lima (vz for aarch64, qemu for x86_64) | QEMU CLI (HVF aarch64 / TCG x86_64) | UTM (+ `utmctl`) |
|---|---|---|---|
| Headless / over SSH | CLI-only, designed for it (starting from a non-GUI SSH session on macOS 27: unconfirmed for vz) | yes | `utmctl` drives the GUI app through AppleScript; reported unreliable from plain SSH → **not suitable for unattended runs** |
| State query | `limactl list --json` | QMP socket | `utmctl status` (app must run) |
| cloud-init | built in | NoCloud seed ISO by the wrapper | manual |
| Disk / overlays | qcow2 for qemu; raw/ASIF for vz with APFS clones; snapshots: qemu yes, vz unconfirmed | qcow2 backing files (overlay per run), snapshots | qcow2 |
| Networking | user-mode / vzNAT, no root | user-mode (slirp), only forwarded SSH | shared/bridged |
| License / cost | Apache-2.0, free | GPL-2.0, free | Apache-2.0 app, free (Mac App Store version paid) |
| x86_64 speed | QEMU TCG: "extremely slow" (Lima docs); informal measurements ~4× (boot) to ~75× (CPU-bound) slower than native — **to be measured** | same (same engine) | same (QEMU inside) |

Facts that shape the design:

- **EL10 x86_64 requires the x86-64-v3 ISA level**; without it glibc stops
  at boot. QEMU TCG supports AVX/AVX2/FMA (since 7.2), so `-cpu max` should
  present v3 — Lima ≥ 1.1 defaults emulated CPUs to `max` for this reason —
  but no published boot of Rocky/RHEL 10 x86_64 on Apple Silicon was found:
  **unverified; first pilot item.** If it fails, EL10 x86_64 needs a native
  host (§8); AlmaLinux's `x86_64_v2` image is not a substitute for Rocky/RHEL.
- Rosetta for Linux translates x86_64 user programs inside an arm64 VM; it is
  not x86_64 OS emulation and cannot validate an x86_64 kernel, SELinux or
  the RPM install path.
- Images: Rocky 9/10 GenericCloud (aarch64, x86_64) with `CHECKSUM` +
  `CHECKSUM.asc`; AlmaLinux with signed `CHECKSUM`; Ubuntu with `SHA256SUMS`
  + `.gpg`. RHEL: no-cost Developer Subscription for Individuals (≤ 16
  systems, registration required, "QA testing" listed as an allowed use;
  images via image builder; whether short-lived guests count against the 16 —
  unconfirmed) → RHEL VMs need the Owner's subscription and an activation key
  through an approved secret path; nothing is subscribed or registered by
  agents.
- Storage: **APFS** (sparse files and `clonefile` copy-on-write for vz raw
  images; qcow2 works on any writable FS but APFS clones help both); exFAT
  has no clones or sparse benefit; macOS's NTFS is read-only.

Recommendation (for the acceptance host's memory size): **Lima** as the primary tool (vz for aarch64,
qemu/TCG with `cpu: max` for x86_64), with a thin plain-QEMU wrapper as the
fallback for x86_64 (overlay per run, user networking, NoCloud seed, QMP,
watchdog). Sizing: x86_64 VM 4 vCPU / 4 GiB, **one at a time**; up to 1–2
aarch64 VMs (2 vCPU / 2–3 GiB) alongside only after measuring; keep ~4 GiB
for the host and the Owner's interactive use. Pilot measurements (boot,
`dnf` timings, EL10 v3 boot, vz start from SSH, snapshots) come first after
the build approval.

### 5.3 Roles

| Machine | Role |
|---|---|
| MacBook Air (development host) | development, unit/FakeTarget tests, Lima aarch64 acceptance VMs, AWS Emulator, artefact builds, acceptance control and evidence collection; data on its external APFS SSD |
| Mac mini (acceptance host candidate) | after a separate build approval: dedicated acceptance runner for x86_64 (emulated) and aarch64 VMs, one VM at a time; runs unattended while the Air keeps developing |
| GCE | only §8 |

### 5.4 Storage layout (Mac mini, after approval)

| Volume | Content |
|---|---|
| internal SSD | QEMU/Lima binaries, small runner state, locks |
| dedicated external SSD (after APFS reformat) | `acceptance/base/<os>-<arch>-<version>.{qcow2,raw}` (read-only, digest-pinned), `acceptance/<project>/overlays/<run-id>/`, `acceptance/<project>/cache/` (package caches, build caches), `acceptance/<project>/logs/`, artefacts in transit |
| HDD volume | long-term evidence copies, backups of base images |

Safety rules (enforced by the runner script, not by convention):

1. The runner refuses to start unless the dedicated volume is mounted at its
   path **and** its volume UUID equals the recorded one (a same-named volume
   is refused); the device id is re-checked before **every** write by the
   runner (VM start, logs, caches, evidence). `LIMA_HOME` and Lima's image
   cache (default under the internal disk's `~/Library/Caches/lima`) both
   point to the external volume. The volume UUID is recorded after the APFS
   reformat (the current identifier is an NTFS partition UUID that will
   change).
2. Free-space precheck per run (base + overlay growth limit + logs + 20 GiB
   floor); overlays get a size limit (`qemu-img create -o size=` on the
   overlay, guest filesystem bounded).
3. Base images are read-only files (`chmod 0444`, `uchg` flag optional);
   overlays reference them by absolute path; the base digest is re-checked
   weekly and before a formal run.
4. Disconnect handling: QEMU writes only to the overlay; if the volume
   disappears the VM fails, the run is `INFRA_FAILURE`, the overlay is
   discarded on next start; base images are never written, so they survive.
5. Corruption detection: `qemu-img check` on overlays before reuse (overlays
   are not reused for formal runs anyway) and digest check on base images.
6. Concurrency: one host-wide lock (`acceptance/.lock`: project, run id,
   pid, start time); stale lock only cleared after checking the pid is gone.
7. Cleanup: overlays and logs of completed runs are deleted only after their
   evidence is copied and verified on the controller; retention 14 days for
   failed runs (diagnosis), then deleted by the owning project's runner only.

### 5.5 Base images and overlays

- Base images: official cloud images (Rocky 9/10, Ubuntu 24.04/26.04,
  AlmaLinux 9/10, RHEL 9/10 KVM guest images under the Red Hat Developer
  subscription terms — see §5.2 notes) per architecture, downloaded once,
  checksum/signature verified, stored read-only; refreshed on a schedule
  (e.g. monthly or when a point release appears) — each refresh is a new
  file with a new digest, the old one kept until no evidence references it.
- Per run: new overlay → cloud-init seed (users, pinned host keys, no
  passwords) → boot → identity check → harness → evidence → shutdown → delete
  overlay.
- Package repositories: live mirrors with recorded metadata timestamps for
  formal runs; a local package cache only for speed in development runs.

### 5.6 Automation from the MacBook Air

`acceptance-local` driver (shell + small Python, reusing kit 14 pieces):
fix commit/artefact → choose (OS, arch) set from §6 → check host free space,
lock, volume identity → create overlay + seed → start VM (detached on the
runner host under a per-run supervisor so an SSH drop from the Air does not
stop it) → wait for SSH with pinned key → copy artefact (sha256 checked on
arrival) → run harness → classify → copy evidence back (sha256) → stop VM →
delete overlay → next. State per run in a run directory on the host;
re-attaching from the Air reads it; a run id is never started twice
(exclusive create of the run directory); an interrupted run is marked
`INFRA_FAILURE` and never silently re-run.

Kit structure: environment-specific **drivers** (`gce`, `lima`,
`qemu-tcg`) implement create/start/identity/stop/delete; the acceptance
**harness and checks are shared** and identical in every environment (kit 14's
harness unchanged). No second copy of the checks.

### 5.7 Building x86_64 artefacts

| Option | Assessment |
|---|---|
| Cross-compile on the MacBook Air (e.g. cargo-zigbuild or a Linux cross toolchain) | fast; but the release contract builds on a recorded Linux builder with glibc ≥ 2.34 floor and provenance; a cross build would need its own provenance and compatibility proof → development/acceptance-only artefacts at first |
| Build inside an emulated x86_64 VM | correct ABI but very slow under TCG (estimate 10–20× native) |
| Build in a native aarch64 Linux VM with an x86_64 cross toolchain | reasonable speed, Linux toolchain; same provenance question |
| Reuse the existing x86_64 release builder artefact | release artefacts keep coming from the existing contract (RELEASE.md); this is unchanged |

Decision: formal release artefacts follow RELEASE.md (no contract change
without Owner approval). Applied 2026-12-01: RELEASE.md step 5 allows the
Rocky Linux 9 x86_64 builder to be a local disposable VM under QEMU TCG (same
baseline and toolchain, provenance records the emulated environment) beside
GCE. For acceptance runs of release candidates the artefact under test is the
RC artefact itself. Cross builds are allowed for development/acceptance
pre-runs only, labelled as such.

### 5.8 Multi-project sharing

Per-project namespaces (`acceptance/<project>/…`), shared read-only base
images, one host-wide lock with project and run id, per-project runner
scripts, resource limits per VM (CPU/RAM), crash recovery per project,
evidence copied to the owning project's controller. Honest limit: all
projects run as the same macOS user and external volumes default to
"ignore ownership", so directory modes give **no** separation — isolation is a
convention plus the lock. Secret-bearing material (cloud-init seeds with host
private keys, RHEL activation keys) is therefore never stored on the shared
volume: it is generated per run on the controller, passed to the VM seed and
deleted after the run. Real separation (per-project accounts with
`diskutil enableOwnership`) is an option for the build approval.

### 5.9 Work needing separate Owner approval (not done)

1. Reformat the dedicated external SSD as APFS (destructive).
2. Install Homebrew (or standalone binaries) and QEMU (and optionally Lima)
   on the Mac mini.
3. Download base images to the Mac mini.
4. Create the first VMs and run a pilot acceptance (one EL9 x86_64 Rocky VM)
   to measure real times.
5. Optional: a launchd job for the runner supervisor (only if needed).

### 5.10 Current state and pilot results (2026-11-30/12-01)

The Mac mini is built as the acceptance host (identifiers, volume identity and
sizes in the local environment file): Lima 2.3.0 with `vz` for aarch64 guests
(native) and `qemu` with TCG and `cpuType: max` for x86_64 guests (full-system
emulation), digest-pinned official base images on the dedicated external
volume (identity checked by the driver before every run), one x86_64 VM at a
time (host-wide x86 lock). The pilots ran the shared harness through
`run-lima-target.sh` from the MacBook Air; evidence
`audit-artifacts/v1.17.0-rc-2026-12-01/{acc,acc2}/` (`pilot-summary.tsv`,
`lima-runs/<run-id>/`).

| Target | Arch / execution | Artifact | Scope | Result | Wall (s) | Boot (s) | Harness (s) |
|---|---|---|---|---|---:|---:|---:|
| Rocky 9.9 | aarch64, native (vz) | eea618b aarch64 pilot build | full 105 | 102 PASS-NATIVE, 3 FAIL (PGDG aarch64 signing key, example bundle) | 306 | 21 | 219 |
| Rocky 10.3 | aarch64, native | same | full 105 | 101 PASS-NATIVE, 1 N/A, 3 FAIL (same) | 351 | 20 | 200 |
| Ubuntu 24.04.5 | aarch64, native | same | full 105 | 100 PASS-NATIVE, 5 N/A | 225 | 12 | 139 |
| Ubuntu 26.04.1 | aarch64, native | same | full 105 | 100 PASS-NATIVE, 5 N/A | 355 | 130 | 153 |
| AlmaLinux 9.9 | aarch64, native | same | compat-alma (45) | 42 PASS-NATIVE, 60 NOT-RUN, 3 FAIL (same) | 258 | 12 | 155 |
| AlmaLinux 10.3 | aarch64, native | same | compat-alma (45) | 41 PASS-NATIVE, 1 N/A, 60 NOT-RUN, 3 FAIL (same) | 319 | 15 | 159 |
| Rocky 9.9 | aarch64, native | 05a482a aarch64 pilot build | full 112 (v1.17.0 checks) | log 108 ok, 1 N/A, 3 FAIL (same PG cause); all seven v117 checks pass or N/A | 293 | — | — |
| Rocky 9.9 | **x86_64, emulated (QEMU TCG, 4 vCPU / 4 GiB)** | eea618b x86_64 development build | full 105 | **105 PASS-EMULATED** | 2860 | 145 | 2605 |
| RHEL 9, RHEL 10 | — | — | compat-rhel | **NOT VERIFIED**: needs a Red Hat subscription; no approved path | — | — | — |

Readings: native aarch64 runs take 4–6 min per OS; the emulated x86_64 Rocky 9
run takes about 48 min (about 12× the native aarch64 harness time), so a full
Tier R matrix of eight x86_64 targets under TCG is roughly 5–6.5 h of
unattended host time, one VM at a time (estimate from one measured target;
EL10 x86_64 under TCG — the x86-64-v3 question of §5.2 — and the Ubuntu and
AlmaLinux x86_64 images are **not yet measured**). The three PG failures on
aarch64 are a limitation of the example bundle (it pins only PGDG's x86_64
key), not of the product; they do not occur on x86_64. Earlier attempts and
their fixes (host-key wait under TCG, read-only base image, Lima subuid
exhaustion, a marker after a getty prompt) are listed in the pilot summaries;
none was a product failure. Not verified by the driver: services on the
host's loopback that a user-mode-networked guest could reach. aarch64 results
are support evidence only (§4.3); the released artifact needs the x86_64
runs.

## 6. Impact-based scope

### 6.1 Inputs

The release (or RC) diff against the last accepted commit is mapped to
impact areas by a checked-in table (`release/acceptance-impact.toml`,
proposed): path globs → areas (e.g. `src/mcp*.rs` → `mcp`,
`src/resources/dnf*` → `pkg-dnf`, `src/platform.rs`, `src/facts.rs` →
`platform`, `src/targetfs.rs`, `src/fsstage*` → `file-safety`,
`src/executor.rs` → `ssh-exec`, `Cargo.lock` → `deps`, `plugins/**` →
`plugin:<id>`). Each harness check lists the areas it depends on (its
impact map). Also inputs: new/changed resource types, dependency changes,
architecture-specific code, security boundaries touched, earlier failures and
audit findings in those areas. An unmapped changed path maps to `unknown`,
which selects the full scope (conservative). `Cargo.lock` changes select at
least the integrity/platform group on every OS, and full scope when a
changed crate is in the SSH, crypto, libc-linked or filesystem path set
listed in the table. Any change to `release/acceptance-impact.toml` or to a
check's impact map selects full scope. The COMMON classification rests on one
run per OS and stays **provisional** until a second full run agrees; the
"every third minor release full" trigger is mandatory.

### 6.2 Rules

| Change | Scope |
|---|---|
| Docs only | local verification script; no VM acceptance |
| MCP / Skills | protocol and compatibility suites, Skills security tests, local Linux (Lima) integration for host tools; no OS-specific resource re-run |
| Tunnel apply / runner | approval, signature, runner, permission, reconnect, crash tests; real SSH apply on one Rocky and one Ubuntu VM; tunnel relay check (does not need GCE) |
| AWS provider | AWS Emulator suites; no OS acceptance unless the EC2→host bridge changed (then FakeTarget + one VM) |
| Resource Plugin (product X) | plugin fixtures + the plugin's checks on the OSes that ship product X (Rocky 9/10, Ubuntu 24.04/26.04 full; Alma/RHEL compat if packaging differs) |
| Performance change in a resource | that resource's checks + command-count budgets on all representative OSes; widen to full if a common engine/file-safety path changed |
| DNF / repositories / modules / SELinux / OS detection | EL9 and EL10 representatives (Rocky) full + affected compatibility checks on AlmaLinux and RHEL of both majors |
| Architecture-specific code | both architectures; native x86_64 if CPU-feature dependent (§8) |
| `unknown` area or doubt | full scope |

> From v1.23.0 (Owner ruling 2026-12-25) the standard Tier F targets are Rocky Linux 9/10 and
> Ubuntu 24.04/26.04. The current rule is `RELEASE.md` §Acceptance tier; this design stays as written.

### 6.3 Full 8-OS triggers (full ≠ GCE)

Major change of the common engine, platform detection, package management,
SELinux/crypto/firewalld/NM shared code, SSH/privilege/file-safety core;
supported-OS list change or a new OS point release adopted; a representative
vs compatibility difference found; architecture-specific defect; reuse rules
(§7) not met; an independent audit asks for it; and at least every third
minor release regardless. A full run uses eligible local VMs first; GCE only
for the §8 items.

## 7. Reusing earlier evidence

An earlier PASS may be reused (`PASS-REUSED`) for a check only when all hold
(for DISTRO-SPECIFIC checks additionally: the **same base-image digest**,
evidence not older than 60 days, and repository metadata not older than 30
days at the reused run; otherwise re-run)
and are written in the release record: the check's code paths (files and
resources listed in the check's impact map) are unchanged since the reused
commit (diff shown); same harness digest for that check; same OS/arch and
image major; dependencies affecting the check unchanged (lockfile diff); the
reused run was native or emulated as stated; no audit finding or failure
since points at that area. Anything else is re-run or `NOT-RUN`.

Partial retry after `INFRA_FAILURE`: only the affected (OS, arch) target is
retried (up to 3 attempts, kit 14 rule); passed targets in the same run
contract are kept; a `PRODUCT_FAILURE` whose fix changes the RC voids the
results whose impact map intersects the fix, others stay reusable under the
rule above.

## 8. When GCE (native x86_64 cloud) is still needed

Only when at least one holds, stated with item, reason, VM count, time and
cost, and separately approved:

1. a check needs native x86_64 (CPU-feature-dependent code paths, native
   performance claims, behaviour that differs under TCG and cannot be
   decided otherwise);
2. cloud-specific behaviour (metadata service, cloud networking/storage);
3. a local environment fails eligibility for a required check and no other
   local environment can provide it;
4. an independent audit requires native evidence for a specific item.

Zero-GCE release is possible when: the impact selection (§6) needs no item
from the list above, the Mac mini (or another local x86_64 path) is built and
eligible, and the full-OS triggers in §6 that apply can be met locally.
The Mac mini is built (§5.10); the x86_64 path under TCG is measured on Rocky
9 only. Where an x86_64 target cannot run locally (for example EL10 x86_64 if
it does not boot under TCG), that target needs GCE under item 3 with a
separate approval.

## 9. Comparison with the v1.16.0 model

| Model | Check slots | GCE VMs | Wall time | Cost |
|---|---:|---:|---|---|
| v1.16.0 (8 × 105 on GCE, kit 14) | 840 (827 ok + 13 N/A) | 8 | 21,913 s ≈ 6.1 h measured (v1160r4) | 1.010 USD for the run (cumulative 7.219 incl. failed runs) |
| Rocky representative + compat subsets, still on GCE | 606 (420 + 186), 234 `NOT-RUN` | 8 | −15…23 min ≈ −4…6 % (estimate: per-VM fixed overhead ≈ 620 s, 740–1145 s on RHEL, stays; the slow blocks fw03/PG/tuned are exactly the distro-specific ones that remain) | ≈ −5 % |
| Same matrix on local VMs (Mac mini, built) | 606 | 0 | measured for one target (§5.10): Rocky 9 x86_64 under TCG 2860 s; estimate for eight x86_64 targets 5–6.5 h, unattended, without quota/cost gates or cloud start/stop failures | 0 USD cloud; local power only |
| Impact-based release (typical MCP/Skills/tunnel release) | only the selected areas (§6), e.g. protocol suites + Rocky/Ubuntu VM integration | 0 | estimate: < 1 h on the MacBook Air Lima VMs (aarch64) + selected x86_64 runs | 0 |

Honest reading: the compatibility subset alone saves little time; the large
reductions come from (1) not depending on GCE (no quota, VM lifecycle, cost
gate or serial-console failures — the causes of v1.16.0's repeated stops),
and (2) impact-based scope, which avoids running unaffected OS checks at all.
All local-VM times are estimates until the pilot.

## 10. RELEASE.md revision (APPLIED 2026-12-01)

Decided by the Owner on 2026-12-01 and applied in `RELEASE.md` §Acceptance
tier and the tooling:

- **Tier R** (`acceptance_scope: representative`) is new and the default for
  minor and major releases: all eight labels, Rocky 9/10 and Ubuntu
  24.04/26.04 full, AlmaLinux 9/10 `compat-alma`, RHEL 9/10 `compat-rhel`
  (`PASS_PROFILE`). **Tier F** keeps its meaning (all eight × every check) and
  is required on the §6.3 triggers (an `unknown` impact area, a full 8-OS
  trigger answered yes or unanswered, no full 8-OS reference, or the third
  minor or major release since the last Tier F). **Tier P** is unchanged; its
  reference may now be a Tier F or Tier R `GO` manifest.
- Impact selection (§6) is recorded at step 2 (`tier_assess.py --impact`) and
  decides the tier, §8 native needs and extra suites; it never removes a check
  from a required target of Tier R or F (every required target runs its whole
  level on the frozen artifact).
- Environments: eligible local VMs (native or emulated, §4.2) first,
  existing physical hosts, GCE only for §8 with separate approval; the gate
  host (step 4) and the Rocky 9 builder (step 5) may be local disposable
  x86_64 VMs under QEMU TCG with the same prerequisites, recorded as emulated;
  strict mode unchanged (a failure only under emulation is INFRA, never a
  skip).
- Results: vocabulary §3; per target the manifest records `level`, the
  pinned profile and `environment {execution, driver}`, checked against the
  raw log's new platform observation; `PASS-REUSED` is never used for a
  required target of the frozen artifact (§7 reuse stays a development and
  Tier P reference tool).
- A required target that cannot run (RHEL without a subscription path today)
  is NOT-RUN, never PASS; publication needs a written Owner decision naming
  it (bundled, acknowledged by SHA-256), verdict `GO_WITH_OWNER_EXCEPTIONS`,
  checker exit 3 — never `GO`.
- Kit: drivers + shared harness (§5.6); kit 14 remains the GCE driver.
- Still open (not part of this revision): Step 17b CI evidence from the shared
  verification script (performance-ci-acceptance.md §2); the approval-set
  tools (`make_approval_set.py`, `verify_approval_set.py`) do not yet accept
  the `representative` scope or the exception verdict (a Tier R release holds
  at step 13 until they do); the §11 precedence question; the RHEL
  subscription path.

## 11. Precedence with the heavy-workload rule (audit R2 M-8)

The common AGENTS.md heavy-workload rule (prefer remote environments for
heavy virtualization on the development Mac) and the new "prefer local over
paid cloud" note pull in different directions. Interpretation used by this
design, pending the Owner's confirmation: "prefer local" applies to the Mac
mini (dedicated acceptance host, after its build approval) and to
lightweight, short-lived, one-at-a-time VMs on the MacBook Air (the existing
Lima VM, the emulator, pilot runs); repeated full multi-OS acceptance runs on
the MacBook Air still follow the heavy-workload rule and go to the Mac mini
(or, where §8 applies, GCE). This is an open Owner confirmation item, not a
change of AGENTS.md.
