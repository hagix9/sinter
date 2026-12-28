# Local release gate and builder (emulated x86_64)

`run-local-gate.sh` runs two release steps on a fresh, disposable, per-run
virtual machine on a local VM host instead of a cloud VM:

| Mode | RELEASE.md | Guest |
|---|---|---|
| `gate` | Step 4, strict Linux validation gate | Ubuntu 24.04 LTS x86_64 |
| `build` | Steps 5–6, build once, freeze, package, checksums | Rocky Linux 9 x86_64 (glibc 2.34) |

On an Apple silicon VM host the x86_64 guest is **full-system emulation**
(QEMU TCG through Lima). Results are recorded as emulated (`PASS-EMULATED`,
`BUILT-EMULATED`); an emulated result is never reported as a native x86_64
result, and emulated timings are never product performance.

## What it reuses

- **VM lifecycle**: `release/acceptance-harness/run-lima-target.sh` in its
  `up` / `down` mode: a new instance from a digest-pinned, read-only base
  image (per-run APFS clone), `mounts: []`, guest port forwards ignored, a
  per-run client key, host keys taken out of band from the serial console and
  compared with `ssh-keyscan` (no Lima ssh config, `StrictHostKeyChecking=yes`
  everywhere), the host volume checked by UUID, memory and free-space
  prechecks, the host-wide `locks/x86.lock` (one x86_64 VM at a time) and a
  per-instance lock. `down` deletes the instance (the base image is kept) and
  releases the locks.
- **VM-side scripts** (`vm/`): the scripts the v1.16.0 kit-14 contract pinned
  (gate revision 4, builder revision 3.1), imported unchanged in one commit and
  then changed only as follows (local revision 1):
  - `relv-host-lib.sh`: the host check keeps the host-name pattern and
    `RELV_HOST_CONFIRM` and replaces the GCE instance id with a per-run nonce:
    `RELV_HOST_RUN` must equal the root-owned `/var/lib/relv/local-run-id`
    that the controller writes right after the host-key pin. One library for
    both roles. `RELV_TIMEOUT_FACTOR` scales the package-manager quiet wait.
  - `gate-host-prepare.sh`, `builder-prepare.sh`: `rustup-init` is the
    `x86_64-unknown-linux-gnu` binary, checked against its published
    `.sha256` **and** the digest the controller fetched over its own
    connection (`RELV_RUSTUP_INIT_SHA256`); the builder also installs `file`
    and `binutils`, and scales its dnf limits by the timeout factor.
  - `linux-gate.sh`, `gate-host-postreboot-check.sh`, `build-remote.sh`,
    `builder-source-verify.sh`, `builder-inspect.sh`, `relv-remap.sh`,
    `b9-inspect.py`, `remote-sha256-manifest.sh`: unchanged (the pinned
    commands, the `== step` log format, the ABI STOP rules, B-9).
  - New: `lg-step.sh` / `lg-exec.sh` (each VM step runs detached as a
    transient systemd unit, with only the allow-listed `RELV_*` values of
    `/var/lib/relv/run.env` in its environment), `gate-checkout.sh`,
    `builder-record.sh`, `builder-collect.sh`.

## Flow

`gate`: source (`git archive`, local per-file SHA-256 list, a git bundle
holding exactly the commit) → payload (scripts + source, `PAYLOAD.sha256`) →
VM up → run marker → space check → payload transfer and unpack (SHA-256
checked) → `gate-host-prepare.sh` (users `sinter` and `sinter-nosudo`, sshd
on 22 and 2222 from `ssh.service`, SSH test inputs created on the VM and never
copied out, Rust 1.98.1, apt timers stopped) → reboot → post-reboot check
(`ssh.service` owns ports 22 and 2222, no `ssh.socket`) → `gate-checkout.sh`
(clone of the bundle at `/work/sinter`, HEAD/tree/clean/fsck, and the
per-file SHA-256 of the checkout and of the `git archive` both equal to the
controller's local extraction) → `linux-gate.sh` (the pinned strict commands)
→ collection (every step output and `linux-gate.log`, SHA-256 manifest made on
the VM and checked after transfer) → `gate-record.py` → VM down.

`gate-record.py` writes `linux_validation.json`: the Evidence Manifest
`linux_validation` record derived from the log (as the v1.16.0 manifest
tooling did), per-step wall times under `local_timing`, and a self-check with
the candidate's own `release/check_acceptance_manifest.py` (read with
`git show <commit>:…`): `check_linux_gate`, `root_test_inventory` and
`check_root_test_log`. On the published v1.16.0 gate log it reproduces the
published record exactly. `local_timing.execution` (v1.18.1) is what the log's
`== platform` section observed in the gate host (`uname -m`,
`systemd-detect-virt --vm` / `--container`), classified as `native`,
`virtualized`, `emulated`, `container` or `unknown`; a log without that section
(every log before v1.18.1) records `unknown`. Nothing is assumed. P2-L03: a repeated section or key, a missing, empty, extra or malformed line, or a `machine` that contradicts the `== host` section's `uname -m` records `unknown` with the problems listed. The classification is only what `systemd-detect-virt` reports; it does not establish how the CPU executes the gate or its performance (`cpu_execution: not determined`).

`build`: source → payload → VM up → marker → space → transfer →
`builder-prepare.sh` → `builder-source-verify.sh` (archive commit id, per-file
SHA-256, derived tree, version) → `build-remote.sh` (`cargo build --locked
--release` once, frozen SHA-256, ABI STOP rules, package, `SHA256SUMS`, fresh
extraction) → `builder-inspect.sh` (source unchanged, B-9, archive) →
`builder-record.sh` (the RELEASE.md build record; optionally the same ELF
view of another binary, informational) → `builder-collect.sh` (home redacted
in `build.log`, manifest on the VM) → collection → `verify-artifact.sh`
(SHA256SUMS, members, no absolute or `..` path, mode 755; before anything is
extracted, since v1.18.1, the commit's `Cargo.toml` version, `version.txt`,
`abi.txt` and the executable member read in memory: its SHA-256 equal to the
frozen one and its ELF class, machine, OS ABI, interpreter, DT_NEEDED,
RPATH/RUNPATH, GLIBC and OpenSSL versions equal to the policy and to
`abi.txt`; then a fresh extraction of exactly the eight members with
`--no-recursion`, GNU tar and bsdtar alike, equal to the frozen SHA-256, docs
equal to the commit) → VM down. The unverified executable is never run by
`verify-artifact.sh`; `--version` is checked on the target (Archive
verification in RELEASE.md).

## Usage

```sh
# environment: see the header of run-local-gate.sh (VM host, workspace,
# volume UUID, limactl, base image directory, base image names and digests)
release/local-gate/run-local-gate.sh gate  <out-dir> <RC_COMMIT>
release/local-gate/run-local-gate.sh build <out-dir> <RC_COMMIT> <VERSION> [--label <label>]
release/local-gate/run-local-gate.sh resume <run-dir>
release/local-gate/run-local-gate.sh down   <run-dir>
```

Each call creates `<out-dir>/<kind>-<commit12>-<UTC>-<random>/` exclusively
(a run id is never reused). Results: `PASS-EMULATED` / `BUILT-EMULATED`
(exit 0), `FAIL` (1), refused before any VM (2), `INFRA_FAILURE` (3),
`DETACHED` (75). `--label` gives a verification build its own build
directory (`RELV_BUILD_LABEL`); leave it out for a release build.

- **Fail closed**: any failed step, identity mismatch, ABI STOP or
  verification failure ends the run: the step outputs are collected, then the
  VM is deleted. A gate is never re-run in place (`linux-gate.sh` refuses an
  existing log); a new run starts from a new VM.
- **Resumable**: if the controller loses the VM for `SINTER_LG_LOST` seconds
  or is interrupted, the run is `DETACHED`: nothing is judged and the VM is
  kept with its steps still running. `resume` continues observing (a step is
  started at most once per VM); `down` collects what exists and deletes the VM.
- **Supervision**: every step has a timeout inside the VM and a controller
  deadline; the controller observes each step every `SINTER_LG_POLL` seconds
  (`progress.log`), warns after `SINTER_LG_STALL` seconds without new output
  (an investigation trigger, not a kill), and keeps a laptop controller awake
  with `caffeinate`.

## Check the launch first (v1.20.0)

```bash
release/local-gate/run-local-gate.sh preflight gate  <out-dir> <commit>
release/local-gate/run-local-gate.sh preflight build <out-dir> <commit> <version>
```

runs everything that comes before the VM with the same shell, arguments and
connection as the real run (launch conditions, source archive, payload) and
stops with `PREFLIGHT-PASS`; no VM is made. The same checks run at the start
of every gate and build.

`preflight.sh` is the list of launch conditions and can be called on its own,
also for an acceptance run: output path, umask, quoting, free space, `TMPDIR`,
commands, the unpacked Node.js, refspecs, and over SSH the exit status,
quoting, end of the session, clock, SELinux state, free space and whether a
systemd unit may write its output. Each was a cause of a lost v1.19.0 run.
A check that was not asked for is printed as `SKIP`, never as `OK`. After the
payload is unpacked the controller runs it against the new guest, with a unit
started there; `--unit-output` is for disposable guests only. Both runs want
`SINTER_LG_MIN_FREE_GIB` (5) free on this machine at the output directory; the
space on the VM has its own limits ("Gate disk" below).

When a step after the build fails, the binary and the build evidence are
fetched to `quarantine/` (not a release artifact) before the VM is deleted. If
that fails the run is `DETACHED` and the VM is kept: `resume` tries again,
`down` gives up.

**Rehearsal before the RC.** One pass of gate, build and one OS with the
development commit finds the rest. It needs the Owner's approval for the VM;
its results are never release evidence.

## Gate disk (v1.20.0, larger since v1.25.0)

The gate VM has an 80 GiB disk. In v1.20.0 a whole gate wrote 35.8 GiB. The build
output grew: at v1.25.0 a whole `verify-local.sh` (the tests of the gate and a
release build) wrote 51 GiB on an 80 GiB VM (55.8 GiB in use at its end, `target`
46.5 GiB of it). `checker-test` wants 10 GiB free for itself, and on the 60 GiB
disk of v1.20.0 to v1.24.0 it did not have them any more.

| Checked | Where | Accepted |
|---|---|---|
| `SINTER_LG_GATE_DISK_GIB` (80) | before any VM; the run is refused with 2 | at most 80, and at least 70 plus `SINTER_LG_GATE_SWAP_GIB` |
| size of the root file system | on the new VM, before the payload | 66 to 80 GiB |
| free space there | the same | at least 64 GiB plus the swap file |

A VM that fails the last two is deleted and the run is `INFRA_FAILURE`. Do not
raise the limits for one run: when a gate needs more, measure it, then change
the numbers here, in the script and in its tests together.

80 GiB is the virtual size. The disk is sparse and takes on the VM host what
the guest writes, so count the whole 80 GiB against the host's free space (the
driver asks for the disk plus 20 GiB; on a shared host reserve at least the
virtual size) and never free space by moving or deleting what is there.

## Run directory

`state.env` (phases done, digests), `controller.log`, `timing.tsv`,
`progress.log`, `src/archive/identity.txt` and `source-sums-local.txt`,
`payload/root/PAYLOAD.sha256`, `lima/lima-runs/<id>/` (the driver's own
record: precheck, instance YAML, host-key pin, serial log, eligibility),
`vm-out/` (every step output, `linux-gate.log`, `MANIFEST.sha256`), and
`linux_validation.json` + `gate-record.txt` (gate) or `build-evidence/` +
`verify-local.txt` (build), `RESULT`, `SHA256SUMS`. The client key is removed
by `down`; the SSH test inputs of the gate never leave the VM.

## Step reuse (v1.18.1)

`vm/linux-gate.sh` records the environment, the harness digests, the host
inputs (environment allow-list verdict, configuration outside the checkout,
extra files, tool binary digests; no variable value) and the step input
fingerprints before the first step, and runs a selected subset when
`SINTER_LG_GATE_STEPS` is set (verdict `PASS-SELECTED`). Which steps may be
reused from an earlier gate run, and how the checker verifies that, is in
`GATE-REUSE.md`.

## Tests the gate does not run (v1.22.0)

Seven tests are reported as "not run" by every gate: three Rust tests marked
`#[ignore]` and four release-checker tests listed in `release/expected-skips.txt`.
`release/gate_not_run_items.py` gives each of them what it needs and runs it;
the result of each is PASS, FAIL or NOT-RUN with a reason, and the exit status
is 0 only when all seven passed (1 a failure, 2 an item that could not be
prepared). It reads no host configuration and needs no network.

| test | why the gate does not run it | what the runner provides |
| --- | --- | --- |
| `collect_class::tests::mig_r1_negative_corpus` | needs `SINTER_TEST_KEY_CORPUS`, a list of real system files | a list of regular files from program and shared-data directories (`/usr/bin`, `/usr/share/man`, ...; never `/etc`, `/home`, `/root`, `/var`), at most 20000; matches are printed by name only |
| `plugin::run_tests::demo_external_plugin_from_environment` | needs a plugin root prepared outside the build (`SINTER_PLUGIN_DEMO_ROOT`, `_RECIPE`, `_CATALOG_SHA256`) | a private plugin root with the checkout's first-party firewalld 0.1.0 catalog and plugin and the unit tests' trust record; the target is the fake firewalld |
| `obsbatch_shell::ssh_conformance` | needs an SSH server (`SINTER_OBSBATCH_SSH_*`) | a loopback `sshd` as the invoking user with throw-away ed25519 keys and a pinned host key (as `tests/ssh_keys.rs`); NOT-RUN without `sshd` and on a host that is not Linux (the loopback server is the target; on macOS the first remote step fails with exit 127) |
| the four `SINTER_ACCEPTANCE_REAL_BIN` tests | need a built `sinter` | `--bin` (the gate's own `target/debug/sinter`), and a temporary directory whose ancestors are not writable by group or others: sinter refuses a plugin root below such a directory (observed on an external volume mounted with mode 775), which is the product's check working, not a test failure |

Not wired into `linux-gate.sh` in v1.22.0 Phase 1: the gate's step commands are
pinned (`step-inputs.json`, `check_acceptance_manifest.py`) and a new step can
only be verified by a real gate run, which this phase does not make. The
proposed step, after `root-test` and the root-binary record, is
`python3 -I release/gate_not_run_items.py --repo "$REPO" --bin "$gb_bin" --out <run>/not-run-items`
with its exit status as the step result. Until then, run it beside the gate
on the same commit and keep its `results.tsv` with the gate evidence.

## Limits

Measured in the first dry runs (4 vCPU, emulated; functional reference only):
VM create and boot 1.5-2.5 min, gate preparation about 5 min, root-clippy
10-11 min, root-test about 47 min, checker-test about 3.9 h (GCE: 41 min),
the whole gate about 5 h; the builder's release build about 20 min and the
whole build run about 26 min. Wall-clock bounds in tests can fail under
emulation; such a failure is reported and classified, never skipped.

- Emulated x86_64 only on an Apple silicon host: functional evidence, not a
  native x86_64 result, not performance.
- The guest gets the network through Lima's user-mode networking (apt, dnf,
  rustup and crates.io must be reachable).
- Base image signatures are not verified here (the digest is checked against
  the official checksum file when the image is fetched, see the acceptance
  harness).
