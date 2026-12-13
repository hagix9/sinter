# Linux gate evidence reuse (v1.18.1 Phase 3, M-90-1; Phase 3-R1)

A release candidate needs a PASS of all eight pinned Linux gate steps (RELEASE.md §Step 4). Before
v1.18.1 that meant one gate run of exactly the candidate commit: a release-metadata commit after a
PASS gate repeated every step, although most of them read nothing that had changed. This document
specifies how a step's result may instead be **reused** from an earlier gate run of another commit,
and why that is safe only under the conditions below. Nothing here relaxes a step, a command, the
strict mode or the checker: a reused step is a step whose recorded inputs are proven equal to the
candidate's, and everything that cannot be proven equal is run again.

Files:

| File | Role |
|---|---|
| `step-inputs.json` | the input specification: for each step its pinned command, the repository files that are its inputs, the environment facts that must be equal, and whether it may be reused at all |
| `step_inputs.py` | computes the fingerprints, parses gate logs, makes the reuse decision (`decide`) and the informational `dry-run` |
| `vm/linux-gate.sh` | records `== environment`, `== harness`, `== host-inputs`, `== step-inputs` and `== selection` before the first step; runs all steps or a selected subset (fourth argument, verdict `PASS-SELECTED`) |
| `run-local-gate.sh` | passes a subset through `SINTER_LG_GATE_STEPS` |
| `gate-record.py` | records a selected-steps run and its `reuse_observation`; self-checks it with the commit's checker |
| `../check_acceptance_manifest.py` | re-evaluates the decision from the bundle (`linux_validation_reuse`, `--gate-reuse-sha256`) |

## 1. Step inputs (schema `sinter-step-inputs/3`)

Every step's input set was derived from what the step reads, not from what would maximise reuse.
Where a narrower set is not proven, the whole tree is the input.

| Step | Repository inputs | Environment facts that must be equal | Reusable |
|---|---|---|---|
| root-fmt | every `*.rs` outside `gateway/`, `Cargo.toml`, `Cargo.lock`, any `rustfmt.toml` / `.rustfmt.toml` | os, arch, toolchain, rustfmt, harness, env_names, virtualization, host_inputs | yes |
| root-clippy | the whole tree (build.rs embeds `skills/builtin`, `include_str!`, the vendored libssh2-sys C build) | + kernel, packages, clippy | yes |
| root-test | the whole tree (tests read the repository through `CARGO_MANIFEST_DIR` and run host tools); the root test inventory | + kernel, packages, python | yes |
| installer-test | `tests/installer/**`, `install.sh`, `docs-site/public/install.sh` | os, arch, kernel, packages, python, harness, env_names, virtualization, host_inputs | yes |
| checker-test | the whole tree | (as installer-test) | **never**: `release/tests` run git against the checkout itself, so the result is commit-bound |
| gateway-fmt | `gateway/**/*.rs`, `gateway/Cargo.toml`, `gateway/Cargo.lock`, the root `Cargo.toml` / `Cargo.lock` (cargo looks for a `[workspace]` above `gateway/`), `tests/common/**` (`#[path]` module), rustfmt configuration | as root-fmt | yes |
| gateway-clippy | `gateway/**`, `tests/common/**`, the root `Cargo.toml` / `Cargo.lock` | as root-clippy | yes |
| gateway-test | the whole tree (the tests run `../target/debug/sinter` built by root-test) | as root-test without python | yes, only from an origin run in which root-test also ran and passed |

Every step's input set also contains `release/local-gate/step_inputs.py`,
`release/local-gate/step-inputs.json`, every `.gitattributes`, and the files of the checkout that
select or configure the tools (Phase 3-R1, P3-M02): `.cargo/**` (cargo reads its configuration from
the working directory, which is the repository root also for `--manifest-path gateway/Cargo.toml`),
`rust-toolchain` / `rust-toolchain.toml` (rustup, same directory) and `clippy.toml` / `.clippy.toml`
(clippy reads the manifest directory and its parents). A change of any of them changes every
fingerprint; adding one where none was changes the file list.

A fingerprint is computed from the commit with git (`ls-tree -r --full-tree`, blob contents), never
from the working tree; in the gate the working tree is additionally compared with the commit and a
difference makes the step's fingerprint unavailable. Each listed file contributes its path, its git
mode (regular, executable, symlink, with the link target as content) and the SHA-256 of its content,
so adding, removing or renaming a file, changing the executable bit or a symlink changes the
fingerprint. A symbolic link also contributes the content of the file it resolves to inside the tree
(Phase 3-R1): a change of the target alone changes the fingerprint, and a link that is absolute, leaves
the tree, points to a directory, to nothing or into a loop makes the step's inputs undeterminable (in
the gate the target on disk must also equal its blob). A listed input that is absent is recorded as absent. A submodule (gitlink) in a step's
input set, a `.gitattributes` with `filter`, `ident` or `working-tree-encoding`, or a path that is not
UTF-8 makes the inputs undeterminable: no fingerprint, no reuse. The fingerprint is the SHA-256 of a
canonical JSON of the schema, the step, the step's rule (from the specification) and the file list.

The environment facts are what the gate log observed: the host section (OS, architecture, rustc and
cargo versions), `== environment` (kernel, the SHA-256 and count of the installed package list,
python, rustfmt and clippy versions), `== harness` (the SHA-256 of every gate script the VM ran),
the names of the strict, cargo and python environment variables, `== platform` (the
`systemd-detect-virt` answers) and `== host-inputs` (below). A fact that the log does not record, or
records as unknown, is never equal to anything: the step is re-run. Observed values must have their
documented form (for example `packages dpkg|rpm <sha256> <count>`, `kernel <release>`); a malformed
value is a problem of the log. The package set is recorded only when the query (`dpkg-query -W` or
`rpm -qa`) exits 0 with a non-empty list of well-formed lines and the sort, `sha256sum` and line count
succeed; otherwise, including a query that printed part of the list and failed, the gate writes
`packages unknown` (Phase 3-R2, P3R1-M02). The `virtualization` fact (called `execution` in Phase 3) compares the
virtualisation answers only, and only identifiers that `systemd-detect-virt` documents: an unknown
string in both logs is not an identity. It is not a claim about CPU execution mode (native or
emulated) or performance.

### 1.1 Host inputs (`== host-inputs`, Phase 3-R1, P3-M01/M02)

Configuration that the git tree does not hold. The gate writes names, fixed verdicts and SHA-256 of
public binaries only, never the value of an environment variable (the `SINTER_TEST_SSH_*` values are
compared inside the gate with the values the gate itself set), so the log carries no user name, path,
key or token and no digest of a low-entropy secret:

| Line | Clean value | Meaning |
|---|---|---|
| `env` | `ok` | every exported variable in the families that change builds or tests (`CARGO*`, `RUST*`, `SINTER*`, `PYTHON*`, `CLIPPY*`, `GIT_*`, `CC`/`CXX`/`LD`/`AR`/…, `*FLAGS*`, `PKG_CONFIG*`, `OPENSSL_*`, `LIBSSH2*`, `LD_LIBRARY_PATH`/`LD_PRELOAD`, include paths, `TMPDIR`, `SSH_AUTH_SOCK`, `XDG_CONFIG_HOME`, `MAKEFLAGS`, …) is on the allow-list with the expected value (`SINTER_TEST_SSH_*` as set by the gate, `PYTHONDONTWRITEBYTECODE=1`, `CARGO_HOME`/`RUSTUP_HOME` at their defaults); otherwise `refused <names>` |
| `locale` | `LANG=… LC_*=… TZ=…` | the locale variables (`-` = unset); a value outside `[A-Za-z0-9_.@:/+-]` is written as `<other>` and refuses the reuse |
| `cargo-config-outside`, `rustfmt-config-outside`, `clippy-config-outside`, `toolchain-file-outside` | `none` | no such configuration in a parent directory of the checkout, in `$CARGO_HOME` or in the rustfmt user configuration directory |
| `checkout-extra` | `none` | `git status --ignored --untracked-files=all` lists nothing before the steps (no build cache, generated or ignored file) |
| `python-user-site` | `none` | no user site-packages directory |
| `python-site-dirs` | SHA-256 | of `sys.path`, the names in the site-packages directories, the `.pth` contents and `sitecustomize` / `usercustomize` |
| `rustc-vv` | SHA-256 | of `rustc -vV` (commit hash, host, LLVM version) |
| `tool <name>` | SHA-256 or `absent` | the file `PATH` selects for `cc`, `c++`, `ld`, `ar`, `pkg-config`, `python3`, `git`, `sh`, `bash`, `tar`, `ssh`, `sshd`, after following every symbolic link; `script` for an interpreter script (a wrapper such as a ccache or compiler-driver script: what it starts cannot be identified, Phase 6-A, P3R2-N03), `unknown` when it cannot be read (`sudo` is not readable by the gate user: its identity is the package set) |
| `tool path/<name>` | SHA-256 | (Phase 3-R2, P3R1-M01) the file `PATH` selects for `cargo`, `rustc`, `rustfmt`, `cargo-clippy`, `clippy-driver`, `rustdoc`, `rustup`, after following every symbolic link: a rustup proxy is identified by the rustup binary it is, a wrapper binary by its own content. `script` for an interpreter script (what it starts cannot be identified), `unknown` when unreadable, `absent` when not on `PATH` |
| `tool rust/<name>` | SHA-256 | the toolchain's `rustc`, `cargo`, `rustfmt`, `cargo-clippy`, `clippy-driver`, `rustdoc` in the sysroot `rustc --print sysroot` reports (links followed); `unknown` for all when the sysroot cannot be read |

The `host_inputs` fact exists only when every line is clean, and is equal only when all digests and
the locale are equal. Clean excludes any `unknown`, any `script`, and `absent` for a tool the steps
start (`path/cargo`, `path/rustc`, `path/rustfmt`, `path/cargo-clippy` and all six `rust/` binaries),
even when the other run lacks it too; `path/clippy-driver`, `path/rustdoc` and `path/rustup` may be
absent (rustup is not required) and are then compared as absent. The same sysroot therefore does not
make two runs equal when `PATH` selects another proxy, wrapper or link target; a `present`, `refused` or `unknown` in either run refuses the reuse (the same
unclean state in both runs is not an identity). This affects reuse only: a gate run with, for
example, an ignored build directory still runs and records its result as before. A missing,
repeated or malformed line is a problem of the log.

Not covered, so the conditions above keep these out of reuse or bind them by the package set: the
content of files outside the checkout other than those listed (they are package-managed system
files, covered by `packages`), Python packages installed outside the package manager are covered
only by their directory names (a version change renames the `dist-info` directory).

What the host inputs guarantee, and what they do not (Phase 6-A, P3R2-N03). They identify the
executable files the steps start by name (the tools above, after links, by content) and refuse a
wrapper script, an unreadable file and an unknown value. They do not trace what a binary loads or
reads at run time beyond that: shared libraries, compiler and linker configuration and specs files,
`/etc` files and anything a tool finds through its own search paths are bound only by `packages` (the
package-manager set: names and versions, not the content of a locally modified file). No claim is
made that every external input is followed. Reuse is therefore only for runs on gate hosts prepared
the same way (`gate-host-prepare.sh`, the same base image); when a host may hold a locally changed
system file, or any input the gate does not record, run the steps instead of reusing them. A log of
an earlier harness never meets a newer one: the harness digests (`== harness`, `linux-gate.sh`
included) are an environment fact of every step.

## 2. Reuse decision (schema `sinter-gate-reuse/3`)

The candidate's own gate run runs at least the steps that cannot be reused (always `checker-test`).
`step_inputs.py decide` then classifies every step:

- `EXECUTED`: the candidate's gate run ran it and it passed;
- `REUSED`: all of the conditions below hold;
- `RERUN-REQUIRED`: not run for the candidate and not reusable (the reason is recorded);
- `FAIL`, `NOT-RUN`, `INDETERMINATE`: a candidate step failed, the run stopped before it, or the
  candidate log is inconsistent.

The candidate's log is checked as a whole first (Phase 3-R1, P3-B01): if its gate verdict is `FAIL`
the decision is `FAIL` (a step that ran is then `INDETERMINATE`, never `EXECUTED`), and if it breaks
any rule of §2.1 the decision is `INDETERMINATE` and every step is `INDETERMINATE`, whatever its step
lines say. Only then are steps classified. The decision verdict is `PASS` only when the candidate log
is a consistent run with verdict `PASS` or `PASS-SELECTED` and every step is `EXECUTED` or `REUSED`.
A step is `REUSED` only if:

1. the origin is a gate **execution** log (never a reuse decision; multi-hop reuse does not exist),
   whose SHA-256 equals the value the operator gives from approved evidence (`--origin ID LOG SHA256`),
   and which is not the candidate's own log;
2. the origin log is a consistent gate run under the same rules as the candidate's (§2.1), with a
   verdict of `PASS` or `PASS-SELECTED`, and its `== source` commit exists in the repository;
3. the origin recorded its step inputs, made with the same `step_inputs.py` and `step-inputs.json`
   as the candidate's, and recomputing them from the origin commit gives exactly the recorded values
   (a forged or altered record makes the whole origin unusable);
4. the origin ran the step itself with the pinned command and it passed (for `root-test` and
   `gateway-test` every test result is `ok`; for `gateway-test` root-test also passed in that run);
5. the step's fingerprints are equal and every environment fact of the step is known and equal.

An origin with verdict `FAIL`, an incomplete run, a step the origin did not execute, an unknown
schema, an old log without the Phase 3 sections and a log whose SHA-256 is not the approved one are
refused (`RERUN-REQUIRED` with the reason). An Owner exception is never a reason for `REUSED`.

`decide` writes the decision (never overwriting a file), reads it back and prints
`GATE-REUSE <verdict> executed=N reused=M ...` only for a record that is on disk complete and equal
to the decision (otherwise the file it created is removed and nothing is printed as a verdict). The
record carries `exit`, which is the process exit: 0 PASS, 1 FAIL, 2 RERUN-REQUIRED, 3 INDETERMINATE;
4 the record cannot be written or read back, 64 usage. The running tool must be
identical to `step_inputs.py` of the candidate commit (a replaced tool is refused).

`dry-run` compares two commits with a log that has no step-input record (every log before v1.18.1):
it reports per step whether the inputs are the same or different and which environment facts were not
recorded. Its result is always `DRY-RUN` with `formal_reuse: false`. Fingerprints computed now for a
log that did not record them are never a basis for reuse.

### 2.1 Rules for a gate log (candidate and origin alike, P3-M03)

`step_inputs.py` (`parse_log`, `run_problems`) and `gate-record.py` (selected-steps runs) apply:

- exactly one well-formed `== gate start <time>` as the first line and at most one
  `== gate end <time> verdict PASS|PASS-SELECTED|FAIL`, with nothing after it; the log is UTF-8
  without NUL bytes;
- the sections `host`, the three `(names only)` sections, `platform`, `source`, `linux-only suites`,
  `environment`, `harness`, `host-inputs`, `step-inputs`, `selection` and (Phase 6-A-R1) `build-area`
  before the first step line,
  each once, with known names only, each line of its documented form (§1, §1.1); after the steps only
  `root-binary`, `disk after` and `source after`;
- `== source` is the commit and `clean checkout of RC_COMMIT`; for a verdict `PASS` / `PASS-SELECTED`
  `== source after` is the commit and `0` changed files and no `GATE FAIL` line exists. (Phase 6-A-R1)
  A failing `git rev-parse` / `git status` is `unknown`, never a commit or `0`: the gate fails at the
  start, and at the end it compares HEAD with the commit as well as the count;
- `steps <list>` names known steps once each, and never `gateway-test` without `root-test`; every
  step line is `start`, `rc=N end` or `not-selected` of a known step; each step appears once, as
  `not-selected` or as one start followed by its own end with no other step line in between, in the
  pinned order; a selected step ran to its end, an unselected step is `not-selected`; after a failed
  step nothing further is recorded, the verdict is `FAIL` and `GATE FAIL: <step>` is present;
- the verdict matches the run: `PASS` for all eight selected, `PASS-SELECTED` for fewer, `FAIL` only
  with a recorded failure (a failed step, a changed checkout or a failed fingerprint section);
- every step that ran used its pinned command; a step with `rc=0` whose output records a failure
  (`test result: FAILED`, `FAILED (`) is a problem; `root-test` and `gateway-test` with `rc=0` must
  have `test result: ok` lines only;
- (Phase 6-A-R1, P6A-M02) `== build-area` is exactly `run <32 hex>`, `commit <the commit>`,
  `cargo-lock <SHA-256 of the commit's Cargo.lock>`, `toolchain <SHA-256 of rustc -vV>`,
  `target-dir target`, `state created`, `verdict ok`. The gate writes it before the first step: it
  refuses a set `CARGO_TARGET_DIR` / `CARGO_BUILD_TARGET_DIR` and any cargo configuration that would
  build elsewhere (cargo metadata's `target_directory` must be the checkout's `target`), refuses a
  `target` that already exists or is a link (it is never deleted or reused; `gate-checkout.sh` makes a
  fresh clone, so it is absent there), creates it, writes a marker with the run id and commit into it
  and keeps its device and inode. Caches of the same run (clippy, root-test) stay allowed;
- (Phase 6-A, P4-N04; Phase 6-A-R1, P6A-M02) a `gateway-test` with `rc=0` needs `== root-binary` of
  schema `root-binary/2` exactly as the gate writes it after the step: `schema root-binary/2`, the
  `run` id and `commit` of the `build-area` record, `binary target/debug/sinter ok` (a regular file, not
  a link, at `debug/sinter` of the build area this run created, which still has its device, inode and
  marker), the same SHA-256 `after-root-test`, `before-gateway-test` and `after-gateway-test`,
  `cargo-fresh yes` and `verdict ok`. The gateway tests run `../target/debug/sinter`; this binds them
  to the binary `root-test` built in this run, in this run's build area, from the clean checkout.
  `cargo-fresh` (cargo's own fingerprint of the sources, `Cargo.lock`, features, profile and toolchain)
  is a supplementary check, not the proof of origin, and `--version` is never used. The P4-N04 record
  without the schema line is not this guarantee: it never binds a `gateway-test` PASS, and earlier
  logs are not given the new guarantee afterwards. The gate refuses a set `SINTER_BIN`, and when the
  binary cannot be bound (another target directory, a link, a replaced build area, a rebuild, an
  unreadable file, cargo failing) it does not start `gateway-test` and fails;
- `== step-inputs` is one JSON line equal to a recomputation from git at the commit (schema,
  commit, tree, spec digest, every step's fingerprint, file count and reason); a gate that found the
  working tree different from the blobs therefore cannot be used.

A log of the old format (no `host-inputs`, `step-inputs`, `selection` sections) is refused as an
origin and is only a `dry-run` input. Phase 3-R1 raised both schemas to `/2` (new
environment facts `virtualization` and `host_inputs`, new always-inputs, link targets, the decision's
`exit`): a Phase 3 (`/1`) step-inputs record or decision is refused as an unknown schema. The Phase 3
format was never used for a formal decision. Phase 3-R2 raised them to `/3` (the `tool path/` lines, the
required tools, the fail-closed package set): a Phase 3-R1 (`/2`) record is refused as an unknown
schema, and a Phase 3-R1 log has no `tool path/` lines, which is a problem of the log.

## 3. Acceptance manifest and checker

A manifest that reuses steps has, besides `linux_validation` (the candidate's own gate run, verdict
`PASS-SELECTED`, with only the steps it ran):

```json
"linux_validation_reuse": {
  "decision": {"path": "validation/gate-reuse.json", "sha256": "<sha256>"},
  "origins": [{"id": "o1", "log": {"path": "validation/reuse/o1/linux-gate.log", "sha256": "<sha256>"}}]
}
```

`check_acceptance_manifest.py` accepts it only with `--gate-reuse-sha256 <decision sha256>`. It loads
`step_inputs.py` and `step-inputs.json` from `candidate.source_commit` with git, re-evaluates the
decision from the bundle's candidate and origin logs and the manifest's origin SHA-256 values, and
requires the bundle's decision to be identical to the re-evaluation, the verdict `PASS`, the
`EXECUTED` steps to be exactly the steps in `linux_validation`, every listed origin to be used, and
every origin gate run to finish before acceptance started. For a reused `root-test` the root-test
section of the origin log is checked as the candidate's would be (full root suite, Linux-only suites
ran) and the root test inventory of the origin commit must equal the candidate's. The origin's
commit, times and digests are kept as recorded; nothing is rewritten to the candidate commit. The
`OK` line names the reused steps. A manifest without `linux_validation_reuse` is checked exactly as
before (all eight steps in one run of the candidate commit).

## 4. Trust boundary

The decision proves input equality, not that the origin evidence is authentic: the origin log's
SHA-256 must come from evidence approved independently (an acceptance or gate record already
audited, its SHA256SUMS), and the operator acknowledges the decision by its SHA-256. These externally
supplied SHA-256 values (the origin's in the manifest and `--origin`, the decision's in
`--gate-reuse-sha256`) are the trust boundary for authenticity; nothing in a log or a record vouches
for itself. The tool and the
checker check code identity of the tools at the candidate commit; that is not a signature. No
signing or external service is introduced; if one is wanted it is an Owner decision.

## 5. Procedure

1. Choose the origin: an audited gate run of an earlier commit made with this tool (its log has
   `== step-inputs`), on a host of the same environment.
2. Decide which steps must run for the candidate. The simplest is to run the gate with
   `SINTER_LG_GATE_STEPS=checker-test` (plus every step whose inputs changed);
   `decide` reports `RERUN-REQUIRED` for any other step that must run.
3. `python3 -I release/local-gate/step_inputs.py decide --repo . --candidate-commit RC
   --candidate-log <gate.log> --origin o1 <origin gate.log> <approved sha256> --out gate-reuse.json`
   must print `GATE-REUSE PASS`.
4. Put `gate-reuse.json` and the origin log into the evidence bundle at the paths above, add
   `linux_validation_reuse` to the manifest and run the checker with `--gate-reuse-sha256`.

`release/acceptance-impact.toml` classifies `step_inputs.py` and `step-inputs.json` as step-4 gate files
(local suites, like `gate-record.py` and `release/*.py`; Phase 3-R1): they decide which gate steps run
and do not build or inspect the binary. This document is documentation.
