# Linux gate evidence reuse (v1.18.1 Phase 3, M-90-1)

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
| `vm/linux-gate.sh` | records `== environment`, `== harness`, `== step-inputs` and `== selection` before the first step; runs all steps or a selected subset (fourth argument, verdict `PASS-SELECTED`) |
| `run-local-gate.sh` | passes a subset through `SINTER_LG_GATE_STEPS` |
| `gate-record.py` | records a selected-steps run and its `reuse_observation`; self-checks it with the commit's checker |
| `../check_acceptance_manifest.py` | re-evaluates the decision from the bundle (`linux_validation_reuse`, `--gate-reuse-sha256`) |

## 1. Step inputs (schema `sinter-step-inputs/1`)

Every step's input set was derived from what the step reads, not from what would maximise reuse.
Where a narrower set is not proven, the whole tree is the input.

| Step | Repository inputs | Environment facts that must be equal | Reusable |
|---|---|---|---|
| root-fmt | every `*.rs` outside `gateway/`, `Cargo.toml`, `Cargo.lock`, any `rustfmt.toml` / `.rustfmt.toml` | os, arch, toolchain, rustfmt, harness, env_names, execution | yes |
| root-clippy | the whole tree (build.rs embeds `skills/builtin`, `include_str!`, the vendored libssh2-sys C build) | + kernel, packages, clippy | yes |
| root-test | the whole tree (tests read the repository through `CARGO_MANIFEST_DIR` and run host tools); the root test inventory | + kernel, packages, python | yes |
| installer-test | `tests/installer/**`, `install.sh`, `docs-site/public/install.sh` | os, arch, kernel, packages, python, harness, env_names, execution | yes |
| checker-test | the whole tree | (as installer-test) | **never**: `release/tests` run git against the checkout itself, so the result is commit-bound |
| gateway-fmt | `gateway/**/*.rs`, `gateway/Cargo.toml`, `gateway/Cargo.lock`, `tests/common/**` (`#[path]` module), rustfmt configuration | as root-fmt | yes |
| gateway-clippy | `gateway/**`, `tests/common/**` | as root-clippy | yes |
| gateway-test | the whole tree (the tests run `../target/debug/sinter` built by root-test) | as root-test without python | yes, only from an origin run in which root-test also ran and passed |

Every step's input set also contains `release/local-gate/step_inputs.py`,
`release/local-gate/step-inputs.json` and every `.gitattributes` (a change of the tool, the
specification or of an attribute changes every fingerprint).

A fingerprint is computed from the commit with git (`ls-tree -r --full-tree`, blob contents), never
from the working tree; in the gate the working tree is additionally compared with the commit and a
difference makes the step's fingerprint unavailable. Each listed file contributes its path, its git
mode (regular, executable, symlink, with the link target as content) and the SHA-256 of its content,
so adding, removing or renaming a file, changing the executable bit or a symlink changes the
fingerprint. A listed input that is absent is recorded as absent. A submodule (gitlink) in a step's
input set, a `.gitattributes` with `filter`, `ident` or `working-tree-encoding`, or a path that is not
UTF-8 makes the inputs undeterminable: no fingerprint, no reuse. The fingerprint is the SHA-256 of a
canonical JSON of the schema, the step, the step's rule (from the specification) and the file list.

The environment facts are what the gate log observed: the host section (OS, architecture, rustc and
cargo versions), `== environment` (kernel, the SHA-256 and count of the installed package list,
python, rustfmt and clippy versions), `== harness` (the SHA-256 of every gate script the VM ran),
the names of the strict, cargo and python environment variables, and `== platform` (the
`systemd-detect-virt` answers). A fact that the log does not record, or records as unknown, is never
equal to anything: the step is re-run. The execution fact compares the virtualisation answers only;
it is not a claim about CPU execution mode or performance.

## 2. Reuse decision (schema `sinter-gate-reuse/1`)

The candidate's own gate run runs at least the steps that cannot be reused (always `checker-test`).
`step_inputs.py decide` then classifies every step:

- `EXECUTED`: the candidate's gate run ran it and it passed;
- `REUSED`: all of the conditions below hold;
- `RERUN-REQUIRED`: not run for the candidate and not reusable (the reason is recorded);
- `FAIL`, `NOT-RUN`, `INDETERMINATE`: a candidate step failed, the run stopped before it, or the
  candidate log is inconsistent.

The decision verdict is `PASS` only when every step is `EXECUTED` or `REUSED`. A step is `REUSED` only
if:

1. the origin is a gate **execution** log (never a reuse decision; multi-hop reuse does not exist),
   whose SHA-256 equals the value the operator gives from approved evidence (`--origin ID LOG SHA256`),
   and which is not the candidate's own log;
2. the origin log is consistent (no repeated sections, a verdict of `PASS` or `PASS-SELECTED`,
   its `== source` commit exists in the repository);
3. the origin recorded its step inputs, made with the same `step_inputs.py` and `step-inputs.json`
   as the candidate's, and recomputing them from the origin commit gives exactly the recorded values
   (a forged or altered record makes the whole origin unusable);
4. the origin ran the step itself with the pinned command and it passed (for `root-test` and
   `gateway-test` every test result is `ok`; for `gateway-test` root-test also passed in that run);
5. the step's fingerprints are equal and every environment fact of the step is known and equal.

An origin with verdict `FAIL`, an incomplete run, a step the origin did not execute, an unknown
schema, an old log without the Phase 3 sections and a log whose SHA-256 is not the approved one are
refused (`RERUN-REQUIRED` with the reason). An Owner exception is never a reason for `REUSED`.

`decide` writes the decision (never overwriting a file) and prints
`GATE-REUSE <verdict> executed=N reused=M ...` only after it is saved; exit 0 PASS, 1 FAIL,
2 RERUN-REQUIRED, 3 INDETERMINATE, 4 the record cannot be written, 64 usage. The running tool must be
identical to `step_inputs.py` of the candidate commit (a replaced tool is refused).

`dry-run` compares two commits with a log that has no step-input record (every log before v1.18.1):
it reports per step whether the inputs are the same or different and which environment facts were not
recorded. Its result is always `DRY-RUN` with `formal_reuse: false`. Fingerprints computed now for a
log that did not record them are never a basis for reuse.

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
audited, its SHA256SUMS), and the operator acknowledges the decision by its SHA-256. The tool and the
checker check code identity of the tools at the candidate commit; that is not a signature. No
signing or external service is introduced; if one is wanted it is an Owner decision.

## 5. Procedure

1. Choose the origin: an audited gate run of an earlier commit made with this tool (its log has
   `== step-inputs`), on a host of the same environment.
2. Decide which steps must run for the candidate. The simplest is to run the gate with `SINTER_LG_GATE_STEPS=checker-test` (plus every step whose inputs changed);
   `decide` reports `RERUN-REQUIRED` for any other step that must run.
3. `python3 -I release/local-gate/step_inputs.py decide --repo . --candidate-commit RC
   --candidate-log <gate.log> --origin o1 <origin gate.log> <approved sha256> --out gate-reuse.json`
   must print `GATE-REUSE PASS`.
4. Put `gate-reuse.json` and the origin log into the evidence bundle at the paths above, add
   `linux_validation_reuse` to the manifest and run the checker with `--gate-reuse-sha256`.

`release/acceptance-impact.toml` does not classify the new files of this directory; an unclassified
file selects the full acceptance scope, which is the safe default.
