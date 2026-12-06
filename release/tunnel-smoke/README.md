# Tunnel Apply refusal smoke (LOW-TEST-1)

A host-free smoke test of the Tunnel Apply refusal path with one frozen
`sinter` binary: remaining plan section 12.1 **L15**, ADR 0005,
`docs/design/v1.18.0/low3-approval-binding.md`.

It is **not formal acceptance**. The real-host Tunnel Apply (L2) and the other
LOW-3 stage 2 checks (L1 to L14) stay in the formal acceptance on the
acceptance targets; a PASS here is never reported as one of them.

## What it runs

`tunnel_smoke.py run` runs, as root on a disposable Linux test VM with
systemd and an SSH server on localhost, the three real components of the
binary under test, for every entry of `cases.json`:

| Stage | Component (account) | Plain case | Refusal cases |
|---|---|---|---|
| `request` | `sinter mcp --profile operate`, tool `sinter_request_apply` (MCP account) | a request is stored | refused, no request stored |
| `approver` | `sinter approve --show` and `--sign` on a pseudo-terminal (approver) | shown and signed | the smoke writes the plain request with the case's published recipe in its place; the approver refuses it and publishes nothing |
| `runner` | `sinter runner --once` (runner account) | applied over SSH to localhost (pinned host key); state `succeeded`, the target file has the recipe's content | the smoke signs the plain snapshot with the case's recipe with the per-run test approver key (body and request kept consistent); the runner refuses it by its own policy: state `refused`, no progress event, the case's target file absent |
| `local_request` | `sinter plan --approval-request` (root, local) | a request is written | refused where `cases.json` says so (F3 probes, `command`, W1, R1), skipped otherwise with the reason |

No other host is needed: every refusal happens before any contact, and the
plain case plans and applies to the VM itself. The forged request and the
test-signed snapshot are what a real approver never produces; they are how
the smoke reaches the approver's and the runner's own checks.

Cases (`cases.json`): `plain`, `probe-f3` (F3 option B: probes refused on all
four approval paths), `command`, `plugin`, `template-syntax2` (a `{{ }}` /
`{% %}` template from a source file) and `interpolated-mode` (a `{{ }}`
interpolation in a value the tunnel needs as a literal), and the v1.18.0
W1 / R1 refusals on all four approval paths: `w1-resource-when` and
`w1-resource-with` (`resources.<id>.*` in `when` and in a `with` value),
`w1-allow-skipped` (a `depends_on` entry with `allow_skipped`),
`r1-register-when` and `r1-register-with` (`registers.<name>.*`). These need a
binary that contains W1 and R1. A refusal is a PASS
only with the expected reason (`reason_any`) and without a side effect.

### Adding a case

Add one entry to `cases.json` (recipe text, its target file under
`/etc/sinter-smoke/target/`, and for each stage `expect` plus `reason_any`, or
`skip` with `why`). `tunnel_smoke.py check-cases` and
`release/tests/test_tunnel_smoke.py` check the table; nothing else changes.

## How to run

On a fresh, disposable guest only (the smoke reconfigures the VM's operate
setup: accounts `sinter-runner`, `sinter-mcp`, `sapprover`, `sinter-ro`,
`sinter-w`, the store `/var/lib/sinter-apply`, a test policy, keys, and a
sudoers drop-in for the write account). The guest needs the documented
target prerequisites: `sshd` on localhost and `/usr/bin/getfattr` (the
`attr` package; fresh Ubuntu cloud images lack it, and the smoke stops
without it):

```sh
sudo env SINTER_TUNNEL_SMOKE_DISPOSABLE=yes python3 -I tunnel_smoke.py run \
  --sinter ./sinter --sha256 <SHA-256 of the frozen binary> --out ./out/smoke
```

Exit: `0` every judged stage PASS, `1` a stage FAIL, `3` stopped (wrong
binary digest, not root, no flag, a harness error): a stopped run is not
judged. The output directory holds `results.jsonl` (one line per case and
stage), `summary.txt` (`== tunnel-smoke <case> <stage> PASS|FAIL|SKIP`, the
environment, the binary's version and SHA-256, the overall verdict) and
`SHA256SUMS`. No key, approval digest, request or snapshot is written to it;
the per-run approver test key is deleted at the end.

The existing isolated mechanism runs it: a fresh guest of the shared
Hyper-V host re-disked from a digest-checked base image (the
`hv-session.sh` lifecycle of the local real-host checks), the binary and
these two files as the payload, and a guest step that calls the command
above. Record which binary (formal artifact or a pre-RC build) and which
guest each result belongs to.
