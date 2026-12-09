# LOW-3 stage 2, L1..L14 real-host checks

Scripts for the remaining plan §12.1 (`SINTER_V1180_REMAINING_PLAN_2026-12-06.md`
:395-413), formal acceptance plan DRAFT §5.4 (:206-224) and §5.6 (:241), and
ADDENDUM-ACCPREP §3 (:90-97) for L2. Expected values come from those documents
(L3 and L5: the established expectations below, with the plan text beside them); the scripts print observations and never decide a verdict. Nothing here
has been run on a host yet.

## Files

| Path | What |
|---|---|
| `run-low3.sh` | Driver (controller side): payload copy, one step per case group, reboot for L5, cleanup, evidence |
| `guest/lib-low3.sh` | Common guest part: topology, the sinter options used (each cited to `src/main.rs`), the pseudo-terminal approval, observation lines |
| `guest/g-setup.sh`, `guest/g-cleanup.sh` | Test account `snlow3` (key, sudo drop-in, strict `known_hosts` from the guest's own host key file), `/var/lib/snlow3`; removal |
| `guest/g-l1-l10.sh` ... `guest/g-l13-l14.sh` | One script per case group (L1+L10, L3, L4, L5 before/after, L6, L7, L8+L11, L9 local, L12, L13+L14) |
| `guest/low3_tunnel.py` | Tunnel parts on a disposable guest: L2 (local MCP), the tunnel paths of L13, the tunnel part of L9; reuses `release/tunnel-smoke/tunnel_smoke.py` |
| `guest/pty_approve.py` | `sinter approve` on a pseudo-terminal (as kit 14); digests redacted from the transcript |
| `guest/low3_helpers.py` | Extracts ids, states, schema strings and counts; synthetic old-schema artifacts for L9 |
| `fixtures/*.yaml` | Synthetic recipes; everything is written under `/var/lib/snlow3/sb` (except `l5-run.yaml`: `/run/snlow3-l5b.conf`, a tmpfs file the L5 reboot removes; g-l5.sh and g-cleanup.sh remove it) |
| `test_low3_helpers.py` | `python3 -m unittest discover -s release/acceptance/checks/low3` |

## Topology

The guest is its own controller, as in kit 14: sinter runs as root and
reaches the guest over SSH on `127.0.0.1` as `snlow3` (`--sudo`,
`--management-path loopback`, `--no-config`, `--no-ssh-config`, a
`known_hosts` file written from `/etc/ssh/ssh_host_ed25519_key.pub`, never a
scan or accept-new). Approval store (`XDG_STATE_HOME`), recipes, requests and
the sandbox are under `/var/lib/snlow3`, so they survive the L5 reboot
(`/tmp` does not). L5 runs in two stages around the reboot the driver does
(ssh: `systemctl reboot` in the guest; Lima: `limactl stop` and `start`).
Nothing is installed: missing prerequisites (`sshd`, `getfattr`, `python3`,
`hostnamectl`, `visudo`) stop the setup with exit 1.

## Cases and environments

| Case | Script | Labels (DRAFT :210-223, :241) |
|---|---|---|
| L1, L10 | `g-l1-l10.sh` | rocky10, ubuntu2404, aarch64 |
| L2 | `low3_tunnel.py` part `l2` (needs `--disposable-guest`) | rocky10 |
| L3, L4, L6, L7, L8, L11, L12 | `g-l3.sh`, `g-l4.sh`, `g-l6.sh`, `g-l7.sh`, `g-l8-l11.sh`, `g-l12.sh` | rocky10, ubuntu2404, aarch64 |
| L5 | `g-l5.sh before|after` (needs `--allow-reboot`; case 1 only, see above) | rocky10, ubuntu2404, aarch64 |
| L9 | `g-l9-local.sh` + `low3_tunnel.py` part `l9` (needs `--v1171-tarball`; tunnel part needs `--disposable-guest`) | rocky10, ubuntu2404 |
| L13, L14 | `g-l13-l14.sh` + `low3_tunnel.py` part `l13` (disposable guests only) | rocky10, ubuntu2404, aarch64 (local path only) |

The aarch64 run is "aarch64 native, separate build" and never replaces an
x86_64 result; the tunnel step is refused for it (it reconfigures the
operate setup; DRAFT §5.6).

## Expectations that differ from the plan text (OD-PREP-R1)

The EXPECT lines of L3 and L5 print the plan text and the established
expectation; the plan correction is pending with the coordinator.

- L3 (plan: exit 5, `approved_plan_mismatch`). Established: exit 2
  `approval_vars_mismatch` before any approval is spent and before any host
  is contacted; the approval stays `unused` and is still usable with the
  approved values (`docs/design/v1.18.0/low3-approval-binding.md:88-91`,
  `DESIGN.md:3627`, `src/main.rs:6372-6405`, `src/error.rs:24`; tests
  `tests/cli_approval_vars.rs:136-186`, `src/main.rs:8325`). Sub-cases:
  `--var`, the same `--vars-file` path with new bytes, another file;
  "no contact" is observed as 0 sshd logins of `snlow3` in the journal.
- L5 (plan: `snapshot_host_changed`). A reboot after the approval and before
  `apply --approval` starts is case (1): the approval binds the re-observed
  content, not boot.id; boot.id binds the in-apply re-plan to the apply
  (`docs/design/v1.18.0/vars-facts-when-register-template.md:1390-1392`,
  `:1499-1502`, `DESIGN.md:1045`). Established: L5.a (nothing bound changed)
  exit 0, applied; L5.b (the reboot emptied a bound `/run` file) exit 5
  "the re-observed plan differs from the approved plan", nothing written,
  approval spent, ledger `mismatch` (`src/main.rs:5266-5327`). Case (2) is
  below under "Not covered".

Guest-side sinter runs are bounded by `SX_TIMEOUT` (600 s, `timeout -k 10`):
an exit 124 or 137 is a harness timeout, never a product exit code.

## Recording verdicts

Each step log (`<dir>/<NN>-<case>.txt`) holds `EXPECT <case> <plan text>
[<doc:line>]`, `OBS <case> ...` and `ERR <case>: ...` lines. The reviewer
starts a record (`acc_record.py start` with `env` taken from
`00-setup.txt`), compares the OBS/ERR lines of each case with its EXPECT line
and the cited plan line, and records the case with `acc_record.py step --id
L<n> --expected '<plan text>' --actual '<observed>' --verdict ...` (`--safety`
for L12). Where the plan gives no concrete value (L7, L11, L14 "as before",
the four paths of L13) the reviewer judges against the cited plan line. Races
of L8 / L11.mid (watcher `timeout`, or b unchanged after a successful apply)
are `INFRA_FAILURE`: rerun `--cases L8,L11` only. L2 by the local MCP is
recorded as "L2: PASS (local MCP)" at best and "ChatGPT Tunnel production"
stays NOT VERIFIED; the formal L2 is CT-6..CT-10 (with CT-7 and CT-13).

## Not covered (reported as such, never as PASS)

- L13: the local `sinter approve` and the record load of `apply --approval`
  with a `command`: unreachable on a host, because `plan --approval-request`
  refuses to write such a request and a keyed record cannot be made without
  the library (unit tests `src/risk/tests.rs:2568-2621`, `src/main.rs:11829-11860`).
- L11: the record-level handler gate (`handler_not_approved`) needs a record
  whose `handlers_pending` omits a planned handler; only the library can write
  it (unit test `src/approved_plan.rs:1174-1200`). On a host the observable
  case is a notifier whose change was not approved.
- L9: no frozen binary writes a Tunnel request `/2` or an approval body `/3`;
  those two are synthetic (schema rewritten in a v1.18.0 artifact) and
  labelled so. The v1.17.1 artifact is x86_64 only.
- L5 case (2), `snapshot_host_changed`: boot.id or hostname changing between
  the re-plan inside one `apply --approval` and the change start
  (`src/approval_snapshot.rs:182-203`, `src/engine.rs:649-650`). No
  release-build mechanism opens that window (the hook is `#[cfg(test)]`,
  `src/main.rs:5355-5360`): covered by the unit tests
  `sr1_cli_another_boot_or_hostname_stops_the_apply` (`src/main.rs:11539`) and
  `sr1_runner_apply_stops_on_another_boot_or_hostname_before_any_change`
  (`src/operate/tests.rs:6758`); on a real host NOT VERIFIED.
- Lima transport (OD-PREP-R1): Lima's generated SSH configuration sets
  `StrictHostKeyChecking no` and `UserKnownHostsFile /dev/null`, so the
  driver never uses `limactl shell` / `limactl copy`. `--guest lima:<vm>`
  needs `--guest-known-hosts FILE` (lines `lima-<vm> <type> <base64>`, built
  from the guest's host public keys after comparing their fingerprints with
  the guest's serial-console output) and runs plain ssh over Lima's config
  with strict, pinned host-key options (`release/acceptance/lib/guest-transport.sh`;
  refused unless `ssh -G` shows them strict). `--guest ssh:<alias>` uses the
  same contract: `--guest-known-hosts FILE` with `<alias> <type> <base64>`
  lines from the console, the same forced options (no multiplexing, no other
  key source); see release/acceptance/README.md "Transport".
- Leftovers of the tunnel step (accounts, `/var/lib/sinter-apply`,
  `/etc/sinter-smoke`) stay on the disposable guest, which is discarded.
  An interrupted driver runs the guest cleanup once (`99-cleanup-after-interrupt.txt`).
