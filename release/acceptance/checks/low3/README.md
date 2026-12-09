# LOW-3 stage 2, L1..L14 real-host checks

Scripts for the remaining plan §12.1 (`SINTER_V1180_REMAINING_PLAN_2026-12-06.md`
:395-413), formal acceptance plan DRAFT §5.4 (:206-224) and §5.6 (:241), and
ADDENDUM-ACCPREP §3 (:90-97) for L2. Expected values come from those documents
only; the scripts print observations and never decide a verdict. Nothing here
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
| `fixtures/*.yaml` | Synthetic recipes; everything is written under `/var/lib/snlow3/sb` |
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
| L5 | `g-l5.sh before|after` (needs `--allow-reboot`) | rocky10, ubuntu2404, aarch64 |
| L9 | `g-l9-local.sh` + `low3_tunnel.py` part `l9` (needs `--v1171-tarball`; tunnel part needs `--disposable-guest`) | rocky10, ubuntu2404 |
| L13, L14 | `g-l13-l14.sh` + `low3_tunnel.py` part `l13` (disposable guests only) | rocky10, ubuntu2404, aarch64 (local path only) |

The aarch64 run is "aarch64 native, separate build" and never replaces an
x86_64 result; the tunnel step is refused for it (it reconfigures the
operate setup; DRAFT §5.6).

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
- L5: the reboot falls before the `apply` command; the code compares the
  re-plan with the apply inside one `apply` (`src/approval_snapshot.rs:180-198`).
  The observation is recorded as it is.
- Leftovers of the tunnel step (accounts, `/var/lib/sinter-apply`,
  `/etc/sinter-smoke`) stay on the disposable guest, which is discarded.
  An interrupted driver runs the guest cleanup once (`99-cleanup-after-interrupt.txt`).
