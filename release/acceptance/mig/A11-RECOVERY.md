# MIG-A11 stage (b): host key recovery

Stage (b) (`vm/vm-a11-b.sh`, driver `run-mig-e2e.sh --steps a11-b`)
deliberately overwrites the disposable guest's ssh host key with the
original host's key and restarts the ssh unit (MIGCLOSE :43 condition 6).
A failed or interrupted recovery can leave a guest that only the console
can repair. This file is the operator procedure (OD-PREP-R1, 2026-12-09;
states added in OD-PREP-R2, Owner #63 R2-M02).

## Before the run (mandatory)

1. Log in as root on the guest **console** (Hyper-V serial console or VM
   console; not ssh) and keep that session usable for the whole stage.
2. Read the guest's ed25519 fingerprint there
   (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`), register it in the
   acceptance `known_hosts` and pass it as `--a11-console-fp`.
3. Only then pass `--a11-console-ready`. Without it the driver refuses
   `--steps a11-b` (exit 2), and `vm-a11-b.sh` refuses without
   `--console-ready` before changing anything.
4. `/var/lib/snmige-a11-hostkey-backup` must not exist; the step refuses
   if it does (a previous run did not finish its recovery) before touching
   anything, and reports `A11_HOSTKEY_PHASE=pre-existing-backup` (never
   `clean`), so the driver skips the cleanup step.

## What the step does

- Backs up every `/etc/ssh/ssh_host_*` file to
  `/var/lib/snmige-a11-hostkey-backup` (root, 0700; outside every path a
  trap or `vm-r3-13-cleanup.sh` removes) and verifies the copy (sha256,
  mode, owner; SELinux context of each original recorded on EL) before the
  first apply. A failed verification aborts before any overwrite.
- After the product wrote the original key pair (private key and `.pub`,
  both collected in stage a since Owner #68 M-03): verifies both files against
  the record of (a) and that the private key matches the `.pub`, then `sshd -t`
  (its output is shown; a "does not match private key" line is a failure even
  with exit 0: the unit is not restarted),
  restarts the unit, checks it is active, reconnects with strict host key
  checking pinned to the original key.
- At the end: copies the own key set back, verifies it (sha256, mode,
  owner, `restorecon` + context on EL, every private key matches its
  `.pub`, ed25519 equals the console value), `sshd -t`, restart, active,
  reconnects pinned to the own key. Only then it writes the `RECOVERED`
  marker, removes the backup and prints `A11_HOSTKEY_STATE=clean`.
- Any failure: prints `RECOVERY REQUIRED` with the commands below (also in
  `/var/lib/snmige-a11-hostkey-backup/RECOVERY-REQUIRED.txt` and
  `README-RECOVERY.txt`), stops with exit 3 and keeps the backup, the
  step's fixtures (`/root/snmige/a11b`, `/srv/snmige2e-a11`) and its outputs
  (`/root/snmige/out-a11-b-*.txt`). The driver skips the transfer removal
  and the cleanup step whenever `A11_HOSTKEY_STATE=clean` is missing
  (failure, step timeout, lost session) and exits 3.

## Host key states

The step keeps one state (`HK_STATE` in `vm/a11-hostkey-lib.sh`). Only the
cases marked "clean" print `A11_HOSTKEY_STATE=clean`; every abnormal stop
prints `A11_HOSTKEY_STATE=RECOVERY-REQUIRED` and
`A11_HOSTKEY_PHASE=<state at the stop>`, keeps the backup (complete or
partial), the fixtures and the outputs, does no cleanup and exits 3. The
driver then skips the transfer removal and the cleanup step and exits 3.

| State | Meaning | End of the step | Operator action (on the console) |
|---|---|---|---|
| `before-backup` | nothing created or changed | refusal before any change: `clean` | none; fix the reported precondition |
| `pre-existing-backup` (phase only) | the backup directory existed at the start; refused, the directory is not written to | `RECOVERY-REQUIRED` | the earlier run's recovery is unfinished: follow "Recovery on the console" with that backup; if its `files/SHA256SUMS` does not verify, see "Partial backup" |
| `backup-in-progress` | the backup was being created, filled or verified; host keys not touched by the run | `RECOVERY-REQUIRED` | "Partial backup" below |
| `backup-verified` | backup verified; host keys not yet touched | if the key set is verified unchanged and the unit never restarted, the backup is removed: `clean`; if that removal fails: `RECOVERY-REQUIRED` | removal failed: check that `/etc/ssh/ssh_host_*` equals the backup (`sha256sum -c`), then remove the backup and run the cleanup step |
| `keys-changed` | the product apply or the recovery may have written host keys | the EXIT trap puts the own key set back with all checks; any failed check: `RECOVERY-REQUIRED` | "Recovery on the console" |
| `recovery-verified` | own key set back and verified: content (sha256), owner, mode, SELinux context (EL), every key pair, `sshd -t`, restart + active, strict pinned reconnect; the `RECOVERED` marker is written | backup removed: `clean`; removal failed: `RECOVERY-REQUIRED` | removal failed: the keys are verified; review the remains of the backup, remove it, run the cleanup step |
| `awaiting-recovery` | abnormal stop in any of the states above (phase = that state) | `RECOVERY-REQUIRED`, exit 3 | the row of the reported phase |

A lost session or a driver step timeout leaves no state line at all; the
driver treats that like `RECOVERY-REQUIRED`. Read the step output
(`a11-b.txt` in the evidence directory) and `RECOVERY-REQUIRED.txt` in the
backup directory to find the last state, and start with "Recovery on the
console".

### Partial backup (`backup-in-progress`)

The run stopped before or while making the backup and did not overwrite
any host key, but this is not verified automatically. On the console:

```sh
BK=/var/lib/snmige-a11-hostkey-backup
ls -la "$BK" "$BK/files" 2>/dev/null; cat "$BK/RECOVERY-REQUIRED.txt" 2>/dev/null
ssh-keygen -l -E sha256 -f /etc/ssh/ssh_host_ed25519_key.pub   # must equal the console value given to the step
for k in /etc/ssh/ssh_host_*_key; do
  ssh-keygen -y -f "$k" | ssh-keygen -l -E sha256 -f -; ssh-keygen -l -E sha256 -f "$k.pub"
done                                               # each pair must be equal
/usr/sbin/sshd -t && systemctl is-active "$UNIT"   # UNIT=sshd (EL) or ssh (Ubuntu)
```

When everything matches and the controller connects with
`StrictHostKeyChecking=yes`, the partial backup is not needed: record its
listing (names, sizes; never contents), remove it with
`rm -rf -- /var/lib/snmige-a11-hostkey-backup` and run the cleanup step as
below. When anything differs, do not remove the backup; stop and report.

## Recovery on the console (root)

```sh
BK=/var/lib/snmige-a11-hostkey-backup
UNIT=sshd            # Ubuntu: UNIT=ssh
ls -la "$BK" "$BK/files"; cat "$BK/RECOVERY-REQUIRED.txt" 2>/dev/null
cd "$BK/files" && sha256sum -c SHA256SUMS          # the backup itself is intact
cp -p -- "$BK"/files/ssh_host_* /etc/ssh/
cd /etc/ssh && sha256sum -c "$BK/files/SHA256SUMS" # the copy back is exact
stat -c '%n %a %U:%G' /etc/ssh/ssh_host_*          # compare with $BK/manifest
restorecon -v /etc/ssh/ssh_host_* && stat -c '%n %C' /etc/ssh/ssh_host_*   # EL only
for k in /etc/ssh/ssh_host_*_key; do
  ssh-keygen -y -f "$k" | ssh-keygen -l -E sha256 -f -; ssh-keygen -l -E sha256 -f "$k.pub"
done                                               # each pair must be equal
ssh-keygen -l -E sha256 -f /etc/ssh/ssh_host_ed25519_key.pub; cat "$BK/fp_own"   # equal
/usr/sbin/sshd -t && systemctl restart "$UNIT" && systemctl is-active "$UNIT"
```

Note: `ssh-keygen -l -f <private key>` prints the fingerprint of the
`.pub` file when one exists, so the private key is checked through
`ssh-keygen -y`.

Then, from the controller, connect with the console fingerprint in
`known_hosts` and `StrictHostKeyChecking=yes` (never `accept-new` or `no`).
When that works:

```sh
rm -rf -- /var/lib/snmige-a11-hostkey-backup
bash /tmp/snmige-e2e-scripts/vm-r3-13-cleanup.sh   # the cleanup step the driver skipped
rm -rf -- /tmp/snmige-a11-xfer /tmp/snmige-a11-in.tar
```

Record the stage as a safety stop (NOT VERIFIED) with `lib/acc_record.py`.
Keep the driver evidence directory; it is never overwritten. If the console
recovery fails too, stop and report to the Owner; the guest is disposable,
but do not delete it before its state has been recorded.
