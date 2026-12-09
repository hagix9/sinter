# MIG-A11 stage (b): host key recovery

Stage (b) (`vm/vm-a11-b.sh`, driver `run-mig-e2e.sh --steps a11-b`)
deliberately overwrites the disposable guest's ssh host key with the
original host's key and restarts the ssh unit (MIGCLOSE :43 condition 6).
A failed or interrupted recovery can leave a guest that only the console
can repair. This file is the operator procedure (OD-PREP-R1, 2026-12-09).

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
   if it does (a previous run did not finish its recovery).

## What the step does

- Backs up every `/etc/ssh/ssh_host_*` file to
  `/var/lib/snmige-a11-hostkey-backup` (root, 0700; outside every path a
  trap or `vm-r3-13-cleanup.sh` removes) and verifies the copy (sha256,
  mode, owner; SELinux context of each original recorded on EL) before the
  first apply. A failed verification aborts before any overwrite.
- After the product wrote the original key: verifies it, `sshd -t`,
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
