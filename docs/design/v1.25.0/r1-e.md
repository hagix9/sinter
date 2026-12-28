# v1.25.0 R1 track E: state and hand-over

Design: `r1-features-accounts-selinux.md` (section 1 account expiry, section 2 SELinux).

## State

| Part | Commits | State |
|---|---|---|
| E-1 `user` `expires` | `dfce8d95`, text in `ca0ee13a` | done; checked on real Linux |
| E-2 `selinux_fcontext`, `selinux_port` | `b33dd1e4`, fix `ca0ee13a` | done; checked on real Linux |
| Fix round: review findings M-2, L-2, L-4 | `ba7bae89` | done; checked on Rocky Linux 9 and 10 |
| Second fix round: L-5 | `626a1ca3` | done; checked on Rocky Linux 9 and 10 |

These are development checks, no formal acceptance. The whole suite was not run by this track.

## Fix round (review findings M-2, L-2, L-4)

- **M-2, measured first** (job `e-prec`, Rocky Linux 9 and 10, libselinux 3.6 and 3.11, the same on both): a local rule
  goes before every rule of the policy with a wildcard, however specific that is. A local `/home/pt(/.*)?` with a
  relabel ended key login under enforcing. The earlier statement that a rule of the policy is never covered was wrong:
  only identical targets had been compared.
- **M-2, now:** `selinux_cover` compares the target with every rule of the policy; design section 2.3 has the rule and
  why patterns for a name at any place (`/srv/([^/]*/)?ftp(/.*)?`) only give a note. `/srv/www` as a whole keeps the
  type of the policy; another type is possible below it.
- **L-2:** an administrator whose `password_hash`, `group`, `groups_absent`, lock or shell the recipe declares does not
  count as remaining. On real Linux in the second round.
- **L-4:** the commas.
- **Real Linux** (job `e-fix`, binary of `ba7bae89`, SHA-256
  `757069cc4c622380f8f050b82d3b6d2f432a20e13511eeb1d97099dc9352125a`), Rocky Linux 9.9 and 10.3, enforcing, the same
  on both: E-1 58 rows passed; E-2 123 passed and 6 failed. The 6 are `/var/lib/pgsql(/.*)?` and `/etc/pki(/.*)?` in
  plan, apply and audit: each was refused and changed nothing, but by the check for exactly the same target, whose
  message the script did not expect. The script and the page are corrected; the job was not repeated for this.
- Effect: after all refusals `.ssh` had its type and key login worked. With such a rule set by hand key login failed,
  Sinter called it an error and not "unchanged", and `absent` with `relabel` brought the login back.
- AlmaLinux was not run again, because Rocky Linux 9 and 10 did not differ.
- Mac, scripted target, `ba7bae89`: 2760 library tests pass, 2 are ignored; 230 tests of seven files pass
  (`password_hash` in addition to those below).

## Second fix round (review finding L-5)

- A `.` of the target is now also read as any one character, as SELinux does. `/etc/shado.` and
  `/var/lib/pgsq.(/.*)?` are refused with the hint to write `\.`; `/etc/app.conf` and `/srv/app.d(/.*)?` are not. As
  the character can be `/`, `/srv/www.example.com(/.*)?` with a type other than the policy's for `/srv/www` is refused
  too; `\.` solves it. `/usr/local/sbin/ssh.` covers no rule of its own in the policies of Rocky Linux 9 and 10.
- Real Linux, Rocky Linux 9.9 and 10.3, enforcing, the same on both, binary of `626a1ca3`, SHA-256
  `94f6c7038925ef2b7bb6947a7828417b14d75798a5eb8769f3cfa4381529eb09`:
  - E-1 (job `e-fix2`): 70 rows passed, none failed, with L-2 as root without `sudo`: another administrator that gets
    a shell without login, `groups_absent`, `group`, `password_hash` or `password_locked` does not count.
  - E-2 (job `e-fix3`): 147 rows passed, none failed. In `e-fix2` 135 passed and 12 failed: the script compared the
    refusals of L-5 with a wrongly escaped text. It was corrected and the check repeated with the same binary.
  - Set by hand, `/etc/shado.` changed the type that SELinux gives `/etc/shadow`.
- Mac, scripted target: 2761 library tests pass, 2 are ignored; 231 tests of the seven files pass.

## Real Linux, disposable VMs, 2026-12-26/27

Binary built from `ca0ee13a` on Rocky Linux 9, SHA-256
`9827ce75c15d8a050bb27c34ca753138d914a3412acdc68fc1aa60b3dea53438`; jobs `e-fin-a`, `e-fin-b`, `e-fin-c`. Failed
rows: none.

(The numbers of this table count the summary line of the script as a row.)

| System | E-1 rows passed | E-2 rows passed |
|---|---|---|
| Rocky Linux 9.9, 10.3 | 59 each | 54 each, enforcing |
| AlmaLinux 9.9, 10.3 | 59 each | 54 each, enforcing |
| Ubuntu 24.04, 26.04 | 59 each | 19 each (the refusals) |

- E-1, the effect: an expired account is refused for an SSH key, `sudo`, `su` by an ordinary user and cron, each of
  which worked before; the day begins at 00:00 UTC on a host in the zone UTC+14. Also over SSH, with `--sudo` and as
  root: plan, apply, second apply unchanged, audit; root, the accounts of the run, the last administrator and a past
  date are refused.
- E-2, the effect: httpd could not bind the port and could not read the tree, could after the apply, and could not
  bind the port after `absent`. Links, a mounted file system and a link as a parent were left alone. The policy's own
  rules were the same before and after, and SELinux stayed enforcing.
- Before the product was coded, `semanage`, `restorecon` and the policy store were measured by hand on Rocky Linux 9
  and 10 (job `e-explore`; design section 2.1).

Mac, scripted target (a fake host, no real tools): 2745 library tests and the files `accounts`, `backup_encrypted`,
`mcp`, `selinux_boolean`, `selinux_rules`, `user_expires` (197 tests) pass on `ca0ee13a`; 2 library tests are ignored.

## Found by the runs on real Linux

- **Product defect, fixed in `ca0ee13a`:** libsemanage writes a port range as `28100 - 28110`; Sinter refused that
  form, so `selinux_port` failed on every host with a local range. The fake had written it without spaces.
- **Text:** port 8181 of the first examples belongs to `intermapper_port_t`; `su` by root still enters an expired
  account on the RHEL family. Both corrected.
- **Check scripts, corrected:** a wrong JSON field; systemd may not start a binary from a home directory under
  SELinux; OpenSSH drops an address after many refused logins (`PerSourcePenalties`, switched off in the VMs only).
- `b33dd1e4` has three clippy findings, fixed in `ca0ee13a`; its check had been read from an old log.

## Not verified

1. A login with a password at a console or over SSH with an expired account (`su` with a password was checked).
2. RHEL itself (no subscription), and any architecture but x86_64.
3. SELinux permissive or disabled on a real host: only with the scripted target. No check may change the mode.
4. The homes of accounts that only a directory service knows and that are not below `/home`: only local accounts are
   looked at. `AuthorizedKeysFile` at another place is not considered.
5. A host west of UTC: at the time of the runs its day was the UTC day. Large trees, and the time limits.
6. The documentation site was not built.

The scripts are in the evidence directory of the step, `r1/e/scripts/`.

## Decisions taken

- E-1 is an option of `user`; `password_aging.expire_date` stays and may not be combined with it.
- `expired` is the explicit way to end an account now; a past date is refused.
- MCP manifests now refuse `password_locked`, `password_aging` and `expires`: the documentation said so since
  v1.22.0, the code did not do it.
- `semanage` covers a rule of the policy without an error, so Sinter compares first and refuses. Since the fix round
  this is also so for more specific rules in the target.
- The SELinux types never change the mode and are not available through MCP and the tunnel.

## Known limits

- Among local rules the one set last wins; Sinter does not check it. The page says to declare the general one first.
- `password_aging.expire_date` (v1.18.0) has no check for a past date or the last administrator, unlike `expires`.
- The last-administrator check looks at the groups `sudo`, `wheel` and `admin`, not at single accounts in sudoers.
- An SSH login account that only a directory service knows makes a date for any account a refusal (its uid cannot be
  compared).
- `restorecon` of EL 9 works on paths: `relabel` is not for a tree that untrusted users can write to meanwhile.
- `relabel` corrects everything below the fixed part of the target, not only what the pattern matches.
- The Ansible conversion does not know `expires` or the two SELinux types yet (track C).

## For the Owner

1. Should there be an explicit option to cover a rule of the policy (for example `http_port_t` on 8080)? Today it is
   refused; `semanage` and Ansible would do it.
2. Should `password_aging.expire_date` get the same protection as `expires`? It would refuse recipes that work today.
