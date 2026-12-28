# v1.25.0 R2 track E: account expiry has one protection, sudoers on Ubuntu 26.04

## 1. State

Both findings are done and committed on `work/v1.25.0-r2-e-accounts`. Checked with their effect (SSH login, sudo) on
Rocky Linux 9.9 and 10.3 and Ubuntu 24.04.5 and 26.04.1, x86_64, in disposable VMs, with one binary for all four, built
from 5c6b660b. The corrections after the independent review (§2.3, §3.2) are later and were not run on Linux.

## 2. `password_aging.expire_date` has the protections of `expires` (IA-R1-02)

### 2.1 Decisions

- One check, `Engine::expiry_refusal`, decides for both ways, in plan and in apply, before any command. What it
  refuses is in `r1-features-accounts-selinux.md` §1.4.
- **No exception for the form with `password_hash`** (what restore-recipe writes). The ruling names past dates, and an
  exception would be a way around it. Restore-recipe writes `expires: expired` for an account that had expired, so it
  stays expired. What is lost is the exact past day, only when the target is not expired already.
- `expire_date: 0` and days after 9999-12-31 (seconds in the place of days) are load errors: `chage` and PAM do not
  agree about 0, and `expires` cannot name the other ones.
- With `expires`, a `password_aging` beside `password_hash` leaves `expire_date` out (five fields instead of six).
- Removing an expiry (`null`, `-1`, `never`) is never refused by these rules.

### 2.2 Ways around it that were looked for

Closed:

| Way | Now |
|---|---|
| `password_aging.expire_date`, with and without `password_hash` | same check |
| `max_days` + `inactive_days` (PAM ends the account when the password is older) | refused for the last administrator when it would end at once; an administrator who has ended like this does not count as remaining |
| both administrators in one recipe, one per way | refused, in every mix |
| the recipe removes the administrators' group, or gives it another `gid` | its members do not count |
| the account of the run was counted although it ends itself, or the recipe locks it or takes its shell | counts only while it stays usable |
| the account of the run was counted although the recipe removes the group that gives it its rights (§2.3) | does not count, over SSH, with `--sudo` and under `sudo sinter` |
| an earlier recipe of the same bundle locks or ends the other administrator | plan counts it; apply reads the host |
| the account that called `sudo` (`sudo sinter …` on the host) through lock, aging, `groups_absent`, `state: absent` | protected as the connection account |

Refused before this work: two `user` resources for one account, also through an include (`conflicting ownership`).

Not closed, described in the documentation of `user`. They are other promises than "no expiry by mistake", and some of
them are ordinary work:

- `password_locked`, `shell`, `groups_absent`, `state: absent` on the last administrator, without any expiry.
- `file`, `ini_file`, `file_merge`, `template` or a restore on `/etc/shadow`, `/etc/passwd`, `/etc/group`, PAM files or
  `EXPIRE` in `/etc/default/useradd`; sudoers files in the same recipe; packages; plugins; `command`.
- Rights that sudoers gives to single accounts are not looked at. Other LDAP or SSSD accounts are not counted as
  administrators; the account of the run is, and is taken to stay usable, because its expiry is not on the host.
- `SUDO_UID` is what `sudo` set. A shell in which it was changed or removed is not recognised. It says who administers the host only for a run as root;
  with `--local --sudo` from an ordinary account, that account is judged (found with real accounts: a value left over by `sudo -u` hid its own loss of rights).
- A fence that fails half-way leaves the account expired, as before; the message says how to go on.

### 2.3 Found by the independent review of the merged code

`run_account_stays` ran before the removed groups were taken out, and did not look at them. With `ops` (the SSH account)
and `app` in `wheel`, a recipe that ends `app` and removes `wheel` was accepted and left no administrator by group. Now, when
the recipe removes administrator groups, the account of the run counts only if

- it is root, or
- it is a member of an administrator group that stays, or
- it is a local account and a member of none of the removed groups: its rights come from elsewhere, for example a rule of its own.

A member of a removed group only may also have a rule of its own. That is not read, so it does not count. Nor does an account
of LDAP or SSSD, whose groups are not known. Two things came up on the way:

- When the group stands before the user, apply no longer found the group and accepted what plan refuses. The run now keeps
  the administrator groups it removed. The refusal comes after the group is gone then; plan shows it before.
- `gid` declared with the present value was read as a change. It is none, so the members count.

The fake target can now stand for a run over SSH and for `sudo sinter` (`ssh_login`, `sudo_uid`). So the protection of the
account in `SUDO_UID` has tests: expiry both ways, lock, `groups_absent`, `state: absent`, and the fence of
`password_hash`. The value goes through the same parsing as the environment variable; the reading of the environment
itself is not covered by them. Each new test was seen to fail without the protection it is for (`r2/e/review`).

## 3. sudoers on Ubuntu 26.04

### 3.1 The cause

Ubuntu 26.04 uses sudo-rs 0.2.13 as `sudo` and `visudo`; the original sudo 1.9.17p2 is installed beside it as `sudo.ws`
and `visudo.ws`. The two accept different content. This is a difference of the OS, not a defect of the check. The
official v1.24.0 behaves the same there, but names no cause.

What R1 found was a file without a newline at its end (`missing line terminator at end of file`), and not the continued
line, as `r1-d.md` says: a continued line is accepted. Our test joined both in one case. It matters for the
product, because `content: "…"` without `\n` is easy to write.

Measured with both checkers, on 85 small files (47 are refused by sudo-rs only, 5 by both):

| Content | sudo-rs | original |
|---|---|---|
| users, groups, `NOPASSWD:`, aliases, continued lines, `CWD=`, `Defaults` for `env_reset`, `secure_path`, `env_keep`, `env_delete`, `use_pty`, `timestamp_timeout`, `passwd_tries`, `lecture`, `mail_badpass`, `targetpw`, `rootpw`, `noexec`, `setenv`, `umask`, `editor` and others | accepted | accepted |
| no newline at the end, CR LF line ends, not UTF-8 | refused | accepted |
| `Defaults` for `logfile`, `log_input`, `log_output`, `requiretty`, `syslog`, `mailto`, `badpass_message`, `passprompt`, `timestamp_type`, `tty_tickets`, `runas_default`, `runaspw`, `closefrom`, `env_file`, `exempt_group`, `lecture_file`, `iolog_dir`, `set_home` and others | refused | accepted |
| wildcards inside the arguments, regular expressions, digests, netgroups, hosts by IPv4 address, `LOG_OUTPUT:`, `MAIL:`, `INTERCEPT:`, `TIMEOUT=`, `NOTBEFORE=`, `ROLE=`, `@includedir` of a missing directory | refused | accepted |
| broken rules, unknown settings | refused | refused |

`update-alternatives --set sudo /usr/bin/sudo.ws` switches `visudo` too, so `/usr/sbin/visudo` always belongs to the
sudo in use. sudo-rs reads `/etc/sudoers-rs` in the place of `/etc/sudoers` when it exists; Sinter does not look
at it (documented).

### 3.2 What was done

- The check stays as it is, in every place, and no other `visudo` is tried in its place: the one in `/usr/sbin` belongs
  to the sudo in use.
- A refusal by sudo-rs gets its reason in words of Sinter: `SUDO_RS` and `SUDO_ONLY_SETTINGS` in `src/fsaccess.rs`,
  used by apply and, handed to `src/fsaccess.sh`, by the check of `backup restore`. A setting is named only when it is
  in the fixed list; other words of the file are never repeated. The table is used only for what `visudo` says: the
  first form of the script also searched the words of `sshd` and of the sudo access check (found by the review). Without a known cause the message is as before.
- The test `the_real_check_judges…` said that a file without a final newline is accepted. It now expects a refusal with
  this reason where `visudo` is that of sudo-rs, and acceptance elsewhere; the continued line is a case of its own and
  must be accepted everywhere.

### 3.3 Judgement

Ordinary use of sudoers is possible on Ubuntu 26.04 as a supported OS. Shown with the effect: a drop-in for a group (root
with the password, not without), `NOPASSWD` for single commands (those yes, others no), `Defaults` that take effect,
change with a backup and restore. A broken file is never put in place, and over SSH a restore that takes sudo from the
connecting account is put back. Content that only the original sudo knows is refused with its reason; who needs it
switches the host to `sudo.ws`, where the same recipe then works (shown with `logfile`).

## 4. Results on Linux

Scripts and outputs: `audit-artifacts/v1.25.0/r2/e/scripts`, `r2/vm/e-a` (Rocky Linux 9, Ubuntu 26.04), `r2/vm/e-b` (Rocky
Linux 10, Ubuntu 24.04). Accounts, sudoers and the choice of sudo were reset between the checks and compared with the
saved state (`RESET OK` each time).

| Check | Rocky 9 | Rocky 10 | Ubuntu 24.04 | Ubuntu 26.04 |
|---|---|---|---|---|
| `agingcheck.py` (`expire_date`: both ways, protected accounts, login and sudo) | pass | pass | pass | pass |
| `expirecheck.py` (that of R1, for `expires`) | pass | pass | pass | pass |
| `sudocheck.py` (ordinary use, refusals, backup and restore) | pass | pass | pass | pass |
| `ownaccess.sh` (restore over SSH that would take the own sudo) | pass | pass | pass | pass |
| `roundtrip.sh` (encrypted collection, restore-recipe, apply: expired stays expired) | pass | pass | pass | not run: collection with `--sudo` is refused there |
| `tests/access_files.rs` as root, with the real `visudo` | 4 of 4 | 4 of 4 | 4 of 4 | 4 of 4 |

Observed: with `max_days` + `inactive_days` in the past every OS refuses the SSH login. sudo with
`NOPASSWD` goes on working on Rocky Linux 9 and 10 and is refused on Ubuntu 24.04 and 26.04.

Failed steps on the way in job e-a. None was a defect of the product:

| Step | Cause |
|---|---|
| `checks`, `checks2` | errors of the check scripts: a named store whose parent did not exist; then the wrong store path for the broken copy; `password_locked` expected to be refused for an account the cloud image had already locked; the reason expected in `apply`, where a sensitive resource shows `<redacted>` (`plan` shows it); sudo with `NOPASSWD` expected to be refused by `inactive_days` |
| `own`, `own2` | errors of the script: a glob the user may not expand; the store of a local run in the place of that of an SSH run |
| `roundtrip`, `roundtrip2` | errors of the script: host given without `-H`; no terminal for the question of the collection |

In `explore`, the part with v1.24.0 stopped because `attr` was missing; `v124` repeated it.

## 5. NOT VERIFIED

- RHEL and AlmaLinux, Rocky Linux 8, aarch64.
- Hosts with LDAP or SSSD: only the double of the tests has such accounts.
- Later versions of sudo-rs. When its words change, the message falls back to the one without a cause; the verdict does
  not change.
- An own account that expires, over SSH, as the only other administrator: tests with the fake target only. The same
  for an earlier recipe of a bundle. A new administrator that an earlier recipe of the bundle would create does not
  count in plan, as in R1: apply the recipes one after the other.
- The changes of §2.3 and of `tool` in `src/fsaccess.sh` after the review: tests on macOS only (fake target, and the function
  of the script with fake programs), not on a Linux host.
- The changed value in `acceptance-target.sh` (a future day in the place of 20800, which is past now) ran only in the
  Python tests of the harness, not on a host.

## 6. Hand-over

- **Changed behaviour** to name in the release notes: a past `expire_date` is refused.
- The harness has a new checksum of `acceptance-target.sh`.
- `r1-d.md` names the continued line as the cause; §3.1 corrects it.
- Decision for the Owner, not needed for this work: should the last administrator also be protected against
  `password_locked`, `shell`, `groups_absent` and `state: absent`? It would be a new promise and would refuse recipes that
  work today.
