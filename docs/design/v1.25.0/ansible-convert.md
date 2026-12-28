# v1.25.0 Track C: Ansible conversion as a way to find missing features

State: implemented, tested on macOS, and compared with Ansible on Rocky Linux 9
and Ubuntu 24.04 in development R1 (section 8).

- Ledger: `release/ansible-cases.json` (174 cases, 62 causes)
- Overview, generated: [ansible-cases.md](ansible-cases.md)
- Rules of the converter: [../v1.22.0/ansible-convert.md](../v1.22.0/ansible-convert.md)

## 1. Purpose

Sinter does not become a second Ansible. But nobody should have to turn Sinter
down because a usual configuration goal cannot be reached. The converter shows
where that happens: each case is a real task from an official source, with the
goal in our own words, what Sinter can do for it today, and the cause when it
does not convert. The number of modules or the syntax covered is not a target.

## 2. Sources

Read on 2026-12-26 from shallow clones, as text; nothing of them was executed.
The commits are in the ledger.

| Source | Cases | Licence |
|---|---|---|
| ansible/ansible (module examples) | 77 | GPL-3.0-or-later |
| ansible-collections/community.general (module examples) | 38 | GPL-3.0-or-later |
| ansible-collections/ansible.posix (module examples) | 29 | GPL-3.0-or-later |
| ansible/ansible-examples (whole playbooks and roles) | 24 | CC BY 3.0 per example, exceptions at the case |
| ansible/ansible-documentation (playbook guide) | 6 | GPL-3.0-or-later |

`community.general` is hosted in the official collections organisation but
maintained by the community. The cases are chosen for spread over 16 areas.
They are not a sample of what people run, so the figures say where gaps are, not
what share of playbooks in use converts. ansible-examples is from 2020 and
older; its style (`key=value`, `with_items`) weighs more here than today.

No third-party text is in the repository: only URL, commit, licence, path and
lines. Every fixture in `tests/fixtures/ansible/` is our own.

## 3. Figures

An audit found (IA-02) that `file-remove-tree` counted as fully converted
although Sinter refuses to remove a directory. Since R1 the ledger keeps four
questions apart, and only a case with levels 2 and 3 counts as completely
converted. The converter itself reports level 1 and 2 (`summary.levels`) and says
`not_checked` for the others.

| 169 cases, as before | Before v1.25.0 work | Before R1 | Now |
|---|---|---|---|
| 1. Every task gave output (syntax) | – | – | 47 |
| 2. Every task with the same meaning | 17 | 21 | 20 |
| 3. The recipe alone reaches the goal | – | – | 36 |
| 4. Confirmed on a real Linux host | 0 | 0 | 35 |
| Completely converted (2 and 3) | – | – (20 named) | 18 |
| Partly converted / not converted | 23 / 129 | 40 / 108 | 48 / 101 |
| Tasks and handlers converted / partial / not | 44 / 16 / 284 | 111 / 23 / 210 | 112 / 36 / 196 |

With the five firewalld cases added in R1 (174): levels 48, 20, 37 and 36; tasks
112 / 37 / 200. The counts of level 2 fell although the converter can do more,
because removals became partial. Ten cases ran on Linux without reaching their goal
(eleven after section 3.1).

| Goal reached with Sinter today (judged per goal, by hand) | Cases |
|---|---|
| yes | 108 |
| partly | 41 |
| no | 25 |

This is a judgement from the documentation and the code. In 17 of the cases
that the converter does not cover, a recipe of our own reached the goal on
Linux (section 8.4).

- **Missing in Sinter (class A): 54 cases.** See section 5.
- Only the converter is missing (B): 12. Possible in another form (C): 32. A
  simpler or safer way in Sinter (D): 50. Specific to Ansible (E): 5. Not supported
  on purpose (F): 3. Not judged (G): 0.

### 3.1 After the conversion to the new features of R1

The columns above are from before this step. All 174 cases were converted again
after tracks E and F were merged:

| 174 cases | Before this step | Now |
|---|---|---|
| 1. Every task gave output | 48 | 50 |
| 2. Every task with the same meaning | 20 | 20 |
| 3. The recipe alone reaches the goal | 37 | 38 |
| 4. Confirmed on a real Linux host | 36 | 37 |
| Completely converted (2 and 3) | 18 | 18 |
| Tasks and handlers converted / partial / not | 112 / 37 / 200 | 112 / 39 / 198 |
| By hand: yes / partly / no | 102 / 44 / 28 | 108 / 41 / 25 |

Only `sel-fcontext` and `sel-port` changed their result. The gain in converted
official cases is small, because the examples of Ansible use `http`, no digest, a zip
file or a date in 2015. One judgement was wrong before: the age of a password
(`user-password-age`) could be declared by hand since v1.22.0 (`password_aging`).

In development R2 the password age was added to the converter, and eight recipes by hand were
written and run: the figures and the reasons are in [r2-ansible.md](r2-ansible.md).

## 4. What was improved

| Improvement | Status given | Cases |
|---|---|---|
| Arguments written as `key=value` | converted | 14 |
| `copy` and `template` into a directory | converted | 3 |
| Conditions on distribution and major version, `or` | converted | 2 |
| Blocks that only group tasks | as their tasks | 2 |
| Symbolic modes that name all classes | converted | 2 |
| The `sudoers` module, as a checked file | converted | 2 |
| `lineinfile` with `^KEY=` or `^KEY ` | partial | 2 |
| Unquoted IPv4 addresses and versions are texts | converted | 2 |
| Hints that name the existing way (mount, packet filter, cron, limits, …) | report only | – |

Fixtures 17 (accepted forms) and 18 (30 refused items) cover them. The rules are
in sections 4.5 to 4.8 and 5.22 of the converter design.

Three expectations of older tests changed because the rule was extended, not to
get a pass: `^KEY=` was refused and is now partial; `or`, `ansible_distribution`
and `key=value` were refused and are now converted; `u=rw,g=r,o=r` was refused
and is now converted.

Added in development R1:

| Improvement | Status given | Cases |
|---|---|---|
| `file` with `state: absent`: the kind of the path is not known, or is a directory (IA-02) | partial, or not converted | 2 counted lower |
| A package removal: Sinter stops when another package depends on it | partial | 1 counted lower |
| A new file outside `/etc`: its SELinux type could differ | partial in R1; the remark is gone since R2, because the engine sets the type | own playbook 13: lower in R1, converted again |
| Removal of an account with its home, or of a kernel setting: the report says what stays | partial, as before | 2 |
| A service depends on the packages before it, so `plan` works on a new host | – | every recipe with both |
| `--firewalld-plugin` for `ansible.posix.firewalld` | converted or partial; runtime-only rules not converted | 14 |
| `listen`, and `notify` with a loop item | converted | 2 |
| `expires` of `user` | converted; a day that has passed is not | 1, by hand |
| `sefcontext`; `restorecon` of exactly its tree right after it | partial | 1 |
| `seport` | partial | 1 |
| `get_url` with `https` and a SHA-256 in the task | converted, or partial | 0; own fixture 19 |
| `get_url` otherwise, `unarchive`: what to write | report only | 7 |
| `parents_not_created` only where Ansible really creates the parent | note removed elsewhere | – |

## 5. Proposals for missing features, in order of value

Done in R1 and no longer open: the download and unpacking of 1, the contexts and
ports of 3, the expiry of 4; in R2 the policy type for a new file. Still missing there: packages
from an address, the SELinux mode. Each of the others needs a decision of the Owner and its own
design. "Cases" counts every case that the cause touches.

| # | Proposal | Goal | Cases | Frequency | Safety | Effort |
|---|---|---|---|---|---|---|
| 1 | `download` with a required checksum and a size limit, then `archive` (unpack) | Install software that is not packaged | 11 + 6 | high | medium: network and unpacking are a new trust boundary | large |
| 2 | Package updates: an explicit step that shows the transaction first | Pending updates, newest version | 6 | high | medium: changes more than it names | medium |
| 3 | SELinux: file contexts and ports (done in R1), the policy type for a new file (done in R2), later the mode without `disabled` | Services in other directories or on other ports | 4 | high on RHEL | medium | medium |
| 4 | `user`: expiry of the account and password age | Accounts that end, password rules | 2 | medium | high: a few fields of one record | small |
| 5 | `mount` with its own design | Data disks, NFS | 4 (class C) | high | medium: a wrong entry can stop the boot | medium |
| 6 | `directory`: bounded recursive owner and mode, later removal of a tree | Application directories | 6 | high | low: easy to destroy data | medium |
| 7 | `postgresql_database`, a MySQL role | Database for an application | 6 | high | medium: passwords | medium each |
| 8 | `package`: a version | Fixed versions | 2 | medium | medium: downgrades | medium |
| 9 | firewalld plugin: masquerade, forwarding, ICMP blocks, zone target, rich rules | Gateways, limited access | 6 | medium | medium | small to medium |
| 10 | `git` checkout at an exact commit | Application from a repository | 2 | high | low: keys, hooks, local changes | large |

`mount` is class C because a systemd `.mount` unit written with `file` and
started with `service` reaches the goal today. That form is less known, so it is
in the list. Conditions for several of these are already in DESIGN 56.2 and
FR-022.

Lower value or a poor fit: package groups and files, pip/npm/snap, partitions
and volume groups, bonds and bridges, locale generation, ACLs, alternatives,
debconf, units of a user, hardware clock, key pairs made on the host. The
overview gives the reason and the way that exists for each.

The policy type for a new file (3) was recommended first, because it was the one difference
seen to break a service; it is done in R2. The order of what is left: [r2-ansible.md](r2-ansible.md), 4.5.

## 6. Owner decisions open

1. **firewalld in converted recipes.** Decided by the Owner: only with an
   explicit option. Implemented as `--firewalld-plugin` (section 5.23 of the
   converter design); it refuses when the plugin is not installed.
2. **Roles, static imports, several plays.** It decides whether real projects
   convert, and it reads more files of the controller. Recommended: a design
   first, with the limits of today's `src` lookup.
3. **Public keys read from files** (`lookup('file', '….pub')`, 3 cases). It
   reads a controller file named by the playbook. Recommended: only a `.pub` file
   below the playbook directory whose content is a public key.
4. **`^KEY=` as partial.** Implemented as recommended; easy to turn back to a
   refusal in `key_regexp`.
5. The order of the proposals in section 5.

## 7. Keeping the ledger

```
python3 release/ansible_cases.py --check
python3 release/ansible_cases.py --write
python3 release/ansible_cases.py --measure --sources DIR --sinter BIN --tmp DIR --record now
```

`--check` looks at the form, the references and whether the overview is current;
`release/tests/test_ansible_cases.py` runs it. `--measure` converts and validates
every case from local clones named like the sources (`DIR/ansible`,
`DIR/ansible.posix`, …) at the recorded commits; it uses no network. A new case
gets an entry, a cause (an existing one if it fits) and `--write`. A cause that is
done keeps its cases, so the weight of past gaps stays visible.

## 8. Comparison on real Linux

### 8.1 How

Two new KVM guests of one image per run, `S` for Sinter and `A` for Ansible, for
Rocky Linux 9 (SELinux enforcing) and Ubuntu 24.04. Same cases, same order, same
setup before each case. The recipes were converted on the Mac; the tasks that the converter left out
were also taken out of the playbook, so both tools have the same goal.
Both tools ran inside the guest over SSH to 127.0.0.1, with sudo.

- Sinter: engine built in a Rocky Linux 9 guest from a commit whose engine is the
  same as this branch's; only the converter differs.
- Ansible: ansible-core 2.21.7, package `ansible` 14.7.0, ansible.posix 2.2.2,
  community.general 13.5.2, from PyPI.

A script read the state before and after on both guests: type, owner, group, mode,
SELinux label and SHA-256 of the files below `/etc`, `/srv` and `/home`, packages,
units, accounts, kernel settings, SELinux booleans and firewalld zones. Then:
second run, `audit`, the other tool's check mode, and for six cases a damaged
state and its repair.

### 8.2 The seven playbooks

| Playbook | System | Same state | Second run | `audit` | Damage found and repaired |
|---|---|---|---|---|---|
| 01 base server | both | yes, see below | no change, both | compliant | yes |
| 12 templates, keys (8 converted, 1 partial of 20) | both | yes, see below | no change, both | compliant | not tried |
| 13 web | Ubuntu 24.04 | yes | no change, both | compliant | yes |
| 13 web | Rocky Linux 9 | **no: SELinux type of the page** | no change, both | compliant | yes |
| 13 web, firewall rule with the plugin | Rocky Linux 9 | yes | no change, both | compliant | yes |
| 14 chrony | both | yes, see below | no change, both | compliant | yes |
| 15 users | both | yes | no change, both | compliant | yes |
| 16 kernel settings | both | same values, other file | no change, both | compliant | yes |
| 17 task forms | Rocky Linux 9 | yes, after one package name was changed | no change, both | compliant | not tried |

On Ubuntu the package module and the paths of chrony were changed in the
playbooks, on Rocky Linux the package module of 13. 17 is written for the RHEL family.

Differences that are left, and why each is accepted:

| Difference | Reason |
|---|---|
| SELinux user `unconfined_u` instead of `system_u` | The type is the same; targeted policy does not use the user. |
| Sysctl values in `/etc/sysctl.d/90-sinter-*.conf` instead of `/etc/sysctl.conf` | Named in the report (partial). |
| INI file `key = value` formatted differently | Same settings. Ansible's check mode would rewrite the line. |
| A public key without a comment: Ansible writes a space after it | Same key. If Ansible ran first, Sinter adds a second line for it; the note `authorized_key_exact_line` says so. |
| `.ssh` that existed keeps its group; Ansible sets the group of the user | Mode 0700, so it has no effect. |
| A link in a directory of another account belongs to that account | Sinter works there as that account. |
| `/etc/timezone` is written by Ansible only (Ubuntu) | `/etc/localtime` is the same. |

### 8.3 What it found

1. **Playbook 13 on Rocky Linux 9 did not reach its goal.** The page below
   `/srv/www` kept the SELinux type of its directory (`var_t`) and nginx answered
   403; after Ansible it answered 200. `audit` said compliant, because it compares a label only where
   the recipe asks for it. The converter had called the task converted
   without a word. It is now partial, and the report names the repair (`selinux_relabel: true` and one `restorecon` command; tried on the same guest: 403 before, 200 after).
   On Ubuntu both answered 200.
   **R2:** with the engine that gives new files the type of the policy the same playbook answered 200 on
   Rocky Linux 9 too, with both tools, and it is converted without a remark ([r2-ansible.md](r2-ansible.md), section 5).
2. `plan` of a converted recipe failed on a new host, because a service did not
   depend on its package. Corrected; `plan` then worked in the repeated runs.
   `ansible-playbook --check` stops there for the same reason (playbooks 01, 12, 13,
   14 on Ubuntu, 15 and 17).
3. `httpd` could not be removed, because `mod_http2` depends on it. Such a task is
   now partial. With `mod_http2` removed first, both tools end in the same state.
4. `dnf-utils` in our playbook 17 is only another name of `yum-utils`. Sinter stops and
   says which name to write; Ansible accepts it.
5. A run that stops after a change with a notify: in the corrected second run Sinter
   made up for the owed restart, Ansible did not.
6. Refusals: a broken sudoers rule was refused by both, and the old file stayed. A directory or a
   link at the path of a file removal: Sinter stopped, Ansible removed it. A
   missing parent directory, an unknown package and an unknown service: both stopped.
7. A firewalld task without `immediate: true` changes only the permanent rules
   with Ansible; Sinter changes the running ones too (named in the report).
   Sinter refused to close a port until the run declared how the host is reached.

Faults of the test itself, corrected and run again: the first Ubuntu run had no
host in the groups of three playbooks, so Ansible did nothing there; an nginx left from playbook 13 held port
80 in three later cases; two recipes of our own were wrong.

### 8.4 Official cases and recipes by hand

46 official cases ran, 36 reached their goal, 10 did not; the ledger gives the
reason for each. Seventeen goals without a complete conversion were reached with a recipe written
by hand, each with a probe of the effect: bind mount and mount by UUID (a disk image, no
reboot), `nftables`, `/etc/cron.d`, a timer, limits, `known_hosts`, SSH client, git,
logrotate, a `Match` block, one exclusive key, holding a package (dnf, dpkg), an APT source, an
Apache module, DNS servers of a connection.

### 8.5 Work and time

Of the seven playbooks, five need no work beyond reading the report on Rocky Linux 9 (14, 15, 16,
01, and 17 after one name). 13 needs the label, and the firewall option or a line by hand. 12
has eleven tasks that the user has to write or leave out; most of them are there to
test refusals.

Time in seconds, one guest each, for orientation only (a development build; the
guests shared a busy host; package downloads are in the first run):

| Playbook | Rocky Linux 9: first run S / A | second run S / A | Ubuntu 24.04: first run S / A | second run S / A |
|---|---|---|---|---|
| 01 | 17.3 / 14.8 | 2.4 / 11.9 | 11.1 / 26.4 | 1.0 / 23.3 |
| 12 | 18.9 / 7.4 | 3.6 / 6.0 | 13.4 / 35.8 | 2.7 / 15.7 |
| 13 | 17.4 / 10.3 | 2.7 / 6.5 | 12.6 / 13.0 | 0.9 / 5.4 |
| 14 | 4.2 / 4.6 | 0.9 / 4.3 | 14.2 / 21.3 | 0.9 / 5.6 |
| 15 | 7.7 / 4.4 | 2.3 / 4.1 | 6.3 / 6.0 | 1.3 / 5.4 |
| 16 | 7.3 / 5.6 | 1.7 / 4.8 | 4.7 / 5.4 | 0.8 / 5.4 |
| 17 | 22.5 / 15.8 | 2.1 / 10.3 | – | – |

The second run was shorter with Sinter in every case. The first run was longer
with Sinter in six of seven playbooks on Rocky Linux 9.

### 8.6 The conversion to the features of R1

One Rocky Linux 9 guest (job `cnew3`, SELinux enforcing), recipes of our own converted on the Mac:
accounts with an expiry, two file contexts with `restorecon`, ports, removal of a rule and of a
port, and two downloads from an HTTPS test server in the guest with its own CA. For each:
Sinter, Sinter again, `audit`, Ansible; then everything undone, Ansible first, then
Sinter. ansible-core 2.21.7, community.general 13.5.2. The engine was the newest binary of
track E for accounts and SELinux and of track F for the download, not one of the merged tree.

- After Sinter, Ansible had nothing to do, and after Ansible, Sinter had nothing to do (the
  `restorecon` commands always count as changed). `audit`: compliant.
- One of 39 checks failed: after the download the SELinux user was `unconfined_u` with
  Sinter and `system_u` with Ansible. The type is the same; this is the accepted
  difference of 8.2.
- The named differences are real: port 8080 and `/var/lib/pgsql(/.*)?` were refused by Sinter
  without a change, and covered by Ansible.
- `sel-port` reached its goal: `httpd` could not listen on 8888 before, and could after.
  `sel-fcontext`: the file that existed kept `var_t` with both tools.
- A server with an unknown CA was refused; with the file in place nothing was downloaded.

Two earlier jobs (`cnew`, `cnew2`) created a guest and ran nothing in it: an engine
binary had been renamed or replaced in between.

## 9. Not verified

- Other systems than Rocky Linux 9 and Ubuntu 24.04, and a remote host with a real
  network delay.
- Mounts, timers and packet filter over a reboot; NFS.
- The cases of the ledger with "not run". Their judgement is one reader's.
- Whether the types below `/etc` are the same for every path: only the compared
  files were.
- The converter is not fuzzed for the `key=value` reader; unit tests and fixture 18
  cover the refusals.
- The documentation site was not built in this worktree.
