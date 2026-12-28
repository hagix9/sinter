# v1.25.0 R1 track E: account expiry, SELinux file contexts and ports

Approved by the Owner as missing features (`ansible-convert.md` §5, numbers 4 and 3). This file is the
design; the state, test results and open points are in `r1-e.md`.

## 1. Account expiry: `expires` of `user`

### 1.1 What exists and what is missing

`password_aging.expire_date` (v1.18.0, without a password hash since v1.22.0) already sets field 8 of the
shadow record. It takes a day number, not a date, is a literal, belongs to a group of password fields, and
neither asks whether the day is past nor whether an administrator is left. An administrator who wants "this
account ends on 31 March" has no direct way. So `user` gets one more option; no new type.

### 1.2 Declaration

| Value | Meaning |
|---|---|
| `expires: 2027-04-01` | From this day, 00:00 UTC, the account cannot be used. The last usable day is the one before. |
| `expires: never` | The account has no expiry date (field 8 is empty). |
| `expires: expired` | The account cannot be used now. Satisfied by any expiry date that is not in the future; otherwise day 1 (1970-01-02) is set, as `chage -E 1` in the expiry fence. |

- The value may be an expression, like the other options of `user`; it is checked again after evaluation.
- It is the account's expiry, not the password's: an expired password can be changed at login, an expired
  account cannot be used by password, SSH key, `su` or `sudo` until the date is moved (on the RHEL family `su` by root still
  works: its PAM rules let root through; measured).
- The day is the number of days since 1970-01-01 in UTC, which is how PAM and shadow-utils compare it. The
  number is given to `chage -E`, so neither locale nor time zone of the host or controller takes part.
- `expires` with `state: absent`, or together with a `password_aging` that names `expire_date`, is a load
  error: two options would set the same field. It can be combined with everything else, also with
  `password_hash`; under the expiry fence the fence ends with this date.
- Not named: not managed, not audited.

### 1.3 Reading and changing

- Read: `getent -s files shadow NAME`, as root, in memory. The password field is dropped and never shown. A
  record that is missing, unreadable or not in the form of shadow(5) is an error, never "no change".
- Local accounts only. An account that only a directory service provides is refused, as for every other option.
- Change: `chage -E <day|-1> -- NAME`, last of all changes to the account, then the record is read again.
- Same measured platforms as `password_locked` and `password_aging`.
- `plan`, `apply` and `audit` show the dimension `expires` with dates (`never`, `2027-04-01`).

### 1.4 Protection against locking out

From R2 the same check also decides for `password_aging.expire_date`, and it is stricter in some points: `r2-e.md`.

Checked in plan and in apply, before any command, and only when the expiry would change to a date (removing an
expiry cannot lock anybody out). None of these has an override; each message names the other way.

1. **root and the accounts of the run**: uid 0, the account the run executes as, the SSH login account (by name
   and by uid), and for a local run started with `sudo` the account that called it (`SUDO_UID`). An SSH login
   account whose uid cannot be determined refuses too.
2. **The last usable administrator.** A run over SSH, or a local run through `sudo`, has shown that its own account
   can administer the host, and rule 1 keeps that account. What is left is a local run as root without `sudo`
   (console, timer, runner). There, an account that is a member of `sudo`, `wheel` or `admin` gets a date only if
   root has a usable password, or another member of these groups stays usable longer: local, a login shell, a
   password that is not locked, no earlier or equal expiry on the host or declared in the same recipe, and not
   removed or locked by the same recipe, which also gives it no `password_hash`, `group`, `groups_absent` or shell
   without login (what these leave is not known). Rights given to single accounts in sudoers files are not
   looked at.
3. **A date that is not in the future** on the host's clock is refused unless the host already has exactly this
   date (so a recipe stays valid after the day has come). Who means it writes `expires: expired`. A clock that
   cannot be read refuses the change.

### 1.5 Not through the tunnel or MCP

As `password_locked` and `password_aging`: refused through the tunnel, applied on the terminal. MCP manifests
with one of the three are refused too: the documented boundary is that no MCP tool reads `shadow`. For
`password_locked` and `password_aging` without a hash the documentation said so since v1.22.0, but the code did
not refuse them (found in this work; with a profile that has sudo, plan and audit read the record in memory and
showed the lock and the aging fields, never the hash).

## 2. SELinux: file context rules and ports

### 2.1 What was observed first (Rocky Linux 9 and 10, enforcing, 2026-12-26)

policycoreutils 3.6 and 3.11 behave the same in everything used here:

- `semanage port -a` / `fcontext -a` on something that is already defined does not fail: it says "already
  defined, modifying instead" and writes a local rule that covers the policy's own one. So `semanage` protects
  nothing here; Sinter must decide before it calls it.
- Local rules are in `ports.local` and `file_contexts.local` of the policy store
  (`/var/lib/selinux/<type>/active`, root only), one per line. A rule of the policy cannot be deleted.
- Local port ranges that overlap are refused by libsemanage. A type that is no port or file type is refused.
- `semanage port -l` changes no rule; it opens the lock file of the store (its time changes), nothing else.
- `restorecon -R -n -v` changes nothing and prints one line per file; without `-F` only the type counts; a link is
  labelled itself and never followed, also as the argument; `-x` stays on the file system.
- A change takes 2 to 3 seconds on an idle small VM.

### 2.2 Two types

No existing option fits: a file context rule is a pattern over paths that need not exist, and a port belongs to
no resource. `file.selinux_relabel` (§10.1 of v1.16.0) only compares. So there are two small core types beside
`selinux_boolean`, with its preconditions and its reading of the store.

```yaml
- id: web-label
  type: selinux_fcontext
  with: { target: "/srv/web(/.*)?", setype: httpd_sys_content_t, relabel: true }
- id: web-port
  type: selinux_port
  with: { port: 28080, protocol: tcp, setype: http_port_t }
```

| `selinux_fcontext` | |
|---|---|
| `target` | pattern as `semanage fcontext` takes it; static; one resource per target and `file_type` |
| `setype` | SELinux type; required for `present`, refused for `absent` |
| `file_type` | `any` (default), `file`, `directory`, `link`, `socket`, `pipe`, `char`, `block` |
| `relabel` | default `false`; `true` applies the policy's contexts to what exists at and below the fixed part of `target` |
| `state` | `present`, `absent` (removes the local rule) |

| `selinux_port` | |
|---|---|
| `port` | `28080` or `"28100-28110"`; static; one resource per protocol and port |
| `protocol` | `tcp` (default) or `udp` |
| `setype`, `state` | as above |

### 2.3 What counts as declared, and conflicts

The policy's own rules are never changed, and never covered silently:

| Found | `present` | `absent` |
|---|---|---|
| local rule for exactly this target / port, same type | nothing to do | removed (`-d`) |
| local rule for exactly this, other type | changed (`-m`), shown as old -> new | removed (`-d`) |
| no local rule, the policy gives the same type | nothing to do, and a note that the policy itself says so | nothing to do; the policy's rule stays |
| no local rule, the policy has a rule for exactly this target with another type | refused | nothing to do; the policy's rule stays |
| a local rule is there or is to be set, and it would cover rules of the policy (below) | refused | removed |
| no local rule, the policy gives the port to another type | refused: use another port | nothing to do |
| the port is only in a default range (`reserved_port_t`, `hi_reserved_port_t`, `unreserved_port_t`, `ephemeral_port_t`) | added (`-a`) | nothing to do |
| a local range that overlaps but is not the same | refused, names it | refused |

Refusing where `semanage` and Ansible would override (for example `http_port_t` on 8080, which the policy gives
to `http_cache_port_t`) is the careful choice: the override takes the port away from the domains that may use
only the other type. An explicit option for it is an Owner decision (`r1-e.md`).

**What a local file rule covers** (review finding M-2; measured with libselinux 3.6 and 3.11, job `e-prec`). The rule
read last wins, local rules are read last, and being more specific counts for nothing; only a rule without any
wildcard wins against a pattern. With a local `/home/pt(/.*)?` the type of `.ssh` changed, and after the relabel key
login failed under enforcing. With `/etc(/.*)?` the types of `shadow` and of the host keys of `sshd` changed. The
first version compared only identical targets. Now, for `present`, whether the rule is there or to be set:

1. At load: a target that reaches a protected directory (`.ssh`, `/etc/ssh`, `/etc/pam.d`, `/etc/security`,
   `/etc/systemd`, `/usr/lib/systemd`, `/boot`) or a whole tree of the OS is refused.
2. On the host: the home of a local account with a login shell or a `.ssh` directory is refused.
3. Every rule of `file_contexts` and `file_contexts.homedirs` of another type (and a file type in common) is
   compared by following the pattern along the path. If it is for something in the target: refused, with the number
   and one example. A form that is not compared counts as such a rule. A `.` of the target is read twice, as a dot
   and as any one character including `/`, as SELinux does (review finding L-5); an overlap that only the second
   reading has is refused with the hint to write `\.`.
4. A rule with a wildcard above the target that names nothing in it for certain (`/srv/([^/]*/)?ftp(/.*)?`,
   `/opt/(.*/)?bin(/.*)?`) gives way, with a note. **Why not refused:** in the real policies of Rocky Linux 9 and 10
   such rules reach every directory below `/srv` (7) and `/opt` (about 20), so `/srv/www(/.*)?` and
   `/opt/app/data(/.*)?` would be impossible, while point 3 finds none for them. A rule for just the name the
   target ends in (`/srv/([^/]*/)?www(/.*)?` for `/srv/www`) refuses. The exception are the rules for home
   directories, which have this form (`/home/[^/]+/\.ssh(/.*)?`) and decide about logins: they refuse. They also
   protect accounts that only a directory service knows.

Among local rules the last one set wins too; Sinter does not check that (the page says: general target first).

A `target` below an equivalence (`/run` on EL 9, `/var/run` on EL 10, `/usr/lib64`) is refused with the path to
write instead: a rule there would never apply (on EL 9 `semanage` accepts some of them).

### 2.4 Bounds

- `target` begins with at least one fixed directory; no `|` outside parentheses, no `.`/`..`, no space; not below
  `/etc/selinux`, `/var/lib/selinux`, `/proc`, `/sys`, `/dev`.
- `relabel` walks one tree: the fixed part of `target`, at least two levels deep and none of the large trees of
  the OS (`/var/lib`, `/usr/bin`, ...). If that path is a symlink, or a parent of it is refused by the parent
  check, nothing runs. `restorecon -R -x` follows no link and leaves no file system.
- `relabel` compares and sets what the whole policy says for that tree, not only this rule. Types the policy lists
  as customizable (for example `container_file_t`) stay, as with `restorecon` by hand.
- Over SSH a local rule of type `ssh_port_t` is neither removed nor changed to another type: `sshd` could not bind
  its port at the next start. Change it in a local run.

### 2.5 The state of SELinux

Told apart, before anything else: no SELinux on this host (`getenforce` missing: Ubuntu), SELinux disabled,
state not readable, tools missing (`semanage`: package `policycoreutils-python-utils`; `restorecon`:
`policycoreutils`). All are errors, never "no change". Permissive is accepted, and plan and apply say that the
rule is set but not enforced now. Sinter never changes the mode.

### 2.6 Reading, changing, checking

Read: `/etc/selinux/config`, `semanage.conf`, the two `.local` files, `file_contexts.subs*`, matching lines of
`file_contexts` (`grep -F`), `semanage port -l -n`, `restorecon -R -x -n -v PATH`. Root is needed for the store;
plan and audit without it are refused. Change: `semanage` (300 s), then `restorecon -R -x -v` (900 s) when files
differ. Then everything is read again; an exit code alone is never success. If the relabel fails after the rule
was set, the result says so and the next apply finishes it.

### 2.7 Files that Sinter writes

Replaced in R2 by `r2-files.md`: a new object gets the type of the policy. The text below is the state of R1.

A new file takes the type of its directory, and a replaced file keeps its label; Sinter runs no `restorecon` on its
own (unchanged). So: `directory`, then `selinux_fcontext` with `relabel` (`depends_on` the directory), then the
files. Files written before are corrected by the relabel, files written after inherit the right type.

### 2.8 Not through the tunnel or MCP

Like `selinux_boolean`: a rule can widen what a confined service may use.
