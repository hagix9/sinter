---
title: user
description: Ensure a local Linux user exists (or is absent) with a declared id, primary group, shell, home record and supplementary groups.
---

**Purpose:** declare a **local** Linux user (`/etc/passwd`): present or
absent, and — only for the dimensions you name — its uid, primary group,
shell, home directory record and supplementary groups. Unnamed dimensions are
never changed and never audited.

## Synopsis

```yaml
- id: app_group
  type: group
  with:
    name: app
    gid: 990
    system: true

- id: app_user
  type: user
  depends_on: [app_group]
  with:
    name: app
    uid: 990
    group: app
    groups: [systemd-journal]
    shell: /usr/sbin/nologin
    home: /var/lib/app
    system: true

- id: app_state
  type: directory
  depends_on: [app_user]
  with:
    path: /var/lib/app
    owner: app
    group: app
    mode: "0750"
```

## Parameters

| Parameter | Required | Type | Default | Description |
|-----------|----------|------|---------|-------------|
| `name` | yes | string | — | User name. Static. `[A-Za-z_][A-Za-z0-9_.-]*`, at most 32 characters (a `.` inside a name such as `first.last` is accepted from v1.22.0; a name never starts with `.`). ASCII upper case is kept as written (never lowercased); `OpsAdmin` and `opsadmin` are different accounts. Whether the target OS accepts upper case is its own policy: Sinter reports the refusal and never adds `--badname`. |
| `state` | no | string | `present` | `present` or `absent`. |
| `uid` | no | integer | unmanaged | Required uid, 1–4294967294. Never `0`. |
| `group` | no | string | unmanaged | Primary group, **by name**. It must already exist (see Dependencies). |
| `groups` | no | list of strings | unmanaged | Supplementary groups, by name. **Additive**: the user is added to these, never removed from any group. May not repeat the primary group. |
| `groups_absent` | no | list of strings | unmanaged | *v1.19.0+.* Supplementary groups, by name, the user must **not** be a member of. Only these groups are removed (see [Removing supplementary groups](#removing-supplementary-groups)); `[]` removes nothing. May not repeat the primary group or a name in `groups`. |
| `shell` | no | string | unmanaged | Absolute path of the login shell (`/usr/sbin/nologin`). Not validated against `/etc/shells`. Same path rules as `home`. |
| `home` | no | string | unmanaged | Absolute path stored as the home directory. **Only the record is set**; nothing is created or moved. See [Path rules](#path-rules-for-home-and-shell). |
| `comment` | no | string | unmanaged | *v1.22.0+.* The GECOS field of `/etc/passwd` (`useradd -c` / `usermod -c`). Printable ASCII only (0x20–0x7e) without `:`, at most 255 bytes; commas (the usual GECOS sub-fields) and the empty string are allowed. Compared exactly. |
| `create_home` | no | boolean | `false` | Create the home directory (`useradd -m`). Create-time only. With `false`, `-M` is passed explicitly. |
| `system` | no | boolean | `false` | Create a system user (`useradd --system`). Create-time only; never audited or changed later. |
| `password_hash` | no | `{ secret: <path> }` | unmanaged | The password **hash** (not the password), kept as an encrypted secret. See [Password hash](#password-hash). |
| `password_locked` | no | boolean (literal) | unmanaged | *v1.18.0+.* `true`: the account ends locked; Sinter never unlocks an account. With `password_hash` see [Restore fields](/en/reference/recipe-format/#restore-fields-v1180); from v1.22.0 also without it, see [Lock and aging without `password_hash`](#lock-and-aging-without-password_hash). |
| `password_aging` | no | map | unmanaged | *v1.18.0+.* With `password_hash`: shadow fields 3–8 (`last_change`, `min_days`, `max_days`, `warn_days`, `inactive_days`, `expire_date`), applied under an expiry fence; only on Rocky Linux 10 on aarch64 and, from v1.20.0, Rocky Linux 9 / 10, AlmaLinux 9 / 10 and Ubuntu 24.04 / 26.04 on x86_64 and, from v1.21.1, Rocky Linux 8 and AlmaLinux 8 on x86_64 as SSH targets (8.10 measured; not RHEL 8) and, from v1.22.0, RHEL 9 / 10 on x86_64 (9.9 and 10.3 measured). See [Restore fields](/en/reference/recipe-format/#restore-fields-v1180). From v1.22.0 also without `password_hash`: one or more of fields 4–8, no fence; see [Lock and aging without `password_hash`](#lock-and-aging-without-password_hash). |
| `expires` | no | string | unmanaged | *v1.25.0+.* The day from which the **account** cannot be used: `YYYY-MM-DD`, `never`, or `expired` (unusable now). Not the expiry of the password. See [Account expiry](#account-expiry). |

Unknown fields are schema errors. There are no plaintext password, SSH key, `move_home`, `remove_home`, `force` or `non_unique` fields:
those are not part of this resource.

The `comment` rules exist because the value is stored in the colon-separated
`/etc/passwd` record and shown by tools that expect one line of ASCII. A
literal that breaks them is a schema error; an interpolated value is checked
after evaluation, before any command runs. Through the operate tunnel /
MCP, `comment` is allowed wherever the `user` is allowed (it grants nothing).

### Path rules for `home` and `shell`

Both are stored in a colon-separated `/etc/passwd` record, so the same rules
apply to each: an absolute path that is not `/` itself, with no empty, `.` or
`..` component, no repeated or trailing `/`, no NUL, and none of the characters
`:` or `,` or any control character. A literal that breaks the rules is a
schema error (`validate` fails). A value that uses `{{ }}` interpolation is
checked after it is evaluated, and an invalid result is an error before any
command runs. Neither case changes the account silently.

When a dimension is not declared, `useradd` applies the distribution default at
creation (for example a same-named private group when `group` is omitted; if a group of that name already exists, or a `group` dependency creates it, Sinter refuses and asks you to declare `group:`). Use
the [`directory`](/en/reference/resources/directory/) resource to manage the
home directory itself.

## Expected behavior

- **Local only.** The user is observed with `getent -s files passwd`. A user
  that only another identity source provides is an **error**; Sinter never
  creates a local user that would shadow it. The same holds for the groups
  named in `group`/`groups`.
- `present`, user missing → one `useradd`
  (`[--system] [-u uid] [-g group] [-G g1,g2] [-s shell] [-d home] [-c comment] (-m|-M) name`).
  Creating with a `uid` already used by another local user is refused.
- `present`, user exists → at most one `usermod`
  (`-g`, `-s`, `-d`, `-c`, and `-a -G` for the missing groups only). `-m` is never
  passed: **the home directory is not moved**.
- **A uid mismatch on an existing user is refused**, never repaired
  (`usermod -u` would not re-own files outside the home). `audit` reports
  `DRIFT` on `uid`.
- Supplementary membership in `groups` is **additive**: groups the user is
  already in, and groups you did not declare, are left alone. Exact membership
  is not supported. Removal happens only for the groups named in
  `groups_absent` (below).
- `absent`, user exists → `userdel name` **without** `-r` or `-f`. The home
  directory and mail spool are kept, files owned by the uid remain (the result
  says so; nothing searches the file system), and, if the distribution's
  `userdel` also removes the user's same-named private group, the result notes
  it. Refused for `root`, uid 0, the account this run executes as, and the
  account running or connecting the session. A user with running processes
  makes `userdel`/`usermod` fail and is reported as a failure.

## Removing supplementary groups

*v1.19.0+; removal, a second run without change and the audit were measured on
Ubuntu 24.04 / 26.04, Rocky Linux 9 / 10, RHEL 9 / 10 and AlmaLinux 9 / 10 (x86_64).* `groups_absent` names the supplementary groups the user must
not be a member of:

```yaml
- id: app_user
  type: user
  with:
    name: app
    groups: [app-readers]
    groups_absent: [legacy-admins]
```

- Only the listed groups are touched. `groups` keeps its additive meaning, and
  there is no "remove from every group": `groups_absent: []` is the same as not
  declaring it.
- For each listed group the user is a member of, one
  `/usr/bin/gpasswd -d USER GROUP` runs, before the `usermod` of the other
  dimensions (at most one, as before). A group the user is not a member of, or
  a group that does not exist, needs no change and runs nothing; a second
  apply runs no command.
- Names are compared byte for byte (`Wheel` and `wheel` are different groups).
  Each name follows the `groups` rules; a repeated name, a name also listed in
  `groups`, the declared `group`, or `state: absent` with `groups_absent` is an
  error (a literal at `validate`, an interpolated value after evaluation).
- **Refused** before any command runs: a listed group that is the user's
  current primary group by gid (removing a member entry would leave the
  membership through the gid); a user that is `root`, uid 0, the account this
  run executes as, or the account running or connecting the session; a group
  that only another identity source (NSS) provides; a target without
  `/usr/bin/gpasswd`.
- When the user changes and a literal `groups_absent` entry is a group of the
  privileged list (`wheel`, `sudo`, `docker`, ...), `plan` and `apply` show the
  typed warning `privileged_membership_removed`, with the fixed group label
  only (byte-exact: `Wheel` is not `wheel`).
- The drift dimension is `groups_absent` (`member of: …` → `not a member of:
  …`). `audit` reports a membership as `DRIFT`, no membership or a
  nonexistent group as compliant, and an NSS-only group as `ERROR`. `plan` and
  `audit` never change the account.
- The removals stop at the first failure. A partial failure is reported as a
  failure (not a success), nothing is rolled back, nothing is retried and no
  membership is added back. Running apply again converges. After the commands
  the account is re-observed; a remaining membership is a verification
  failure.
- When a removal fails, or a later step of the same resource (`usermod`, the
  password, the expiry fence) fails after a removal ran, or the result is not verified, the
  membership in each listed group is re-observed read-only (the same `getent`
  lookups) and reported apart from the command result: the JSON resource
  object gains `groups_absent_observation` (one entry per group with
  `command` `succeeded`/`failed`/`indeterminate`/`not_run` and `observed`
  `not_member`/`member`/`unknown`) and a note says the same (counts only for a
  sensitive resource, whose group names are `"<redacted>"`). A group is never
  reported as removed from an exit code alone: when the re-observation fails
  it is `unknown`, and the change is `changed` only when the run's own
  removal is observed: `gpasswd -d` succeeded and the group still exists
  without the user. A membership gone because the group itself no longer
  exists, or gone after a failed or incomplete command, is not attributed to
  the run: the change is `possible` (the note says when a group no longer
  exists). A succeeded removal whose membership could not be re-observed is
  `possible` as well. `changed` here records what the run observed after its
  own successful command; it is not a proof that nothing else changed the
  membership at the same time. The failure stays a failure: `apply_failed` (exit 5), or
  `indeterminate` (exit 6) when a command did not complete.
- `groups_absent` is refused through the MCP tunnel; apply it on the terminal.

## Password hash

`password_hash` needs [encrypted secrets](/en/reference/secrets/#using-a-secret-in-a-recipe).

```yaml
- id: app_user
  type: user
  with:
    name: app
    password_hash: { secret: secrets/app-password-hash.age }
```

Sinter never sees a plaintext password and has no `password` field. You make a
hash with your own tooling (`mkpasswd -m sha-512`, `openssl passwd -6`,
`python -c 'import crypt…'`), store that one line with
`sinter secrets encrypt`, and reference it. **A hash is secret material**
(offline-crackable): it is never written in a recipe and never shown.

- **Accepted values:** exactly one `$y$` (yescrypt) or `$6$` (sha512crypt) hash
  (`$6$[rounds=N$]salt$hash`, N 1000–999999999), at most 256 bytes, characters
  `[./0-9A-Za-z]` only, with at most one trailing newline. Anything else (DES, `$1$`, `$5$`,
  bcrypt, a plaintext password, extra whitespace, a leading `!` or `*`) is
  refused without echoing it.
- **Salt:** `$6$` salts must be 1–16 characters of `[./0-9A-Za-z]`, which is
  stricter than crypt(5): a hash made with `openssl passwd -6 -salt 'my_salt'`
  is refused, so let the tool generate the salt.
- **EL9:** `$y$` is refused on RHEL, Rocky and AlmaLinux 9 (shadow-utils and
  libxcrypt there are built without yescrypt): use `$6$`. Sinter does not check
  other platforms: a `$y$` hash on a distribution that cannot verify yescrypt
  (older than the supported targets) would be stored but could not log in.
- **Root privileges are required.** `/etc/shadow` is readable only by root. Run
  as root or with `--sudo` (a root login needs no `--sudo`). As a non-root user
  without `--sudo`, `plan`, `apply` and `audit` fail (`audit` reports `ERROR`);
  they never report "no change". The secret is not opened before that check.
- **Always sensitive**, whatever `sensitive:` says, and this covers the **whole
  resource**, not only the password: the plan diff is shown as redacted, notes
  and errors are fixed text (the account name appears as `[redacted]` and a
  refusal gives a generic reason), and tool stderr is never shown. `audit` still
  names each drifting dimension (`uid`, `shell`, `groups`, `password_hash`, …),
  but both sides of **every** dimension are `[redacted]`, never a value. For a
  user that declares `password_hash`, observed and desired ids, paths and group
  names are therefore not visible in any output.
- **`validate` never decrypts.** It checks the reference and that an age file
  is there. `plan`, `apply` and `audit` decrypt, with the identity discovery of
  [`sinter secrets`](/en/reference/secrets/); an unavailable key fails the
  resource (`ERROR` in `audit`), never "no change".
- **Not combined with `state: absent`** (schema error).

How it is applied and observed:

- The stored field is read with `getent -s files shadow <name>` under `sudo` and
  compared **in memory** with the declared hash. A leading `!` (a locked
  account) is ignored in the comparison, so a locked account that already holds
  the declared hash is compliant and stays locked. An unreadable or missing shadow
  record, or an account that is not in the local files, is an error.
- On a mismatch, `/usr/sbin/chpasswd -e` runs under `sudo -n` with
  `name:hash` on **standard input** (never on a command line, never
  `usermod -p`, never a shell). Nothing is written when the hash already
  matches. Each write resets the account's last-change date (password aging).
- A new user is created first (`useradd`), then its password is set. If the
  password step fails after the account was created or changed, the result says
  so (change `changed`, failed); running again finishes the job.
- **A declared hash is enforced**: a password the user changed is replaced
  at the next `apply`.
- **Locked accounts:** an account locked with a *different* password hash
  (`!<hash>`) is **refused**, because `chpasswd -e` replaces the field and
  would silently unlock it. From v1.18.0, `password_locked:
  true` sets the hash under the expiry fence and keeps the account locked;
  `password_locked: false` never unlocks it (see
  [Restore fields](/en/reference/recipe-format/#restore-fields-v1180)). An account with no
  password at all (an empty field, `!`, `!!`, `*`, `!*` or a similar marker)
  simply gets the hash, which also means a `!!` account becomes
  password-enabled.
- The controller briefly holds the account's *current* stored hash in memory to
  compare it; this is as sensitive as the declared one and is documented, not
  hidden. This `password_hash` behavior was accepted on real hosts on
  2026-10-04, including `sudo-rs` on Ubuntu 26.04; see
  [Supported Platforms](/en/compatibility/platforms/#real-host-acceptance-of-the-secrets-features-before-v120).

## Lock and aging without `password_hash`

*v1.22.0+.* `password_locked` and `password_aging` can be declared without
`password_hash`, to lock an account or set its aging while its password stays
unmanaged:

```yaml
- id: legacy
  type: user
  with:
    name: legacy
    password_locked: true
    password_aging: { max_days: 90, warn_days: 14 }
```

- `password_locked: true` runs `usermod -L -- <name>` when the stored field
  does not start with `!` (an account with a hash, an empty field or `*`).
  An account that is already locked (`!<hash>`, `!`, `!!`, `!*`) is left alone.
  `password_locked: false` never unlocks: on a locked account `plan` notes
  that nothing is applied and `audit` reports drift on `password_locked`.
- `password_aging` names **one or more** of `min_days`, `max_days`,
  `warn_days`, `inactive_days` and `expire_date` (same values as with a hash:
  an integer 0–2147483647, or `-1` / `null` for an empty field). Only the named
  fields are compared, changed and audited. `last_change` needs
  `password_hash` (it records when a password was set). Apply runs
  `chage [-m N] [-M N] [-W N] [-I N] -- <name>` for the named fields, then
  `chage -E N -- <name>` when `expire_date` is named; only when a named field
  differs (or the account was just created).
- `expire_date` ends the **account**, like `expires`, and has the same
  protections (see [Account expiry](#account-expiry)). Prefer `expires`, which
  takes a date instead of a number of days.
- Order: `useradd`/`usermod` (the other dimensions), then `usermod -L`, then
  `chage`. No expiry fence is used: Sinter sets no password, so no step can
  make the account password-loginable.
- Kept from the restore form: the refused accounts (the account Sinter
  connects as, the `--sudo` invoker, any uid 0 account, an undeterminable
  connection account; no override), the measured platforms only, the
  presence of `/usr/bin/chage` (and `/usr/sbin/usermod` for a lock), root
  (connect as root or use `--sudo`), literal values only, and the refusal
  through the operate tunnel / MCP. `state: absent` with either field is a
  schema error.
- A failure after an earlier step changed the account is reported as a change
  and a failure ("run apply again to finish"); nothing is rolled back.
- With `password_hash`, `password_aging` names exactly the six fields (or, from
  v1.25.0, the five without `expire_date` when `expires` is declared), and the expiry fence runs as described in
  [Restore fields](/en/reference/recipe-format/#restore-fields-v1180).

## Account expiry

There are two ways to declare it: `expires` (a date), and `expire_date` in
`password_aging` (days since 1970-01-01, as in the shadow file). They set the same
field and, from v1.25.0, the same rules hold for both.

*v1.25.0+.* `expires` ends an account on a day, whatever its password does:

```yaml
- id: contractor
  type: user
  with:
    name: contractor
    expires: 2027-04-01
```

| Value | Meaning |
|---|---|
| `YYYY-MM-DD` | From this day, 00:00 **UTC**, the account cannot be used. The last usable day is the one before. In Japan, for example, the account ends at 09:00 on that day. |
| `never` | The account has no expiry date. An existing one is removed. |
| `expired` | The account cannot be used now. Any date that is not in the future satisfies it; otherwise day 1 (1970-01-02) is set. |

- **Not the password's expiry.** Someone whose *password* has expired can choose a
  new one at login, and an SSH key may go on working. An expired *account* is
  refused for every login that asks PAM (password, SSH key, `su`, `sudo`, cron)
  until the date is moved. One exception: `su` started **by root** still works on
  Rocky Linux, RHEL and AlmaLinux, whose PAM rules let root through. For the age of the password use `password_aging`.
- Sessions and processes that are already running are not ended, and services that
  systemd starts with `User=` do not ask PAM and go on starting.
- The present date is read as root (`getent -s files shadow`; the password hash is
  never shown) and changed with `chage -E`, after every other change to the
  account. `plan` and `audit` show it as `expires`. A record that cannot be read is
  an error, never "no change".
- **A date that is not in the future is refused**, so that a typing error does not
  close an account. Write `expires: expired` if you mean it, and leave `expire_date`
  out of `password_aging`. An `expire_date` of 0 or after the year 9999 (seconds
  instead of days, for example) is refused when the recipe is read. A recipe stays valid
  when its day has come: a host that already has the declared date is not changed.
- **Who is never given an end:** root, any uid 0 account, the account Sinter
  connects as, and the account that called `sudo`. Sinter also refuses when it runs
  as root on the host itself without `sudo` (console, timer) and the account is a
  member of `sudo`, `wheel` or `admin` while no other administrator would certainly
  stay usable: root with a password, or another member with a login shell, an
  unlocked password and a later or no expiry. A member whom the same recipe locks, ends, removes or gives a
  `password_hash`, `group`, `groups_absent` or a shell without login does not count, nor
  does one whose administrator group the recipe removes. The account Sinter runs as counts
  only while it stays usable itself, and, over SSH or with `sudo` as well, not when the
  recipe removes the only administrator group it is a member of. Rights that a sudoers file gives to a
  single account are not looked at. These refusals have no override; use another
  administrative account, or `chage` at the console. `expires: never` is always
  possible.
- A user with `password_hash` is sensitive, so `apply` shows `<redacted>` in the place of the
  reason; `sinter plan` shows it.
- `max_days` with `inactive_days` ends the logins of an account too, once the password is older than
  both together. For the last administrator, values that would do so at once are refused.
- **Limits.** Only the end of an account is guarded like this. Sinter does not stop you
  from locking the last administrator (`password_locked`), or from taking away its shell,
  its groups or the account itself, and it does not check what a `file`, `ini_file` or
  `command` does to `/etc/shadow`, PAM or sudoers. Accounts of LDAP or SSSD are not
  counted as remaining administrators; only the account of the run itself is, and it is
  taken to stay usable, unless the recipe removes an administrator group.
- Local accounts only: an account that only a directory service provides is refused.
- Needs root (a root login or `--sudo`), `/usr/bin/chage`, and one of the measured
  platforms of `password_aging`. Refused with `state: absent`, together with
  `password_aging.expire_date` (the same field), and through the operate tunnel / MCP.

## Dependencies

Dependencies are explicit; nothing is inferred. A lookup is deferred only when
the resource that creates the account is listed **directly** in the dependent
resource's own `depends_on` and its `state` evaluates to `present` (the
default). An account created by a resource that is reachable only through a
chain of other dependencies, or by one that is `absent`, is not taken into
account, and the unknown-account plan error stays. Deferral exists only in
`plan`; `apply` runs in dependency order and looks accounts up for real.

- A user whose `group`/`groups` name a group created by a `group` resource must
  list that resource in its own `depends_on`. In `plan`, such a user is **deferred**
  (unknown until apply) instead of failing; the same applies to everything that
  depends on it. A missing group with no such dependency is a plan error that
  says so.
- A `file`, `directory` or `template` whose `owner`/`group` names an account
  created by a `user`/`group` resource listed in its own `depends_on` is
  deferred in `plan`. Without `depends_on`, planning an owner that does not
  exist yet still fails with the unknown-account error.

## Idempotency

A user that matches every declared dimension mutates nothing. A converged
second `apply` runs no `useradd`/`usermod`/`userdel`.

## Audit

`audit` reports each declared dimension independently — `state`, `uid`,
`group`, `groups`, `groups_absent`, `shell`, `home`, `comment`, `password_hash`, `password_locked`, the declared `password_aging.<field>`s and `expires` — as drift. Values are
shown for an ordinary user; for a user with `password_hash` (always sensitive)
both sides of every dimension are `[redacted]`, and `password_hash` never has a
value. An account provided only by
another identity source is `ERROR`. `create_home` and `system` are create-time
options and are not audited.

## Failure behavior

- A failing account command is a failure with a *possible* change and unknown
  verification; the account is not re-observed after a failed command. After a
  command that exits 0 the account is re-observed, and one that did not produce
  the declared state fails verification.
- Refusals (renumbering, protected account, in-use id, missing group,
  externally provided account, removal of the primary group) happen before any command runs and are plan
  errors in `plan`.
- Dependents of a failed user do not run.

## Platform notes

Uses `/usr/sbin/useradd`, `usermod`, `userdel`, `chpasswd`, `getent` and (for
`groups_absent`) `/usr/bin/gpasswd`, with argv only and no shell. The `password_hash` behavior above was accepted on real
hosts of Ubuntu 24.04 / 26.04 and Rocky Linux, RHEL and AlmaLinux 9 / 10 on
2026-10-04. Of the `useradd` / `usermod` / `userdel` dimensions, only creating
a user and adding supplementary groups was measured on real hosts (the systems
named below); the others remain proven only against the scripted fake target.
`groups_absent` (removal with `gpasswd`, no change on a second run, drift in
`audit`) was measured on Ubuntu 24.04 / 26.04 and Rocky Linux 9 / 10 x86_64
(development build) and on RHEL and AlmaLinux 9 / 10 x86_64 (v1.20.0 release
artifact);
its behaviour under lock contention was not.

An account name that Sinter resolves to a number (a file's `owner`/`group`, a
`postgresql_role` OS user, ...) is looked up with `getent` exactly as written.
When the name service answers with a record under another name (for example
a directory service that ignores letter case returns `opsadmin` for
`OpsAdmin`), Sinter uses the id of that record unchanged and reports the
typed warning `account_name_mismatch` (plan and apply; audit puts the same
note in its reason). The two names are shown in a note, except for a
sensitive resource. Status, change and exit code are not affected, and the
name is never lowercased or looked up a second time. Such an answer is not
memoized, so every resource that uses the name reports it.

## Related

[group](/en/reference/resources/group/) ·
[directory](/en/reference/resources/directory/) ·
[Resources](/en/concepts/resources/)
