# v1.22.0 Phase 2-D — target dependencies and user guidance (P2C-F01)

Status: implemented on the scripted target (unit tests); real hosts NOT VERIFIED (see §8). Phase 2-D-R1
(P2D-F04) changed §3 items 1, 4, 5 and 6 on the Owner's decision: apply looks for the program again after
the recipe installed it, audit shows the notice, and `--require-target-tools` stops an unattended apply.

## 1. Finding

In the V0 run (`v0-plan.md` §5), the Rocky Linux 8.10 and Ubuntu 24.04 cloud images had no
`attr` package (`/usr/bin/getfattr`), and 60 checks failed. Every affected resource was refused
before any change, with a message of the form

```text
<id>: cannot inspect access metadata of parent path /; refusing unsafe path; the target has no
/usr/bin/getfattr, so access metadata cannot be inspected (install the 'attr' package: ...)
(plan: Sinter's parent path check would refuse this change at apply)
```

The refusal was correct (DESIGN §23, §24.4: a path whose access metadata cannot be inspected is
never written), but:

- the message began with "parent path /" and "refusing unsafe path", which reads as if `/` were
  unsafe;
- nothing said once, for the target, that a program was missing and which resources need it;
- a plan with an earlier `package`, `command`, `service` or `user` change deferred the refusal to
  apply ("parent path check deferred to apply"), although apply is certain to refuse: the program is
  detected when the run connects, so installing `attr` in the same run cannot help that run;
- the docs named only `file`, `template`, `directory` and `link` as needing it.

## 2. Inventory of external programs

Sources: the code (paths in this section are module names, not line numbers, so they stay valid),
`docs-site/.../compatibility/platforms.md`, the acceptance kits under `release/`, and the V0 notes.
Every command runs by absolute path with an exact argv, through `/usr/bin/env -i` (and
`/usr/bin/sudo -n -u root --` with `--sudo` and a non-root login). Read-only runs may batch through
`/bin/sh -c` with `/usr/bin/base64` (`obsbatch.rs`); a failed batch falls back to single commands.

### 2.1 Target: always required (no run is possible without them)

| Program(s) | Package (EL 8/9/10) | Package (Ubuntu 24.04/26.04) | Used for | Missing |
|---|---|---|---|---|
| `/usr/bin/env`, `/usr/bin/test`, `/usr/bin/id`, `/usr/bin/true`, `/bin/cat`, `/usr/bin/uname`, `/usr/bin/stat`, `/usr/bin/readlink`, `/usr/bin/dd`, `/bin/chmod`, `/bin/chown`, `/bin/mkdir`, `/bin/rmdir`, `/bin/rm`, `/bin/ln`, `/bin/cp`, `mktemp`, `mv`, `od`, `head`, `wc`, `tr`, `touch`, `/usr/bin/sha256sum`, `/usr/bin/base64` | coreutils | coreutils | connect, identity, facts, every path observation and change | connect error (connect probes) or the operation fails before its change |
| `/bin/sh` | bash (`/bin/sh` link) | dash | staging scripts (`fsstage.sh`, `fsbackup.sh`, `fsvtree.sh`), batched reads | resource error before the change |
| `/bin/hostname` | hostname | hostname | facts | connect error |
| `getent` | glibc-common | libc-bin | connect (login account), owner/group lookups | connect error |
| `/usr/bin/find` | findutils | findutils | path observation, staging | resource error |
| systemd (`/usr/bin/systemctl`) | systemd | systemd | documented requirement; services, timers, daemon-reload | resource/handler error |
| `/usr/bin/sudo` | sudo | sudo | only with `--sudo` and a non-root login | connect error with a diagnosis |
| `/usr/bin/setpriv` | util-linux | util-linux | only for paths inside another account's directory, as root | refused before anything is made (checked first by the staging script) |

All of these are expected on every supported image; that each minimal/cloud image ships each one is
NOT VERIFIED from repository evidence (only `attr`/`acl` have recorded evidence, §2.4).

### 2.2 Target: required by specific resource types or features

| Program | Package EL | Package Ubuntu | Needed by | How a missing program is handled |
|---|---|---|---|---|
| `/usr/bin/getfattr` | attr | attr | every resource that reads or writes a path through the parent-path walk: `file`, `template`, `directory`, `link`, `file_merge`, `ini_file`, `dnf_repository`, `dnf_module`, `systemd_timer`, `kernel_module`, `sysctl`, `tuned`, `locale`, `timezone`, `selinux_boolean`, `crypto_policy`, plugin configuration-file types (format 2); `backup.paths`; plugin publication; `sinter collect` | detected at connect (`test -x`), and once more in apply after a `package` resource that installs `attr` (§3.4); **target notice** (§4) and per-resource refusal before that resource's change; `sinter collect` refuses up front |
| `/usr/bin/setfattr` | attr | attr | keeping `security.selinux` / `user.*` attributes when a file is replaced | the staging copy is discarded, the managed path is untouched |
| `/usr/bin/rpm`, `/usr/bin/dnf` | rpm, dnf | — | `package`, `dnf_module` | checked at connect when the recipe has `package` resources (connect error before any resource) |
| `/usr/bin/dpkg-query`, `/usr/bin/apt-get`, `/usr/bin/apt-mark`, `/usr/bin/dpkg` | — | dpkg, apt | `package` (and removal), `sinter discover` | as above |
| `useradd`, `usermod`, `userdel`, `groupadd`, `groupdel`, `chpasswd`, `chage`, `gpasswd` | shadow-utils | passwd | `user`, `group` | `chage`/`usermod` checked before the lock/aging fence; `gpasswd` before a group removal; the others fail the resource before any change |
| `/usr/bin/hostnamectl`, `/usr/bin/timedatectl`, `/usr/bin/localectl`, `/usr/bin/busctl`, `/usr/bin/systemd-analyze`, `/usr/bin/systemd-detect-virt` | systemd | systemd | `hostname`, `timezone`, `locale`, `nm_connection` checkpoint, `systemd_timer` calendar check, `sysctl` boot view, the `virtualization` fact | checked before the change (`hostname`, `timezone`, `locale`); checkpoint missing refuses a risky change; boot view and fact degrade |
| `/usr/bin/locale` | glibc-common | libc-bin | `locale` | checked before the change |
| `/usr/sbin/modprobe` | kmod | kmod | `kernel_module` | checked before the modprobe.d file is written |
| `/usr/sbin/sysctl` | procps-ng | procps | `sysctl` (runtime) | checked before the file is written |
| `/usr/sbin/tuned-adm` | tuned | tuned | `tuned` | checked before the change |
| `/usr/bin/update-crypto-policies` | crypto-policies-scripts | — | `crypto_policy` (EL) | checked before the change |
| `getenforce`, `getsebool`, `setsebool` | libselinux-utils, policycoreutils | — | `selinux_boolean` | checked before the change |
| `/usr/bin/nmcli` | NetworkManager | network-manager | `nm_connection` | checked before the change |
| `/usr/bin/psql` (via `setpriv`) | postgresql | postgresql-client | `postgresql_role` | resource error (NOT VERIFIED in detail) |
| `/usr/bin/update-ca-trust` / `/usr/sbin/update-ca-certificates` | ca-certificates | ca-certificates | `ca_trust` handler | OS family checked at connect; the tool itself when the handler runs, after the notifying change (deliberate: an earlier resource may install it) |
| recipe's program | — | — | `command` resource / command handler | handler checks `test -x` first; the resource fails (exit 127) |
| `/usr/sbin/sshd`, `/usr/bin/ssh-keygen`, `/usr/bin/ssh-keyscan`, `/usr/bin/grep` | openssh-server, openssh | openssh-server, openssh-client | `sinter collect` | read-only; refused or reported |

### 2.3 Target: optional (degrades)

| Program | Package EL | Package Ubuntu | Effect when missing |
|---|---|---|---|
| `/usr/bin/getfacl` | acl | acl | the parent walk reads ACLs through `getfattr` (`system.posix_acl_*`) and batches the walk; same safety |
| `ss`, `ip`, `firewall-cmd` | iproute, firewalld | iproute2, firewalld | the management-path risk check reports "unknown" for that part |
| `/usr/bin/printenv`, `/usr/bin/nproc` | coreutils | coreutils | the `SSH_CONNECTION` hint / the fact is unavailable |

### 2.4 Repository evidence on images

| Image | `attr` (`getfattr`) | `acl` (`getfacl`) | Evidence |
|---|---|---|---|
| Rocky Linux 8.10 cloud | absent | not recorded | V0 (`v0-plan.md` §5) |
| Rocky/Alma 9 | not verified (kits install it if missing) | present | CHANGELOG (`getfacl` batching entry) |
| Rocky/Alma/RHEL 10 | not verified | absent | CHANGELOG; `release/acceptance/mig/DEPENDENCIES.md` (GenericCloud) |
| Ubuntu 24.04 cloud | absent | absent | V0; CHANGELOG; v1.18.0 apache notes |
| Ubuntu 26.04 cloud | absent (stock image) | absent | `targetfs.rs` test note; CHANGELOG |

The acceptance kits (`release/acceptance-harness/target-prep.sh`, `release/tunnel-smoke`, the low3 and
mig kits) install `attr` only when it is missing, which confirms that it is a target prerequisite
rather than an image default. Debian is not a supported target and has no evidence.

### 2.5 Controller

SSH runs in-process (`ssh2` over the vendored libssh2); no `ssh` binary is needed for transport.
`plan`, `apply` and `audit` run `ssh -G` (OpenSSH client, found on `PATH`) to read the client
configuration; without it built-in defaults are used, and `--no-ssh-config` skips it. Other
controller programs, per command: `sinter skills` → `/usr/bin/git`; third-party plugin
install/verify, `approve`, runner → `ssh-keygen -Y`; `serve` → the configured tunnel client and
`systemctl`; `runner init --apply` → account tools, `runuser`, `systemctl`, `ssh`. For a local target
the target programs above run on the controller itself. Nothing about the target notice concerns
the controller: the SSH wording says so explicitly (§4).

## 3. Design decisions

1. **Detection at connect, and once more after an explicit installation.** The capability is detected
   when the run connects (`engine.rs`, `command_present`). Apply repeats that same probe after a
   successful `package` resource that installs `attr` (item 4) and at no other time.
2. **One target notice, before the first resource.** When `/usr/bin/getfattr` is missing and the
   model has a resource of a type in `target_deps::ACCESS_METADATA_TYPES` (or a plugin
   configuration-file type) or declares `backup.paths`, the engine records one `TargetNotice` at
   connect. It names the target (local, or the SSH address as given), the program, the package,
   the install command for the detected family (`dnf install attr` / `apt install attr`; both
   for an unknown family), the affected resource ids (loop items once) and features, and says where
   to install it. Sinter never installs it.
   - The CLI prints it on stderr (`sinter: note: …`) for `plan` and `apply` before the run reaches
     its first resource, whatever `--format`; for `audit` too (item 6).
   - A run report shows it at its top (text: `note: …` after the facts line; JSON:
     `target_notices[]`, present only when not empty, so other documents are unchanged). The MCP
     plan mapping carries it with the SSH address withheld (`[target]`), as MCP never shows a
     registered target's address.
   - A run whose resources need no path (only `package`, `service`, `user`, `group`, `command`,
     `hostname`, `nm_connection`, `postgresql_role` …) gets no notice and runs normally.
3. **The refusal is unchanged; its words are clearer.** The per-resource refusal still happens
   before that resource changes anything, and no inspection is skipped. When the cause is the
   missing program the message now says so:

   ```text
   f: the target has no /usr/bin/getfattr, so the access metadata (POSIX ACLs, SELinux labels,
   other extended attributes) of parent path / cannot be inspected and Sinter refuses to read or
   change the path; this is a missing program on the target, not an unsafe path (install the
   'attr' package on the managed host: apt install attr; Sinter never installs it)
   ```

   The content-replacement check says the same with `<id>: refusing content replacement: …`.
   The messages of a genuine inspection failure (the program is present but its output is
   unusable) keep their old text (`cannot inspect access metadata of parent path …; refusing
   unsafe path`, `cannot inspect security metadata of …; refusing content replacement`). Sinter has
   no reason codes for these messages; tests and kits that match the old missing-program text must
   use the new one (none in the repository did).
4. **Plan is certain unless the recipe installs the program; then apply decides.** (P2D-F04.)
   - *Explicit installation*: a `package` resource whose resolved name is `attr` (on DNF also
     `attr.<known rpm arch>`), `state: present`, as written, as a loop item or as an include/module
     instance (the frozen model has them all as resources), **earlier in execution order**, and not known
     to be skipped by its condition or a skipped dependency. `--skip-resource` removes a resource from the
     model, so it cannot count. A `command` that would install it does not count: Sinter cannot know what
     it does.
   - *Without one*, no earlier planned change can alter the outcome: the plan fails (exit 4) with the
     reason apply would give, whatever else runs before.
   - *With one that plans a change*, the later path resources are `unknown` with the reason of §4.2. The
     words do not promise success. They say "is to install" when plan decided the installation and "may
     install" when it could not (a condition on a register, an unknown result, an earlier change plan
     cannot see through).
   - *With one that finds the package installed* and nothing opaque before it, it will change nothing: the
     refusal is certain, and says that the package's program is missing and to reinstall it.
   - *Apply*: after such a resource succeeded (changed, or already satisfied), `redetect_getfattr` runs
     the connect probe once, drops the memo of walk verdicts, the tree identity and the recorded parents,
     and stores the answer in `TargetFs`, the only place that holds the capability (the batched parent
     walk and every reader ask it there; the plan-time observation batch does not run in apply). The later
     resources get the ordinary checks from the start: parent walk, ACLs, extended attributes, SELinux
     labels. Still missing: they are refused as before, with "package resource X succeeded and the program
     is still missing". A probe that fails changes nothing (refused as before) and is a note. A failed
     installation is that resource's failure; nothing after it runs and nothing is probed.
   - `/usr/bin/getfacl` (package `acl`) is not looked for again. A stale "absent" is safe: the walk
     then reads the ACL attributes through `getfattr`; only the batching differs.
   - Probes a recipe declares (`probes:`) are read at connect; one that needed the program stays
     unavailable for that run unless it is re-read on use (not tested here).
   - *Bundle*: a plan carries the installation of an earlier recipe to the later recipes on the same host,
     as for other planned effects (DESIGN §49.1). In apply each recipe connects anew.
   - *Approved plan* (AB1): a deferred resource is `unknown` in the plan, and an approval never covers an
     unknown resource (`unknown_at_approval`): the approval request is not usable and the apply refuses
     the resource even if one existed. So nothing that was not observed and approved is let through. Use
     two runs: one that installs the package, then plan and approve the rest. Digests and formats are
     unchanged.
   - `backup.paths` is copied before the first resource, so the installation is too late for it: refused
     as before, and the message says why and to install the package before the run.
5. **No run-level early stop by default; `--require-target-tools` asks for one.** Rejected as a default:
   - Existing semantics: a resource refusal is that resource's error; plan stops at the first
     error (exit 4) and apply stops at the first failure (fail-fast: later resources are `not_run`
     with its reason). A run-level stop would refuse resources that do not need the program, which
     the Owner principle (DESIGN §1.5) asks not to do without a safety gain.
   - No resource is half-applied (§6): each affected resource refuses before its own first
     change. What can happen is a partially applied *run* (resources before the first affected
     one are applied), exactly as for any other resource failure; the plan (now certain, item 4)
     and the stderr notice announce it before anything changes.
   - A run-level stop would forbid Sinter from installing its own prerequisite (item 4).
   - The precedent of a connect-time capability error (`package` resources without a package
     manager) concerns a program that no resource of that type can ever work without and that
     Sinter cannot provide; it is kept as it is.
   The option (Owner decision, P2D-F04), for unattended runs:
   - `sinter apply` of the terminal only. `plan` and `audit` refuse it (exit 2). MCP, the tunnel, `serve`
     and the runner have no such argument, and nothing in a recipe or project sets it.
   - It stops before the connection-risk gate of the engine, the backup and the first change when the
     program is missing and a resource that is not known to be skipped, or `backup.paths`, needs it, unless
     an earlier resource is *sure* to install it: `state: present` and its condition decided, and the
     package not installed yet (one read-only query of the package database). When Sinter cannot be sure
     it stops: that is what the option is for.
   - With several executions every host is checked before any is changed (one extra connection per host);
     an earlier recipe that is sure to install the package counts for the later ones on that host. A host
     that cannot be checked stops the run. Each execution checks its own host again.
   - Exit code 3, "target connection/capability/security error": the target lacks a capability, nothing
     was run or changed. The same code is used for `package` resources on a target without a package
     manager. 4 means that a plan failed and 5 that an apply failed, which invites looking for changes.
   - With `--approval`, approvals are spent before the target is contacted (DESIGN §43.4), as for every
     other stop after that point; a stop here uses them up.
6. **Audit** (P2D-F04) shows the notice on stderr, in the text report and as `target_notices`, with its own
   words: it changes nothing, so it names no installing resource. The affected resources are errors, as
   before, and the exit codes are unchanged. MCP withholds the address as in a plan.
7. **Not changed:** the `ca_trust` handler tool check (deliberately at handler time).

## 4. Texts

### 4.1 Notice

Nothing in the recipe installs the package (plan or apply; stderr form shown):

```text
sinter: note: the local target (hostname web1) has no /usr/bin/getfattr (package 'attr'): Sinter
cannot inspect access metadata (POSIX ACLs, SELinux labels, other extended attributes) there, so it
refuses what needs it before that changes anything: 2 resource(s): f, d. Resources that do not need
it run normally. Install the package on this host: dnf install attr, or put a package resource that
installs it (name: attr, state: present) before them in the recipe. Sinter never installs it on its
own
```

SSH target: `SSH target 192.0.2.10:2222 (hostname web1) has no …` and `Install the package on the managed
host, not on the controller that runs sinter: apt install attr …`.

Package resource `tools` installs it first:

```text
… there, so it cannot check what needs it yet. Deferred to apply: 2 resource(s): f, d, because package
resource tools is to install the 'attr' package earlier in this run; apply looks for /usr/bin/getfattr
again after it, then checks the path in full (parent directories, ACLs, extended attributes, SELinux
labels) and refuses it if the program is still missing or the path is not safe. Resources that do not
need it run normally. Sinter never installs it on its own
```

The report of an apply adds `. Apply found it after package resource tools and checked the later resources
with it`, or `. Apply looked for it again after package resource tools: it is still missing`. When some
resources come too early the text has both parts and says `or move package resource tools before every
resource that needs it`. With `backup.paths`: `backup.paths runs before the first resource, so for it the
package must be there before the run`.

Audit:

```text
… there, so it does not read what needs it and reports it as an error, never as compliant or drifted:
2 resource(s): f, d. Resources that do not need it are audited normally. Install the package on this
host: dnf install attr. Audit never changes the target
```

More than ten resources: the text names ten and "and N more"; JSON lists all. JSON object:

```json
{"kind": "missing_tool", "tool": "/usr/bin/getfattr", "package": "attr",
 "install": "apt install attr",
 "target": {"connection": "ssh", "address": "192.0.2.10:2222", "hostname": "web1"},
 "resources": ["f", "d"], "features": [],
 "installed_by": {"resource": "tools", "certain": true},
 "deferred_resources": ["f", "d"],
 "redetected": {"after": "tools", "found": true},
 "text": "…"}
```

`installed_by` and `redetected` are `null` when they do not apply (`redetected` is always `null` in a plan
and an audit, `installed_by` in an audit).

### 4.2 Reason of a deferred resource

```text
parent path check deferred to apply: the target has no /usr/bin/getfattr now, and package resource
tools is to install the 'attr' package earlier in this run; apply looks for /usr/bin/getfattr again
after it, then checks the path in full (parent directories, ACLs, extended attributes, SELinux labels)
and refuses it if the program is still missing or the path is not safe; nothing at the path was observed
```

### 4.3 `--require-target-tools`

```text
--require-target-tools: SSH target 192.0.2.10 (hostname web1) has no /usr/bin/getfattr (package
'attr'), which this run needs for 2 resource(s): f, d, and no earlier package resource is sure to
install it; stopped before the backup and the first change, nothing was changed. Install the package
on the managed host, not on the controller that runs sinter: apt install attr, or put a package
resource that installs it (name: attr, state: present) before them in the recipe. Without
--require-target-tools, apply changes the resources before the first one that needs the program and
stops there
```

After "is sure to install it", in parentheses, why an installing resource does not count: it "may be
skipped", "finds the package installed already and changes nothing" or "installs it too late for them".
With several executions the message is `[<recipe> @ <host>] …` per host and ends with `; no host was
changed`.

## 5. Implementation

- `src/target_deps.rs` (new): `ACCESS_METADATA_TYPES`, `type_needs_access_metadata`,
  `missing_tool_notices`, `TargetNotice` (`text`, `to_json`, `with_address_withheld`),
  `attr_install_hint`; unit tests.
- `src/engine.rs`: `Engine::target_notices` decided in `connect`; `RunReport::target_notices`.
- `src/output.rs`: text line after the facts line; JSON `target_notices`.
- `src/mcp.rs`: `plan_report_json` carries `target_notices` with the address withheld.
- `src/main.rs`: stderr note for plan, apply and audit before the run; `--require-target-tools`
  (`target_tools_gate` over every host first).
- `src/targetfs.rs`: `lacks_getfattr`, `missing_getfattr_refusal`; the parent-walk refusal names
  the missing program; the install hint follows the detected family.
- `src/resources.rs`: the replacement refusal names the missing program; `planned_effect_on_walk`
  makes the plan refusal certain when the program is missing and nothing installs it.
- P2D-F04: `target_deps.rs` holds the logic (`attr_installers`, `plan_attr_install`,
  `defer_missing_getfattr`, `redetect_after_attr_package`, `required_tools`); `engine.rs` calls it at
  connect, after each planned resource, around the dispatch and after each applied resource;
  `targetfs.rs` `redetect_getfattr`; `audit.rs`, `output.rs` and `mcp.rs` carry the notice.

## 6. Partial-change assessment

| Path | Mutation before the missing `getfattr` is noticed? |
|---|---|
| `file`/`template`/`link` (create, replace, remove) | No: the walk (and the replacement metadata check) runs before staging |
| `directory` with `parents: true` | No: the walk of the first existing ancestor runs before any `mkdir` |
| `file_merge`, `ini_file`, `dnf_repository` | No: the gated observation of the file comes first |
| `systemd_timer`, `kernel_module`, `sysctl` | No: their file is observed through the walk before it is written and before `modprobe`/`sysctl`/daemon-reload |
| `tuned`, `locale`, `timezone`, `selinux_boolean`, `crypto_policy`, `dnf_module` | No: the gated observation happens before their tool runs |
| plugin configuration types | No: the view of the file comes before publication |
| `backup.paths` | No: the backup is taken before the first resource and refuses as a whole |

No path was found that mutates before discovering the missing program, so no code change was needed
for this; the tests check that an apply with a refused file and directory leaves no node and sends no
command naming their paths other than `stat`.

## 7. Tests (scripted target)

`src/target_deps.rs` tests: notice and certain plan refusal; deferral unchanged with the program
present; apply changes the unaffected service, refuses the file, does not run the directory, leaves no
trace at the paths; no notice and success without affected resources; normal run with the program;
SSH wording and address withholding; JSON = text = MCP mapping; `backup.paths`, family hints and the
ten-id limit; the type list. The ACL/SELinux label protection is covered by the existing `targetfs`
and `tests/writable_parents.rs` / `tests/plan_apply_consistency.rs` cases, which still pass unchanged.

P2D-F04: plan defers and names the resource (Ubuntu, EL, `attr.x86_64`); one apply installs, probes once more
and writes (local and SSH), a second apply and an audit are clean; an extended ACL on `/` and a writable
parent are refused after the installation; a verdict from before is not reused; a failed installation; a
program still missing; a package installed but broken; the resource after the file, absent, removed or
skipped; an undecided condition; a loop item; execution order; a sensitive resource; every built-in type and
a plugin configuration type; a bundle; audit; `backup.paths`; the option (single host, several hosts,
bundle, refused elsewhere, nothing sent before the stop but reads); MCP; the approval path.

## 8. NOT VERIFIED (real-host check items)

1. On Rocky 8.10 and Ubuntu 24.04/26.04 cloud images without `attr`: `sinter plan` prints the
   stderr note once and fails at the first affected resource with the new message (exit 4); a
   recipe of only `package`/`service`/`user` resources plans and applies without a note.
2. `sinter apply` on such a target: the note precedes any change; resources before the first
   affected one are applied, that one is refused with nothing changed at its path, later ones are
   `not_run`; the JSON report has `target_notices`.
3. The bootstrap: `package: attr` first, then a file. Plan exits 0 with the file `unknown`; one apply
   installs `attr` and writes the file; the next apply changes nothing and has no note.
4. `sinter audit` prints the note and `target_notices`; `--require-target-tools` exits 3 and leaves the
   host as it was.
5. The SSH wording names the address as configured (after `HostName` mapping) and the port when it
   is not 22.
6. With the stderr transient progress line on a terminal, the note does not garble the line (the
   note is printed before the run's resource stage; cosmetic only).
7. Whether Rocky/Alma 9 and 10 and RHEL cloud images ship `attr` (§2.4).
8. That each program of §2.1 is present on every supported minimal image.

## 9. Decided questions

The three questions of Phase 2-D were decided by the Owner for Phase 2-D-R1 and are implemented: the program
is looked for again after an explicit installation (§3 item 4), audit shows the notice (§3 item 6), and an
opt-in stop exists for unattended runs (§3 item 5).
