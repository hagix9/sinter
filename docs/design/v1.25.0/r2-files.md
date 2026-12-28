# v1.25.0 R2: SELinux type of new files, audit of it, files after a power cut

Scope: audit finding IA-R1-01 and the empty files of `r1-d.md`. Owner rulings of the round: a new object gets the type of the
policy; rules of the policy are not covered; a type set on purpose is not destroyed; no transaction system. This replaces the
rule of `r1-features-accounts-selinux.md` §2.7 ("Sinter relabels nothing").

## 1. Rule for the label

| Object | Label |
|---|---|
| new file, directory, link, unpacked tree | the type `matchpathcon` names for the **final** path (policy and local rules), set before the object is at that path |
| existing object whose content, owner or mode changes | its whole context, unchanged |
| existing link that gets another target | the context of the link before |
| `backup restore`, something is there | the context of what is there; that of the copy is not used, and the preview says so |
| `backup restore`, nothing is there | the type of the policy; the preview says that the copy's is not used |
| the recipe declares the type (`selinux_fcontext` before the file) | the declared one: it is then what the policy names |
| the policy says `<<none>>` | the type the object was made with |
| no SELinux, SELinux disabled, a mount without labels of its own | nothing is done |
| no `matchpathcon`, no answer, `chcon` refused, a warning of `mkdir -Z` (it ends with 0 then) | the type it was made with, and a **note** on the result; audit compares again |

Only the type is set. A label from an old copy is not trusted: it belongs to the policy of its time and perhaps of another host.

Customizable types (`container_file_t` and others): a new file in a directory with such a type gets the type of the policy too,
because that is the ruling. Who wants the type of the directory declares it with `selinux_fcontext`. See the open decision in `r2-b.md`.

### Where it is done

`src/fslabel.sh` is put in front of the staging script and the unpacking script; the pinned SHA-256 covers both parts. Every
writer of a file already goes through the staging script, so there is one place and no further remote command:

- `stage`, `fetch`, `stagelink`: one more argument (`new:NAME`, `keep:NAME` or `-`), one more word in the answer.
- `settle` (new): after `cp -a` wrote a backup copy into the staged file: label again, data to the disk. One command per restore.
- unpacking: the whole tree is asked for under its final paths and labelled in its private directory, grouped by type.
- `mkdir -Z`: only after the walk of the parent directories saw a label. Other hosts see the command they saw before.
- a new link on a host with labels is staged and published (two commands instead of one). Where staging is refused (setgid
  directory) it is made in place with a note.

## 2. Audit

Three questions, three places: **as declared** is the result of the resource; **the type of the policy** is a finding
`selinux_type`; **the service answers** is a declared check (`http`). None stands for another, and the last line of the text says
that PASS is no promise that a service works.

Finding or note? A user wants two things: a type set on purpose must not be called wrong, and a page nobody can read must not look
fine. Drift (exit 7) fails the first. A note in the reason of a compliant resource fails the second: it is not shown by default,
not counted, and not a field in JSON. So it is a finding of its own with the status `NOT_CONFIRMED`, like a service that has not loaded its
file: shown by default, counted, in the JSON `checks` with `declared: false`, `expected` and `observed`. The exit code stays 0; under
`--audit-policy strict` it is 8, because strict refuses everything that stayed open. That is the only change of an exit
code, and the reason for it.

`selinux_relabel: true` declares the type of the policy: the difference stays drift there and is not shown twice. All paths are compared with one `stat` and one `matchpathcon`. A failed
comparison is a finding. Of an unpacked archive only the directory itself is compared.

## 3. The SELinux user

A label is `user:role:type:level`. Ansible's module sets the user of the policy (`system_u`); a file made by a process of an administrator,
as with Sinter, `mkdir`, `cp` and an editor, has `unconfined_u`. What it means:

- **Access.** Read, write and execute are decided by the type. The policies of Rocky Linux 9 and 10 use the user of a file in constraints on
  `create`, `relabelfrom` and `relabelto` only (`seinfo --constrain`): a confined user may not make or relabel a file of another
  SELinux user. nginx answered 200 with either user.
- **`restorecon`.** Without `-F` it changes the type only, so it leaves both as they are and reports no difference.
- **Safety.** Writing `system_u` would open nothing and close nothing for a service, and under an administrator with a confined SELinux user it is what
  those constraints refuse. Setting the type alone is not.

So Sinter sets the type only and audit compares the type only. A strict or MLS policy is outside what was tested.

## 4. Power cut

A file system writes the name of a new file and its data at different times. Without a sync the name can be on the disk first; the file is
then there, empty. Measured with v1.25.0 before this change (section 5):

- **xfs:** new files **and replaced files** were empty. The old content of a replaced file is lost: the rename has freed it.
- **ext4:** only new files. For a rename over an existing file ext4 writes the data first (`auto_da_alloc`, on by default).
- The next `apply` found every empty file (audit: drift, exit 7) and wrote it again. Until then a service can start with an empty file.

Rule: the staging script writes the data of the staged file to the disk (`sync -d -- payload`: `fdatasync` of this one file, not the whole
system) before it ends, so before the rename. Owner, mode and label need no sync of their own: they are earlier than the rename in the
same journal. After `cp -a` of a restore `settle` does it again. The unpacker already wrote its file system (`sync -f`) before its rename.

**Promise:** after a power cut a file that existed has its old content or its new content, never an empty or partial one.

**Not promised:**
- which of the two: the rename itself is not synced. The last seconds, also of an apply that ended well, can be gone.
- that a new file is there; when it is there it is complete.
- new directories, links, owner or mode changes without new content: they can be missing or old, not damaged.
- plain backup copies in the store, files that commands, package managers or `useradd` write.
- several files together: some can be new and some old. There is no transaction.
- a disk that says "written" before it is.

A sync of the directory after the rename would keep the newest change too. It is left out: it costs a second journal write per file, and the next
apply repairs a lost change.

## 5. Measured

All in disposable virtual machines, SELinux enforcing, targeted policy. "Before" is the commit this work started from.

### Which label each writer gives, before the change

`file` (content, source, url), `template`, `link`, `directory`, unpacked archive, `ini_file`, `file_merge` (line, block, key and value), unit files,
a timer, `/etc/cron.d`, `/etc/sysctl.d`, `authorized_keys`, `dnf_repository`, backup store, restore; Rocky Linux 9 and 10, the same result on both.

| Object | Before | After |
|---|---|---|
| new, the policy has another type than the directory (`/srv/www`, `/opt/x/bin`, parts of an archive) | type of the directory: wrong | type of the policy |
| new, in a directory labelled with `chcon` | type of the directory | type of the policy |
| new, the policy and the directory agree (`/etc`, `~/.ssh`) | right | right |
| existing, policy type, `chcon` type or local rule | kept | kept |
| restored over a file | label of the copy | kept |
| restored where nothing was | label of the copy | type of the policy |
| directory and file made after a `selinux_fcontext` rule for them | type of the parent directory | type of the rule |
| copies in the backup store | label of the original (`cp -a`) | unchanged |

Paths with a wrong label: 20 before, 0 after, on each system. Sinter's own directories below `/var/lib/sinter` have the policy's type; the copies in the store keep the
original's label on purpose, they are read by root only.

`mkdir -Z` works also on a mount with `context=`, and where the policy has no type (`/tmp`). `chcon` is refused on such a mount; the mount option
`seclabel` tells the two apart.

### nginx below `/srv/www`

| | Rocky Linux 9 | Rocky Linux 10 |
|---|---|---|
| before: page, audit | 403; every resource compliant, `http` check unhealthy | the same |
| the new audit on that host | in addition `selinux_type` for the directory and the page | the same |
| after: page, audit | 200; `http` check passes, no finding | the same |
| another type set on purpose | 403; check unhealthy, `selinux_type` shown, resource compliant | the same |
| the content changes then | the type set on purpose stays | the same |
| without a check | exit 0, strict 8 | the same |
| that type declared as a local rule | no finding | the same |

### Power cuts

**Copies of the disk image** (10 new and 10 replaced files of 12 to 70,000 bytes per run; the image is copied at one moment by a reflink, so it holds
what had been sent to the disk and nothing of the page cache). Runs: right after the apply, after an `fsync` of another file, in the middle of the
apply, 8 s later. Numbers are empty or partial files of all files looked at.

| | replaced, before | new, before | replaced, after | new, after |
|---|---|---|---|---|
| Rocky Linux 10, xfs | 199 of 400 | 188 of 400 | 0 of 400 | 0 of 400 |
| Rocky Linux 10, ext4 | 0 of 400 | 315 of 400 | 0 of 400 | 0 of 400 |
| Rocky Linux 9, xfs | 99 of 210 | 94 of 210 | 0 of 210 | 0 of 210 |
| Rocky Linux 9, ext4 | 0 of 210 | 112 of 210 | 0 of 210 | 0 of 210 |
| Ubuntu 24.04, xfs | 56 of 120 | 53 of 120 | 0 of 120 | 0 of 120 |
| Ubuntu 24.04, ext4 | 0 of 120 | 63 of 120 | 0 of 120 | 0 of 120 |

All damaged files were empty; none was partial. With the change replaced files had the old or the new content, new files were complete or missing. The next
apply wrote what was missing or empty, and left nothing behind.

**The virtual machine switched off** right after an `fsync` of another file, root file system, 20 new and 20 replaced files each time:

| | before | after |
|---|---|---|
| Rocky Linux 9, xfs, 6 times | empty files each time, 190 of 240 files | none, all 240 files with the new content |
| Ubuntu 24.04, ext4, 6 times | empty new files each time, 82 of 120; replaced files: none of 120 | none, all 240 files with the new content |

### Ubuntu: nothing else changes

The run over every writer, the restore and the audit gave the same owners, modes and results before and after on Ubuntu 24.04 and 26.04, and no `selinux_type`.

### Cost

**Whole apply, measured later by track A with no other job of this project on the host (other projects had VMs there)** (`r2-perf.md`: 20 existing files replaced, 5 runs each, against R1): +1 % on Rocky Linux 9, within the spread, and +3 % on Ubuntu 24.04. Larger numbers of files were not measured for this change.

**The measurement of track B itself gave no reliable value for a whole apply.** The run on Rocky Linux 9 was too long: 100 files take about 52 s with either program, it hit its time limit, and
the shorter repetition was stopped. What it had written is one round, with another job on the same machine: xfs, 100 new files 52.2 s before and
54.1 s after, 100 replaced 54.5 and 62.0 s, 400 new 209 and 216 s, 400 replaced 218 and 255 s. ext4 has one pair only (100 new files, 65.1 and 66.6 s).

**The sync alone**, on Ubuntu 24.04 with other work on the same machine, so for orientation only: files of 3,000 bytes written the way the staging script does it, three
rounds, median.

| File system | Files | without | with `sync -d` (range) | per file |
|---|---|---|---|---|
| ext4, root file system | 100 new | 0.4 s | 2.6 s (1.4 to 5.4) | 22 ms |
| ext4, root file system | 100 replaced | 0.3 s | 2.3 s (0.7 to 2.5) | 19 ms |
| ext4, root file system | 400 new | 1.5 s | 11.4 s (7.2 to 17.6) | 25 ms |
| ext4, root file system | 400 replaced | 1.5 s | 11.7 s (6.4 to 18.8) | 25 ms |
| xfs, loop device on ext4 | 100 new | 0.4 s | 5.6 s (2.2 to 8.2) | 52 ms |
| xfs, loop device on ext4 | 100 replaced | 0.4 s | 7.3 s (3.1 to 7.8) | 69 ms |
| xfs, loop device on ext4 | 400 new | 1.3 s | 24.1 s (23.8 to 27.5) | 57 ms |
| xfs, loop device on ext4 | 400 replaced | 1.4 s | 22.2 s (14.8 to 25.8) | 52 ms |

A loop device pays every sync twice, so the xfs rows are an upper bound. `sync -d` is one `fdatasync` of the one file on coreutils 8.32, 9.x and on the other
implementation in Ubuntu 26.04 (`strace`).

**Decision: no batching now.** An apply takes about 500 ms for a file on Rocky Linux 9; the one round above showed 3 to 17 per cent more. Batching would have to stage several files, sync them with
one command and publish them afterwards. That changes the order of resources and what a failure in the middle leaves. It becomes worth a design when applies get much faster than this, because then
the sync is the larger part.
