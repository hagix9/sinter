# v1.25.0 R2: a failed write to the disk is a failure

Scope: audit finding IA-R2-01 (`sync` of Ubuntu 26.04) and the ignored failure of the unpacking script on every OS. Owner ruling: correct both; no
package, setting or new dependency on the target; number, order and strength of the syncs are not reduced; no fall-back to a call that cannot tell.

## 1. What was wrong

| Place | Call before | Ubuntu 26.04 | other OS | since |
|---|---|---|---|---|
| record of an owed handler (`owed.sh`) | `sync -- FILE`, `sync -- DIR` | a failure was not seen | seen | v1.25.0, unreleased |
| backup with history (`fsdedup.sh`): copy | `sync -- FILE`; `sync -f` for a directory | not seen for a file | seen; data of a directory copy only since Linux 5.8 | v1.24.0 |
| the same: names after the rename | `sync … \|\| :` | not seen | ignored | v1.24.0 |
| replacement of a sudoers file (`fsaccess.sh`): the new file | `sync -- FILE` | not seen here, but the staging script had already done `sync -d` for it | seen | v1.24.0 |
| the same: its name after the rename | `sync -- . \|\| :` | not seen | ignored | v1.24.0 |
| archive (`fsunpack.sh`) | `sync -f . \|\| sync` | ignored | ignored | v1.25.0, unreleased |
| ordinary files (`fsstage.sh`) | `sync -d -- payload` | seen | seen | v1.25.0, not changed here |

`sync FILE` of uutils coreutils 0.10.0 is `sync(2)`, which has no error. Its `-d` (`fdatasync`) and `-f` (`syncfs`) report one.

## 2. `src/ondisk.sh`

One shell part in front of the four scripts, inside the SHA-256 of each. `src/ondisk.rs` has a test that none of them calls `sync` itself.

- `to_disk PATH…`: 0 only when each is on the disk. `gnusync`, then `sync`, is taken when its `--version` says `(GNU coreutils)`; the name alone is not
  believed. Any other program gets `-d` for a file, `-f` and then `-d` for a directory, one by one.
- `system_to_disk DIR…`: with GNU `sync` the directory, the file system, the directory; otherwise the file system, then `-d` for the directory. Found on
  real hosts with ext4: `syncfs` can answer 0 although the journal has just failed and the new name is lost (Linux 5.14 and 7.0), and on 5.14 the
  directory does not tell it any more either when it is asked only afterwards. Asked first, it does. These are questions after a yes, never a second try
  after a no. What is left: 5.14 without GNU `sync` (no supported OS), and metadata that `syncfs` itself writes on 5.14.
- `tree_to_disk DIR`: that once, then `-d` for every regular file. Linux before 5.8 does not report failed data for the file system, and a
  later one reports it only to the first who asks.

Rules: no `sync` without an operand. No second try to confirm: after an error Linux marks the pages clean, and the next `fsync` says 0. The one other call
after a failure is `-f` when **every** message is `Invalid argument` (uutils: `Invalid input`), which is no write but a file system that cannot do it for a directory, and only
when all operands are directories.

## 3. After the rename

A name that did not get to the disk was ignored so far, because the content was safe. That is not kept: a caller that goes on relies on it.

- **Backup.** The next run would find the same content under the final name and say "unchanged". So the record gets `state unwritten` before the
  rename and loses it when the names are confirmed. A run that finds it keeps that copy under a dated name, stores a new one and syncs every directory from
  the store down. This also covers a run that was killed in between. Records get their content on the disk before their name: an empty one refused the
  path for ever. Cost: two more small syncs for a new backup, three for a changed one, one for an unchanged one that was copied again.
- **sudoers.** The new file stays: it passed the checks, and putting the old one back needs the same disk. Exit 6, a failure that has changed the host, with
  what a power cut can bring back. After a rejected file was put back, its removal is synced as well, and the message says when that failed.
- **Owed record.** A directory made for it is removed again when its name was not confirmed; one without an entry is synced again.
- **Archive.** Its rename is not synced (as for files, DESIGN §24.6): after a power cut within seconds the directory can be missing, never partial.

## 4. Limits

- Directories that a failed run made are synced again by the next one. For them that is a second question. ext4 and XFS stop writing after a failed
  journal write, so the answer stays "no"; other file systems may differ.
- v1.24.0 does not know `state unwritten`. Where it still uses the same store, it can call such a copy unchanged and drop the mark.
- After a kill between the mark and the rename, `list` shows the time of the new copy for the old one.
- A disk that confirms and loses the data, a RAID controller without a battery, and a guest whose host caches writes cannot be found out from here.
- NFS, FUSE
and other file systems report as they do.
- The controller's own files (approvals, restore recipes) are outside this change.
