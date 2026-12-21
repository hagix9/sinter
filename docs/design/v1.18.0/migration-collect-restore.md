# Design delta: existing-server migration, age-encrypted collection and safe restore (MIG-E0..MIG-E6)

Status: **MIG-R1 corrections 2026-12-07 in §23 supersede the statements it names (marked
"superseded" in place).** **DESIGN DELTA, 2026-12-06, revision R2 (MIG-E0, after the
independent design audit `AUDIT-MIG-E0-DESIGN.md` and its recheck
`AUDIT-MIG-E0-DESIGN-RECHECK.md`, both CONDITIONAL GO; §19, §20).** Written for the
Owner instruction of 2026-12-06 #5 ("Owner #5"). It reconciles the existing
design `discover-enroll-and-secrets.md` (R2, design commit `87b0cc4`, audited
GO) with the new requirements; it does not redesign from scratch. Where the
two documents disagree, **this document wins for the MIG-E scope**, and the
older text carries a dated "superseded by Owner #5" note.
Base: branch `work/v1.18.0-mig` at `e30c8fcb`. Nothing is implemented by this
document. It needs the independent design audit of Owner #5 §12 (E0) before
MIG-E1 starts; no further Owner gate is requested (§18).

Reading order: §1 inputs, §2 classification of existing items, §3 decisions
in one table, §4–§13 the decisions in detail, §14 work breakdown, §15 tests
and threats, §16 replacement texts for DESIGN/FR ledgers, §17 residual risks
and NOT VERIFIED, §18 open questions, §19 response to the independent
audit (R1), §20 response to the recheck (R2).

Conventions: as in the older design. "Entry" = one file, directory or
symbolic link inside an artifact. "Artifact" = one age file produced by one
collection run. "Restore recipe" = the candidate recipe generated from an
artifact. OS paths are distribution paths, not environment identifiers.

---

## 1. Inputs reconciled

| Input | Use here |
|---|---|
| Owner #5 §2–§23 | binding requirements; section numbers cited as "O§n" |
| `discover-enroll-and-secrets.md` R2 | D1–D5, S0–S4, §5.4 deny list, §10 safety, §11 secret collection, §12 CLI, §13 tests, §14 plan, §16 risks, §17 OD-DSC-1..15, §19 audit responses |
| Enroll (enroll.sh) reference | only what the older design §1–§2 recorded (site pages, source read at a fixed commit, never run); nothing new was fetched |
| Code at `e30c8fcb` | verified item by item in §2 (file:line) |
| DESIGN.md | §4.10 path syntax, §23 trust boundary, §23.2 another account's tree, §24 metadata contract, §25 safe replacement, §26 file/directory/link, §33 exit codes, §40.6 backup store, §46 discover, §65 keygen |
| Future feature register | FR-025 (mandatory condition "SSH private keys are not collected"), FR-067, §20.1 |
| age 0.13.0 source (`src/primitives/stream.rs`, read only) | StreamWriter plaintext chunk is `Zeroizing`; StreamReader chunk is a `SecretSlice`; a stream that ends before the last-chunk flag is an error |

## 2. Classification of existing items (O§3)

Groups: **G1** implemented, reusable as is; **G2** small extension;
**G3** new implementation; **G4** existing design must change;
**G5** not needed for migration.

| # | Item | Evidence (file:line at `e30c8fcb`) | Group | Use in MIG-E |
|---|---|---|---|---|
| 1 | age encryption to recipients, whole buffer, 16 MiB cap | `src/secrets.rs:561` `encrypt_to_recipients`, `:588` `write_age`, `:47` `MAX_SECRET_BYTES` | G2 | add a streaming wrapper over the same `Encryptor::wrap_output` (no new crypto); per-entry restore files keep using the buffer form |
| 2 | age decryption, pre-reserved zeroizing output | `src/secrets.rs:611`, `:615` | G2 | add a bounded streaming reader for artifacts (`Decryptor` + `take`); per-entry files unchanged |
| 3 | recipient parsing, ≤256, strict case | `src/secrets.rs:250`, `:70` | G1 | reused; discover caps at 16 (OD-DSC-6) |
| 4 | header inspection without decryption | `src/secrets.rs:463` | G1 | `secrets inspect` without identity |
| 5 | `Secret` zeroizing carrier, no content in `Debug` | `src/secrets.rs:162`, `:189` | G1 | plaintext holder |
| 6 | `harden_process` (core 0; Linux non-dumpable) | `src/secrets.rs:664` | G1 | called once before the first secret read; **failure stops** (OD-DSC-8). Note: `secrets_cli` only warns (`src/secrets_cli.rs:358`); collection must not reuse that warning-only path |
| 7 | identity discovery, `/dev/tty` prompter, `Io`/`Env`/`Prompter` injection | `src/secrets_cli.rs:967`, `:171`, `:181`, `:252`, `:340` | G1 | restore-recipe identity loading; TTY confirmation; tests inject a prompter |
| 8 | implicit `recipients.txt` search | `src/secrets_cli.rs:47`, `:706` | G5 | **not used** for collection or restore-recipe (§9.3) |
| 9 | atomic no-clobber publication (whole buffer) | `src/securefile.rs:200` `publish_new`; non-atomic fallback `:38` | G2 | new streaming variant: ciphertext temp file in the output directory, then hard link; the non-atomic fallback is **not** used for artifacts (refuse instead) |
| 10 | `{ secret: … }` reference on `file.content` (raw bytes, binary OK) and `user.password_hash` | `src/secret_source.rs:52`, `src/resources.rs:788`, `src/accounts.rs:130` | G1 | restore recipe references |
| 11 | per-run secret cache (`Arc<Zeroizing>` kept for the run) | `src/resources.rs:731`–`:735` | G1 (limit) | bounds the restore plaintext per recipe → total cap of §12 |
| 12 | password hash formats `$y$`/`$6$` only; lock relation; `chpasswd -e` stdin | `src/passwd_hash.rs:92`, `:126`, `:150`, `:160` | G1 + G2 | restore reused as is; add a format-class function for reports (no hash in output) |
| 13 | shadow observation through ordinary `Output` | `src/accounts.rs:1473`–`:1500`, `src/targetfs.rs:2224` | G5 for collection | not used to collect (non-zeroizing growing `Vec`; older design §11.5 M-2); collection uses the secret sink (row 18) |
| 14 | user resource: never renumbers; locked-with-different-hash refused | `src/accounts.rs:10`, `:1914` | G1 | **G2 (R1)**: restore keeps lock state; new optional `password_locked` and `password_aging` fields and the expiry fence (§7.3) |
| 15 | discover command, one host, plan-mode engine, outputs 0600 exclusive | `src/main.rs:150`–`:182`, `src/discover.rs:1026`, `:1232`, `:1278` | G2 | new options (§9); `--output` becomes optional when an artifact is written |
| 16 | discover `--include-path` (64, ASCII-only path, ≤64 KiB text, no recursion), secret names never read | `src/discover.rs:30`, `:32`, `:95`, `:215` | G1 (unchanged) | plaintext discover keeps exactly this; encrypted collection has its own path rule (§9.6) |
| 17 | discover content classifier | `src/discover.rs:231` | G1 | unchanged for plaintext discover |
| 18 | SSH capture: 8 KiB stack buffer, growing `Vec`, 1 MiB cap, observer sees chunks; `Output` derives `Debug`+`Clone` | `src/executor.rs:1957`, `:9`, `:157` | G3 | new SSH-only secret sink (older design `CaptureSecret`, extended to stream into a bounded entry buffer) |
| 19 | sensitive request redaction in `CommandRecord`; not batchable | `src/executor.rs:714`, `:139` | G1 | every secret read is `sensitive = true` |
| 20 | `ExecRequest` stdin zeroized on drop | `src/executor.rs:66` | G1 | restore transfer |
| 21 | SSH host key SHA-256 of the connection | `src/executor.rs:593` | G1 | bound into the artifact header and the confirmation |
| 22 | remote command form `/usr/bin/env -i -C <cwd> … argv`, sudo wrapper | `src/executor.rs:2727` | G1 | fixed argv only |
| 23 | lstat, lstat+nlink, nofollow read bracketed by two lstats (256 KiB, via `Output`) | `src/targetfs.rs:2310`, `:2335`, `:2509` | G2 | same pattern with the secret sink, a 16 MiB cap, and a batched after-stat |
| 24 | batched `stat --printf` NUL records | `src/targetfs.rs:4530` | G2 | add `%h` (nlink) for collection |
| 25 | parent-walk trust check, no symlinked parents | DESIGN §23; `src/targetfs.rs` (entry gate) | G1 | reading identity and restore parents |
| 26 | operating inside another account's tree as that account (`setpriv`) | DESIGN §23.2; `src/targetfs.rs:1629` | G1 | read user trees as the user (confused-deputy guard, older design N-1); restore into home directories |
| 27 | xattr capture (`getfattr -d -m - -e base64`), POSIX ACL capture (`getfacl`), capability flags | `src/targetfs.rs:2600`, `:2635`, `:453` | G1 | collected as metadata (§10) |
| 28 | `discover_observe` fixed shapes (`dd … bs=65537`) | `src/targetfs.rs:42`, `:2020` | G2 | new discover-only shapes: walk, secret read, single shadow record, recording checks |
| 29 | staging/publication script (umask 077, private staging dir, owner/mode before rename) | `src/fsstage.sh` header, `src/fsstage.rs:25` | G1 | restore publication on the target (unchanged, SHA pinned) |
| 30 | file/directory/link resources | `src/model.rs:5677`–`:5681`, DESIGN §26 | G1 + G2 | restore; add `on_conflict` (§11.3) |
| 31 | pre-apply backup (`cp -a` on the target into a 0700 store) | `src/backup.rs:1`–`:43` | G1 (not emitted) | restore recipes emit no `backup` by default (§11.6) |
| 32 | tunnel refuses sensitive resources and secret references | `src/operate/policy.rs:1331` | G1 | restore recipes cannot run through the tunnel |
| 33 | MCP refuses secret references; `sinter_discover` is not a tool | `src/mcp.rs:489`, `src/mcp_boundary_tests.rs:599` | G1 | refusal kept; regression tests added for new options |
| 34 | SSHSIG sign/verify (approvals) | `src/operate/sshsig.rs:350`, `:405` | G5 for v1.18.0 | artifact signing deferred (§8.6) |
| 35 | older design §11.1–§11.3: SSH keys class `never` | design R2 §11.1 | **G4** | superseded: explicit permissions (§6) |
| 36 | older design §11.4: per-path `--secret-class`, deny list refused by `--include-secret`, files only | design R2 §11.4, §11.9 | **G4** | superseded: whole-artifact encryption; classes only gate permissions; directories allowed (§6) |
| 37 | older design §6.1 snapshot directory + `MANIFEST.sha256` + offline commands | design R2 §6 | **G4** (partly) | E5 writes a single snapshot file; offline verify/explain/render/diff stay deferred |
| 38 | older design §11.8 per-secret `.age` files in a discover output directory | design R2 §11.8 | **G4** | collection writes one artifact; per-entry `.age` files are produced by restore-recipe (§11) |
| 39 | older design §11.10 confirmation options | design R2 §11.10, OD-DSC-11 | **G4** (decided) | (a) TTY confirmation + mandatory allow-list for key/hash classes (§9.4; superseded by §23.3: every encrypted collection) |
| 40 | RPM manual packages (Red Hat family unsupported today) | `src/discover.rs:531`–`:538` | G3 | E5, measured form only (§13) |
| 41 | `authorized_keys` resource | none in `src/` (only discover deny names) | G5 | whole-file `file` restore is enough; no new resource |
| 42 | multi-host collection, commonality, plugin `[[type.discover]]`, snapshot diff | design R2 §7–§9 (D3, D4, D5, S2, S3, S4) | G5 | deferred |
| 43 | Enroll-style `--dangerous`, remote zipapp, notifications | design R2 §2.4, §4 | G5 | not adopted (unchanged) |

## 3. Decisions at a glance

| Topic | Decision | Section |
|---|---|---|
| a. Encryption location | **controller-side**, streaming age encryption in memory; target needs no age and receives no key | §4 |
| b. Reading on the host | fixed argv only: `find -P -xdev -maxdepth 17` walk (listing; depth 17 or any find error refuses the root), `dd iflag=nofollow,nonblock` per file, batched lstat of the entry and the forbidden set before/after each read, identity per §23/§23.2 (`setpriv` as the tree owner), no tar; one entry (≤ 16 MiB) buffered, not streamed | §5 |
| c. Artifact format | one standard age file (decryptable by `age -d`) whose plaintext is a strict Sinter container `sinter-collect/1` (header, entries, data, accounts, exclusions, trailer); plaintext sidecar holds only non-secret metadata and the ciphertext digest | §8 |
| d. CLI | collection = `sinter discover` options; restore = new offline `sinter secrets restore-recipe` + `sinter secrets inspect`, then ordinary `plan`/`apply`/`audit` | §9 |
| e. Permissions | default exclude; `--allow-private-keys`; `--allow-host-keys` (needs `--secret-purpose restore`); separate flags again at restore-recipe; TTY confirmation for every encrypted collection; root-owned recipient allow-list mandatory when keys or hashes are selected (superseded by §23.3: mandatory for every encrypted collection and restore-recipe); local CLI only | §6, §9.4 |
| f. Password hashes | `--include-password-hash NAME`, one `getent -s files shadow NAME` per user through the secret sink; only `$y$`/`$6$` collected, locked ones too (hash without `!`, lock carried as a separate field); shadow aging/expiry fields 3–8 carried; empty/no-password/weak reported, never carried; restore via `user.password_hash` + new `password_locked` + `password_aging` with an expiry fence; a lock is never removed, an expired account never becomes loginable | §7 |
| g. Attributes | owner/group (names + ids), mode, kind, symlink target restored; mtime, ACL, xattrs, SELinux label, capabilities, hard links collected as metadata and **reported as not preserved** | §10 |
| h. Restore safety | strict parse; path, duplicate, type and size checks; mapping options; `on_conflict: refuse` by default; setuid/setgid refused by default; no recursive chmod/chown; no backup emitted (warning when `backup.paths` covers a secret file); per-file atomicity only; mandatory artifact pin; host identity bound to the recorded SSH host key | §11, §8.4 |
| i. Limits | 16 MiB per file (single larger files are a known limitation, §12.4), 256 MiB per artifact, 10 000 entries, depth 16, 128 roots, 64 users, 1–16 recipients; walk output ≤ 8 MiB per root; per-read timeout 120 s; run limit 4 h | §12 |
| j. enroll-equivalent | existing discover + RPM manual packages (measured), `--snapshot FILE`, `--procedure FILE`, artifact linking; recipes stay candidates | §13 |
| k. Work split | E1 fixes the format and the sink first; E2/E3/E4 in parallel afterwards; E5 after E1; E6 after E2–E5 | §14 |
| m. Owner questions | **none major** | §18 |

## 4. Encryption location (decision a)

### 4.1 Options compared

| Criterion (O§4.2) | Host-side encryption | Controller-side encryption (chosen) |
|---|---|---|
| age required on managed host | yes (install, or upload a binary = an agent) | **no** |
| identity on the host | no (recipients suffice) | no |
| custom crypto risk | high if a non-age tool (e.g. openssl) were used instead | none: `age` crate only |
| plaintext on the host beyond the source file | the encrypting process; a staging file if the tool needs one | the reading process (`dd`) and kernel buffers only |
| plaintext on the wire | none (ciphertext) | inside the SSH channel only (encrypted and server-authenticated transport, strict host key check, `src/executor.rs:2522`) |
| plaintext on the controller | none | memory only (§4.2) |
| agentless / read-only target (DESIGN §46.2) | broken (program upload or package install) | kept |
| content checks before encryption (private-key detection, forbidden content) | would have to run on the host | run on the controller in Sinter code, testable |

Host-side encryption without age would need either an uploaded program
(agent) or an ad-hoc composition of other tools (custom crypto). Both are
excluded by O§4.2 and O§10. Controller-side encryption is the only option
that keeps the agentless model, uses the reviewed age path, and lets the
controller run the classification before anything is encrypted.

### 4.2 Where plaintext exists (stated exactly)

| Place | Plaintext? | Bound / protection |
|---|---|---|
| target: the source file, `dd`'s buffer, pipe/socket buffers, `sshd`, `sudo` | yes (it is the source) | `sudo` I/O logging and session recording are checked and refuse the run (§5.5) |
| SSH transport | ciphertext | SSH channel encryption; host key verified |
| controller: libssh2 decrypted packet buffers | yes | **not zeroized by Sinter** (library internals; NOT VERIFIED) |
| controller: executor staging buffer (8 KiB) | yes | `Zeroizing`, cleared on every exit path (§5.3) |
| controller: entry buffer | yes, one entry at a time | pre-allocated `Zeroizing<Vec<u8>>` of `size + 1` (≤ 16 MiB + 1), never reallocated, zeroized on every exit path |
| controller: container framing | yes (metadata JSON per entry ≤ 64 KiB) | `Zeroizing` buffers |
| controller: age `StreamWriter` chunk (64 KiB) | yes | `Zeroizing` in age 0.13.0 (`stream.rs`, read); the AEAD encrypts in place |
| controller disk | **never plaintext** | only ciphertext temp file in the output directory (§8.5); no `TMPDIR` use; no plaintext fallback on any error |
| controller swap / hibernation / crash dumps | possible | `harden_process` (core limit 0; Linux `PR_SET_DUMPABLE=0`) is the only mitigation; on macOS only the core limit. **No guarantee against swap or a same-user debugger on macOS** is claimed; operators should use encrypted swap and no hibernation (older design §16 risk 1, unchanged) |

## 5. Reading files on the host (decision b)

### 5.1 Commands (all fixed argv, discover-only shapes, `sensitive` where content flows)

| Step | Command (argv) | Runs as | Output use |
|---|---|---|---|
| walk of a directory root | `/usr/bin/find -P <root> -xdev -maxdepth 17 -printf '%y\0%m\0%U\0%G\0%s\0%D\0%i\0%n\0%T@\0%C@\0%d\0%p\0'` | the root's reading identity (§5.2) | listing only: type, mode (incl. setuid/setgid/sticky), uid, gid, size, device, inode, nlink, mtime, ctime, depth, path; 12 NUL-terminated fields per record, parsed strictly; per-shape capture limit 8 MiB. The root is **refused as a whole** (exit 4, nothing of it used) when: the output is truncated (older design §5.4 M-5); any record has depth 17 (`depth_exceeded`: the walk runs one level deeper than the limit of 16 so that excess depth is seen, never silently cut, R1 M-3); `find` exits non-zero or writes anything on stderr (`walk_incomplete`, e.g. an unreadable child directory in a tree read as U, R1 M-3) |
| entry check before a read | one `stat --printf=<format with %h>\0 -- <entry> <forbidden set…>` (row 24) | entry's reading identity for the entry; the forbidden set is stat'ed as root in the same identity rules (root paths) | "before" record of the entry and the current (device, inode) of every forbidden object (§5.4, R1 H-2) |
| read | `/usr/bin/dd if=<path> iflag=nofollow,nonblock bs=<size+1> count=1 status=none` | entry's reading identity | content into the secret sink (§5.3); `sensitive = true`; `iflag=fullblock` is added if the E2 measurement shows it is supported identically by GNU coreutils and uutils (§5.6), so that a short single `read` cannot cause a false refusal |
| entry check after the read | the same `stat` form as before, over the entry and the forbidden set; pipelined: the after-check of entry *i* and the before-check of entry *i+1* are one call when both use the same identity | same | compared with the "before" record; forbidden (device, inode) pairs of both checks are used (§5.4) |
| link target | existing `readlink -n -- <path>` (`src/targetfs.rs` `readlink`) | same identity | stored as text (UTF-8 only) |
| ACL / xattrs | existing `getfacl` / `getfattr -e base64` captures (row 27) | same identity | metadata only |
| names | `getent -s files passwd` / `group` (existing discover shapes) | connection identity | owner/group names |

No `tar`, `cpio` or `rsync`: their availability on minimal installs is not
established, their output would be an archive the controller must parse as
untrusted input, and they do not give the per-entry device/inode needed for
§5.4. Tool assumptions per OS are in §5.6 (R1 L-2): GNU findutils and
util-linux (`setpriv`) on every supported target; **coreutils is GNU on
Rocky/Alma 9, 10 and Ubuntu 24.04 but uutils (Rust coreutils) by default on
Ubuntu 26.04**. busybox targets are not supported (refused when a capture
does not parse).

### 5.2 Reading identity, symlinks, TOCTOU

- **Symlinks are never followed.** `find -P` lists a link as a link;
  `dd iflag=nofollow` fails on a final link (ELOOP); intermediate components
  are covered by the identity rule below.
- **Reading identity per entry** reuses DESIGN §23 and §23.2 (older design
  §11.5 step 2, N-1): if every directory from `/` to the entry's parent is
  root-owned and not group/other-writable, the entry is read as root
  (connection root or `--sudo`); if the first untrusted ancestor is owned by
  an unprivileged account U and every component below it (and the entry)
  belongs to U, the entry is read **as U** through `setpriv` (row 26); any
  other mix is refused for that entry (`identity_mixed`). Sticky
  world-writable directories (`/tmp`) are refused as collection ancestors.
- **What protects against swaps (R1 L-3, corrected).** The before/after
  `stat` of the final entry (kind, mode, uid, gid, size, device, inode,
  nlink, mtime, ctime; bytes read == size) detects a change *of the entry
  itself*, including a swap-and-restore of the entry name (rename, link and
  unlink change ctime). It does **not** detect an intermediate directory
  being swapped to a symbolic link and back during the read: the final
  entry keeps its inode and ctime. The protection against that is the
  reading identity: root reads only through a chain that only root can
  change, and inside an account's tree Sinter reads as that account, so a
  swap by U can only make Sinter read something U can read already. No
  privilege is gained; at most U can make the artifact contain other data
  U owns, which the review and the classes then see. A false positive of the
  stat comparison only refuses (fail closed); a difference discards the
  entry's bytes (zeroized) and records `changed_during_read`.
- **Not a snapshot**: entries are read one after the other; the artifact is
  not a point-in-time image of the tree, and files created or removed during
  the run may or may not appear. Live databases are not made consistent.
  This is stated in help, docs and the procedure text (O§11).

### 5.3 Secret sink in the SSH executor

New SSH-only execution mode (implementation of the older design's
`CaptureSecret`, unchanged requirements, plus one change: the sink is sized
from the "before" size):

- the caller passes a pre-allocated `Zeroizing<Vec<u8>>` of capacity
  `expected_size + 1` (≤ per-file cap + 1); reading more than
  `expected_size` bytes refuses (`grew_during_read`); no reallocation;
- the 8 KiB staging buffer is zeroized on every exit (success, read error,
  timeout, channel close, deadline, `?` early return, unwinding);
- no `ExecObserver`; stderr goes to a bounded `Zeroizing` buffer and is never
  shown (fixed messages only);
- the result type is not `Clone`, its `Debug` shows lengths only;
- the local executor and the fake executor of production builds refuse the
  mode; the test fake supports it under `#[cfg(test)]`.

**Why one entry is buffered instead of streamed (R1 M-2).** Streaming is
used *across* entries (the artifact is one age stream written incrementally
to a ciphertext temp file); *inside* an entry the bytes are buffered, because
(i) a change detected by the after-check, or forbidden content found by the
content rules (§6.1), must be discarded before anything of it is encrypted,
so that forbidden content never enters even an unpublished ciphertext; and
(ii) the restore path (`file` + `{ secret }`, `secret_source`,
`decrypt_with_cap`, `src/secrets.rs:47`, `:615`, and the per-run secret
cache `src/resources.rs:731`) handles at most `MAX_SECRET_BYTES` = 16 MiB per
file in memory, so a larger entry could be collected but never restored.
Options considered for the per-file limit:

| Option | Effect | Decision |
|---|---|---|
| 16 MiB, buffered (= `MAX_SECRET_BYTES`) | everything collected is restorable; memory ≤ 16 MiB per entry | **chosen for v1.18.0** |
| 64 MiB or more, buffered | needs `MAX_SECRET_BYTES` raised for every secret path and more memory per restore run (the run keeps every opened secret) | not chosen (wider change to a reviewed core) |
| intra-entry streaming: encrypt chunk by chunk and, when the after-check or a content rule fails, discard the **whole** artifact (temp ciphertext only, never published) | bounded memory for any size; forbidden content may briefly exist as ciphertext in the unpublished temp file; needs a streaming restore path (secret streamed to the target's stdin without the per-run cache) | **future design** (recorded as a known limitation, §12.4) |

Behaviour above 16 MiB, everywhere the same: an explicitly named file
larger than 16 MiB is refused at preflight from its `stat` size, **without
reading content** (exit 4 (a), nothing published); a file found in a
directory root that is larger than 16 MiB is excluded as `over_limit`
without reading content, listed, and the run ends with exit 4 (b); a file
that grows beyond its "before" size during the read is `grew_during_read`
(exit 4 (b)). A single file larger than 16 MiB cannot be migrated with
v1.18.0 (§12.4); splitting into several artifacts does not help for one file.

### 5.4 Hard links and forbidden objects (R1 H-2)

- The **forbidden set** (§6.1) and the SSH host private keys are lstat'ed at
  preflight **and again in every entry check** before and after each read
  (§5.1): an object replaced by rename during the run (for example
  `/etc/shadow` after a password change) is followed to its new inode.
- A collected regular file whose (device, inode) equals any forbidden
  object's pair seen at preflight, in its before-check or in its after-check
  is refused (`forbidden_object`), wherever it was found (other name, bind
  mount, hard link). One equal to a host private key is class
  `host_identity` (§6.2).
- A regular file with `nlink > 1` is collected only when every one of its
  links was found as a collected entry in this run (count of equal
  (device, inode) records among collected entries == nlink; excluded and
  forbidden paths never count); it is stored once with a hard-link group and
  restored as independent files (§10). Otherwise it is refused
  (`hardlink_outside_selection`). A hard link to `/etc/shadow` therefore
  fails both this rule and the inode rule.
- Device files, FIFOs, sockets and doors are refused (`special_file`), as is
  any root or entry below `/proc`, `/sys`, `/dev`, `/run` (`pseudo_filesystem`).
  `-xdev` keeps a walk on one filesystem; a mount point inside a root is
  listed as `other_filesystem`, not entered.

### 5.5 Target-side recording check (OD-DSC-14 decided: refuse)

Before the first secret read (older design §11.5 step 3, kept): the sudo
policy (`sudo -n -l` parsed for `log_output`/`log_input` without `!`) when
`--sudo` is used; `Plugin` lines of `/etc/sudo.conf` when `--sudo` is used
(any plugin other than the sudoers policy, I/O and audit plugins; R3 F-1,
§21); the
login shell of the connecting account (and of root on a root login) against
known recorder programs (`tlog-rec-session`, `tlog-rec`); SSSD session
recording (`grep -r -l -s -E '^[[:space:]]*\[session_recording\]' /etc/sssd`,
names only). Recording detected → exit 3, nothing read. **Undeterminable →
refuse** (exit 3): this adopts the older proposal for OD-DSC-14 because the
alternative leaks the plaintext into target logs. The parser is validated on
the measured OS versions; unknown output refuses. Ubuntu 26.04 uses
sudo-rs by default (already handled by the executor's sudo classification,
`src/executor.rs` `SudoFailure`): its `sudo -l` output differs from sudo
1.9 and must be measured; until it is, the check is undeterminable there and
the secret part of a `--sudo` run refuses (a root login is the alternative).

### 5.6 Tool assumptions and argv to measure per OS (R1 L-2)

| Argv | GNU (Rocky/Alma 9, 10; Ubuntu 24.04) | uutils (Ubuntu 26.04 default) | Measurement in E2 |
|---|---|---|---|
| `dd if=… iflag=nofollow,nonblock bs=<n> count=1 status=none` | used by discover today | discover's `bs=65537` form passed release acceptance on Ubuntu 26.04 (DESIGN §46.7) | `bs` up to 16 MiB + 1, ELOOP on a final link, FIFO not blocking, `iflag=fullblock` support, exit codes |
| `stat --printf='%F|%a|%u|%g|%s|%d|%i|%y|%z|%h|%n\0' -- …` (several operands) | existing batched form without `%h` | not measured with `%h` and NUL escapes | field set, `\0` escape, multi-operand order, error per operand |
| `find -P … -xdev -maxdepth 17 -printf …` | GNU findutils | GNU findutils (not replaced) | 12 fields, `%d`, `%C@`, exit/stderr on unreadable dirs |
| `getent -s files shadow NAME`, `getent -s files passwd NAME` | glibc | glibc | exit 2 for a missing name, single record |
| `setpriv --reuid … --regid … --init-groups --no-new-privs --` | util-linux | util-linux | existing (§23.2) |
| `readlink -n --` | GNU | uutils | existing |
| `chage`, `usermod -L` (restore, §7.3) | shadow-utils / passwd | shadow (not uutils) | effect on field 3 (last change); `chage -E 1` denies `su`/`sshd` login; `chage -d/-m/-M/-W/-I/-E` with `-1`; see §7.3 |
| `sudo -n -l` | sudo 1.9 | sudo-rs | §5.5 |

A form not measured on an OS version makes the dependent feature refuse
there (fail closed); the result is reported as NOT VERIFIED, never as PASS.

## 6. Classes and permissions (decision e)

Confidentiality is uniform: every entry of an artifact is encrypted. Classes
exist only to **gate permissions** and to drive restore rules.

### 6.1 Forbidden (never collected; no option) (R1 H-2)

| Object | Rule |
|---|---|
| shadow-family files by **path**: any basename matching `shadow`, `gshadow`, `nshadow`, `ngshadow` (the base names shadow-utils uses for live and lock/temporary copies) followed by nothing or by one of the suffixes `-`, `~`, `.bak`, `.old`, `.orig`, `.save`, `.sav`, `.tmp`, `.lock`, `.rpmsave`, `.rpmnew`, `.rpmorig`, `.dpkg-old`, `.dpkg-new`, `.dpkg-dist`, `.dpkg-bak`, `.cfsaved`, `.ucf-old`, `.ucf-dist`, `.<digits>` (rotations), and `.gz`/`.xz`/`.bz2`/`.zst` of any of these; `opasswd` and `opasswd.*` anywhere; every entry below `/var/backups` whose basename contains `shadow` (Debian/Ubuntu `cron.daily` keeps `shadow.bak` and `gshadow.bak` there) | refused by path (case-sensitive match on the final component, before contact for explicit roots, during the walk for directory roots); the entry is excluded with reason `forbidden_shadow` and the run continues; an explicit root that matches refuses the run (exit 2). The path rule is a pre-filter; the inode and content rules below are the real guarantee, because a copy can have any name |
| shadow-family files by **(device, inode)**: the identities of `/etc/shadow`, `/etc/gshadow`, `/etc/shadow-`, `/etc/gshadow-`, `/etc/security/opasswd` and every `/var/backups/*shadow*` | taken in the preflight and **re-stat'ed in every per-entry stat call before and after each read** (§5.1, §5.4); an entry whose identity equals any of them, before or after, is excluded (`forbidden_inode`); a change of a forbidden identity between two calls (rename-over during collection) is recorded and the newly observed identity is added to the set, so a later entry with that inode is also refused |
| content in **shadow format**: a text line with at least 3 colon-separated fields whose second field is a crypt string (`$id$…`, 13-character DES), or starts with `!` or `*`, or is empty while the line has 9 fields | refused after the read, before encryption (`forbidden_content`); one such line is enough. htpasswd lines (`user:hash`, 2 fields) are not matched by this rule |
| content in **gshadow format**: a text file whose non-empty lines all have exactly 4 colon-separated fields and at least one second field starts with `$`, `!` or `*`; or any 4-field line whose second field is a crypt string | refused after the read, before encryption (`forbidden_content`) |
| Samba password databases (`passdb.tdb`, `secrets.tdb`) | refused (password database; Samba is deferred) |
| `/proc`, `/sys`, `/dev`, `/run` and special files | refused (§5.4) |
| SSH agent sockets, live sessions, in-memory keys, hardware-token keys | out of scope (O§5.3); sockets are refused as special files anyway |

The content rules run on the buffered entry (§5.3), on uncompressed bytes
only; a compressed copy is caught by the path rule and by the inode rule, not
by content. A compressed shadow copy with an unrelated name and a fresh inode
is therefore not detected; this is stated as residual risk §17 R-10 and is
the reason the operator must not select backup directories of other tools
wholesale (the TTY confirmation lists every selected root).

### 6.2 Permission-gated classes

| Class | Detection (fail closed: any match gives the stricter class) | Collection needs | Restore-recipe needs |
|---|---|---|---|
| `host_identity` | path `/etc/ssh/ssh_host_*_key` (not `.pub`, not `-cert.pub`); (device, inode) of such a key; `/etc/krb5.keytab`; an OpenSSH/PEM private key anywhere under `/etc/ssh` | `--allow-private-keys` **and** `--allow-host-keys` **and** `--secret-purpose restore` **and** a host addressed by a specific inventory label (refused under the generic labels `cli-host` of `--host`, `src/main.rs:5624`, and `inventory-host`, `src/discover.rs:1340`–`:1346`) | `--allow-private-keys --allow-host-keys`, purpose `restore`, `--target-host` equal to the source host label **and** `--confirm-source-host-key SHA256:…` equal to the header's `source.ssh_host_key_sha256` (§8.4, R1 M-4); never with purpose `deploy` |
| `private_key` | path: any file below a component named `.ssh` or `.gnupg` whose name is not in the public set (`authorized_keys`, `authorized_keys2`, `known_hosts`, `known_hosts.old`, `config`, `environment`, `rc`, `*.pub`, `*-cert.pub`); `id_*`; extensions `.key .pem .p8 .der .p12 .pfx .jks .keystore`; content anywhere: `-----BEGIN` … `PRIVATE KEY-----` (any type, encrypted too), `-----BEGIN PGP PRIVATE KEY BLOCK-----`, `PuTTY-User-Key-File-`, `AGE-SECRET-KEY-1` or `AGE-PLUGIN-` (any case), a WireGuard `PrivateKey =` line, keytab magic `0x05 0x02` at offset 0 | `--allow-private-keys` | `--allow-private-keys` |
| `password_hash` | only through `--include-password-hash` (§7) | the option itself | user entries are emitted only for `restore` purpose by default; `deploy` refuses them (older §11.3 disposition `reconfigure` kept) |
| `plain` | everything else | nothing extra (still encrypted, still confirmed) | nothing extra |

Path rules are evaluated before contact for explicit roots; content rules
after each read, before encryption. An explicitly named file whose path rule
needs a permission that was not given refuses the run before contact
(exit 2). A file found inside a directory root that needs a missing
permission is **excluded** with its class and the option that would include
it (exit stays 0, §12.3). A content match that needs a missing permission on
an explicitly named file is a failure of that selection (exit 4).

v1.21.1 (G2-PEM): the `.pem` and `.der` extensions name a private key only by
convention; certificates and public keys use them too. In `--secrets encrypt`
and at restore-recipe, a regular file whose path is a private key **only**
because of one of these extensions (not below `.ssh`, `.gnupg` or a
`private` component, not `id_*`, not a key store name, not host identity) is
classed by its content when it is read (`collect_class::class_from_facts`):
`plain` when the whole content is public certificates or public keys
(PEM, `collect_class::public_key_material`, or one binary DER certificate,
CRL or SubjectPublicKeyInfo, `public_der_material`, structure checked and no
private key at any depth), otherwise `private_key` as before (a private key,
a certificate together with a key, an empty, unknown or corrupt content).
`--secrets preview` reads no content and keeps the name's class. An explicit
`.pem` / `.der` root is therefore not refused before contact; if it holds
anything but public material it is excluded after the read and the selection
fails (exit 4). An artifact written by an earlier version keeps its recorded
class (the stricter class wins at restore).

### 6.3 Who can run it

- Local CLI only. `sinter discover` is not an MCP tool
  (`src/mcp_boundary_tests.rs:599`); `sinter secrets` is not reachable
  through MCP, `sinter serve`, the tunnel or tunnel apply (DESIGN §65.7);
  restore recipes carry secret references, which the tunnel policy and MCP
  refuse (`src/operate/policy.rs:1331`, `src/mcp.rs:489`). New regression
  tests pin that none of the new options or subcommands appears in the MCP
  tool list, the operate tools, or the serve profiles, and that a restore
  recipe is refused through the tunnel.
- No MCP/Tunnel privilege is extended. Nothing in this design adds an
  automatic or remote trigger.
- Local agents in the operator's shell are addressed by §9.4 (TTY +
  allow-list), with the preconditions of the older design §11.10 N-3.

## 7. Password hashes (decision f; R1 M-1, H-1)

### 7.1 Collection

- `--include-password-hash NAME` (exact local account name, repeatable,
  ≤ 64; names validated like the `user` resource).
- Preflight (non-secret): `getent -s files passwd NAME` for each name; a
  missing local account refuses the run before any secret read (exit 4(a),
  nothing published).
- Read: one `getent -s files shadow NAME` per user, through the secret sink,
  `sensitive = true` fixed, as root. Never the file, never all records.
- The shadow record is parsed in the zeroizing buffer. Field 2 (the password
  field) and fields 3–9 (aging and expiry) are kept; field 1 must equal the
  requested name (otherwise the user fails, `record_mismatch`). Classification
  (`passwd_hash::classify`, row 12, plus the lock prefix rule below):

| Stored field 2 | Recorded state | Hash carried? | Restore |
|---|---|---|---|
| `$y$…` or `$6$…` accepted by `passwd_hash` | `hash`, `locked: false` + format | yes (encrypted) | `user.password_hash: { secret }`, `password_locked: false`, `password_aging` |
| `!` or `!!` followed by a `$y$…`/`$6$…` hash accepted by `passwd_hash` | `hash`, `locked: true` + format | **yes** (encrypted, the hash **without** the `!` prefix) | `user.password_hash: { secret }`, `password_locked: true`, `password_aging`; the account is never unlocked (§7.3) |
| other crypt formats (`$1$`, `$5$`, `$2b$`, DES, …), locked or not | `unsupported_format` + format class + `locked` | **no** | not restored; report says "reset the password"; a locked source is reported as locked |
| `!`, `!!`, `*`, `!*` (no hash) | `no_password` | no | the restore recipe emits the `user` without any password field; a missing account is created by `useradd` without a password (locked), so it is not password-loginable; an existing account's password field is not touched; the report lists the recorded aging fields for the operator |
| empty | `empty` | no | never restored; the report states that the source allowed password-less login (if PAM permitted it) and that the restored account will **not** (authentication condition changes) |

Why the lock is carried as a separate, non-secret field and not as a `!`
prefix inside the secret (R1 M-1, main-session decision "choose by safety"):

1. The lock state is visible in plan, apply and audit output and in the
   restore recipe, where an operator reviews it; a prefix inside the
   ciphertext would be invisible until apply.
2. Editing a ciphertext or replacing the secret file can never unlock an
   account: the lock is a recipe field, and §7.3 makes Sinter unable to
   remove a lock at all.
3. `passwd_hash::parse_secret` (`src/passwd_hash.rs:107`) stays unchanged:
   it keeps refusing `!`, so a secret file that carries a prefix is still
   refused.
4. `!!hash` (shadow-utils "never set") and `!hash` (`usermod -L`) are both
   recorded as `locked: true`; the restore re-locks with `usermod -L`, which
   writes a single `!`. This normalisation is documented and reported; both
   forms deny password login.

Shadow fields 3–9 are recorded as integers or null (empty field):
`last_change` (3), `min_days` (4), `max_days` (5), `warn_days` (6),
`inactive_days` (7), `expire_date` (8), and `reserved` (9, recorded, never
restored; a non-empty field 9 is reported). A non-numeric value in 3–8
fails that user (`aging_unparsable`, the hash is dropped). `last_change = 0`
(forced change at next login) is preserved as 0.

### 7.2 Account record (ACCOUNT, §8.2)

With each user the container stores the non-secret account record from the
passwd/group databases: name, uid, primary gid and group name, home, shell
(never GECOS), the state above, `locked`, `format`, and `shadow_aging`
{`last_change`, `min_days`, `max_days`, `warn_days`, `inactive_days`,
`expire_date`, `reserved`}. It never contains a plaintext password; Sinter
never analyses, guesses or converts hashes (O§6). The hash itself is in the
following HASH record, without a lock prefix.

### 7.3 Restore: `user` extension (E3, small)

Two new **optional** fields on the `user` resource, both non-secret:

| Field | Type | Rules |
|---|---|---|
| `password_locked` | bool | requires `password_hash`. `true`: the account must end locked. `false`: the account must have a usable hash **if Sinter sets one**; Sinter never removes an existing lock (a desired `false` against a locked account is the existing `LOCKED_REFUSAL`/Same relation, `src/accounts.rs:1914`, `src/passwd_hash.rs:150`, unchanged). Locked account with the **same** hash and desired `false` (R2 RL-4): plan shows the hash dimension `unchanged` and the lock dimension `not applied: account is locked; Sinter never unlocks` (a warning, no change, no fence); `audit` reports drift on `password_locked` (desired false, actual true) on every run, so the difference is never shown as in sync |
| `password_aging` | map `{last_change, min_days, max_days, warn_days, inactive_days, expire_date}`, each an integer (days since epoch or day counts, `-1`/null = empty field) | requires `password_hash`; validated ranges (0 ≤ value ≤ 2^31-1, or empty); observed from `getent -s files shadow` fields 3–8 in the same sensitive read the hash relation already uses (`src/accounts.rs:1470`–`:1500`); compared per field; never printed with the hash |

Observation and plan: the shadow observation already read for the hash
relation also yields fields 3–8 and the lock prefix (no new read). Plan
shows the lock and aging dimensions by name and value (they are not
secret); the hash dimension stays redacted as today.

Apply uses an **expiry fence** so that no intermediate state is
password-loginable, all fixed argv, each a separate sensitive-free command
except `chpasswd`:

1. `/usr/bin/chage -E 1 -- NAME` — the account is expired (no login by any
   method, PAM `account` fails) before the password changes. The value 1
   (1970-01-02), not 0, is used because `usermod(8)` recommends
   `--expiredate 1` and some consumers treat 0 as "no expiry". Skipped only
   when nothing in the password, lock or aging dimension changes.
2. `/usr/sbin/chpasswd -e` with stdin `name:hash` (existing,
   `src/passwd_hash.rs:160`) — only when the hash dimension differs.
3. `/usr/sbin/usermod -L -- NAME` — when `password_locked: true` and the
   account is not already locked, or after step 2 when `password_locked:
   true` (chpasswd writes an unlocked field).
4. `/usr/bin/chage -d LAST -m MIN -M MAX -W WARN -I INACTIVE -- NAME` — the
   aging fields from the recipe; an empty field is written as `-1`. Runs
   after step 2 because `chpasswd` updates field 3 (last change) itself.
5. `/usr/bin/chage -E EXPIRE -- NAME` last (`-1` when empty) — lifts the
   fence to the recorded value. A recorded expired account
   (`expire_date` in the past) stays expired; a recorded password-expired
   account (`last_change + max_days` in the past, or `last_change = 0`)
   stays password-expired.

A failure at steps 2–5 leaves the account **expired** (fence still up) and
the apply reports the user as failed with the step. The fence is lifted by
**re-running apply** after fixing the cause (it repeats steps 1–5 and ends
with the recorded lock and expiry). The report and the documentation say
not to lift it by hand with `chage -E -1`: if step 3 had not run, that would
leave a newly set hash unlocked and loginable (R2 RL-4). This is fail closed: an expired or
invalidated source account can never become password-loginable on the
target through Sinter. A failure at step 1 aborts before the hash is set.

**Accounts the fence must never touch (R2 RH-1).** Step 1 expires the
account; PAM's `account` stage then denies it everything, including `sshd`
key login and `sudo` (sudo runs `pam_acct_mgmt` for the invoking user even
under `NOPASSWD`; NOT VERIFIED until measured, §17). Because `--sudo` starts
`/usr/bin/sudo` separately for every wrapped command (`src/executor.rs:2708`,
`:2754`), fencing the account Sinter itself uses would make steps 2–5 fail
and leave that account expired and unreachable. Plan therefore **refuses**
any change that needs the fence (hash, lock or aging dimension) when the
target account is:

| Case | How plan decides | Override |
|---|---|---|
| (a) the connection account | the SSH user of the connection (or the local process user for a local target); name equality **or** uid equality with that user, observed through the existing `getent -s files passwd` lookup in plan | none |
| (b) the `--sudo` invoker | same as (a) when `--sudo` is used (the invoker is the connection account); also refused by (a) | **none, ever**: sudo would stop working in the middle of the fence |
| (c) uid 0 | any account with uid 0 on the target, whatever its name, and any desired `user` with uid 0 | none |
| (d) undeterminable | the connection user cannot be determined (no SSH user known, lookup failed) | none: refuse (fail closed) |

The refusal is a fixed message ("the expiry fence cannot be applied to the
account used to connect or to uid 0; nothing was changed") and the report
names the procedure: connect with another administrative account and
re-run plan/apply, or set the password, lock and aging at the console with
`chpasswd -e`, `usermod -L` and `chage` by hand. The hash is not applied
without the fence for these accounts either (a restore that dropped
expiry or lock would widen login). No option relaxes (a)–(d); the decision
is static and does not depend on a runtime probe, so it holds even before
the sudo behaviour is measured. A runtime probe after step 1 was considered
and not chosen: when it fails, the fence can no longer be lifted through
the same path, so it would only report the lock-out, not prevent it.
restore-recipe (offline) cannot know the connection account; it marks
every uid 0 user under "NEW PRIVILEGED PATHS" (§8.4) and leaves the
decision to plan.

Refusals at plan time (before any change):
- the account is one of (a)–(d) above and the change needs the fence;
- `password_aging` given and `/usr/bin/chage` absent, or `password_locked:
  true` and `/usr/sbin/usermod` absent → refuse the user; the hash is not
  applied (main-session decision: if aging cannot be re-set, do not apply
  the hash).
- The measured argv of §5.6 (`chage`, `usermod -L` on shadow-utils for each
  supported OS) are a precondition; an OS whose forms are not measured
  refuses these fields (the hash alone is not applied either, because a
  restore that drops expiry would widen login).
- restore-recipe never emits a `password_hash` without `password_aging`
  (both come from the same ACCOUNT record); a hand-written recipe may use
  `password_hash` alone (existing behaviour, unchanged).

Existing `user` semantics otherwise define the cases (row 14):
- existing account, same uid → the password, lock and aging dimensions are
  compared and set by the fence sequence;
- existing account, different uid/gid → refused (never renumbered);
- existing account locked with a different hash and desired
  `password_locked: false` → refused (`LOCKED_REFUSAL`); with desired
  `password_locked: true` → the hash is set and the account stays locked
  (step 3 re-locks; the lock never lapses because the fence is up);
- missing account → plan shows its creation with the source uid and primary
  group; creation runs before the fence (the account is created locked by
  `useradd` without a password) and then follows steps 1–5;
- `--users existing-only`: restore-recipe emits no `user`/`group` resources
  at all and lists the carried users in the report, for an operator who
  creates accounts separately;
- `/etc/shadow` is never written directly.

Measurement items (§5.6, NOT VERIFIED until measured on each OS): whether
`chpasswd -e` resets field 3 (expected yes; step 4 re-sets it), whether
`usermod -L` or `chage -E` change field 3 (expected no), and that `chage -E
1` makes `su`/`sshd` password login fail, and that `sudo` (sudo 1.9 on
Rocky, sudo-rs on Ubuntu 26.04) run by an expired invoker fails in PAM's
`account` stage (R2 RH-1; the static refusal above does not depend on the
result).

## 8. Artifact format (decision c)

### 8.1 Files

| File | Content | Mode |
|---|---|---|
| `<name>.age` (the path given with `--secrets-output`; must end in `.age`) | one **standard age v1 binary file** (X25519 recipients only), so `sinter secrets decrypt` and the reference `age -d` can open it in an emergency | 0600, published exclusively |
| `<name>.age.meta.json` | plaintext sidecar, schema `sinter-collect-meta/1`: `artifact_id`, `format` (`sinter-collect/1`), `sinter_version`, `created_at`, `recipients` (full `age1…` strings, public), `ciphertext_sha256`, `ciphertext_bytes` | 0600, published after the artifact |

The sidecar contains **no host label, path, user name, entry count, size of
any entry or plaintext digest**. It is a convenience for inventory and
mix-up checks; it is not trusted for anything security-relevant (§8.4).

### 8.2 Plaintext container `sinter-collect/1` (inside age)

```
magic   8 bytes  "SNTRCOL1"
record* type u8 | length u32 big-endian | payload[length]
```

| Type | Name | Payload | Rules |
|---|---|---|---|
| `0x01` | HEADER | JSON ≤ 64 KiB | exactly once, first |
| `0x02` | ENTRY | JSON ≤ 64 KiB | one per entry; `index` strictly increasing from 0 |
| `0x03` | DATA | raw bytes | exactly once directly after a regular-file ENTRY; `length == size` ≤ per-file cap |
| `0x04` | ACCOUNT | JSON ≤ 4 KiB | one per selected user |
| `0x05` | HASH | bytes ≤ 257 | directly after an ACCOUNT with state `hash`, never otherwise |
| `0x06` | EXCLUSION | JSON ≤ 8 KiB | path or user, class, reason code (no content) |
| `0x7F` | TRAILER | JSON ≤ 4 KiB | exactly once, last; `status` (`complete` \| `partial`), `failed_count`, `excluded_count`, counts per type, total DATA bytes, SHA-256 over every byte from the magic to the end of the last record before the trailer; end of stream must follow; `status` is `partial` iff `failed_count > 0` (otherwise refuse) |

HEADER keys (closed set): `schema`, `artifact_id` (128-bit random, hex),
`created_at`, `sinter_version`, `source` {`host_label`, `host_label_generic`
(bool), `ssh_host_key_sha256`, `ssh_host_key_algorithm`, `machine_id` (the
32-hex `/etc/machine-id` read in the preflight through the secret sink, or
null when absent), `os_id`, `os_version`, `arch`, `connected_as_root`,
`sudo`}, `purpose`
(`restore` | `deploy`), `permissions` {`private_keys`, `host_keys`},
`selections` {`roots`, `excludes`, `users`}, `recipients`, `limits`.

ENTRY keys (closed set): `index`, `root` (index into `selections.roots`),
`path`, `kind` (`file` | `dir` | `symlink`), `mode` (four octal digits,
special bits included), `uid`, `gid`, `owner` / `group` (names or null),
`size` (files), `mtime` (seconds and nanoseconds), `link_target` (symlinks),
`hardlink_of` (index of the first entry of the group), `class`
(`plain` | `private_key` | `host_identity`), `acl_access`, `acl_default`
(parsed entries or null), `xattrs` (name → base64 value; `security.selinux`
and `security.capability` included as captured), `selinux` (label or null),
`capability_present` (bool).

ACCOUNT keys (closed set, R1 M-1/H-1): `name`, `uid`, `gid`, `group`,
`home`, `shell`, `state` (`hash` \| `unsupported_format` \| `no_password` \|
`empty` \| failure reason), `format` (or null), `locked` (bool),
`shadow_aging` {`last_change`, `min_days`, `max_days`, `warn_days`,
`inactive_days`, `expire_date`, `reserved`} (integers or null). A HASH
record follows iff `state` is `hash`; the hash bytes never carry a `!`
prefix (the parser refuses one).

FAILURE: a failed entry or user is written as an EXCLUSION with a reason
code from the failure set (`changed_during_read`, `grew_during_read`,
`unreadable`, `over_limit`, `permission_missing`, `forbidden_inode`, …) and
counted in the trailer's `failed_count`; policy exclusions count in
`excluded_count` only.

Parser rules (collection writes, restore-recipe and `inspect` read): unknown
record type, unknown or duplicate JSON key, wrong order, a length over its
cap, a total over §12 caps, a duplicate path, a path not below its `root`,
an entry whose parent (inside the root) is not a `dir` entry listed before
it, a symlink with children, a `hardlink_of` that does not point to an
earlier file entry of the same size, trailing bytes after the trailer, or a
trailer mismatch → refuse the whole artifact (exit 2), nothing written.
Every buffer that holds container plaintext is `Zeroizing`.

### 8.3 Integrity and what age guarantees

- age (ChaCha20-Poly1305 STREAM, 64 KiB chunks, last-chunk flag) gives
  confidentiality and integrity **against anyone who does not hold a
  recipient's private key**: a modified or truncated ciphertext fails to
  decrypt (truncation is detected only at the end of the stream, which is why
  restore-recipe publishes nothing before the end, §11.1).
- age gives **no sender authenticity**: anyone who knows a recipient's public
  key can create a valid artifact. The trailer digest is inside the
  encryption and only detects Sinter's own framing errors; it is not an
  authenticity proof and is never published outside the encryption.
- The sidecar's `ciphertext_sha256` lets an operator record the digest at
  collection (it is printed) and compare later; `inspect` recomputes it.

### 8.4 Mix-up prevention

- restore-recipe requires `--target-host LABEL` (explicit) and writes
  `targets` in the restore recipe so it cannot be applied to another host
  without editing; the header's `source.host_label` is shown, and host
  identity entries require equality (§6.2).
- The header's `purpose` and `permissions` bound what restore-recipe may
  emit: an artifact collected for `deploy` never yields host identity
  entries; restore-recipe flags cannot widen what the collection permitted.
  restore-recipe's `--secret-purpose` defaults to the header's purpose; it
  may narrow `restore` to `deploy` (host identity and user entries are then
  dropped and listed) but never widen `deploy` to `restore`.
- **Mandatory artifact pin (R1 M-5).** restore-recipe requires at least one
  of `--expect-sha256 HEX` (the ciphertext digest printed at collection and
  stored in the sidecar) or `--expect-artifact-id HEX` (checked against the
  header after decryption, before anything is written); neither given →
  exit 2 before decryption. If the sidecar is given or found next to the
  artifact, its `artifact_id` and `ciphertext_sha256` must also match.
  The two pins protect against different things (R2 RL-2):
  - `--expect-sha256` with a digest the operator recorded **elsewhere** at
    collection time (printed by the collection, written down outside the
    artifact's directory) is the **defence against a forged or substituted
    artifact**: a forger who knows a recipient's public key can produce a
    valid age file (§8.3) but not one with the recorded digest.
  - `--expect-artifact-id` only **prevents mix-ups** between the operator's
    own artifacts. It does **not** prevent forgery: the `artifact_id` is in
    the plaintext sidecar (§8.1), so a forger can copy it into a forged
    artifact. The same holds for a digest taken from a sidecar that sits
    next to the artifact.
  restore-recipe prints which pin was used; with `--expect-artifact-id`
  alone it prints "artifact authenticity is not checked (mix-up check
  only)" in stderr, the recipe header and the report.
- **Privileged paths highlighted (R1 M-5).** The restore recipe header
  comment, the stderr summary and the report list first, under "NEW
  PRIVILEGED PATHS", every entry that would create or replace a path below
  `/root`, `/etc/sudoers`, `/etc/sudoers.d`, any `authorized_keys*`, `/etc/ssh`,
  `/etc/pam.d`, `/etc/security`, `/etc/systemd`, `/usr/lib/systemd`,
  `/etc/cron*`, `/var/spool/cron`, `/etc/profile.d`, `/etc/ld.so.*`, and every
  `user` with `uid 0` or membership-relevant group; plan repeats the list.
- **Same-host binding for host identity (R1 M-4).** A fixed label is not an
  identity. Collection records the SSH host key SHA-256 of the connection
  (row 21) and `/etc/machine-id` in the header (inside the encryption) and
  refuses host identity entries when the host label is generic
  (`host_label_generic`). restore-recipe emits host identity entries only
  with `--confirm-source-host-key SHA256:…` equal to
  `source.ssh_host_key_sha256` (the operator reads it from the collection
  confirmation or from `inspect`) and `--target-host` equal to
  `source.host_label`. At apply, the target is reached through the strict
  known_hosts check of the executor, so the label is bound to the machine
  whose key the operator accepted; when the target's current host key
  equals the recorded one (restore onto the same machine), plan reports
  "same host" and, if `machine_id` was recorded, compares it with the
  target's `/etc/machine-id` read in plan (mismatch → refuse the host
  identity entries). The target's machine-id is read through the secret
  sink (`sensitive = true`), compared in memory and dropped; plan, apply,
  audit, records, logs and reports show only `machine_id: match`,
  `mismatch` or `unavailable`, never the value (R2 RL-3). A machine-id or
  host key shared by disk-image clones is not a clone detector: this check
  only confirms the source, not that the target is not a clone (§13.1,
  R-9). When the target is a rebuilt machine with a new key,
  the operator must update known_hosts for the label deliberately before
  plan (that is the documented host key change, §13.1); the recipe cannot
  do it.

### 8.5 Atomic publication on the controller

1. Output checks as discover today (`src/discover.rs:1232`): the artifact,
   its sidecar and every other output must not exist; the directory is a
   real directory owned by the user, not group/other-writable.
2. Free-space check (`statvfs`): available ≥ sum of planned entry sizes from
   the preflight + 1 % + 64 MiB; otherwise exit 5 before any read.
3. Ciphertext is streamed to `.sinter-tmp-<pid>-<nanos>` in the output
   directory (`O_CREAT|O_EXCL|O_NOFOLLOW`, 0600); ENOSPC or any write error
   aborts.
4. After `finish()` of the age writer and an fsync of the file, the temp
   file is published under the final name without replacing anything, in
   this order (R1 L-6): Linux `renameat2(…, RENAME_NOREPLACE)`; macOS
   `renamex_np(…, RENAME_EXCL)`; otherwise (EINVAL/ENOTSUP from the
   filesystem) `link` to the final name (fails if it exists) followed by
   `unlink` of the temp name; otherwise refuse (exit 5). There is no
   non-atomic fallback for artifacts. The directory is fsynced afterwards.
5. Any abort the process can handle (error, SIGINT/SIGTERM/SIGHUP, SSH
   loss, run limit) removes the temp file — it holds ciphertext only — and
   publishes nothing. **SIGKILL, a crash or power loss cannot be handled**:
   they leave a `.sinter-tmp-<pid>-<nanos>` file that contains ciphertext
   only (encrypted to the confirmed recipients, possibly truncated, and
   therefore undecryptable to the end); Sinter never deletes such files
   automatically (a later run cannot prove ownership), and the operator
   removes them; documentation says so. The sidecar is written only after
   the artifact. A failure between the two leaves a complete artifact and
   names it.

### 8.6 Signing (considered, deferred)

Reusing the SSHSIG path of the tunnel approvals (row 34) for a detached
signature over the sidecar was considered (O§10). It is **deferred** to a
later version: it needs key management on the collecting controller and a
verification policy; without it the residual risk is stated (§17 R-3) and
mitigated by the private storage rules, the recorded ciphertext digest and
plan-before-apply review. This is not a requirement that cannot be met
safely; restore output is always a reviewed candidate.

## 9. CLI (decision d)

### 9.1 Collection (extends `sinter discover`, older design §12)

| Option | Meaning |
|---|---|
| `--secrets exclude\|preview\|encrypt` | default `exclude` (unchanged behaviour) |
| `--include-secret PATH` | **file or directory** (directory = recursive walk), repeatable, ≤ 128; absolute normalized path (§9.6 rule); no globs |
| `--exclude-secret PATTERN` | glob relative to the roots (`*`, `?`, `[…]` within a component, `**` as a whole component), matched on the controller; exclude wins; never passed to a shell |
| `--include-password-hash NAME` | §7 |
| `--allow-private-keys`, `--allow-host-keys` | §6.2 |
| `--secret-purpose restore\|deploy` | required with `preview`/`encrypt` (`common` deferred with D4) |
| `--recipient age1…`, `--recipients-file FILE` | explicit only; no `recipients.txt` search; 1–16 |
| `--secrets-output FILE.age` | the artifact (required with `encrypt`) |
| `--output F` | candidate recipe as today; optional when `--secrets-output` is given |
| `--snapshot FILE`, `--procedure FILE` | E5 (§13) |

The older per-path `--secret-class` is dropped (superseded): classes are
detected and fail closed to the stricter class; there is no declarable class.
The options are an error unless `--secrets preview|encrypt` is given.
`--secrets preview` contacts the host, runs the preflight and the walk, and
prints entries with path, kind, size, class decided by path, and decisions;
it reads no content and says that content checks run at collection. It is
informative and not bound to a later run (OD-DSC-11 (a) semantics, older
§11.9).

### 9.2 Restore (new offline subcommands of `sinter secrets`)

| Command | Meaning |
|---|---|
| `sinter secrets inspect ARTIFACT [--identity I] [--format text\|json]` | without identity: sidecar + age header + ciphertext digest; with identity: full decrypt and container validation in memory, then the entry and account table (paths, kinds, modes, owners, sizes, classes, states — **never content or hashes**) |
| `sinter secrets restore-recipe ARTIFACT --identity I --target-host LABEL --output-dir DIR (--recipient … \| --recipients-file …) [--secret-purpose restore\|deploy] [--allow-private-keys] [--allow-host-keys] [--allow-overwrite] [--allow-setid] [--map-path SRC=DST]… [--map-owner SRC=DST]… [--map-group SRC=DST]… [--owner-by-id] [--users existing-only] [--select PATH]… [--selinux-relabel] (--expect-sha256 HEX \| --expect-artifact-id HEX) [--confirm-source-host-key SHA256:…]` | at least one pin is mandatory (§8.4, R1 M-5); `--confirm-source-host-key` is required when host identity entries are emitted (R1 M-4). Decrypts in a stream, validates, and writes a **candidate restore recipe** plus one re-encrypted `.age` per carried file and hash; never contacts a host |

Then the ordinary flow: `sinter plan` (review), `sinter apply`, `sinter
audit` (post-restore verification; secrets compared in memory with the
identity), `sinter apply` again (re-application → unchanged). Restore uses
the existing secret identity search (`--identity`, `SINTER_IDENTITY`,
default identity) of plan/apply.

Name choice: `restore-recipe` says what it makes and that it restores
nothing by itself; `snapshot render` of the older design stays reserved for
plaintext discover snapshots (deferred D2), so there is no second command for
the same purpose. Age identity options are named `--identity` only in the
`sinter secrets` namespace; in `sinter discover`, `-i/--identity` remains the
SSH identity (`src/main.rs:166`).

### 9.3 Recipients

Explicit command-line recipients only, at collection and at restore-recipe
(re-encryption). The recipient allow-list of §9.4 applies to restore-recipe
re-encryption recipients by the same rule as collection (R1 L-7): mandatory
when the emitted set contains `private_key`, `host_identity` or hash
entries, enforced when present otherwise. Recipients written inside an artifact are never used to
encrypt anything (a forged artifact must not choose where secrets go). Full
recipients are recorded in the header and the sidecar (public data).

### 9.4 Confirmation and allow-list (OD-DSC-11 and OD-DSC-13 decided)

- `--secrets encrypt` always asks for confirmation on `/dev/tty` (never
  stdin): host label, SSH host key SHA-256, purpose, permissions, counts per
  class, every `private_key`/`host_identity` path found by path rules, every
  user, recipients in full, output path. The operator types `yes` and the
  last 8 characters of each recipient. No non-interactive mode, no
  `--yes`. Tests inject a `Prompter` (existing seam, row 7); production
  cannot select it.
- The root-owned recipient allow-list `/etc/sinter/discover-recipients`
  (macOS effective path `/private/etc/sinter/discover-recipients`; checks of
  older design §11.7 incl. ACL refusal) is **mandatory when the selection
  includes `--allow-private-keys`, `--allow-host-keys` or
  `--include-password-hash`**, and enforced when present for any other
  encrypted collection. *(Superseded by §23.3, MIG-R1 D-7: mandatory for every
  encrypted collection and for restore-recipe.)* Tests use an injected path through the same test-only
  seam; there is no environment variable or option to move it (test method:
  §15.3).
- The preconditions of older design §11.10 N-3 (no `NOPASSWD`, no shared sudo
  credential cache, Owner identities protected) remain operator
  responsibilities and are documented. Signed approval (option (b)) is
  deferred; non-interactive collection is therefore not offered.

### 9.5 Exit codes (§33, unchanged meanings)

0 all selected entries collected (policy exclusions allowed) · 2 usage,
refused selection, artifact invalid · 3 connection, host key, recording
detected/undeterminable · 4 (a) a preflight refusal after contact (a
selected root or user missing, a selected root forbidden on the host):
nothing read, nothing published; or (b) one or more entries failed during
collection (changed, unreadable, over a limit, content needing a missing
permission): the artifact is published with trailer `status: partial` and
`failed_count` (R1 L-5) and lists them inside the encryption; stderr prints
`PARTIAL ARTIFACT: <n> entries failed` first and then path and reason class
per failure · 5 operation failed
(encryption, disk, SSH loss, interruption, run limit); **nothing
published**.

restore-recipe: 0 written · 2 usage, invalid or mismatched artifact,
missing pin, refused permission · 5 operation failed; nothing published in
either error case. A `partial` artifact is accepted, and restore-recipe
prints the partial banner and writes it at the top of the recipe header
comment and the report.

Where paths may appear (R1 L-7): failure and exclusion paths are printed
only to transient stderr (and stored inside the encryption). They are never
written to a JSON record, the sidecar, the CommandRecord log, the
`--snapshot` file or the `--procedure` file; the collection's
machine-readable output (`--format json`) carries counts and reason codes
only. This matches the no-paths rule for the sidecar (§8.1) and E5
(§13).

### 9.6 New path rule for encrypted collection

`--include-secret` and entry paths: absolute UTF-8, DESIGN §4.10 rules, no
C0/C1 control characters or DEL, none of the Unicode format characters listed
in DESIGN §46.7, component ≤ 255 bytes, path ≤ 4096 bytes. Spaces and
non-ASCII (Japanese) names are allowed (O§13.1). Non-UTF-8 names are excluded
(`undecodable_name`), shown escaped. The ASCII-only `valid_include_path`
of plaintext discover is unchanged.

## 10. Attributes (decision g)

| Attribute | Collected | Restored | How / report |
|---|---|---|---|
| name, directory structure, kind (file/dir/symlink) | yes | yes | `file`, `directory`, `link` resources |
| owner / group names and numeric ids | yes | yes | names by default (`--owner-by-id` for ids); `--map-owner`/`--map-group`; a name the target lacks fails in plan |
| mode incl. sticky | yes | yes | `mode`; setuid/setgid refused by default (§11.4) |
| mtime | yes | **no** | the `file` resource does not manage times; reported `not_preserved: mtime` |
| symlink target (relative, absolute, dangling, cyclic, out of the root) | yes | yes | `link` with the recorded target text, never followed or resolved; absolute and out-of-root targets are emitted and flagged in the report; DESIGN §23 refuses symlinked parents, so a restored link can never redirect a later write of the same or another recipe |
| hard links | yes (groups) | **no** (independent copies) | reported `not_preserved: hardlink` |
| POSIX ACL | yes (`getfacl`) | **no** | reported; DESIGN §24.4 keeps refusing replacement of an existing file whose ACL cannot be preserved |
| xattrs (user.*, trusted.*) | yes | **no** | reported |
| SELinux label | yes (xattr) | **no** (policy default / inheritance) | reported at collection (`not_preserved: selinux`); optional `--selinux-relabel` emits one `command` resource per restored root running `/usr/sbin/restorecon -v -- <marked paths under the root>` (non-recursive operand list, Owner #73 revision, §10.1) with `changed_when: result.stdout != ""`, marks each restored `file`/`directory` resource with `selinux_relabel: true`, and the apply confirms each marked path's type reached the policy default afterwards; for marked resources `audit` compares the SELinux **type** with the target policy default and the audit report shows the outcome. The collected source context is never required to match the target context, and no label is copied from the source |
| file capabilities (`security.capability`) | presence + value | **never** | reported; such entries are restored without capabilities and flagged |

Per-OS expectation (all **NOT VERIFIED** until the E-series tests run; Lima
Rocky Linux 10 aarch64 is the first measured target):

| OS | stat/find/dd/setpriv | getfacl/getfattr | SELinux labels | notes |
|---|---|---|---|---|
| Rocky / AlmaLinux 9, 10 | GNU coreutils, findutils, util-linux | present when `acl`/`attr` installed (capability detection, row 27) | enforcing by default | restorecon available |
| Ubuntu 24.04 | GNU coreutils, findutils, util-linux | same | none (AppArmor) | `selinux` recorded null |
| Ubuntu 26.04 | **uutils** coreutils (`stat`, `dd`, `readlink`), GNU findutils, util-linux; sudo-rs (R1 L-2, §5.6) | same | none (AppArmor) | `selinux` recorded null; uutils forms must be measured before use |
| RHEL 9, 10 | as Rocky (not tested; separate Owner decision) | | | |
| macOS (controller only) | — | — | — | controller side only |

`.ssh` validation at restore-recipe: the `.ssh` directory must be owned by
the account and not group/other-writable (0700 expected), private keys must
not be group/other-readable, `authorized_keys` and `config` must not be
group/other-writable, and the owner must match the account that owns the
home directory after mapping. Violations refuse that entry (report gives the
rule); the operator corrects the source or edits the candidate.

### 10.1 SELinux label comparison in audit (Owner #72 revision; corrected by Owner #73)

Revision record (#73, independent audit MEDIUM-01/02/03). Before #73:
(a) a NotApplicable label facet replaced the whole resource result,
losing a compliant content/metadata verdict; (b) a relabel apply could
succeed on `restorecon`'s exit code alone even when the type never reached
the policy default; (c) the generated relabel ran `restorecon -R` over the
whole restored root, also relabelling files the recipe does not manage.
Owner #73 corrections, implemented with this revision: (a) the facet adds
a note and never replaces the resource result; (b) after an executed
relabel command the engine confirms each managed path's type reached the
policy default (below), and a mismatch or unobservable state fails the
resource; (c) newly generated relabel commands name exactly the marked
paths as non-recursive operands. Marking alone still changes nothing.
Compatibility: unmarked recipes, hand-written commands, and the
collection-time report are unchanged; previously generated recipes keep
their written command meaning (a `-R` command still runs recursively -
the engine only adds the post-state confirmation for marked paths under
its root), while newly generated recipes should be regenerated from the
artifact to get the scoped operand form. Approval/Tunnel binding is
unchanged (the operand list is recipe text, digest-bound like every
`with` value). Out of scope: any general SELinux resource, policy editing
(`semanage fcontext`), forced full-context replacement (`chcon`, no `-F`
is added anywhere), and changing the collected restoration rule ("no").

Revision record (#72). Before: the table above only said "`audit` and the
report compare labels", without defining what is compared, for which
resources, or how unobservable cases report; the implementation compared
no label in audit (#71 measured: a deliberately drifted restored file
audited PASS / `no_drift`). After: this subsection defines the
comparison, and the product was changed to implement it (Owner #72
approved conformance instead of deleting the requirement). The #71 FAIL
evidence and reports stay in Git history and the acceptance record
unchanged. Compatibility: recipes without the new field behave exactly as
before (no label comparison); JSON and text audit shapes gain only a
drift detail / note for marked resources (existing fields, no new exit
code).

Three contexts, never conflated: (1) the source context collected in the
artifact; (2) the target file's current context; (3) the context the
target's effective policy expects for the path (`matchpathcon -n`, which
honours persistent local policy such as `semanage fcontext`). The source
context (1) is reported at collection only (`not_preserved: selinux`); it
is never required to equal (2) or (3), because the target policy wins.

Managed scope. Only resources the recipe explicitly marks are compared:
`selinux_relabel: true` on a `file` or `directory` resource (a literal bool;
anything else is a schema refusal). `restore-recipe --selinux-relabel`
marks every kept file/directory entry under a restored root (the same roots
that get a `relabel_N` command); `link` resources are never marked (a
symlink's own label is not managed here, and links are never followed).
An unmarked resource's label is never compared and never changed by this
feature. The generated relabel command names its operands explicitly:
`/usr/sbin/restorecon -v -- <path>...` with exactly the marked targets at
or below the root, sorted by path, non-recursive (Owner #73 (c)). A
directory operand labels only the directory itself; its contents are
operands only when they are marked entries themselves. Unmanaged files
under a restored root, symlinks, and everything outside the roots are
therefore untouched, and a symlink is never followed to reach a target.
Paths are recipe text, passed argv-separated after `--`; the target-side
safe-path checks of the file machinery are not bypassed (the command runs
only after its `depends_on` entries were restored by those mechanisms).
No `-F`/force is added anywhere. A user's own `chcon` customisation of a
*marked* path is what the relabel command resets when the operator chooses
`--selinux-relabel`; audit merely reports the drift. Custom labels of
unmarked paths are left alone, inside or outside a root.

Comparison contract. The compared part is the **type** component of the
context (the third colon-separated field), mirroring the existing publish
label check for new files (DESIGN §38.18 step 9: "must have the policy
default type for its path"). User, role and range are not compared:
`restorecon` in the measured EL behaviour resets the type to the policy
default while preserving e.g. an `unconfined_u` user on restored files
(#71 evidence), so a user-only difference is a match under this contract,
whereas a forced full-context replacement (`chcon --reference`/explicit
context) is a different operation that Sinter does not perform. A type
difference against the policy default type is drift, whatever the current
type is (customizable or not): audit reports it truthfully. If the policy
default type is a customizable type, `restorecon` may intentionally leave
an operator's customisation in place; the relabel command is still the
unforced `restorecon` above, so such a drift can remain after apply and
audit keeps reporting it (never a success claim). Local persistent policy
is respected through `matchpathcon` itself, never by editing policy.

Audit judgement (marked resources only; existing audit statuses and exit
codes, no new code). Content/metadata comparisons run first and keep their
meaning; the label facet then applies:

| Observation | Audit result |
|---|---|
| Type matches policy default type | Compliant, with a note that the SELinux type matches the policy default |
| Type differs | Drift, with a `selinux_type` drift detail (observed type, desired policy-default type; redacted like other details on sensitive resources) |
| SELinux `Disabled` (EL family) | The facet does not apply: the resource keeps its content/metadata verdict (Compliant stays Compliant) and gains a note that the label was not compared (Owner #73 (a)) |
| Non-EL OS family (e.g. Ubuntu; no SELinux policy) | Same: facet note only, resource verdict unchanged; an unmarked resource is never affected |
| Mode unknown (no/garbled `getenforce`), tools missing, `matchpathcon` failure, label unobtainable or unparsable, permission failure | Error (observation failure; never Compliant, never `no_drift`) |
| Path absent or wrong kind | Existing state/type drift, decided before the label facet |

Unknown OS family (facts could not establish it) is Error, not
NotApplicable. Permissive mode compares normally (labels exist; enforcement
mode does not change them), as in the publish label check. Observation is
read-only and structurally so: audit runs on the read-only target with no
mutation permit, observes the current label through the existing
`getfattr` probe and the policy default through `matchpathcon -n -- <path>`
(path-syntax checked, argv-separated, `--` before the path; no shell string
is built), and runs no `restorecon`/`chcon`/`semanage`, no command
resource, and creates no temporary file. A path that cannot be observed
safely (e.g. a symlinked final component reached as a file) follows the
existing observation-failure path.

Plan/apply/report. Plan does not manage labels (the `relabel_N` command
stays unknown in plan, as before) and audit does not execute it. The
collection-time `restore-report.json` is unchanged and is not a target
comparison. The audit report (text and JSON, same fields) shows the
comparison: drift detail `selinux_type` with observed/desired types, the
compliant note, or the not-applicable note (Owner #73 (a)).

Relabel execution confirms its post-state (Owner #73 (b)). File
publication keeps its existing label check (§38.18 step 9). When a
`restorecon` relabel command (the generated `relabel_N` form: program
`/usr/sbin/restorecon`, `-v` operands after `--`, with or without the
legacy `-R`) executes successfully in apply, the engine then verifies,
read-only, each managed path it was asked to relabel (the new form's
operands that are marked resources; the legacy form's marked resources at
or below its root operand): the path's current type must equal the policy
default type under the same type-only contract as audit. Outcomes:
already-matching and reached-after-relabel both confirm (idempotent -
`restorecon -v` with no output already reports no change, and confirmation
passes either way); a type mismatch after the command, an unobservable
current label, an unobservable policy default, an unknown SELinux mode or
an unknown OS family fail the command resource (never a success, whatever
`restorecon` returned). When the facet does not apply (SELinux `Disabled`
on EL, or a non-EL family) the confirmation is skipped and the command's
own result stands. Verification observes through the same
`getfattr`/`matchpathcon` probes as audit; it relabels nothing itself, adds
no `-F`, edits no policy, and runs no shell. A failed confirmation leaves
already-relabelled paths relabelled (labels are not rolled back) and
reports the resource failed; re-applying the same recipe is safe and
idempotent. Marking alone never triggers any of this: without an executed
relabel command nothing is confirmed and nothing is changed. Previously
generated recipes keep their written command meaning - a legacy `-R`
command still relabels recursively exactly as written (regenerate with
`restore-recipe` for the scoped operand form) - but for their marked
paths the confirmation above now applies, which is a tightening: an apply
that previously reported success without reaching the default type now
reports the relabel resource failed. Approval/Tunnel boundaries are
untouched: command resources stay non-auditable and Tunnel-restricted,
the applied digest still binds the whole resource (including the marking
and the operand list), and no approval, signing or runner check changes.
The confirmation is an observation after execution, so it binds no new
input into the approval digest.

Alternatives considered. (a) Full-context string equality - rejected:
it contradicts measured `restorecon` behaviour (user preserved) and would
report drift that the sanctioned fix cannot clear. (b) Deriving managed
paths from the `relabel_N` command's arguments at audit time - rejected:
fragile string matching, not bound by the approval digest, and silently
changes meaning if the command is edited. (c) A new SELinux resource type
- rejected as disproportionate: the marking is one field on resources that
already exist, reusing the audit engine, the drift-detail report, and the
publish label-check precedent. Implementation/test mapping is recorded in
the C72 acceptance addendum (unit tests for each judgement above on a
scripted target, plus the Rocky Linux 10 measurement).

## 11. Restore (decision h)

### 11.1 restore-recipe pipeline

1. `harden_process` (stop on failure); open the artifact (regular file,
   owned by the user, not group/other-writable, `nlink == 1`, size ≤ cap,
   `O_NOFOLLOW`); require `--expect-sha256` or `--expect-artifact-id`
   (§8.4); check the sidecar and the expected ciphertext digest (computed
   over the file before decryption).
2. Check the recipients against the allow-list (§9.3) and create the
   private staging directory `.sinter-restore-staging-<pid>-<nanos>` beside
   the output (0700, `O_EXCL`), so that no
   plaintext ever has to be held for more than one entry.
3. Stream-decrypt with the identity into the container parser (§8.2); every
   check of §8.2 and §12 runs while streaming. The HEADER is checked first
   (purpose, permissions, `--expect-artifact-id`, host identity binding
   §8.4). **Each entry is processed as it arrives (R1 L-7):** its DATA
   (≤ 16 MiB, `Zeroizing`) is validated, re-encrypted to the explicit
   recipients (`encrypt_to_recipients`, row 1) into
   `staging/secrets/<id>.age`, and dropped before the next record is read.
   Only the metadata index (paths, kinds, owners, modes, ≤ 10 000 entries,
   no content) is kept until the end. Peak plaintext = one entry
   (≤ 16 MiB) plus the age chunk buffer, not the 256 MiB artifact.
4. Build the restore set from the metadata index: `--select PATH` (keep only entries at or below the
   given source paths; a path that matches nothing refuses), purpose and
   permission filter (§6.2), mappings (`--map-path` is a whole-component
   prefix replacement between normalized absolute paths),
   path validation (§9.6 rule after mapping; no `..`, no traversal, target
   paths unique, a mapped path may not land inside `/proc`, `/sys`, `/dev`,
   `/run` or on a forbidden path), `.ssh` rules (§10), setuid/setgid rule.
   Entries dropped by the filter are not re-encrypted: the decision of
   step 4 that depends only on the entry's own metadata (`--select`,
   purpose, permission, class, setid, path rule) is applied in step 3 before
   re-encryption; cross-entry checks (uniqueness after mapping, parent
   present) run here and, on failure, discard the staging directory.
5. Write the recipe text and `restore-report.json` into the staging
   directory.
6. Only after the age stream ended with the last chunk and the trailer
   matched: round trip through `model::load_model` (all references resolve
   inside the staging directory), then publish the directory by rename to the
   new `--output-dir` (must not exist). Any failure the process can handle
   (error, SIGINT/SIGTERM/SIGHUP) removes the staging directory (ciphertext
   and plaintext metadata only, no secret content). **SIGKILL, a crash or
   power loss leave it in place** (R2 RL-5): it then holds re-encrypted
   `secrets/*.age` files (ciphertext to the explicit recipients) and possibly
   a partial recipe and report with **plaintext metadata** (paths, owners,
   modes, user names, uids, lock and aging values; never secret content or
   hashes). Sinter never deletes such directories automatically (a later run
   cannot prove ownership); the operator removes them, and the
   documentation says so, as for the collection temp file (§8.5).

### 11.2 Restore recipe content

- Header comment, first lines: `PARTIAL ARTIFACT: <n> entries failed at
  collection` when the trailer says `partial` (R1 L-5), then "NEW
  PRIVILEGED PATHS" (§8.4, R1 M-5).
- `targets` = the `--target-host` label; header comment: candidate, not
  applied, source host label, artifact id, ciphertext digest, list of every
  `.age` with its SHA-256 (older design §11.8, M-6), and "authenticity of the
  artifact is not verified" (§8.6).
- `directory` per dir entry (owner, group, mode); the parent of a root must
  already exist on the target (no implicit creation).
- `file` per regular file: `content: { secret: "secrets/<id>.age" }`,
  `sensitive: true`, owner, group, mode, `on_conflict` (§11.3).
- `link` per symlink.
- `group`/`user` per carried hash with `password_locked` and
  `password_aging` (§7.3).
- `depends_on` from each entry to its parent directory resource.
- No `backup`, no handler, no `validate`, no free command except the
  optional fixed `restorecon` resource; with `--selinux-relabel` every
  kept `file`/`directory` entry also carries `selinux_relabel: true`
  (§10.1).
- `restore-report.json` (0600, schema `sinter-restore-report/1`):
  top-level `artifact_status` (`complete` \| `partial`) and `failed_count`
  from the trailer, `privileged_paths`, then per entry the attributes not
  preserved, refusals with reasons, mapping applied. `sinter secrets
  inspect` prints the same partial banner first (R1 L-5).
- The output directory holds **plaintext metadata** (paths, owners, modes,
  user names) and ciphertext only; it is private (0700/0600). This is where
  metadata confidentiality ends, stated in the docs.

### 11.3 Conflict detection: `on_conflict` (small extension of file, directory, link)

New optional field on `file`, `directory` and `link`:
`on_conflict: replace | refuse`, default `replace` (today's behaviour, so
existing recipes are unchanged). With `refuse`: if the object exists and any
managed dimension differs (content, owner, group, mode, link target, or a
different object type), plan reports `conflict` and apply fails that
resource **before any change** (`change: none`); an object already equal is
`unchanged`, so re-application after a successful restore is idempotent.
restore-recipe emits `refuse` unless `--allow-overwrite` is given (then
`replace`, and the report lists the paths that may be replaced). The field
only removes behaviour; through the tunnel restore recipes are refused anyway
(secret references), and the operate policy must accept or classify the new
key explicitly (no unknown-key bypass).

### 11.4 Privileged attributes and other refusals

- setuid/setgid mode bits: the entry is refused by default; `--allow-setid`
  emits the mode as collected (tunnel refuses such modes, DESIGN §24.6).
- file capabilities: never restored (§10).
- device files etc.: never present in an artifact (§5.4).
- No recursive chmod/chown: every resource names exactly one path
  (DESIGN §26.2, "No recursive creation/removal").
- Restoring into an account's home uses DESIGN §23.2 (operations as that
  account); entries there owned by another account are refused by that rule.

### 11.5 Atomicity and partial failure

Each file is published atomically (DESIGN §24.5, staging script row 29).
There is **no multi-file transaction**: a failed apply leaves earlier
resources applied; the apply result names every resource with its outcome,
and Sinter never reports a partial restore as complete. Re-running apply
after fixing the cause continues (equal objects are unchanged). Plan before
apply shows every creation, conflict and refusal.

### 11.6 Backups

restore-recipe never emits `backup.paths`. With `--allow-overwrite` an
operator who adds a backup gets the existing behaviour (`cp -a` of the
target's current file into a root-only 0700 store on the target,
`src/backup.rs:1`–`:43`): no restored secret is copied, but the overwritten
target file is kept in plaintext on that host. Documented, not automatic.

> **Superseded in part (MIG-R1-FINAL, §23.8):** "no restored secret is copied" holds only for
> the first apply. The backup copies whatever exists at the path before any resource runs, so
> a re-run copies the secret restored earlier; the plan/apply warning is now given whenever the
> covered secret file exists.

E4 adds a **validate/plan warning** (R1 L-4) when a resource's
`backup.paths` covers (equals or is an ancestor of) the path of a `file`
resource that is `sensitive: true` or whose `content` is a secret
reference: "backup copies the current target file in plaintext to the
backup store before the secret is written". It is a warning, not a
refusal, so existing recipes keep validating; the restore report repeats
it. A refusal was considered and not chosen: the backup store is already
root-only on the same host, and refusing would break existing recipes that
back up configuration files later managed as secrets.

> **Superseded (MIG-BACKUP-SAFETY, Owner instruction #8, §23.9):** the warning is replaced by a
> refusal. Plan and apply refuse a recipe (and a bundle, per host) whose `backup.paths` covers a
> file that a resource of the run writes as a secret, before any backup store, copy, secret read,
> observation or change. There is no override. The restore report now states the refusal.

## 12. Limits (decision i)

### 12.1 Defaults and reasons

| Limit | Value | Reason |
|---|---|---|
| per file (collection and restore) | 16 MiB | `MAX_SECRET_BYTES` (row 1); the `file` secret path and `secret_source` use the same cap, so everything collected is restorable |
| total plaintext per artifact | 256 MiB | plan/apply keep every opened secret for the run (row 11); bounds controller memory at plan/apply. restore-recipe itself streams and holds one entry (§11.1) |
| entries (files + dirs + links) | 10 000 | `LIST_MAX_FILES` precedent (`src/secrets_cli.rs:59`); one SSH exec per file |
| walk records per root / total | 50 000 / 50 000 | older design §5.4 |
| walk capture per root | 8 MiB | older design §5.4 per-shape limit; truncation refuses the root |
| depth below a root | 16 (the walk runs to 17 only to detect excess; excess refuses the root, §5.1) | older design §5.4 |
| roots / excludes / users | 128 / 128 / 64 | older design §10 (≤128 explicit selections) |
| path / component | 4096 / 255 bytes | DESIGN §4.10, `valid_include_path`, Linux limits |
| metadata per entry / header | 64 KiB / 64 KiB | xattr values (Linux ≤ 64 KiB) and ACL text fit |
| metadata total per artifact (ENTRY + ACCOUNT + EXCLUSION payloads) | 64 MiB | P0 audit LOW-4: without it a crafted artifact within every per-record limit could make inspect / restore-recipe hold ≈ 1 GB of decrypted metadata (10 000 × 64 KiB entries + 50 000 exclusions). Enforced by the writer (shape check before writing, `over_limit`) and by the reader (refusal). Real collections use a few hundred bytes per entry (≈ 3 MiB at 10 000 entries) |
| recipients | 1–16 | OD-DSC-6 |
| controller memory | ≈ 16 MiB entry buffer + 8 MiB walk capture + metadata index (≈ 300 B per entry) | streaming across entries; no full tree in memory |
| per read command timeout | 120 s; other shapes 300 s (`src/executor.rs:98`) | a 16 MiB read over a slow link |
| whole run | 4 h, then abort (exit 5, nothing published) | bounded supervision policy |
| SSH connection/setup timeouts | existing executor bounds | unchanged |
| free space at output | planned bytes + 1 % + 64 MiB | §8.5 |
| restore-recipe / inspect: decrypted max | same caps, enforced while streaming; peak file plaintext one entry ≤ 16 MiB; decrypted metadata kept for the table ≤ 64 MiB (row above) | §11.1; inspect drops DATA and HASH records unread |

No option raises a limit in v1.18.0 (fail closed). A collection whose
total or entry count exceeds the per-artifact limits can be split into
several artifacts by root; this does **not** help a single file over
16 MiB, which cannot be collected at all (§12.4, R2 RL-1).

### 12.2 File change during collection

Detected by §5.2; the entry is discarded and listed (`changed_during_read`
or `grew_during_read`, exit 4(b), trailer `partial`). No automatic retry; the
operator re-runs the collection.

### 12.3 Non-goals

Not a backup product, not a database-consistent backup, not a point-in-time
snapshot of a running server, not a disk image or bare-metal recovery
(O§11, O§18).

### 12.4 Known limitations (R1 M-2)

- A single regular file larger than 16 MiB cannot be collected in v1.18.0:
  an explicitly named one refuses at preflight from its `stat` size without
  being read (exit 4(a)); one found in a directory root is excluded as
  `over_limit` (exit 4(b), trailer `partial`); one that grows past the limit
  during the read is `grew_during_read` (exit 4(b)). The behaviour is the
  same in every section (§5.3, §9.5, §12.1).
- Rationale and options are in §5.3: buffering one entry keeps the
  "discard before encryption" property and matches the 16 MiB cap of the
  restore path (`MAX_SECRET_BYTES`, per-run secret cache). Intra-entry
  streaming with whole-artifact discard on a detected change is recorded as
  future work, together with a streaming restore path; it is not needed
  for the Owner #5 scope (configuration, keys, small data).
- Operators move larger files (databases, archives) with tools meant for
  them; the documentation says so (E6).

## 13. enroll-equivalent (decision j, MIG-E5)

Existing discover (G1): host label, packages (Debian manual), enabled
units, local users/groups (UID/GID ranges), explicit files, provenance,
round trip; OS facts are available from F1 facts.

Minimal additions:

1. **RPM manual packages**: the older D1 form `dnf -C -q repoquery
   --userinstalled --qf '%{name}\n'`, enabled only for OS versions where the
   read-only measurement of older §13 V-05 passed (first: Rocky Linux 10
   aarch64 in the local Lima VM); unmeasured versions stay `unsupported`
   with the reason (no fallback to `rpm -qa`). OD-DSC-12 is adopted as
   proposed: log appends are acceptable when measured and recorded; any
   change under `/var/lib/rpm`, `/var/lib/dnf`, `/var/cache/dnf` makes the
   form unusable for that version.
2. **`--snapshot FILE`** (0600, exclusive): schema
   `sinter-discover-snapshot/1` as **one JSON file** (supersedes the older
   directory layout for now): IR, OS facts, collectors, unsupported,
   warnings, and `artifacts` [{`artifact_id`, `file_name`,
   `ciphertext_sha256`}]. No entry paths or user names of encrypted
   selections; no plaintext digest of them.
3. **`--procedure FILE`** (0600): generated migration/recovery procedure text
   (English, with a Japanese section), from fixed templates only: review the
   candidate, apply the base recipe to the new host, run `restore-recipe`,
   plan, apply, audit, re-apply; host key warnings (§13.1); no secret, path of
   an encrypted entry or user name.
4. One run can write the candidate recipe, the artifact, the snapshot and the
   procedure together over one SSH session.

Generated recipes stay candidates; nothing is applied; the source host is
never changed (read-only engine, row 15). Multi-host collection, diff,
plugin definitions stay deferred and existing multi-host use (bundles) is
untouched.

### 13.1 Host key danger statement (O§5.2)

Restoring SSH host private keys makes the new server indistinguishable from
the old one to every client. Use only when the old server is retired or
being replaced; never run both with the same keys (clients cannot tell them
apart, so an attacker holding either copy can impersonate the other); never
for clones or additional servers; rotate the keys when the old machine may
be compromised. This text appears in the confirmation, the procedure, the
restore report and the docs.

## 14. Work breakdown (decision k)

### 14.1 Series and file ownership

| Series | Content | Modules (owner of the change) | Depends |
|---|---|---|---|
| **MIG-E1** | container format `sinter-collect/1` writer + strict reader, sidecar schema, limits constants; streaming age wrapper and bounded streaming decrypt; streaming no-clobber publication; SSH secret sink (+ test fake); free-space check | new `src/collect_format.rs`; `src/secrets.rs` (wrappers only); `src/securefile.rs`; `src/executor.rs`, `src/fake_host.rs`/`src/fakesys.rs` (test support) | — (**fixes the format first**) |
| **MIG-E2** | preflight, walk shape, batched stat with nlink, secret read shape, reading identity, forbidden set, classes and content rules, exclusion globs, recording check, TTY confirmation, allow-list, `discover` options, artifact writing | new `src/collect.rs`, new `src/collect_class.rs`; `src/targetfs.rs` (new `DiscoverQuery` shapes); `src/main.rs` (discover args); `src/secrets_cli.rs` (prompter/allow-list helpers) | E1 |
| **MIG-E3** | single-user shadow read through the sink, account record with lock and aging fields 3–9, states, format classes; `user` extension `password_locked` / `password_aging` with observation of fields 3–8, plan dimensions, expiry-fence apply (`chage`, `usermod -L`), plan-time refusals (R1 M-1, H-1) | `src/collect.rs` (account part), `src/passwd_hash.rs` (format class, lock-prefix split), `src/targetfs.rs` (shape), `src/accounts.rs` (observation, relation, fence argv), `src/model.rs` (two fields, validation) | E1 (E2 for CLI wiring) |
| **MIG-E4** | `secrets inspect`, `secrets restore-recipe` (streaming, mandatory pin, host-key confirmation, partial banner, privileged-path list, allow-list for re-encryption recipients), mappings, `.ssh` rules, report; validate/plan warning for `backup.paths` over secret files (R1 L-4); `on_conflict` on file/directory/link incl. plan/apply/audit and operate policy handling | new `src/restore_recipe.rs`; `src/secrets_cli.rs`, `src/main.rs` (subcommands); `src/model.rs`, `src/resources.rs`, `src/engine.rs` (on_conflict); `src/operate/policy.rs` | E1 (format), independent of E2/E3 code |
| **MIG-E5** | RPM measured form, `--snapshot`, `--procedure`, artifact linking | `src/discover.rs`, `src/targetfs.rs` | E1, E2 |
| **MIG-E6** | docs (EN/JA), CLI reference, recipe-format (`on_conflict`), README, CHANGELOG, Skills, WebMCP non-support statement, examples (migration, recovery), acceptance scenarios; DESIGN §46/§65 and FR ledger updates from §16 — the FR-025 and FR-067 entries of the future-feature ledger are replaced with the §16.2/§16.3 texts, and E6 acceptance checks the ledger file itself, not only this draft (R1 NV-4) | `docs/`, `docs-site/`, `skills/`, `examples/`, `DESIGN.md`, `CHANGELOG.md`, README | E2–E5 |

E2, E3 and E4 may run in parallel once E1's format module and its tests are
committed; no other module may define its own artifact layout. The R1
format additions (ACCOUNT lock and aging, HEADER `machine_id` and
`host_label_generic`, TRAILER `status`/`failed_count`) are part of E1.

### 14.2 v1.19.0 → v1.18.0 moves and D/S status (O§21)

| Item | Status after MIG-E (planned) |
|---|---|
| S1 (opt-in encrypted collection) | **moved to v1.18.0 in revised form** (directories, whole-artifact encryption, permissions, restore) |
| restore of collected secrets (new) | **v1.18.0** (E4) |
| D2 snapshot | **partial**: single snapshot file written (E5); `snapshot verify/explain/render` deferred |
| D1 | **partial**: RPM manual packages (measured versions only); exclusion globs exist for encrypted collection only; ownership/verify states, unit association, `files-auto`, plaintext globs deferred |
| S0 | **partial**: exclusion reasons for encrypted collection; plaintext discover selection hints deferred |
| D3 + S2, D4 + S3, D5 + S4 | **deferred** (unchanged) |
| OD-DSC-5 (whole-snapshot encryption) | deferred (unchanged) |

None of D1–D5/S0–S4 is complete as a whole.

## 15. Tests (decision l) and threats

### 15.1 Test plan (synthetic data only)

Rules: synthetic keys and age identities generated at test time with the
comment `sinter-synthetic-test`; synthetic hashes made from synthetic
passwords; fake HOME / fake target filesystem for unit and integration
tests; real-host tests only in the isolated Lima Rocky Linux 10 aarch64 VM
(test users and files under a test-owned prefix, removed afterwards,
before/after recorded); x86_64 on the shared host's Sinter VM when
available, else NOT VERIFIED. No real key, shadow entry or identity is
read.

| Owner § | Cases | Level |
|---|---|---|
| 13.1 files/dirs | single file; several files; one and several directories; empty dir; depth 16 (accepted) and 17 (root refused, `depth_exceeded`, R1 M-3); unreadable child directory in a tree read as U (root refused, `walk_incomplete`); `find` non-zero exit and stderr output from the fake (refused); Japanese and space names; binary file; 16 MiB and 16 MiB + 1 file (explicit: preflight refusal without a read; in a directory: `over_limit`, trailer `partial`); file growing past 16 MiB during the read (`grew_during_read`); 256 MiB total + 1; modes incl. sticky; uid/gid and names; ACL, xattr, SELinux recorded and reported not preserved; symlinks (relative, absolute, dangling, cyclic, out of root) kept as links; hard links inside/outside the set; `--exclude-secret` | unit (fake), Lima |
| 13.2 SSH | one private key with/without `--allow-private-keys`; whole `.ssh` with/without; `authorized_keys` restore; restore-recipe without `--allow-private-keys` excludes keys; `.ssh` mode rules at restore; host keys refused by default, refused with `deploy`, refused without `--allow-host-keys` at collection and at restore, refused with a different target label; same-label restore accepted; host identity refused at collection under `--host` (`cli-host`) and the generic `inventory-host` label; restore-recipe without `--confirm-source-host-key` or with a different fingerprint refused; plan refuses host identity entries when the recorded `machine_id` differs from the target's (R1 M-4) | unit, Lima |
| 13.3 hashes | one and several users; missing user (exit 4 before reads); `!$6$…` and `!!$y$…` carried as `locked: true` with the hash without prefix, restored **locked** (never unlocked), `!!` normalised to `!` and reported; `!`/`*` (not carried; created accounts locked); empty (not carried, auth change reported); `$1$`/`$5$` (not carried); `$y$`/`$6$` byte-exact; aging fields 3–8 round trip; **expired account** (`expire_date` in the past) restored still expired; **password-expired account** (`last_change + max_days` past, and `last_change = 0`) restored still password-expired; fence failure injected at steps 2, 3, 4 and 5 leaves the account expired and the user reported failed; `chage` absent → plan refuses and no hash is applied; non-numeric aging → user fails; restore sets the hash, locked target with different hash and `password_locked: false` refused, uid mismatch refused (R1 M-1, H-1); locked target with the same hash and `password_locked: false` → plan warning, no change, audit drift on `password_locked` (R2 RL-4) | unit (fake accounts), Lima |
| 13.3 fence scope (R2 RH-1, RL-6) | plan refuses fence changes for: the connection account (root login and `--sudo` login), another account name with the connection account's uid, the `--sudo` invoker, any uid 0 account (`root` and a second uid 0 name), and when the connection user is undeterminable; each refusal changes nothing (shadow fields before = after) and prints the fixed message and the procedure; no option overrides it. **New account**: `useradd` is followed by all of steps 1–5 (never skipped), the account is never loginable in between, and a failure injected at steps 1–5 right after creation leaves it expired or unusable; fence skip only when nothing changes (re-apply with equal values runs no `chage`) | unit (fake accounts and fake executor recording argv), Lima |
| 13.3 forbidden | `/etc/shadow`, `gshadow`, `shadow-`, `gshadow-`, `nshadow`, `shadow.rpmsave`, `opasswd` via `--include-secret` refused; `/etc` as a root excludes them; synthetic `/var/backups/gshadow.bak` and `shadow.bak` under a test prefix refused by path and, renamed to an unrelated name, by content (gshadow and shadow formats); a hard link and a bind mount of a synthetic shadow file refused by inode; the synthetic forbidden file renamed over a selected entry between the before and the after stat → entry refused (`forbidden_inode`) (R1 H-2). On real hosts only the test-owned synthetic copies are used; the real `/etc/shadow` is never read by the test, only its identity is stat'ed by Sinter | unit, Lima |
| 13.4 crypto | right identity; wrong identity; malformed/upper-case recipient; bit flip; truncation at several offsets (inside a chunk, at a chunk boundary, before the trailer); disk full (small filesystem image on the external SSD); SSH cut and timeout during a read; no plaintext fallback; fs-watch shows only `.age`/JSON/YAML created; canary absent from stdout, stderr, JSON, records, snapshot, procedure, recipe, report; failure paths present only on stderr, absent from `--format json`, records, sidecar, snapshot and procedure (R1 L-7); trailer `partial` shown first by collection stderr, `inspect`, restore-recipe and the report (R1 L-5); restore-recipe killed with SIGKILL leaves only `.sinter-restore-staging-*` with ciphertext and plaintext metadata, no secret content, never auto-removed (R2 RL-5); target machine-id never appears in plan/apply/audit output, records or reports (only match/mismatch/unavailable, R2 RL-3); SIGINT during publication removes the temp file; publication through `renameat2`/`renamex_np` and the hard-link fallback; an existing final name is never replaced (R1 L-6) | unit, controller, Lima |
| 13.5 restore attacks | crafted containers: `..`, absolute escape after mapping, duplicate path, file/dir type clash, symlink with children, hardlink pointing forward, DATA length ≠ size, oversize records, unknown record/key, trailing bytes, setuid entries, capability xattr, owner not on target; target-side symlink swap during apply (DESIGN §23 refusal); wrong target label; `on_conflict: refuse` with an existing different file → no change; restore-recipe without `--expect-sha256`/`--expect-artifact-id` refused; a swapped artifact (other valid artifact to the same recipient) refused by `--expect-sha256`; a forged artifact carrying a copied `artifact_id` passes `--expect-artifact-id` alone, and the "authenticity not checked" notice is printed (R2 RL-2); privileged paths listed first in the recipe header and the report (R1 M-5); re-encryption recipient not in the allow-list refused when key or hash entries are emitted; restore-recipe peak memory stays at one entry (allocation counter in a unit test, R1 L-7); `backup.paths` over a secret `file` gives the validate/plan warning (R1 L-4) | unit (crafted fixtures built at test time), Lima |
| 13.6 regression | discover default behaviour unchanged (existing tests); file/directory/link/user/age/bundle/plan/apply/reapply/audit; W1/R1, F3/T1, SR1/AB1, LOW-3; MCP/tunnel refusals incl. new commands and a restore recipe through the tunnel; v1.17.1 recipes load unchanged (`on_conflict` default) | full suites, 3 environments |
| zeroize | every exit path of the secret sink and the container parser (older S-17) | unit |
| fuzz | container parser (bounded cargo test fuzz-style corpus generated at test time) | unit |

Mutation testing is optional (≤ 5 mutants, purpose stated first): candidate
targets are the forbidden-inode check, the permission gate, the after-stat
comparison, `on_conflict: refuse` and the expiry fence order.

### 15.3 Test method for the TTY confirmation and the allow-list (R1 NV-1)

- **Unit and integration tests (fake host).** The confirmation uses the
  existing `Prompter` seam and the allow-list path is injected through a
  crate-private constructor (`#[cfg(test)]` or `pub(crate)` only, as the
  existing `Io`/`Env`/`Prompter` injection of `src/secrets_cli.rs`). The
  production `main` always builds `TtyPrompter` and the fixed allow-list
  path; no environment variable, option, MCP tool, serve profile or tunnel
  operation can reach the seams. A boundary test pins that the binary has
  no flag or variable that changes either.
- **Binary acceptance (the existing Lima Rocky Linux 10 aarch64 VM,
  native virtualization).** The controller binary runs
  **inside the VM as root**, collecting from a test-owned target account in
  the same VM over SSH to localhost (and to a second test account for the
  `setpriv` cases). The allow-list `/etc/sinter/discover-recipients` is
  created root-owned by the test with synthetic recipients, recorded
  before/after (absent before, removed after, removal verified), and lives
  only inside the VM. The `/dev/tty` confirmation is driven by a pty harness
  in the test (a controlling terminal allocated for the child; the expected
  prompt is matched and `yes` plus the recipient suffixes are typed); the
  harness also checks that stdin input is ignored and that no pty refuses.
- **macOS controller.** No root-owned allow-list is created on the macOS
  machine (that would be an OS change needing Owner approval). Binary tests
  there cover plain-class collection with the pty harness and the refusal
  when a key or hash selection finds no allow-list (exit 2; superseded by §23.3:
  any encrypted collection without the allow-list). The macOS
  allow-list path checks (older S-20) stay unit-tested through the seam and
  are reported NOT VERIFIED as a binary property.
- x86_64 real-host acceptance uses the shared host's Sinter VM when
  available; otherwise NOT VERIFIED (never reported as passed).

### 15.2 Threat list for the P0 security audit (O§14)

| # | Threat | Control |
|---|---|---|
| T-1 | secrets collected without intent | default exclude; explicit roots; TTY confirmation; classes gate keys/hashes |
| T-2 | collection triggered via MCP/serve/tunnel/agent | no route (§6.3); TTY + allow-list (§9.4) |
| T-3 | `/etc/shadow` reached via root, symlink, hard link, bind mount, backup copy, rename during collection | forbidden set by path (live, lock, package and backup suffixes, `/var/backups`), by inode re-stat'ed before and after every read, and by shadow and gshadow content rules; no follow; §5.4, §6.1 |
| T-4 | confused deputy through user-owned path components | per-entry reading identity (§5.2) |
| T-5 | swap during collection | before/after lstat incl. ctime detects changes of the entry itself; intermediate directory swaps are contained by the reading identity (§5.2, R1 L-3); bytes == size |
| T-6 | plaintext on controller disk / logs / JSON / errors | sink, zeroizing buffers, sensitive records, fixed messages, no temp plaintext |
| T-7 | plaintext in target logs | recording check, refuse when undeterminable |
| T-8 | weak/forged artifact restored | strict parser, caps, mandatory pin (`--expect-sha256`/`--expect-artifact-id`), privileged paths listed first, plan review; no authenticity (R-3) |
| T-9 | recipient substitution | explicit recipients only; allow-list; artifact recipients never reused |
| T-10 | restore to the wrong host | `--target-host`, `targets`; host identity bound to the recorded SSH host key fingerprint (mandatory confirmation) and `machine_id`, generic labels refused (§8.4) |
| T-11 | path traversal / symlink / hardlink redirection at restore | §9.6 rule after mapping, DESIGN §23, no hard-link creation |
| T-12 | overwrite of existing data | `on_conflict: refuse` default; plan shows conflicts |
| T-13 | privilege attributes restored | setuid/setgid refused by default; capabilities never |
| T-14 | resource exhaustion (huge dirs, huge entries, truncated streams) | §12 caps enforced while streaming |
| T-15 | lock state, expiry or account changed unintentionally | lock carried as a field and never removed; aging/expiry carried and re-set under an expiry fence; no hash applied when aging cannot be re-set (§7.3) |
| T-21 | administrator locked out by the fence (connection account, sudo invoker, uid 0) | static plan refusal without override (§7.3, R2 RH-1) |
| T-16 | host keys duplicated on clones | class `host_identity`, purpose and label rules, separate permissions |
| T-17 | memory retention | §4.2 bounds; NOT VERIFIED parts stated |
| T-18 | regression of existing boundaries | §15.1 13.6 |
| T-19 | partial artifact mistaken for complete | trailer `status`/`failed_count`, banners (§9.5, §11.2) |
| T-20 | plaintext copy of a secret target file by the backup mechanism | validate/plan warning (§11.6); superseded: refusal in plan and apply before anything runs (§23.9) |

## 16. Replacement texts (applied in MIG-E6; drafted here)

### 16.1 DESIGN §46.3 (replacement)

> 46.3 Secrets (fail closed)
> Plaintext discover (`--output`, `--include-path`) never emits secret
> content: a file's content is emitted only if it is positively classified as
> not secret (classifier as before; unchanged rules and exclusions: shadow and
> gshadow files, SSH host and user keys, `*.key`, `*.pem`, `*.p12`, files
> without the read bit for others, private-key headers, credential
> assignments, high-entropy tokens, undecodable bytes; excluded items listed
> with path and reason class only, no value, fragment or digest).
> Encrypted collection (v1.18.0 MIG-E, design `migration-collect-restore.md`)
> is a separate, explicit mode (`--secrets encrypt`): only the files,
> directories and local accounts the operator names are read, encrypted on
> the controller with age to explicit recipients into one artifact, after a
> terminal confirmation. SSH private keys are collected only with
> `--allow-private-keys`; SSH host private keys additionally need
> `--allow-host-keys` and the purpose `restore`, and are never restored for
> another host or for purpose `deploy`. `/etc/shadow`, `/etc/gshadow`, their
> backups and `/etc/security/opasswd` are never read as files (also not
> through a parent directory, symbolic link, hard link or bind mount); a
> password hash is read only for a named user with `--include-password-hash`,
> one `getent` record at a time. No plaintext is written to any file, log or
> output; secret collection is not reachable through MCP, `sinter serve`, the
> tunnel or tunnel apply.

§46.2 accounts sentence "`/etc/shadow` is never read" becomes "`/etc/shadow`
is never read as a file; the selected users' hash fields are read only in
encrypted collection (§46.3)". §46.1 gains the new options; §46.7 gains the
new fixed shapes.

### 16.2 FR-025 mandatory condition (replacement)

> 機密情報の保護（必須の設計条件、Owner 指示 2026-12-06 #5 で改定）:
> SSH の秘密鍵は既定では収集しない。利用者の明示的な許可（`--allow-private-keys`）がある場合に限り、age で暗号化して収集・復元できる。SSH ホスト秘密鍵はさらに別の明示許可（`--allow-host-keys`）と用途 restore（同一サーバーの移行・復旧）を必要とし、クローン・増設の用途では復元しない。収集時と復元時の許可は別に要る。パスワードやトークンなどを無条件に収集しない。秘密情報は、利用者が明示した対象だけを、明示した age の recipient でコントローラーのメモリ上で暗号化して扱い、平文では保存しない。`/etc/shadow` 全体は収集しない（パスワードハッシュは明示したユーザーだけ）。MCP、`sinter serve`、Tunnel からは収集・復元できない。

### 16.3 FR-067 (addition)

> 暗号化収集の成果物から、`sinter secrets restore-recipe` が復元用のレシピ候補を作る（`file` / `directory` / `link` / `user` と `{ secret: … }` 参照、既定は既存の対象を上書きしない `on_conflict: refuse`）。候補は検証と plan の確認なしに適用しない。

## 17. Residual risks and NOT VERIFIED

| # | Risk | Note |
|---|---|---|
| R-1 | memory is not disk (swap, hibernation, same-user debugger on macOS, libssh2 buffers) | §4.2; older §16 risk 1 |
| R-2 | target-side logging not detectable in unknown configurations | refused (§5.5); unknown recorders remain a gap |
| R-3 | no sender authenticity of artifacts | §8.3, §8.6; plan review and recorded ciphertext digest |
| R-4 | local agent in the operator's session | §9.4 preconditions |
| R-5 | content-based key detection is heuristic for unknown formats | path rules fail closed for `.ssh`/`.gnupg`; other unknown key formats in plain directories are collected as `plain` (still encrypted, still confirmed) |
| R-6 | not a consistent snapshot | §12.3 |
| R-7 | attributes not restored (mtime, ACL, xattrs, labels, capabilities, hard links) | reported per entry; never claimed preserved |
| R-8 | restore output holds plaintext metadata | §11.2 |
| R-9 | duplicated host identity if the operator restores host keys while the old server still runs | §13.1 statement |
| R-10 | a compressed or otherwise encoded shadow copy with an unrelated name and a fresh inode is not recognised by content | §6.1; path rules cover the usual backup names; the confirmation lists every root |
| R-11 | intermediate directory swap inside a user-owned tree during collection | not detected by stat; contained by the reading identity (only what that user can already read, §5.2) |
| R-12 | SIGKILL/crash leaves a ciphertext-only temp file | §8.5; operator removes it |
| R-13 | an empty source password field cannot be reproduced (restored accounts are not password-less) | §7.1; reported as an authentication change |

NOT VERIFIED at design time (R1 NV-2, NV-3):
- every new target argv of §5.6 on each OS, **including uutils coreutils
  and sudo-rs on Ubuntu 26.04**: walk `-printf` with 12 fields and `%d`,
  find exit/stderr on unreadable directories, batched multi-operand stat
  with `%h` and NUL escapes, secret `dd` with `bs` up to 16 MiB + 1 and
  `iflag=fullblock`, `getent -s files shadow NAME` single record, recording
  checks, `sudo -n -l` parsing, `/etc/machine-id` read; E2/E3 measure them
  in Lima (aarch64, native) and record OS, architecture and method; an
  unmeasured form refuses on that OS;
- `chpasswd -e`, `usermod -L` and `chage` effects on shadow fields 3–8 and
  that `chage -E 1` blocks password login (E3, Lima);
- whether `sudo` run by an invoker expired with `chage -E 1` fails in PAM's
  `account` stage, also under `NOPASSWD` (R2 NV-R1): sudo 1.9 measured in
  the Lima Rocky Linux 10 VM with a test account; sudo-rs (Ubuntu 26.04)
  NOT VERIFIED until an Ubuntu 26.04 environment is available. The static
  refusal of §7.3 (a)–(d) does not depend on this result;
- libssh2 internal buffers: Sinter cannot zeroize memory inside libssh2;
  the residual risk stays (R-1). E1 documents the buffer path and does not
  claim zeroization beyond Sinter's own buffers;
- the RPM query read-only measurement on versions other than the first
  measured one; SELinux relabel behaviour of restored `.ssh`; macOS
  allow-list path handling as a binary property (older S-20, §15.3);
- the FR-025/FR-067 ledger entries themselves (only the replacement texts
  of §16 exist in this branch); E6 applies and checks them (R1 NV-4).

## 18. Open questions (decision m)

**None major.** Every requirement of Owner #5 can be met within the approved
scope without relaxing a safety rule or extending MCP/Tunnel privileges;
implementation can proceed after the independent design audit without an
Owner gate. Decisions taken here under older proposals, which the Owner may
override later without blocking work:

1. OD-DSC-11 = (a) TTY confirmation; OD-DSC-13 = allow-list mandatory for
   key/hash selections (§9.4; superseded by §23.3 under Owner D-7: every
   encrypted collection).
2. OD-DSC-14 = refuse when recording cannot be ruled out (§5.5).
3. OD-DSC-12 = log appends acceptable when measured (§13).
4. Weak hashes are not carried; locked `$y$`/`$6$` hashes are carried with
   the lock as a separate field and restored locked (§7.1, R1 M-1; the R0
   decision "locked not carried" is withdrawn).
5. Artifact signing deferred (§8.6).
6. A single file over 16 MiB is a known limitation (§12.4, R1 M-2).
7. `backup.paths` over a secret file gives a warning, not a refusal (§11.6,
   R1 L-4). **Superseded by Owner decision OD-PRE-02 (#8): refused, §23.9.**
8. The expiry fence is refused without override for the connection
   account, the `--sudo` invoker and uid 0 (static rule, no runtime probe;
   §7.3, R2 RH-1).

## 19. Response to the independent design audit (R1)

Audit: `audit-artifacts/v1.18.0-impl/independent-audit/AUDIT-MIG-E0-DESIGN.md`
(CONDITIONAL GO; HIGH 2, MEDIUM 5, LOW 7, NOT VERIFIED 4). Every HIGH,
MEDIUM and LOW finding is reflected below; nothing was weakened (no limit
raised, no refusal removed).

| Finding | Change | Sections |
|---|---|---|
| H-1 aging/expiry dropped; expired accounts could become loginable | ACCOUNT carries shadow fields 3–9; `user.password_aging`; expiry fence `chage -E 1` → `chpasswd -e` → `usermod -L` → `chage -d -m -M -W -I` → `chage -E` last; failure leaves the account expired; no `chage` → no hash applied | §7.1, §7.3, §8.2, §15.1 |
| H-2 gshadow format and backup copies; inode check only once | path rule for live/lock/package/backup names and `/var/backups`; shadow and gshadow content rules; forbidden identities re-stat'ed before and after every read, rename-over tracked | §5.1, §5.4, §6.1, §15.1 |
| M-1 locked hashes vs. "keep format" and "do not change lock" | locked `$y$`/`$6$` carried without `!`; new non-secret `password_locked`; Sinter never unlocks; `!!` → `!` normalisation documented | §7.1, §7.3 |
| M-2 one-entry buffering unexplained; >16 MiB behaviour inconsistent | rationale and options table; unified behaviour (preflight refusal / `over_limit` / `grew_during_read`); known limitation | §5.3, §12.4 |
| M-3 `-maxdepth 16` hides depth 17; find errors undefined | walk to 17 with `%d`, depth 17 refuses the root; non-zero exit or stderr refuses the root | §5.1, §15.1 |
| M-4 same-host check by fixed label | generic labels refused for host identity; header records SSH host key SHA-256 and `machine_id`; mandatory `--confirm-source-host-key`; plan compares `machine_id` | §6.2, §8.2, §8.4, §9.2 |
| M-5 no mandatory artifact check | `--expect-sha256` or `--expect-artifact-id` mandatory; privileged paths listed first | §8.4, §9.2, §11.1, §11.2 |
| L-1 unannotated contradictions in the older design | notes added at S-07, §14.1 D2, §16 risks 5 and 11 of `discover-enroll-and-secrets.md` | older design |
| L-2 coreutils assumption wrong for Ubuntu 26.04 | uutils and sudo-rs named; argv measurement table; `iflag=fullblock` considered | §5.1, §5.5, §5.6, §10 |
| L-3 TOCTOU claim too strong | rewritten: ctime detects entry changes only; reading identity contains directory swaps | §5.2, §15.2, R-11 |
| L-4 backup copies a secret target in plaintext | validate/plan warning in E4; superseded by the refusal of §23.9 | §11.6, §14.1, §23.9 |
| L-5 no partial marker | TRAILER `status` + `failed_count`; banners in stderr, `inspect`, recipe header, report | §8.2, §9.5, §11.2 |
| L-6 hard-link-only publication; SIGKILL leftovers | `renameat2(RENAME_NOREPLACE)` / `renamex_np(RENAME_EXCL)` then link; SIGKILL leftover documented | §8.5, R-12 |
| L-7 restore-recipe order, memory, allow-list, paths | streaming re-encryption into staging (one entry peak); allow-list for re-encryption recipients; paths only on stderr and inside encryption | §9.3, §9.5, §11.1, §12.1 |
| NV-1 E2E method for TTY and allow-list | seams test-only; binary acceptance inside Lima with root controller and root-owned test allow-list; nothing on the macOS controller | §15.3 |
| NV-2 argv measurement | measurement table and refusal of unmeasured forms | §5.6, §17 |
| NV-3 libssh2 buffers | stays a residual risk, no claim | §17 |
| NV-4 FR-025 ledger | E6 applies the texts to the ledger and checks the ledger file | §14.1, §17 |

## 20. Response to the recheck (R2)

Recheck: `audit-artifacts/v1.18.0-impl/independent-audit/AUDIT-MIG-E0-DESIGN-RECHECK.md`
(CONDITIONAL GO; HIGH 1, LOW 6, NOT VERIFIED 3; all R0 findings closed).
Nothing was weakened.

| Finding | Change | Sections |
|---|---|---|
| RH-1 fence can lock out the connection account, the sudo invoker or root | plan refuses fence changes for (a) connection account (name or uid), (b) `--sudo` invoker (no override ever), (c) uid 0, (d) undeterminable; fixed message and procedure; static rule chosen over a runtime probe (reason stated); tests and Lima measurement of sudo's PAM `account` stage added | §7.3, §15.1, §15.2 T-21, §17, §18 |
| RL-1 "larger migrations use several artifacts" | rewritten: splitting helps totals and counts, never a single file over 16 MiB | §12.1 |
| RL-2 `--expect-artifact-id` does not prevent forgery | written separately: `--expect-sha256` recorded elsewhere = forgery defence; `--expect-artifact-id` = mix-up only, with an "authenticity not checked" notice | §8.4, §15.1 |
| RL-3 target machine-id value in output | read through the secret sink; only match/mismatch/unavailable is shown | §8.4, §15.1 |
| RL-4 desired unlocked vs. locked same hash; manual fence lift | plan warning without change, audit drift every run; fence lifted by re-running apply, not by `chage -E -1` | §7.3, §15.1 |
| RL-5 restore-recipe staging after SIGKILL | named staging directory, contents stated (ciphertext + plaintext metadata), never auto-removed, operator removes | §11.1, §15.1 |
| RL-6 new-account fence tests | new test row: `useradd` then steps 1–5 always, failure injection right after creation | §15.1 |
| NV-R1 sudo PAM `account` stage after expiry | measurement item (sudo 1.9 in Lima; sudo-rs NOT VERIFIED) | §7.3, §17 |
| NV-R2, NV-R3 | unchanged measurement items | §5.6, §17 |

## 21. R3（E2E 所見、main session 判断）

Source: Lima Rocky 10.2 aarch64 integration E2E of the merged MIG branch
(`audit-artifacts/v1.18.0-impl/mig-impl/a/INTEGRATION-E2E-REPORT.md`,
findings F-1, F-4, F-6, F-7 and the RPM measurement). The main session
decided each finding. No safety condition was weakened: every change below
either narrows a rule to what it was meant to detect, or replaces a blanket
refusal with a measured check that still fails closed.

| Finding | Decision | Change | Sections |
|---|---|---|---|
| F-1 the stock `/etc/sudo.conf` (package default `Plugin sudoers_io`) refused every collection, including a root login | refine, do not relax | Without sudo (a root login, or an unprivileged login without `--sudo`) sudo.conf is not read: no sudo plugin runs for the collection's commands. With `--sudo`: sudo.conf may load only `sudoers_policy`, `sudoers_audit` and `sudoers_io`; any other plugin refuses. Whether `sudoers_io` records anything is decided by the fixed read-only `sudo -n -l` of the invoker: any `log_input`, `log_output` or `log_subcmds` Default (global, user-, host-, runas- or command-specific) or `LOG_INPUT:`/`LOG_OUTPUT:` tag refuses; output that lacks the measured sudo 1.9 sections ("Matching Defaults entries for", "may run the following commands") refuses as undeterminable. tlog, SSSD session recording and the sudo-rs refusal are unchanged. | §5.5 |
| F-4 the shadow content rule matched configuration lines (`openssl.cnf`, a bash completion script) | narrow without missing real shadow | A shadow line now has 3 to 9 fields, a non-empty name without blanks, a crypt string / lock form (`!` or `*` first, no blanks) / empty-with-9-fields second field, and only numeric (optional leading `-`) or empty fields from the third on; trailing blanks are ignored. A gshadow line has exactly 4 fields, a name without blanks, a crypt / lock / empty second field and comma-separated member lists. The file-level rules (any shadow line; any gshadow line with a crypt string, or all lines gshadow lines with a marker) are unchanged. Regression tests pin complete shadow, `shadow-`, commented backup and gshadow copies. | §6.1 |
| F-6 host key collection was always refused: restorecon writes `security.sehash` on `/etc/ssh`, and the shared DESIGN §23 ancestor rule treats every `security.*` except the SELinux label as unsafe | collection read path only | The ancestor walk of encrypted collection (`check_trusted_parents_for_collection`) and the in-selection directory trust (`access_attr`) accept `security.selinux` and `security.sehash`; ACLs, `trusted.*` and every other `security.*` attribute still refuse (the in-selection rule became stricter: IMA/EVM attributes no longer pass). `user.*` grants no access, as before. The shared §23 judgement used by plan and apply (`Xattrs::unsafe_attr`) is unchanged; the collection flag is reset after every walk. | §5.2, DESIGN §23 (unchanged) |
| F-6 (R3b, main session decision on the apply side) | widen exactly one name | `security.sehash` is judged like `security.selinux` by the one shared rule `Xattrs::unsafe_attr` (content replacement, the DESIGN §23 parent walk, encrypted collection); the collection-only exception above is replaced by it. Exact name only: every other `security.*`, `trusted.*` and ACL attribute still refuses; `user.*`, owner and mode rules are unchanged. sehash is never copied to a replacement object. Reason: `security.*` needs CAP_SYS_ADMIN to write, and sehash is a restorecon digest that changes no access and no labelling permission. | DESIGN §24.4, §23 |
| F-7 179 public CA `*.pem` symlinks under `/etc/pki` were listed one by one as `permission_missing` (path rule `private_key`) | behaviour unchanged | After the per-entry lines, one stderr summary line counts the exclusions by reason. Known limitation: the path rule still classifies `*.pem` as a private key; listing a CA directory needs `--exclude-secret` or `--allow-private-keys`. | §9.5, §12.4 |
| RPM user-installed packages: `dnf -C repoquery --userinstalled` changed `history.sqlite` and `/var/cache/dnf` timestamps and doubled newlines (dnf 4.20) | not registered (correct) | `RPM_FORM_MEASURED` stays empty; the RPM package list is NOT VERIFIED on Rocky 10 and is not collected. | §13, §17 |

R3 E2E outcome (Lima Rocky 10.2 aarch64, after the changes above):

- F-1: a root login with the stock sudo.conf collects (exit 0). `--sudo` with
  `Defaults:<user> log_output` refuses (exit 3, nothing read); without it the
  collection passes (exit 0). The run found that the unwrapped `sudo -n -l`
  started in root's working directory, which the invoker cannot enter, so
  every `--sudo` collection was refused as undeterminable; the listing now
  starts in `/`. Known limitation: the sudo-wrapped fact observations that run
  before the recording check (no secret content) are themselves I/O-logged
  when log_output is on; the check still refuses before any secret read.
- F-4: `/etc` collection has no `forbidden_content` exclusion; the shadow
  family is still excluded and an explicit shadow root still refuses.
- F-6: host key collection with a specific inventory label and purpose
  restore passes. Restore of that key is NOT VERIFIED on Rocky 10: a mapped
  path is refused by design (`host_identity_remapped`), and the original
  path `/etc/ssh` is refused by the unchanged shared DESIGN §23 apply rule
  (it carries `security.sehash`), so plan stops before the source-host and
  machine_id check. Missing or wrong `--confirm-source-host-key` refuses
  (exit 2) and purpose deploy leaves the entry out. The machine_id
  match/mismatch display remains covered by unit tests only. *(Superseded,
  F-16: same-host recovery to the original path and the machine-id mismatch
  refusal were later shown on Rocky 10 aarch64 in E2E 05d / 05b after the
  `security.sehash` decision; see the MIG-E report and §23.5.)* Whether the
  apply side should accept `security.sehash` is a main-session decision; it
  was not changed.

## 22. P0 security audit remediation

Source: `audit-artifacts/v1.18.0-impl/independent-audit/AUDIT-MIG-P0-SECURITY.md`
(CONDITIONAL GO, MEDIUM 1 / LOW 8). No safety condition was weakened.

| Finding | Change | Sections |
|---|---|---|
| MEDIUM-1 a write error inside an ENTRY record was classified as `over_limit` and an undecryptable artifact was published as partial | `ContainerWriter::entry_fits` checks shape and limits before anything is written; only that check gives `over_limit`. Every write error (ENOSPC and the like) of ENTRY, DATA, ACCOUNT, HASH, EXCLUSION, the trailer, the age stream end and the flush is fatal: exit 5, the staging file is removed, nothing is published. A regression test injects one ENOSPC at every ciphertext write of a run whose metadata spans several age chunks. | §8.5, §12.1 |
| LOW-1 shadow name rule gaps | The name rule also covers a rotated suffixed copy (`shadow.bak.1`) and date-stamped copies (`shadow-20261206`, `shadow-2026-12-06`, optionally rotated or compressed). Remaining limits are in §12.4. | §6.1, §12.4 |
| LOW-2 armour-less DER private keys were plain | A buffer that is exactly one DER SEQUENCE shaped like PKCS#1 RSA, PKCS#8 (v1/v2), SEC1 EC or encrypted PKCS#8 (PBES2, PKCS#12 PBE) is a private key at collection and at restore. Certificates, public keys and other binaries do not match (checked against generated test keys and 17 777 system files, 0 matches). | §6.2, §12.4 |
| LOW-3 template braces in an account's home or shell | restore-recipe refuses the artifact (exit 2, nothing written), as for paths. | §11.1 |
| LOW-4 decrypted metadata of a crafted artifact could reach ≈ 1 GB | New per-artifact metadata total of 64 MiB (§12.1), enforced by writer and reader. `secrets inspect` keeps no pin: it is optional by §9.2 (`inspect ARTIFACT [--identity I]`), inspect writes nothing restorable, and with the bound its memory is ≤ 64 MiB metadata + one 16 MiB record. The pin of restore-recipe defends the recipe against a substituted artifact. | §9.2, §12.1 |
| LOW-5 no run limit or signal check during the recording check and the confirmation | recorded only: both fail closed (nothing is published); the 4 h limit and the signal check run from the first write. | §12.4 |
| LOW-6 the restore-recipe / inspect callers were not pinned by a test | The boundary test now also requires that only `src/main.rs` (and the module and its tests) reach `restore_recipe::inspect` / `restore_recipe::restore_recipe`, and that no MCP tool name contains `restore` or `recipe`. | §15 |
| LOW-7 `sudoers_io` allowed by symbol name, not by `.so` path | recorded only: replacing the plugin needs root write access to sudo.conf, which is outside the threat model. | §5.5 |
| LOW-8 lib API can be misused (non-TTY prompter, cfg/Validated mismatch) | recorded only: not reachable from `main.rs`, MCP, serve or the Tunnel; the collector API is internal. | §15 |
| NV-6 RH-1 (d) had no unit test | The RH-1 decision is a pure function (`accounts::fence_decision`) with a unit test of every branch, including an SSH login name that does not resolve and no login identity at all. | §7.3 |

Known limitations added to §12.4 by this audit:

- The shadow content rule is line based. A copy inside an archive whose first
  record shares a line with the archive header, a compressed copy, and a
  UTF-16 copy are not detected by content; a gshadow copy without a crypt
  string inside an archive likewise. The name rule is case-sensitive
  (`Shadow` is not matched). Explicit includes, the path rules and the
  inode rule still apply.
- Private key detection covers PEM/OpenSSH, PGP, PuTTY, age, WireGuard,
  keytab and the DER shapes above. Other containers (PKCS#12 / PFX, JKS,
  proprietary formats) are not detected by content. A host key outside
  `/etc/ssh` is classified `private_key`, not `host_identity`.
- Encrypted PKCS#8 DER keys that use a PBES1 scheme (for example
  `pbeWithMD5AndDES-CBC`) are not detected by content (P0 RECHECK R-2);
  PBES2 and PKCS#12 PBE are. Explicit includes and the path rules still
  apply.
- When EXCLUSION or ACCOUNT records reach the 64 MiB metadata total late in
  a run, the whole collection ends with exit 5 and a write-failure message;
  nothing is published, but a long run is lost (P0 RECHECK R-1). Splitting
  roots into several runs avoids it.

## 23. MIG-R1 safety boundary corrections (Owner instruction #6)

Source: the MIG-E independent audit (CONDITIONAL GO; findings F-01..F-08, CA-1..CA-4)
and Owner decisions D-1..D-9. This section supersedes the statements of §9.4, §12.4,
§15.3, §18, §21 F-6, §22 and table rows 39 / e named in 23.7; those sections are kept
unchanged (with inline "superseded" notes) as the record of the earlier state. No
safety condition was weakened; every change adds a refusal or a stricter class.

### 23.1 One classifier for collection and restore (F-01, CA-1)

`src/collect_class.rs` is the only classifier. `restore_recipe.rs` no longer has its own
path or content rule. The class of an entry is the strictest of: the class recorded in the
artifact, `path_class(source path)`, `path_class(mapped target path)`,
`content_class(source path, bytes, source host key)` and
`content_class(target path, bytes, source host key)`. The order is
Plain < PrivateKey < PasswordHash, and restore ranks HostIdentity highest (`stricter`).

Content rules (each on the raw bytes, on a UTF-16 text narrowed to bytes, and on every
base64 segment of ≥ 64 characters, whitespace allowed inside a segment):

- armour: `BEGIN` in any case after ≥ 4 dashes (one optional space), label up to the next
  dash or line end containing `PRIVATE KEY` (OpenSSH, PKCS#1/#8, EC, DSA, PGP, ssh.com,
  `ENCRYPTED PRIVATE KEY`), no END line needed;
- DER: PKCS#1 RSA, PKCS#8 v1/v2, SEC1, EncryptedPrivateKeyInfo with a PBES1, PBES2 or
  PKCS#12-PBE algorithm; trailing bytes after the first SEQUENCE are allowed (supersedes
  §22 LOW-2 "exactly one DER SEQUENCE" and the PBES1 limitation of §22);
- PKCS#12 / PFX in DER or BER (indefinite lengths);
- magic: JKS `FEEDFEED`, JCEKS `CECECECE`, PVK `1EF1B5B0`, SSH 1
  `SSH PRIVATE KEY FILE FORMAT`, Kerberos keytab `0501`/`0502`, NSS `key4.db` (SQLite with
  `nssPrivate`), NSS `key3.db` (Berkeley DB magic with `global-salt` or `password-check`);
- text: PuTTY `PuTTY-User-Key-File-`, `AGE-SECRET-KEY-1`, `AGE-PLUGIN-` (any case),
  WireGuard `PrivateKey =`.

Names add `.pk8 .pkcs12 .jceks .ks .bks .bcfks .uber .pvk .ppk .keytab` and the base names
`keystore`, `key3.db`, `key4.db`, `secring.gpg`, `secring.skr`.

### 23.2 Unknown-format boundary

Arbitrary content cannot be proven key-free. Not detected by content: BKS / BCFKS / UBER
(no stable magic), PKCS#11 token files, proprietary stores, multi-prime RSA (version 1)
and non-minimal DER lengths (audit A-03), hex, UTF-32, a key after leading binary data and a
certificate and key joined in one base64 value (audit A-04), an OpenPGP binary secret key
outside `.gnupg`, compressed or archived keys, nested base64, URL-safe base64 and raw key
bytes. Sinter does **not** claim that every private key is refused by default. The
compensating layer is the mandatory recipient allow-list (23.3): anything the classifier
misses still goes only to recipients the controller's root listed. A stricter option
(refusing every binary that cannot be classified in a recursive collection) would reject
ordinary data; it is an Owner decision, not implemented.

Audit A remediation: the base64 scan zeroizes only the used part of its buffer (A-01, was
quadratic), decodes each segment also from its first 8 word starts within 512 characters
(A-02: `sslkey <base64>`), and a keytab needs a plausible first entry (A-05: at least
the 4-byte entry header, so a shorter first entry is rejected without indexing past it,
recheck R-01). Not detected and documented in the guide (recheck R-02, R-03): base64 key
text after more than 8 words or 512 characters of other text in its run, and a keytab
whose first entry is a deleted hole or a version 1 keytab (names `*.keytab` and the path
`/etc/krb5.keytab` still apply).

Negative corpus (MIG-R1, release build): 17 385 readable macOS system files, 6 matches,
all of which literally contain key-format markers (`ssh`, `ssh-add`, `ssh-keygen` embed
armour strings; three libmagic files contain the format patterns). No DER, base64 or binary
false positive. The §22 figure (17 777 files, 0 matches) was for the DER rule alone (a
different run; 17 385 is the readable subset of a 17 407-path list). After the audit A
remediation the same 6 matches, 14.5 s (was 70.6 s); the test now asserts that every match
carries a key-format marker (evidence `migr1/corpus/`).

### 23.3 Recipient allow-list mandatory (D-7, Owner #6 §4.2)

`AllowList::check(recipients, mandatory = true)` for every encrypted collection (also
`--secrets encrypt` without keys or hashes) and for `restore-recipe` re-encryption. Unset
(missing file), empty file, unsafe owner or mode, malformed line, or a recipient not listed
(also one of several) refuses with exit 2 before any connection or decryption. A valid file
listing every recipient passes. Supersedes "mandatory for keys and hashes" of §9.4 / DESIGN
§46.8.

### 23.4 Host identity (F-02, F-07, CA-2)

- HostIdentity: `/etc/ssh/ssh_host_*_key`, `/etc/krb5.keytab`, private key content of any
  format under `/etc/ssh/` (DER included), every `HostKey` path of `sshd -T`, and an
  OpenSSH private key whose embedded public key has the fingerprint of the source host key
  Sinter connected to (`openssh_public_fingerprint`).
- `sshd -T`: `CollectQuery::SshdHostKeys`, fixed argv `/usr/sbin/sshd -T`, read-only, run
  only when `--allow-private-keys` is given and only as root (root login or `--sudo`);
  exit 0, not truncated, at least one `hostkey` line with an absolute path, else the run is
  refused ("the sshd HostKey set could not be determined"); without root the permission is
  refused. The paths join the inode set of host keys. Functional restriction: non-root
  `--allow-private-keys` is no longer possible. This restriction is presented to the Owner
  as decision OD-R1-2 (pending; the safe behaviour stays until the Owner decides).
- Restore: a HostIdentity entry whose target differs from its source path (mapped or not)
  is refused (`host_identity_remapped`); a PrivateKey entry mapped onto a host-identity path
  becomes HostIdentity at the target (23.1) and is refused or bound like one.
- Symbolic links (audit B-01): the host-key set is keyed by the inode `stat` reports
  without following links; with `--allow-private-keys`, a host-key candidate (an `sshd -T`
  HostKey or an `/etc/ssh` entry) that is not a regular file refuses the collection.
- Hard-link members (audit B-02, recheck R-04): a member carries no data; collection keeps
  the head's content facts (private key content, fingerprint equal to the source host key)
  and applies them to each member's own path, so a member whose path class is stricter
  than the permission (for example a key linked under `/etc/ssh/` without
  `--allow-host-keys`) is excluded as `permission_missing` and never recorded as plain.
  Restore applies the same facts to the member's source and target paths and re-runs
  every refusal. Which path is the head still follows the walk order: when the stricter
  path is read first the whole group is excluded; otherwise only that member is.
- Not determinable (audit B-03, documented limitation): another sshd instance or `sshd -h`
  keys, a keytab moved with `default_keytab_name`, a different HostKey layout on the target,
  and a key the running sshd still uses after an unreloaded configuration change.
- Hand-written recipes: the `file` resource is unchanged; `source_host` is checked when
  present. A hand-written `file` that writes a host key without `source_host` is the
  operator's own declaration (documented limitation; normal file resource semantics kept).

### 23.5 Same-host restore and rebuilt-host recovery (F-04, F-08)

- Collection refuses host identity when `/etc/machine-id` cannot be read (after the
  confirmation, before any file is read).
- Same host (default): recipe `source_host: { ssh_host_key_sha256, machine_id: <secret> }`
  (null refused at validation). Plan refuses unless the target's host key equals the
  recorded key **and** the machine id matches; `mismatch` and `unavailable` refuse.
  Supersedes the earlier "unavailable is shown" behaviour.
- Rebuilt host: `restore-recipe --rebuilt-host-recovery SHA256:T` (T = the rebuilt
  machine's current key, verified by the operator in `known_hosts`; T must differ from the
  recorded key; refused when no host-identity entry is restored and for purpose `deploy`).
  Recipe `source_host: { ssh_host_key_sha256: S, machine_id: null, recovery:
  { target_ssh_host_key_sha256: T } }`, a `# REBUILT-HOST RECOVERY` header comment and the
  report fields `host_identity_path` / `rebuilt_target_ssh_host_key_sha256`. Plan accepts
  only a target whose key is T (or S), never compares the machine id, and prints
  `WARNING: rebuilt-host recovery … not proven cryptographically`. Host-key verification is
  never bypassed (the connection still uses strict `known_hosts`).
- Formal acceptance condition: a real-host recovery onto a machine with a different host
  key (not run in MIG-R1; it changes the VM's host key).

### 23.6 Measured-environment gate (F-03, CA-3, D-2, D-3)

`collect::measured_env(list, os_id, version_id major, arch)`; lists in code:
`COLLECT_MEASURED` and `accounts::FENCE_MEASURED_OS`, both `[("rocky", "10", "aarch64")]`.
Checked first in `collect_inner` (before the recording check, `getent`, `find`, `stat`,
`getfacl`, `getfattr`, `dd`, `sudo -n -l` or `sshd -T`) and in the expiry-fence
precondition. An id, version or arch that is missing or has characters outside the
expected set is "could not be determined" and refused. A matching major on another
architecture (Rocky Linux 10 x86_64) is refused. Ordinary Sinter features are not gated.
Adding an environment requires a measurement per the acceptance addendum ADDENDUM-MIG-R1
and a code change.

### 23.7 Superseded statements

| Earlier text | Now |
|---|---|
| §12.4 / §22: PKCS#12, JKS, proprietary formats not detected | PKCS#12 and JKS/JCEKS detected; proprietary formats still not (23.2) |
| §12.4 / §22: host key outside `/etc/ssh` is `private_key` | HostIdentity when it is an `sshd -T` HostKey or its public key is the source host key; other copies stay PrivateKey |
| §22: PBES1 PKCS#8 not detected | detected |
| §22 LOW-2: exactly one DER SEQUENCE | trailing data allowed |
| §9.4: allow-list for keys and hashes | for every encrypted collection and restore-recipe |
| §7 / §11: machine-id `unavailable` shown | refused (same host); rebuilt host uses 23.5 |
| "a form not measured on an OS refuses" (stated, not enforced) | enforced by 23.6 |
| §15.3 / §18 / row 39 / e: allow-list wording | 23.3 |
| §21 F-6: same-host and recovery wording | 23.5 |
| §11.6: "no restored secret is copied"; plan warning only when the file changes | 23.8 |

### 23.8 MIG-R1-FINAL (Owner instruction #7)

- **Typed public warnings (R3-01).** `ResourceResult::warnings: Vec<PublicWarning>`
  (`src/result.rs`). Variants: `RebuiltHostRecovery { pinned, current, state }` and
  `BackupPlaintextCopy`; no variant holds a free string. Fingerprints are `SshFingerprint`,
  accepted only as `SHA256:` + 43 standard base64 characters. Text and JSON (`warnings`, only
  when non-empty, with `kind` and the typed fields) are rendered from fixed wording and these
  fields, without `--verbose` and without redaction. Notes keep the old rule (verbose-only,
  `<redacted>` for a sensitive resource), whatever their text: the earlier prefix-based
  exception (`output.rs`, a7b5ee93) is removed.
- **Rebuilt-host warning wording (W-01).** `state` is `PinnedRebuiltKey` when the target's key
  is the pinned rebuilt key and `SourceKeyInPlace` when it is the recorded source key; the text
  names the current key as current and the pinned key separately. The acceptance rule of 23.5
  is unchanged (T or S; any third key refused; machine id not compared; strict `known_hosts`).
- **Backup plaintext copy (PRE-01).** *(Superseded by §23.9: the warning and the
  `BackupPlaintextCopy` variant are removed; such runs are refused.)* `src/backup.rs` copies every declared path that exists
  before the first resource runs (absent → `absent`, nothing copied). The warning is therefore
  given in plan and apply when the file resource is sensitive or has secret content, the path
  is covered by `backup.paths` and the target object exists, regardless of the planned change.
  Finding PRE-02 (reported separately, not solved by the warning): a re-run copies the secret
  that an earlier apply restored into the 0700 backup store on the same host; refusing such a
  backup is an Owner decision.
- **`sshd -T` limits (OD-R1-4), limited investigation.** `sshd -T` evaluates the configuration
  on disk; on Rocky 10.2 (OpenSSH 9.9, listener plus `sshd-session`) the listener keeps the
  HostKey set loaded at start or at the last SIGHUP re-exec (same PID, so the unit start time
  does not reveal a reload), and its process title hides its arguments, so `-h` / `-f` given
  through `OPTIONS` are not observable from `/proc`. The public keys the running daemon offers
  can be listed read-only and without privileges: measured on Rocky 10.2, `ssh-keyscan` against
  the local listener returned the same three keys as `sshd -T`, and after a synthetic HostKey
  drop-in was added without a reload, `sshd -T` listed the new key while the daemon did not
  offer it (audit A-01; evidence `migr1f/odr14g-keyscan-observe.txt`). Limits of that
  observation: one key per algorithm, only the TCP listener asked (not socket-activated or
  other instances), and it names no private-key file, so it can flag a mismatch but cannot
  find the private half of an unlisted key. The `hostkeys-00@openssh.com` extension (all
  loaded public keys, sent after authentication) is NOT VERIFIED. ptrace and memory access
  are not used. Compensation: an OpenSSH-format private key whose public half is the connected host key is host
  identity anywhere; every private key under `/etc/ssh` is host identity by content. Operator
  conditions are documented (reload after HostKey changes, no `-h` / `-f`). Not implemented
  (a keyscan comparison that refuses collection on a mismatch is a v1.19.0 candidate); the
  residual risk is an Owner decision.

### 23.9 MIG-BACKUP-SAFETY (Owner instruction #8): one refusal boundary for secrets in backups

Fixes PRE-02 (re-run copies a restored secret into the backup store) and RR-MIG-09 (other
paths through which a backup could copy a secret). A warning is not a fix: such runs are
refused. Revised after the independent audit (`migbs/independent-audit/AUDIT-MIGBS.md`,
A-01..A-07); the first version is commit c3234abe.

- **Known secrets (1): what the run writes.** Computed statically when the recipe is frozen
  (`Model::secret_writes`, `src/model.rs` `secret_writes_of`). A resource is secret when it is
  `sensitive`, derived sensitive (references a sensitive variable anywhere, `when` included),
  has a secret reference, or reads through `registers.<name>` / `resources.<id>` (a template
  body included) a resource that is secret, transitively (A-01: the engine treats such values
  as secrets when it writes them). Then: `file`, `template`, `file_merge`, `systemd_timer`
  (unit files), `sysctl` (drop-in), `dnf_repository` → its frozen path; `kernel_module` → every
  file it owns (`modules-load.d`, `modprobe.d`); `user` with a `password_hash` (literal or
  secret) → `/etc/shadow` and `/etc/shadow-`; unresolved (conflicts with every backup, fail
  closed): `postgresql_role` with a `password_verifier` (stored in the data directory, whose
  location Sinter does not know), a secret `hostname`, `locale`, `timezone`, `tuned`,
  `crypto_policy`, `nm_connection` or `dnf_module` (A-04), and any secret path not known
  statically. `state: absent` and `when` do not matter (the backup runs before the resource and
  copies what an earlier run wrote).
- **Known secrets (2): the host's own (A-02, Owner instruction #8 §5).** With no resource: the
  shadow files (`/etc/shadow`, `/etc/shadow-`, `/etc/gshadow`, `/etc/gshadow-`) and the SSH
  host private keys (a backup of `/`, `/etc` or `/etc/ssh`; a file below `/etc/ssh` is checked
  by name, so `sshd_config` is allowed), and a declared path that the existing secret-name
  classification `discover::secret_name` names, except public key material (`*.pub`,
  `authorized_keys`, `known_hosts`). Fail closed (re-audit N-02): a declared `.ssh` directory
  itself, and a declared path that is or lies inside a directory named `private` (such as
  `/etc/pki/tls/private`), are refused. Declaration only: no directory is listed on the target.
- **The rule.** A declared `backup.paths` entry conflicts when it equals, contains or lies
  inside a known secret path (whole path components; `/etc/ap` does not cover `/etc/app/k`).
  `src/backup.rs` `secret_backup_conflict` / `check_secret_backups`. The message names the
  backup path and the resource id or the class of secret, never a resource's secret path or any
  value: `backup_covers_secret: backup path … ; … (there is no override); nothing was backed up
  or changed`.
- **Where it is enforced (one boundary).**
  1. The engine, when it is built (`Engine::connect_reporting`, before the connection and the
     facts, A-06) and again first in `Engine::run_in_budget`: every caller (CLI plan and apply,
     the approval re-plan and apply, MCP, the operate runner) passes through both. Exit code 2.
  2. The CLI gate `backup_secret_gate` (`src/main.rs`, before `risk_gate`) for bundles and
     inventories: per host, every recipe's backups against the union of the secrets of every
     recipe that host runs, plus the secrets of recipes left out with `--skip-recipe`. Without a
     variables file those come from the recipe's model and count for every host; with one they
     come from the model frozen for each host (`ExecutionPlan::skipped_secrets`, A-03). Refused
     before any host is contacted.
  3. `validate` warns ("plan and apply refuse this recipe: …") and exits 0, for each recipe on
     its own (the cross-recipe check of a bundle is made by plan and apply, A-05). `audit` takes
     no backup and is not refused: the CLI and MCP audit engines are built from the model
     without its backups (`Model::for_audit`, re-audit N-01).
- **Partial runs.** `secret_writes` is not filtered by `--skip-resource` / `--skip-recipe`:
  leaving the secret resource out does not lift the refusal.
- **What it does not cover (documented limits, RR-MIG-10).** A secret no resource of the run
  writes and that is not one of the host's own secrets above: a secret written by another recipe
  in a separate run, a user's private key below a declared home directory, files produced by
  `command`, plugins or packages, a key stored under another name; a hard link or bind mount of a
  secret into a backed-up tree made outside Sinter. Encrypted backup is a future candidate.
- **TOCTOU.** The decision reads nothing from the target: it uses the declarations only, so
  no target change between check and copy can turn a refused run into an allowed one. The
  backup's own parent and symlink checks (`src/backup.rs`, unchanged) still apply to runs that
  are allowed; managed paths never pass through a symlinked parent (DESIGN §23).
- **Compatibility.** A backup of `/etc`, `/etc/ssh`, a shadow file or a key file named directly
  is refused since this change; recipes name the configuration files instead. No shipped example
  is affected. The name classification also refuses a public file named like a key when it is
  named directly (a CA bundle `*.pem`, `/etc/app/id_map.conf`, re-audit N-03) and misses a
  secret under another name. Declaring a wider directory instead is not a safe workaround: the
  directory is copied whole and its content is not classified (Owner instruction #9 BS-C02;
  the earlier advice to name the parent directory is withdrawn). This is a check for known
  secrets, not a secret detector; backups are not encrypted, and the operator keeps secrets out
  of `backup.paths`. Message wording (BS-C01): the refusal says Sinter refuses backups that
  overlap known secret paths found by its checks, not that it never copies a secret.
- **Removed.** `PublicWarning::BackupPlaintextCopy` (kind `backup_plaintext_copy`, added in
  #7, never released) and the PRE-01 target `stat` in the file resource: a run that would have
  produced it is refused before it starts. `RebuiltHostRecovery`, `SshFingerprint` and
  `RecoveryKeyState` are unchanged; notes keep the verbose-only, redacted rule; no prefix-based
  un-redaction exists.
- **Warnings of merged resources (RR-MIG-09 D-4).** `timer_engine::merge` (also used by
  `sysctl` and `kernel_module`) now keeps the typed warnings of every part.
- **No override, no encrypted backup.** The operator removes the covering path or declares
  narrower paths that leave the secret out. Encrypted backup is recorded as a future candidate
  (not in v1.18.0).
