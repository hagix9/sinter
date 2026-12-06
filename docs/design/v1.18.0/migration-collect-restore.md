# Design delta: existing-server migration, age-encrypted collection and safe restore (MIG-E0..MIG-E6)

Status: **DESIGN DELTA, 2026-12-06, revision R0 (MIG-E0).** Written for the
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
and NOT VERIFIED, §18 open questions.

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
| 14 | user resource: never renumbers; locked-with-different-hash refused | `src/accounts.rs:10`, `:1914` | G1 | restore keeps lock state (§7.4) |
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
| 39 | older design §11.10 confirmation options | design R2 §11.10, OD-DSC-11 | **G4** (decided) | (a) TTY confirmation + mandatory allow-list for key/hash classes (§9.4) |
| 40 | RPM manual packages (Red Hat family unsupported today) | `src/discover.rs:531`–`:538` | G3 | E5, measured form only (§13) |
| 41 | `authorized_keys` resource | none in `src/` (only discover deny names) | G5 | whole-file `file` restore is enough; no new resource |
| 42 | multi-host collection, commonality, plugin `[[type.discover]]`, snapshot diff | design R2 §7–§9 (D3, D4, D5, S2, S3, S4) | G5 | deferred |
| 43 | Enroll-style `--dangerous`, remote zipapp, notifications | design R2 §2.4, §4 | G5 | not adopted (unchanged) |

## 3. Decisions at a glance

| Topic | Decision | Section |
|---|---|---|
| a. Encryption location | **controller-side**, streaming age encryption in memory; target needs no age and receives no key | §4 |
| b. Reading on the host | fixed argv only: `find -P -xdev` walk (listing), `dd iflag=nofollow,nonblock` per file, batched lstat before/after, identity per §23/§23.2 (`setpriv` as the tree owner), no tar | §5 |
| c. Artifact format | one standard age file (decryptable by `age -d`) whose plaintext is a strict Sinter container `sinter-collect/1` (header, entries, data, accounts, exclusions, trailer); plaintext sidecar holds only non-secret metadata and the ciphertext digest | §8 |
| d. CLI | collection = `sinter discover` options; restore = new offline `sinter secrets restore-recipe` + `sinter secrets inspect`, then ordinary `plan`/`apply`/`audit` | §9 |
| e. Permissions | default exclude; `--allow-private-keys`; `--allow-host-keys` (needs `--secret-purpose restore`); separate flags again at restore-recipe; TTY confirmation for every encrypted collection; root-owned recipient allow-list mandatory when keys or hashes are selected; local CLI only | §6, §9.4 |
| f. Password hashes | `--include-password-hash NAME`, one `getent -s files shadow NAME` per user through the secret sink; only `$y$`/`$6$` collected; locked/empty/no-password reported, never carried; restore via `user.password_hash`, lock state never changed | §7 |
| g. Attributes | owner/group (names + ids), mode, kind, symlink target restored; mtime, ACL, xattrs, SELinux label, capabilities, hard links collected as metadata and **reported as not preserved** | §10 |
| h. Restore safety | strict parse; path, duplicate, type and size checks; mapping options; `on_conflict: refuse` by default; setuid/setgid refused by default; no recursive chmod/chown; no backup emitted; per-file atomicity only | §11 |
| i. Limits | 16 MiB per file, 256 MiB per artifact, 10 000 entries, depth 16, 128 roots, 64 users, 1–16 recipients; walk output ≤ 8 MiB per root; per-read timeout 120 s; run limit 4 h | §12 |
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
| walk of a directory root | `/usr/bin/find -P <root> -xdev -maxdepth 16 -printf '%y\0%m\0%U\0%G\0%s\0%D\0%i\0%n\0%T@\0%C@\0%p\0'` | the root's reading identity (§5.2) | listing only: type, mode (incl. setuid/setgid/sticky), uid, gid, size, device, inode, nlink, mtime, ctime, path; 11 NUL-terminated fields per record, parsed strictly; per-shape capture limit 8 MiB; **truncated output refuses that root** (older design §5.4 M-5) |
| explicit file root | `stat --printf=<format with %h>\0 -- <path>` (row 24) | as above | "before" record |
| read | `/usr/bin/dd if=<path> iflag=nofollow,nonblock bs=<size+1> count=1 status=none` | entry's reading identity | content into the secret sink (§5.3); `sensitive = true` |
| after-check | batched `stat --printf` over ≤ 256 read paths | same identity | compared with the "before" record |
| link target | existing `readlink -n -- <path>` (`src/targetfs.rs` `readlink`) | same identity | stored as text (UTF-8 only) |
| ACL / xattrs | existing `getfacl` / `getfattr -e base64` captures (row 27) | same identity | metadata only |
| names | `getent -s files passwd` / `group` (existing discover shapes) | connection identity | owner/group names |

No `tar`, `cpio` or `rsync`: their availability on minimal installs is not
established, their output would be an archive the controller must parse as
untrusted input, and they do not give the per-entry device/inode needed for
§5.4. GNU coreutils, findutils and util-linux (`setpriv`) are present on every
supported target OS; busybox targets are not supported (refused when the
`find -printf` capture does not parse).

### 5.2 Reading identity, symlinks, TOCTOU

- **Symlinks are never followed.** `find -P` lists a link as a link;
  `dd iflag=nofollow` fails on a final link (ELOOP); intermediate components
  are covered by the identity rule below.
- **Reading identity per entry** reuses DESIGN §23 and §23.2 (older design
  §11.5 step 2, N-1): if every directory from `/` to the entry's parent is
  root-owned and not group/other-writable, the entry is read as root
  (connection root or `--sudo`); if the first untrusted ancestor is owned by
  an unprivileged account U and every component below it (and the entry)
  belongs to U, the entry is read **as U** through `setpriv` (row 26), so a
  swap by U can only make Sinter read what U could read anyway; any other
  mix is refused for that entry (`identity_mixed`). Sticky world-writable
  directories (`/tmp`) are refused as collection ancestors.
- **TOCTOU**: the "before" record (walk or explicit stat) and the batched
  after-stat must agree on kind, mode, uid, gid, size, device, inode, nlink,
  mtime and ctime, and the bytes read must equal the size. Any difference
  discards the entry's bytes (zeroized) and records `changed_during_read`.
  A rename, link, unlink or write changes ctime, so a swap-and-restore during
  the read is seen (same argument as `read_nofollow_checked`,
  `src/targetfs.rs:2509`). A false positive (change after the read but before
  the after-stat) only refuses (fail closed).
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

### 5.4 Hard links and forbidden objects

- At preflight the controller lstats the **forbidden set** (§6.1) and the SSH
  host private keys and keeps their (device, inode) pairs.
- A collected regular file whose (device, inode) equals a forbidden object is
  refused (`forbidden_object`), wherever it was found (other name, bind
  mount, hard link). One equal to a host private key is class
  `host_identity` (§6.2).
- A regular file with `nlink > 1` is collected only when every one of its
  links was found inside the selected roots in this run (count of equal
  (device, inode) records == nlink); it is stored once with a hard-link group
  and restored as independent files (§10). Otherwise it is refused
  (`hardlink_outside_selection`).
- Device files, FIFOs, sockets and doors are refused (`special_file`), as is
  any root or entry below `/proc`, `/sys`, `/dev`, `/run` (`pseudo_filesystem`).
  `-xdev` keeps a walk on one filesystem; a mount point inside a root is
  listed as `other_filesystem`, not entered.

### 5.5 Target-side recording check (OD-DSC-14 decided: refuse)

Before the first secret read (older design §11.5 step 3, kept): the sudo
policy (`sudo -n -l` parsed for `log_output`/`log_input` without `!`) when
`--sudo` is used; `Plugin` lines of `/etc/sudo.conf` (any I/O plugin); the
login shell of the connecting account (and of root on a root login) against
known recorder programs (`tlog-rec-session`, `tlog-rec`); SSSD session
recording (`grep -r -l -s -E '^[[:space:]]*\[session_recording\]' /etc/sssd`,
names only). Recording detected → exit 3, nothing read. **Undeterminable →
refuse** (exit 3): this adopts the older proposal for OD-DSC-14 because the
alternative leaks the plaintext into target logs. The parser is validated on
the measured OS versions; unknown output refuses.

## 6. Classes and permissions (decision e)

Confidentiality is uniform: every entry of an artifact is encrypted. Classes
exist only to **gate permissions** and to drive restore rules.

### 6.1 Forbidden (never collected; no option)

| Object | Rule |
|---|---|
| `/etc/shadow`, `/etc/gshadow`, `/etc/shadow-`, `/etc/gshadow-`, `/etc/security/opasswd` | refused by path, by (device, inode) and when a selected root is an ancestor (the entry is excluded, the run continues); the only route to a hash is §7 |
| content with shadow-format records (`name:<field starting with $ ! * or empty>:` and ≥ 8 colon fields on a line) | refused after the read, before encryption |
| Samba password databases (`passdb.tdb`, `secrets.tdb`) | refused (password database; Samba is deferred) |
| `/proc`, `/sys`, `/dev`, `/run` and special files | refused (§5.4) |
| SSH agent sockets, live sessions, in-memory keys, hardware-token keys | out of scope (O§5.3); sockets are refused as special files anyway |

### 6.2 Permission-gated classes

| Class | Detection (fail closed: any match gives the stricter class) | Collection needs | Restore-recipe needs |
|---|---|---|---|
| `host_identity` | path `/etc/ssh/ssh_host_*_key` (not `.pub`, not `-cert.pub`); (device, inode) of such a key; `/etc/krb5.keytab`; an OpenSSH/PEM private key anywhere under `/etc/ssh` | `--allow-private-keys` **and** `--allow-host-keys` **and** `--secret-purpose restore` | `--allow-private-keys --allow-host-keys`, purpose `restore`, and the restore target label equal to the source host label; never with purpose `deploy` |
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

## 7. Password hashes (decision f)

### 7.1 Collection

- `--include-password-hash NAME` (exact local account name, repeatable,
  ≤ 64; names validated like the `user` resource).
- Preflight (non-secret): `getent -s files passwd NAME` for each name; a
  missing local account refuses the run before any secret read (exit 4,
  nothing published).
- Read: one `getent -s files shadow NAME` per user, through the secret sink,
  `sensitive = true` fixed, as root. Never the file, never all records.
- In the zeroizing buffer only field 2 is kept; every other shadow field is
  dropped there. Classification (`passwd_hash::classify`, row 12):

| Stored field | Recorded state | Hash carried? | Restore |
|---|---|---|---|
| `$y$…` or `$6$…` accepted by `passwd_hash` | `hash` + format | yes (encrypted) | `user.password_hash: { secret }` |
| other crypt formats (`$1$`, `$5$`, `$2b$`, DES, …) | `unsupported_format` + format class only | **no** | not restored; report says "reset the password" |
| `!<hash>` (locked with a hash) | `locked` | **no** | not restored; the account keeps or gets no usable password; report says so |
| `!`, `!!`, `*`, `!*` | `no_password` | no | nothing to restore |
| empty | `empty` | no | never restored (an empty field can allow password-less login) |

Rationale for not carrying locked or weak hashes: the `user` resource cannot
set a locked hash (`passwd_hash` refuses `!`), so restoring it would unlock
the account (O§6: no unintended change of lock state); weak formats are
refused by the restore path anyway, and collecting what can never be
restored only enlarges exposure. Format of carried hashes is preserved byte
for byte.

### 7.2 Account record

With each hash the container stores the non-secret account record from the
passwd/group databases: name, uid, primary gid and group name, home, shell
(never GECOS), and the state above. It never contains a plaintext password;
Sinter never analyses, guesses or converts hashes (O§6).

### 7.3 Restore

restore-recipe emits per carried user:
`group` (`name`, `gid`) when the primary group was recorded, and `user`
(`name`, `uid`, `group`, `password_hash: { secret: "secrets/<id>.age" }`).
Existing `user` semantics then define the cases (row 14):
- existing account, same uid → only the password dimension is compared and
  set with `chpasswd -e` (stdin);
- existing account, different uid/gid → refused (never renumbered);
- existing account locked with a different hash → refused (`LOCKED_REFUSAL`);
  a lock is never removed;
- missing account → plan shows its creation with the source uid and primary
  group, so the operator sees it before apply;
- `--users existing-only`: restore-recipe emits no `user`/`group` resources
  at all and lists the carried users in the report, for an operator who
  creates accounts separately (no new `user` field is introduced);
- `/etc/shadow` is never written directly.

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
| `0x7F` | TRAILER | JSON ≤ 4 KiB | exactly once, last; counts per type, total DATA bytes, SHA-256 over every byte from the magic to the end of the last record before the trailer; end of stream must follow |

HEADER keys (closed set): `schema`, `artifact_id` (128-bit random, hex),
`created_at`, `sinter_version`, `source` {`host_label`, `ssh_host_key_sha256`,
`os_id`, `os_version`, `arch`, `connected_as_root`, `sudo`}, `purpose`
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
- If the sidecar is given or found next to the artifact, its `artifact_id`
  and `ciphertext_sha256` must match (refuse otherwise); `--expect-sha256`
  pins the digest the operator recorded.

### 8.5 Atomic publication on the controller

1. Output checks as discover today (`src/discover.rs:1232`): the artifact,
   its sidecar and every other output must not exist; the directory is a
   real directory owned by the user, not group/other-writable.
2. Free-space check (`statvfs`): available ≥ sum of planned entry sizes from
   the preflight + 1 % + 64 MiB; otherwise exit 5 before any read.
3. Ciphertext is streamed to `.sinter-tmp-<pid>-<nanos>` in the output
   directory (`O_CREAT|O_EXCL|O_NOFOLLOW`, 0600); ENOSPC or any write error
   aborts.
4. After `finish()` of the age writer and an fsync, the temp file is hard
   linked to the final name (fails if it exists) and unlinked. A filesystem
   without hard links refuses (no non-atomic fallback for artifacts).
5. Any abort (error, signal, SSH loss, run limit) removes the temp file — it
   holds ciphertext only — and publishes nothing. The sidecar is written only
   after the artifact. A failure between the two leaves a complete artifact
   and names it.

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
| `sinter secrets restore-recipe ARTIFACT --identity I --target-host LABEL --output-dir DIR (--recipient … \| --recipients-file …) [--secret-purpose restore\|deploy] [--allow-private-keys] [--allow-host-keys] [--allow-overwrite] [--allow-setid] [--map-path SRC=DST]… [--map-owner SRC=DST]… [--map-group SRC=DST]… [--owner-by-id] [--users existing-only] [--select PATH]… [--selinux-relabel] [--expect-sha256 HEX]` | decrypts in memory, validates, and writes a **candidate restore recipe** plus one re-encrypted `.age` per carried file and hash; never contacts a host |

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
(re-encryption). Recipients written inside an artifact are never used to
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
  encrypted collection. Tests use an injected path through the same test-only
  seam; there is no environment variable or option to move it.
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
permission): the artifact is complete and lists them inside the encryption
and on stderr (path and reason class only) · 5 operation failed
(encryption, disk, SSH loss, interruption, run limit); **nothing
published**.

restore-recipe: 0 written · 2 usage, invalid or mismatched artifact,
refused permission · 5 operation failed; nothing published in either error
case.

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
| SELinux label | yes (xattr) | **no** (policy default / inheritance) | reported; optional `--selinux-relabel` emits one `command` resource per restored root running `/usr/sbin/restorecon -R -v -- <root>` with `changed_when: result.stdout != ""`; `audit` and the report compare labels |
| file capabilities (`security.capability`) | presence + value | **never** | reported; such entries are restored without capabilities and flagged |

Per-OS expectation (all **NOT VERIFIED** until the E-series tests run; Lima
Rocky Linux 10 aarch64 is the first measured target):

| OS | stat/find/dd/setpriv | getfacl/getfattr | SELinux labels | notes |
|---|---|---|---|---|
| Rocky / AlmaLinux 9, 10 | GNU coreutils, findutils, util-linux | present when `acl`/`attr` installed (capability detection, row 27) | enforcing by default | restorecon available |
| Ubuntu 24.04, 26.04 | same | same | none (AppArmor) | `selinux` recorded null |
| RHEL 9, 10 | as Rocky (not tested; separate Owner decision) | | | |
| macOS (controller only) | — | — | — | controller side only |

`.ssh` validation at restore-recipe: the `.ssh` directory must be owned by
the account and not group/other-writable (0700 expected), private keys must
not be group/other-readable, `authorized_keys` and `config` must not be
group/other-writable, and the owner must match the account that owns the
home directory after mapping. Violations refuse that entry (report gives the
rule); the operator corrects the source or edits the candidate.

## 11. Restore (decision h)

### 11.1 restore-recipe pipeline

1. `harden_process` (stop on failure); open the artifact (regular file,
   owned by the user, not group/other-writable, `nlink == 1`, size ≤ cap,
   `O_NOFOLLOW`), check the sidecar/expected digest.
2. Stream-decrypt with the identity into the container parser (§8.2); every
   check of §8.2 and §12 runs while streaming; nothing is written yet.
3. Build the restore set: `--select PATH` (keep only entries at or below the
   given source paths; a path that matches nothing refuses), purpose and
   permission filter (§6.2), mappings (`--map-path` is a whole-component
   prefix replacement between normalized absolute paths),
   path validation (§9.6 rule after mapping; no `..`, no traversal, target
   paths unique, a mapped path may not land inside `/proc`, `/sys`, `/dev`,
   `/run` or on a forbidden path), `.ssh` rules (§10), setuid/setgid rule.
4. Write into a private staging directory beside the output (0700): the
   recipe text and `secrets/<id>.age`, each file's bytes re-encrypted in
   memory to the explicit recipients (`encrypt_to_recipients`, row 1).
5. Only after the age stream ended with the last chunk and the trailer
   matched: round trip through `model::load_model` (all references resolve
   inside the staging directory), then publish the directory by rename to the
   new `--output-dir` (must not exist). Any failure removes the staging
   directory (ciphertext and plaintext metadata only, no secret content).

### 11.2 Restore recipe content

- `targets` = the `--target-host` label; header comment: candidate, not
  applied, source host label, artifact id, ciphertext digest, list of every
  `.age` with its SHA-256 (older design §11.8, M-6), and "authenticity of the
  artifact is not verified" (§8.6).
- `directory` per dir entry (owner, group, mode); the parent of a root must
  already exist on the target (no implicit creation).
- `file` per regular file: `content: { secret: "secrets/<id>.age" }`,
  `sensitive: true`, owner, group, mode, `on_conflict` (§11.3).
- `link` per symlink.
- `group`/`user` per carried hash (§7.3).
- `depends_on` from each entry to its parent directory resource.
- No `backup`, no handler, no `validate`, no free command except the
  optional fixed `restorecon` resource.
- `restore-report.json` (0600, schema `sinter-restore-report/1`): per entry
  the attributes not preserved, refusals with reasons, mapping applied.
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

## 12. Limits (decision i)

### 12.1 Defaults and reasons

| Limit | Value | Reason |
|---|---|---|
| per file (collection and restore) | 16 MiB | `MAX_SECRET_BYTES` (row 1); the `file` secret path and `secret_source` use the same cap, so everything collected is restorable |
| total plaintext per artifact | 256 MiB | restore keeps every opened secret for the run (row 11); bounds controller memory at plan/apply |
| entries (files + dirs + links) | 10 000 | `LIST_MAX_FILES` precedent (`src/secrets_cli.rs:59`); one SSH exec per file |
| walk records per root / total | 50 000 / 50 000 | older design §5.4 |
| walk capture per root | 8 MiB | older design §5.4 per-shape limit; truncation refuses the root |
| depth below a root | 16 | older design §5.4 |
| roots / excludes / users | 128 / 128 / 64 | older design §10 (≤128 explicit selections) |
| path / component | 4096 / 255 bytes | DESIGN §4.10, `valid_include_path`, Linux limits |
| metadata per entry / header | 64 KiB / 64 KiB | xattr values (Linux ≤ 64 KiB) and ACL text fit |
| recipients | 1–16 | OD-DSC-6 |
| controller memory | ≈ 16 MiB entry buffer + 8 MiB walk capture + metadata index (≈ 300 B per entry) | streaming across entries; no full tree in memory |
| per read command timeout | 120 s; other shapes 300 s (`src/executor.rs:98`) | a 16 MiB read over a slow link |
| whole run | 4 h, then abort (exit 5, nothing published) | bounded supervision policy |
| SSH connection/setup timeouts | existing executor bounds | unchanged |
| free space at output | planned bytes + 1 % + 64 MiB | §8.5 |
| restore: decrypted max | same caps, enforced while streaming | §11.1 |

No option raises a limit in v1.18.0 (fail closed; larger migrations use
several artifacts).

### 12.2 File change during collection

Detected by §5.2; the entry is discarded and listed (`changed_during_read`,
exit 4). No automatic retry; the operator re-runs the collection.

### 12.3 Non-goals

Not a backup product, not a database-consistent backup, not a point-in-time
snapshot of a running server, not a disk image or bare-metal recovery
(O§11, O§18).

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
| **MIG-E3** | single-user shadow read through the sink, account record, states, format classes | `src/collect.rs` (account part), `src/passwd_hash.rs` (format class), `src/targetfs.rs` (shape) | E1 (E2 for CLI wiring) |
| **MIG-E4** | `secrets inspect`, `secrets restore-recipe`, mappings, `.ssh` rules, report; `on_conflict` on file/directory/link incl. plan/apply/audit and operate policy handling | new `src/restore_recipe.rs`; `src/secrets_cli.rs`, `src/main.rs` (subcommands); `src/model.rs`, `src/resources.rs`, `src/engine.rs` (on_conflict); `src/operate/policy.rs` | E1 (format), independent of E2/E3 code |
| **MIG-E5** | RPM measured form, `--snapshot`, `--procedure`, artifact linking | `src/discover.rs`, `src/targetfs.rs` | E1, E2 |
| **MIG-E6** | docs (EN/JA), CLI reference, recipe-format (`on_conflict`), README, CHANGELOG, Skills, WebMCP non-support statement, examples (migration, recovery), acceptance scenarios; DESIGN §46/§65 and FR ledger updates from §16 | `docs/`, `docs-site/`, `skills/`, `examples/`, `DESIGN.md`, `CHANGELOG.md`, README | E2–E5 |

E2, E3 and E4 may run in parallel once E1's format module and its tests are
committed; no other module may define its own artifact layout.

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
| 13.1 files/dirs | single file; several files; one and several directories; empty dir; depth 16 and 17 (refused); Japanese and space names; binary file; 16 MiB and 16 MiB + 1 file; 256 MiB total + 1; modes incl. sticky; uid/gid and names; ACL, xattr, SELinux recorded and reported not preserved; symlinks (relative, absolute, dangling, cyclic, out of root) kept as links; hard links inside/outside the set; `--exclude-secret` | unit (fake), Lima |
| 13.2 SSH | one private key with/without `--allow-private-keys`; whole `.ssh` with/without; `authorized_keys` restore; restore-recipe without `--allow-private-keys` excludes keys; `.ssh` mode rules at restore; host keys refused by default, refused with `deploy`, refused without `--allow-host-keys` at collection and at restore, refused with a different target label; same-label restore accepted | unit, Lima |
| 13.3 hashes | one and several users; missing user (exit 4 before reads); locked, `!!`, empty, `$1$`/`$5$` (not carried); `$y$`/`$6$` byte-exact; restore sets the hash, locked target with different hash refused, uid mismatch refused; `/etc/shadow`, `gshadow`, `shadow-`, `opasswd` via `--include-secret` refused; `/etc` as a root excludes them; hard link and bind mount of shadow refused by inode | unit, Lima |
| 13.4 crypto | right identity; wrong identity; malformed/upper-case recipient; bit flip; truncation at several offsets (inside a chunk, at a chunk boundary, before the trailer); disk full (small filesystem image on the external SSD); SSH cut and timeout during a read; no plaintext fallback; fs-watch shows only `.age`/JSON/YAML created; canary absent from stdout, stderr, JSON, records, snapshot, procedure, recipe, report | unit, controller, Lima |
| 13.5 restore attacks | crafted containers: `..`, absolute escape after mapping, duplicate path, file/dir type clash, symlink with children, hardlink pointing forward, DATA length ≠ size, oversize records, unknown record/key, trailing bytes, setuid entries, capability xattr, owner not on target; target-side symlink swap during apply (DESIGN §23 refusal); wrong target label; `on_conflict: refuse` with an existing different file → no change | unit (crafted fixtures built at test time), Lima |
| 13.6 regression | discover default behaviour unchanged (existing tests); file/directory/link/user/age/bundle/plan/apply/reapply/audit; W1/R1, F3/T1, SR1/AB1, LOW-3; MCP/tunnel refusals incl. new commands and a restore recipe through the tunnel; v1.17.1 recipes load unchanged (`on_conflict` default) | full suites, 3 environments |
| zeroize | every exit path of the secret sink and the container parser (older S-17) | unit |
| fuzz | container parser (bounded cargo test fuzz-style corpus generated at test time) | unit |

Mutation testing is optional (≤ 5 mutants, purpose stated first): candidate
targets are the forbidden-inode check, the permission gate, the after-stat
comparison and `on_conflict: refuse`.

### 15.2 Threat list for the P0 security audit (O§14)

| # | Threat | Control |
|---|---|---|
| T-1 | secrets collected without intent | default exclude; explicit roots; TTY confirmation; classes gate keys/hashes |
| T-2 | collection triggered via MCP/serve/tunnel/agent | no route (§6.3); TTY + allow-list (§9.4) |
| T-3 | `/etc/shadow` reached via root, symlink, hard link, bind mount, backup copy | forbidden set by path and inode; no follow; §5.4 |
| T-4 | confused deputy through user-owned path components | per-entry reading identity (§5.2) |
| T-5 | swap during collection | before/after lstat incl. ctime; bytes == size |
| T-6 | plaintext on controller disk / logs / JSON / errors | sink, zeroizing buffers, sensitive records, fixed messages, no temp plaintext |
| T-7 | plaintext in target logs | recording check, refuse when undeterminable |
| T-8 | weak/forged artifact restored | strict parser, caps, plan review, header digests; no authenticity (R-3) |
| T-9 | recipient substitution | explicit recipients only; allow-list; artifact recipients never reused |
| T-10 | restore to the wrong host | `--target-host`, `targets`, label equality for host identity |
| T-11 | path traversal / symlink / hardlink redirection at restore | §9.6 rule after mapping, DESIGN §23, no hard-link creation |
| T-12 | overwrite of existing data | `on_conflict: refuse` default; plan shows conflicts |
| T-13 | privilege attributes restored | setuid/setgid refused by default; capabilities never |
| T-14 | resource exhaustion (huge dirs, huge entries, truncated streams) | §12 caps enforced while streaming |
| T-15 | lock state or account changed unintentionally | §7.3 existing user contract |
| T-16 | host keys duplicated on clones | class `host_identity`, purpose and label rules, separate permissions |
| T-17 | memory retention | §4.2 bounds; NOT VERIFIED parts stated |
| T-18 | regression of existing boundaries | §15.1 13.6 |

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

NOT VERIFIED at design time: every new target shape (walk `-printf`
field set and bytes per record, batched stat with `%h`, secret `dd` with
large `bs`, single shadow record, recording checks) on each OS; the RPM
query read-only measurement on versions other than the first measured one;
libssh2 buffer handling; SELinux relabel behaviour of restored `.ssh`;
macOS allow-list path handling (older S-20).

## 18. Open questions (decision m)

**None major.** Every requirement of Owner #5 can be met within the approved
scope without relaxing a safety rule or extending MCP/Tunnel privileges;
implementation can proceed after the independent design audit without an
Owner gate. Decisions taken here under older proposals, which the Owner may
override later without blocking work:

1. OD-DSC-11 = (a) TTY confirmation; OD-DSC-13 = allow-list mandatory for
   key/hash selections (§9.4).
2. OD-DSC-14 = refuse when recording cannot be ruled out (§5.5).
3. OD-DSC-12 = log appends acceptable when measured (§13).
4. Weak or locked hashes are not carried (§7.1).
5. Artifact signing deferred (§8.6).
