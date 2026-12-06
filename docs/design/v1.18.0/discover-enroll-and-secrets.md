# Design: extending `sinter discover` (Enroll comparison) and opt-in age-encrypted secret collection

Status: **DESIGN ONLY, 2026-12-03, revision R2 (after the independent audit
`AUDIT-DISCOVER-DESIGN.md`, CONDITIONAL GO, and its re-check
`RECHECK-DISCOVER-DESIGN.md`, GO; every finding is answered in §19).
Nothing implemented, nothing scheduled.**

> **Superseded in part by Owner #5 (2026-12-06, Owner instruction
> 2026-12-06 #5).** The migration scope (encrypted file/directory
> collection including SSH private keys with explicit permission, selective
> password hashes, safe restore, enroll-equivalent additions) moves into
> v1.18.0 and is designed in `migration-collect-restore.md` (MIG-E0). Where
> this document conflicts with it, that document wins; the conflicting
> passages below carry dated notes. The old text is kept for the record.

Base: worktree HEAD `1c11eb4` (v1.17.0 line + v1.18.0 P0 work). It extends
DESIGN §46 (`sinter discover`) and proposes updates to FR-025 and FR-067
(§15); the ledgers are updated by the lead, not by this document. It does
not change the v1.18.0 plugin platform scope (`plugin-platform.md`); §9.3
lists the extension points P1 must keep open, without adding work to P1.

Reading order: §1 sources, §2 Enroll, §3 Sinter today, §4 adopt / not adopt,
§5–§10 the Owner items A–F, §11 secret collection, §12 CLI summary,
§13 verification plan, §14 development plan, §15 FR-025/FR-067 proposal,
§19 response to the independent audit,
§16 residual risks, §17 Owner decisions, §18 NOT VERIFIED.

Conventions: "unconfirmed" (`unconfirmed`) is a first-class state that means
Sinter could not decide; it is never reported as "modified" or "unmodified".
OS paths such as `/etc/...` in this document are distribution paths, not
environment identifiers. No host name, address, user name or
environment-specific path appears here.

---

## 1. Sources

| Source | What | Status |
|---|---|---|
| Enroll web site (index, docs, examples, troubleshooting, security pages) | concepts, CLI, safety claims | read 2026-12-03 |
| PyPI `enroll` | latest **0.9.0** (2026-09-27), Python >= 3.10; the PyPI JSON licence field is empty | read |
| Licence | **GPL-3.0-or-later** per the source's `pyproject.toml`, `LICENSE` = GNU GPL v3 text | read |
| Enroll source (official repository linked from the site and PyPI) | shallow clone, HEAD `5b803be9230648698910c76fe9abaa4e6e857854` (main, 2026-10-21, version string 0.9.0); tag `0.9.0` = `6c90107d561382931c36de3096b0cf48c3febd64` | read only, never executed |
| Sinter code at `1c11eb4` | `src/discover.rs`, `src/discover_tests.rs`, `src/main.rs` (discover), `src/targetfs.rs` (`discover_observe`, `run_argv_sensitivity`), `src/executor.rs` (records, SSH read loop, host keys), `src/obsbatch.rs`, `src/secrets.rs`, `src/secrets_cli.rs`, `src/secret_source.rs`, `src/passwd_hash.rs`, `src/accounts.rs`, `src/model.rs` | read |
| DESIGN.md | §1.4 (FR-025/067 note), §33 exit codes, §46 discover, §47.1, §51.7, §56, §65 keygen | read |
| Ledgers | future feature register FR-025 (§3.1), FR-067 (§3.2); `docs/design/v1.17.0/inventory.md` rows FR-025/FR-067 | read |
| Acceptance | `release/acceptance-harness/acceptance-target.sh` checks `discover-readonly`, `discover-roundtrip`; `expected-check-ids.txt`; `compat-profiles.json` | read |
| Plugin platform | `docs/design/v1.18.0/plugin-platform.md` (P0–P9, format 2, OS profiles, §9 interfaces) | read |
| CHANGELOG | age 0.12.1 → 0.13.0 (strict key case, padding bits) | read |

Licence consequence: Enroll is GPL-3.0-or-later. **No Enroll code, pattern
list or text is ported.** This design takes ideas (stage separation,
conservative defaults, explain/validate, diff exit code) and states its own
rules; every pattern list in Sinter stays Sinter's own (§46.7).

## 2. Enroll in brief

### 2.1 Model

Enroll inspects a Debian- or Red Hat-like host and renders Ansible. Stages:

- **harvest**: collect packages, services, changed configuration, unowned
  service files, non-system users and SSH public keys, other `/etc` files,
  `/usr/local`, Flatpak/Snap, container image metadata into a bundle
  (`state.json` + artifact files); runtime firewall/sysctl only on request.
- **manifest**: render roles/playbooks from a bundle, offline.
- **single-shot**: both. **diff**: bundle vs bundle (exit 2 on differences
  with `--exit-code`, webhook/e-mail notification). **explain**: what was
  included/excluded and why. **validate**: JSON Schema + artifact
  consistency.
- Multi-host: `manifest --host` / `--extend` keeps identical artifacts in a
  shared role, moves differing artifacts per host, splits roles when task
  logic differs, publishes by atomic directory exchange.

### 2.2 Collection methods (from the code)

Read at the main-branch HEAD named in §1, a commit after the `0.9.0` tag
with the same version string (not the tagged tree).

- Manual packages: Debian `apt-mark showmanual`; RPM `dnf repoquery
  --userinstalled`, falling back to `dnf history userinstalled` and `yum
  history userinstalled`.
- Changed configuration: Debian compares MD5 of conffiles (dpkg status
  `Conffiles`) and of other packaged files (`info/<pkg>.md5sums`); RPM uses
  `rpm -qc` and `rpm -V`.
- Service association: unit fragment, drop-ins, environment files, owning
  package, direct dependencies and shared source package.
- Remote harvest: uploads a self-contained Python zipapp, checks its
  SHA-256, runs it **on the target** under sudo, stages in a remote
  temporary directory, downloads a root-created tarball and checks its
  digest.

### 2.3 Safety measures worth noting

- Unknown SSH host keys are refused by default (RejectPolicy).
- Conservative content screening: strong credential patterns are checked
  on the raw bytes, so disabling a credential by commenting it out does not
  hide it; only bare keyword occurrences without a value are judged after
  comment removal, and an unclosed block comment does not hide what follows.
  (Summary in Sinter's words; D1 writes its own text and patterns, §46.7.)
- No-follow open of every path component, fstat on the descriptor,
  hard-linked sources refused, size cap before reading, special files
  refused; tar extraction bounded (member count, size, depth, no traversal).
- Generated data is serialised as data; template-looking values marked
  unsafe for the renderer.
- Root `PATH` sanity check; bundles private by default; "explain" gives
  reasons for exclusions.

### 2.4 Weak points relative to Sinter's rules (observed in code)

| Observation | Why Sinter does not follow it |
|---|---|
| `--dangerous` switches off all path and content checks at once | bulk opt-out; violates fail-closed and the Owner instruction (§11) |
| Secrets go into the bundle in plaintext unless SOPS (PGP) is also used | plaintext on disk; encryption optional and external tool |
| Remote harvest writes a program and staging data on the target and runs an interpreter there | Sinter is agentless and its discover is read-only on the target (§46.2); no upload, no remote temp dir, no remote interpreter requirement |
| Error texts include remote stdout/stderr verbatim | Sinter never forwards unclassified remote output (§46.3, §31) |
| Unreadable files are treated as "not modified"; any non-zero `rpm -V` exit is "differences" | conflates unknown with known; Sinter reports `unconfirmed` (§5.3) |
| `rpm -V` run without `--noscripts` | package verify scripts could run; Sinter's read-only form must pass `--noscripts` (§5.2, to be measured) |
| Multi-host shares artifacts automatically when bytes are equal | equal value is not equal intent (§7) |
| diff sends notifications (webhook with secret header, e-mail) | outbound channel from the configuration tool; Sinter emits JSON for an external scheduler (§8) |

## 3. Sinter today (verified in code at `1c11eb4`)

### 3.1 Implemented

| Area | Implementation |
|---|---|
| Command | `sinter discover (--host H \| selector) --output F [--include-path P]… [--profile …] [--sudo]`; exactly one host; output and `F.discover.json` must not exist; 0600 via `securefile::publish_new`; not an MCP tool |
| Read-only enforcement | plan-mode engine, `TargetFs.allow_mutation = false`, `MutationPermit` unreachable; `discover::run` refuses any other mode |
| Fixed observations | `apt-mark showmanual`, `systemctl list-unit-files --type=service --type=timer --state=enabled --no-legend --plain --no-pager`, `getent -s files passwd|group`, `dd if=<checked path> iflag=nofollow,nonblock bs=65537 count=1 status=none`; plus `stat`, `readlink`, `cat /etc/login.defs` |
| Packages | Debian manual packages only; Red Hat family **unsupported** (no `dnf`/`rpm` command runs) |
| Units | enabled services/timers, vendor preset filtering when the column exists |
| Accounts | UID/GID ranges from `login.defs`; no shadow, no GECOS |
| Files | only `--include-path` (≤64 paths), regular file ≤64 KiB UTF-8, symlink, directory; no recursion; stat before/after equality; secret names never read; content classifier with fail-closed exclusion; no digest of excluded content |
| IR | `Discovery { resources: Vec<IrResource>, collectors, unsupported, warnings }` (in memory only) |
| Output | dependency-free YAML writer; round trip through `model::load_model` must reproduce the IR; template syntax `{{` never generated |
| Provenance | `sinter-discover-provenance/1`: version, host label (never an address), time, collectors (fixed argv, exit, output digest when no file content/personal data), resources (value digest when not file content), unsupported (kind, key, reason), warnings |
| SSH | known_hosts check; `NotFound`/`Mismatch` refused (`src/executor.rs` host key check) |
| Command records | `CommandRecord` keeps program/args/env only (never stdout); a `sensitive` request is stored as `[redacted]` |
| Tests | 26 `#[test]` functions in `src/discover_tests.rs` and 4 in `tests/discover_cli.rs` at `1c11eb4`; acceptance `discover-readonly` (synthetic canary excluded, outputs 0600, package DB and `/etc` unchanged) and `discover-roundtrip` (audit of the candidate: no drift) |

### 3.2 Existing age features to reuse

| Feature | Where | Reuse in discover |
|---|---|---|
| `encrypt_to_recipients(plaintext, recipients)` (classic X25519, ≤256 recipients, 16 MiB cap, fixed error texts) | `src/secrets.rs` | encryption primitive, unchanged |
| `parse_recipients` (age `-R` format; native recipients only) | `src/secrets.rs` | recipients file parsing |
| `harden_process` (core limit 0; non-dumpable on Linux; on macOS only the core limit) | `src/secrets.rs` | call before any secret read; failure stops secret collection |
| `Secret` zeroizing carrier, no `Debug` of content | `src/secrets.rs` | plaintext holder |
| `sinter secrets encrypt/decrypt/list/keygen` | `src/secrets_cli.rs`, DESIGN §65 | operator workflow around generated `.age` files; `list` already shows which recipe references a secret |
| `content: { secret: <relative path> }` on `file` (load-time confinement, never decrypted at load) | `src/secret_source.rs`, `src/model.rs` | generated file references |
| `password_hash: { secret: … }` on `user` (only `$y$` and `$6$`; `chpasswd -e` on stdin; compared with `getent -s files shadow`, root required) | `src/passwd_hash.rs`, `src/accounts.rs` | generated hash references and the format check; the observation itself is **not** reused (its intermediate `Output` is not zeroizing; §11.5) |
| age 0.13.0 strict parsing: recipients lowercase `age1…`, identities uppercase `AGE-SECRET-KEY-1…`, non-zero padding bits refused | CHANGELOG security note | discover must pass recipients through the same parser and print the parser's fixed error; it must never case-fold a recipient to "fix" it |

### 3.3 Missing (relative to the Owner items)

RPM manual packages; package ownership and "changed from package" state;
drop-ins, unit ↔ package association; explicit `/usr/local` collection;
bounded walks and globs; a stored, versioned intermediate form and offline
generation; multi-host collection and common/host split; snapshot
comparison; plugin-provided collection definitions; any way to carry a
secret into a candidate recipe (today a secret is only excluded).

### 3.4 Where Sinter is already stronger than Enroll

1. **Agentless and read-only on the target by construction** (plan-mode
   engine, no mutation permit, fixed argv, no upload, no remote temp dir).
2. **No bulk safety switch**: there is no `--dangerous` equivalent.
3. **Generated output is proven loadable**: round trip through the real
   recipe loader; nothing is written on mismatch.
4. **No digest of excluded content**, and provenance distinguishes what
   may be digested.
5. **Template injection closed** at generation (`{{` never emitted).
6. **Secrets already have a native, audited age path** (encryption, key
   generation, references, `chpasswd -e` on stdin) — Enroll needs SOPS +
   PGP as an external tool.
7. **Strict SSH host key handling** with the same executor used by apply.
8. **Records never contain stdout**; sensitive requests are redacted.

## 4. Adopt / do not adopt

| Enroll idea | Decision | Reason |
|---|---|---|
| Separate collection (harvest) from rendering (manifest) | **adopt** (§6) as snapshot + offline render; direct `--output` stays | reuse, offline review, diff, multi-host |
| validate (schema + consistency) | **adopt** as `snapshot verify` | untrusted input handling |
| explain (included/excluded with reasons) | **adopt** (reason classes already exist) | reviewer UX |
| diff with an exit code | **adopt** (§8), exit 7 like audit drift | scheduling, Aiolos |
| ignore package versions in diff | **adopt** as the only mode in D5 | Owner item D |
| include/exclude paths with globs and regex | **adopt globs only** (bounded, no regex) | regex is harder to bound and review; globs cover the cases |
| dpkg conffile checksum comparison | **adopt idea**, own implementation, reading through fixed argv | Owner item A |
| `rpm -V` | **adopt with `--noscripts --nodeps`**, strict parser, measured | Owner item A |
| user-installed RPM query | **adopt** cache-only form, measured per target, no fallback to "all packages" | §46.2 already requires this |
| service ↔ package association | **adopt**, only "confirmed" links drive generation | Owner item A |
| multi-host shared/host artifacts | **adopt partially**: equality is a *candidate*; promotion needs operator intent (§7) | prevents wrong commonality |
| `--extend` in place with atomic exchange | **do not adopt**; always new output, existing recipes never edited | Sinter never edits operator recipes |
| `--dangerous` | **do not adopt** | Owner instruction; fail closed |
| SOPS/PGP | **do not adopt**; native age | already implemented, no external tool |
| remote zipapp execution | **do not adopt** | agentless, read-only target |
| webhook / e-mail notification | **do not adopt** in Sinter | outbound channel; leave to scheduler/Aiolos |
| Flatpak/Snap/container images, runtime firewall/sysctl capture | **not now** | no matching Sinter resource for most; firewalld via plugin (§9) |
| Jinja templating of configs (JinjaTurtle) | **do not adopt** | guessing which values are variables; Owner forbids guessed replacement (§11.8) |
| non-system users' SSH **public** keys | **later candidate** (authorized_keys management needs its own resource design) | not a secret but personal data |

## 5. A. Packages and configuration files

### 5.1 Manually installed packages

| Family | Form (fixed argv, read-only) | Notes |
|---|---|---|
| Debian/Ubuntu | `apt-mark showmanual` (existing) | `name:arch` stays unsupported |
| Rocky/RHEL/Alma 9, 10 (DNF 4) | candidate `dnf -C -q repoquery --userinstalled --qf '%{name}\n'` | `-C` = cache only, never refresh metadata; must be measured on every target for: exit codes, output, **no file written** (`/var/cache/dnf`, `/var/lib/dnf`, `/var/lib/rpm/*` including sqlite `-shm`/`-wal` and `.rpm.lock`, `/var/tmp/dnf-*`, locks under `/run`, compared before/after; appends to `/var/log/dnf*.log` and `/var/log/hawkey.log` recorded and judged by OD-DSC-12), run as root and as a non-root login (non-root may create `/var/tmp/dnf-<user>-*` caches → that form is not used), behaviour without cache (expected: error → `unsupported`, never "empty list") |
| DNF 5 targets | not supported (no supported target uses it, DESIGN §48.3) | `unsupported` |

Rules: if the measured form fails or is not measured for the target's
version, the profile stays `unsupported` with the reason (as today). No
fallback to `rpm -qa` (would declare every dependency). A "leaf packages"
query is not user intent and is not used. Names are checked with the
existing `valid_package_name`; arch-qualified or unparsable lines are
unsupported items.

### 5.2 Ownership and "changed from package"

New fixed-argv observations (each read-only, each measured, each added to
the §28 allow-list as discover-only shapes):

| Question | Debian | RPM |
|---|---|---|
| owner of a path | `dpkg-query -S -- <path>` | `rpm -qf --qf '%{NAME}\n' -- <path>` |
| files of a package, config flag | `dpkg-query -W -f '${Conffiles}\n' -- <pkg>` | `rpm -qc -- <pkg>` |
| changed from package | `dpkg --verify -- <pkg>` (uses `md5sums`) | `rpm -V --noscripts --nodeps -- <pkg>` |

`dpkg-query -S` treats its argument as a glob pattern: a path containing
`*`, `?`, `[` or `\` is not queried and is `unconfirmed`; for every other
path only output lines whose path part equals the queried path exactly are
accepted (diversion lines and partial matches → `unconfirmed`). `rpm -qf`
output is accepted only as one valid package name per line.

Classification of a file (closed set, recorded per file in the snapshot):

| State | Meaning |
|---|---|
| `package_default` | owned, verify reports no content difference |
| `package_modified` | owned, verify reports a digest difference (`5` flag) on a config file |
| `package_modified_nonconfig` | owned, digest difference on a file **not** flagged as configuration (possible tampering or local patch); reported with a warning, **never emitted** |
| `package_file_missing` | owned, verify reports the file missing; reported, not emitted |
| `package_metadata_changed` | owned, only mode/owner/group/mtime flags differ |
| `admin_added` | not owned by any package, inside a scanned root |
| `generated` | known generated files (closed list per OS profile, e.g. `/etc/machine-id`, `/etc/ld.so.cache`); never emitted as content |
| `unconfirmed` | anything else: no `md5sums` for the package, verify exited non-zero without a parseable line, verify output with unknown flags, path ownership ambiguous (more than one owner, diversions), file unreadable, measured form missing on this OS version |

`unconfirmed` is never shown as modified. A generated recipe does not
include `package_default` files (the package already provides them); it
includes `package_modified` and `admin_added` files as candidates; it lists
`unconfirmed` files in the report with the reason and does **not** emit
them unless the operator names them with `--include-path` (then they are
taken in exactly like today's explicit paths, with the state recorded).

Parser rules for verify output: fixed width flag field, the config marker,
one absolute path; any other line → `unconfirmed` for that package (never
for the whole run silently). Exit status of `rpm -V` is not used as the
signal (differences and errors both give non-zero); the parsed lines are.

### 5.3 Services, drop-ins, environment files

For each enabled unit already collected: `systemctl show
--property=FragmentPath,DropInPaths,UnitFileState,UnitFilePreset -- <unit>`
(the first two properties are an existing §28 shape; the two others are an
extension to be measured). Then:

- fragment under `/usr/lib/systemd` or `/lib/systemd` owned by a package →
  the unit's package (association **confirmed**);
- fragment under `/etc/systemd/system` and not owned → admin unit
  (candidate `file` + `service`, never `systemd_timer`/unit management
  unless the existing types already cover it);
- drop-ins under `/etc/systemd/system/<unit>.d/*.conf` → `admin_added`
  files associated with the unit (confirmed by path);
- `EnvironmentFile=` paths are **not** parsed from unit text in D1 (would
  need a unit-file parser); they are reported as a known gap.

Association of a configuration file with a service is **confirmed** only
when (a) the file's owning package equals the unit's package, or (b) the
file is a drop-in of the unit, or (c) a first-party plugin definition maps
the path to the unit (§9). Shared-source or dependency-based guesses are
recorded as `suggested` with the evidence and never generate a handler.

### 5.4 Roots, include and exclude, safe globs

- Default scan roots (only with the new `files-auto` profile, off by
  default in D1 and enabled by explicit `--profile`): `/etc` (bounded),
  `/usr/local/etc`, `/usr/local/bin`, `/usr/local/sbin`, `/usr/local/lib/systemd`.
  `/usr/local` is collected only through these explicit roots.
- Walk: one fixed-argv read-only `find -P <root> -xdev -maxdepth N
  ( -type f -o -type l -o -type d ) -printf '<NUL-separated fields>'`
  (type, mode, uid, gid, size, inode, nlink, mtime, path), measured on
  every target (GNU findutils). `-P` never follows symlinks; `-xdev` stays
  on one filesystem. Caps: depth 16 and an entry cap per root derived from
  the measured bytes per entry so that the output fits the capture limit
  (`MAX_CAPTURE` 1 MiB today; at more than 100 bytes per entry that is
  under 10 000 entries). If measurement shows the cap is too small for a
  normal `/etc`, this shape gets its own explicit capture limit (at most
  8 MiB, recorded in the shape's definition) instead of the general one.
  `find` cannot stop at a count, so the rule is: **truncated output
  (`stdout_truncated`) makes that root `unsupported` with a warning**;
  nothing from a truncated walk is used. Total entries over all roots at
  most 50 000.
- Candidates found by `files-auto` (and by globs) obey the same rules as
  explicit paths: the deny list, the secret-name rule, the
  others-read rule of §46.3 (a file not readable by others is excluded
  as a possible credential file), the classifier, and size limits.
- `--include-path` accepts, in addition to today's exact paths, a glob
  with `*`, `?`, `[...]` within one component and `**` as a whole
  component; no regex, no brace expansion, no `~`, no relative paths, no
  `..`. Globs are matched **on the controller** against walk results, never
  passed to a shell. `--exclude-path` uses the same syntax; exclude wins.
- Explicit paths keep today's semantics (no walk). Globs require the walk
  of the containing root (the longest glob-free prefix must be a scan root
  or below it).
- Deny list is built in and **cannot be reduced** by include patterns:
  shadow/gshadow and backups, SSH host and user keys, `authorized_keys`,
  `known_hosts`, key/certificate store extensions, `/etc/ssl/private`,
  `/etc/pki/tls/private`, `/etc/letsencrypt`, age identity files,
  keytabs, `*.tdb` of Samba, `machine-id`. A denied path matched by a glob
  is reported as `excluded: denied path` (path only). Denied paths are never
  read for content, also not through §11: `--include-secret` refuses them
  (§11.4), with two narrow exceptions — key files in the two TLS key
  directories with an explicit `--secret-class tls_private_key`, and
  `--include-password-hash`, which reads one shadow record through `getent`,
  never the file.

> **2026-12-06, superseded by Owner #5 for encrypted collection:** the deny
> list above still governs plaintext discover and `files-auto`. Encrypted
> collection (`--secrets encrypt`) instead uses the forbidden set and the
> permission-gated classes of `migration-collect-restore.md` §6: shadow,
> gshadow, their backups and `opasswd` stay never collected (also by inode);
> SSH keys, other private keys, `/etc/ssl/private`, `/etc/pki/tls/private` and
> `/etc/letsencrypt` become collectable with the explicit permissions defined
> there.

## 6. B. Separating collection from recipe generation

### 6.1 Snapshot (versioned intermediate data)

The existing in-memory `Discovery` IR becomes a stored snapshot.

```
<name>.snapshot/                     0700, created exclusively
  snapshot.json                      0600  schema "sinter-discover-snapshot/1"
  secrets/<slug>.age                 0600  only with §11 encrypt mode
  MANIFEST.sha256                    0600  SHA-256 of every other file
```

`snapshot.json` keys: `schema`, `sinter_version`, `host` (label, never an
address), `collected_at`, `os` (family, id, version, arch from facts),
`connection` (`sudo` used yes/no; never user names), `profiles`,
`collectors` (as provenance today), `packages`, `units`, `accounts`
(as today's fields only), `files` (path, kind, mode, owner/group ids,
size, state of §5.2, owner package, association, content for classified
text, or `secret_ref` for §11 files), `links`, `directories`,
`unsupported`, `warnings`, `secrets` (§11.8, §11.9), `applied: false`.

Rules:

- The provenance file of today stays for the direct mode; with a snapshot
  the same information is inside `snapshot.json`.
- Content rules are unchanged: a file's content is stored only when the
  classifier positively accepts it; nothing else gets a digest.
- Personal data: user names, home directories and shells are in the
  snapshot as in today's recipe; GECOS still never read.
- Snapshot directory checks as today's output checks (new name, real
  directory owned by the user, not group/other writable).
- **Read-time checks** (`verify`, `explain`, `render`, `diff`; audit M-6):
  the snapshot directory, `secrets/` and every file are opened without
  following symbolic links in any component (the fd walk of
  `plugin/protect.rs` style), must be owned by the running user, not
  writable by group or others, regular files with `nlink == 1`, within
  size caps (`snapshot.json` ≤ 64 MiB, each `.age` ≤ the ciphertext cap of
  `secrets.rs`); otherwise exit 2.
- Naming: in documentation and help this is a **discover snapshot**, to
  keep it apart from the immutable Skills snapshot of `sinter skills
  verify` (audit L-10).
- Optional confidentiality of the whole snapshot (`--encrypt-snapshot`
  with the same explicit recipients as §11) is **deferred** (OD-DSC-5):
  the snapshot is no more sensitive than today's recipe plus provenance,
  and whole-snapshot encryption would make `verify`/`render` need an
  identity.

> **2026-12-06, superseded in part by Owner #5:** for v1.18.0 the snapshot
> is one JSON file written by `--snapshot FILE`, which links encrypted
> artifacts by id and ciphertext digest instead of holding `secrets/*.age`
> (`migration-collect-restore.md` §13). The directory layout, `MANIFEST.sha256`
> and the offline commands of §6.2 remain deferred (D2 partial).

### 6.2 Offline generation and checks

- `sinter snapshot render <SNAPSHOT>… --output <recipe.yaml>` (and
  `--output-dir` for multi-host, §7): never contacts a host.
- `sinter snapshot verify <SNAPSHOT>`: schema (closed keys, closed enums,
  bounded sizes), manifest digests, file modes, every `secret_ref` points
  to an existing regular `.age` file inside `secrets/` whose header parses
  (`secrets::inspect`, no decryption).
- `sinter snapshot explain <SNAPSHOT> [--format text|json] [--lang ja|en]`:
  included, excluded, unconfirmed, with reason classes and counts.
- **Untrusted input rule**: render treats every snapshot as untrusted.
  It re-runs, on the stored data, every check direct generation runs:
  path validity, resource-field validation, the content classifier, the
  `{{` refusal, the YAML writer and the loader round trip. A snapshot that
  claims "classified clean" is re-classified; a mismatch refuses the item.
  Nothing from the snapshot becomes a program, argv, handler command or
  `validate:` program (the generator never emits `validate`, see F-1).
- `.age` files are carried from the snapshot into the render output with
  the publication rules of §11.8: read through the held descriptor of the
  read-time check, written to the private staging directory, round trip,
  then `publish_new` (exclusive, no symlink or hard link at the final
  name); each recipe header lists the `.age` SHA-256.
- Integrity: `MANIFEST.sha256` detects accidental or partial changes; it is
  **not** an authenticity proof (anyone able to write the directory can
  rewrite it). The design states this; the operator keeps the snapshot in
  a private directory. Signing is FR-019 territory and not proposed.

### 6.3 Backward compatibility

`sinter discover … --output F` keeps its exact behaviour, files and exit
codes. New: `--snapshot DIR` (collect only, or together with `--output`;
with both, `F`, `F.discover.json` and the snapshot are all written, the
provenance file unchanged in content).
`snapshot` is a new top-level command that never connects (keeping
"discover contacts a host" and "snapshot works offline" apart, and avoiding
a clash with selectors named like a subcommand). The provenance schema
`sinter-discover-provenance/1` is unchanged. Older Sinter refuses a newer
snapshot schema (unknown schema → exit 2).

## 7. C. Several hosts

### 7.1 Collection

`sinter discover <selector> --snapshot-dir DIR` accepts a selector of
several hosts (inventory and `--limit` as plan), writes one snapshot per
host (`DIR/<safe-label>.snapshot/`; label normalised to `[a-z0-9_-]`,
collisions refused), runs hosts sequentially by default (parallelism = an
existing `--forks`-like bound later), never stops other hosts on one
host's failure, and reports per-host exit like a bundle (most severe).
Direct `--output` keeps "exactly one host".

### 7.2 Value equality is not intent equality

The renderer computes a **commonality report** (`commonality.json`):
for each candidate resource, the set of hosts where it is identical,
different, or absent. It **does not** promote anything to a common recipe
by itself. Promotion requires an operator-written **grouping file**:

```yaml
version: 1
groups:
  web: { hosts: [host-1, host-2] }
common:
  web:
    - pkg-nginx
    - file-etc-nginx-conf-d-site-conf
host_specific_always: [secrets, accounts.uid]
```

Rules:

1. Only listed ids are promoted, and only if identical on every host of
   the group at render time; otherwise refused with the differing hosts.
2. Never promoted, even when listed: secrets (unless §11.3 marks the class
   `carry` for purpose C and the operator lists the secret id), host
   identity items (host name, addresses, host keys, machine-id), items in
   state `unconfirmed`.
3. **Secret identity across hosts** (audit M-7): ciphertexts differ on
   every encryption and no plaintext digest exists, so "identical on every
   host" is decided only with `--identity FILE` at render time (decrypt
   in memory, compare, zeroize; same rules as `secrets decrypt`). Without
   an identity the promotion is refused. Alternative the operator may
   choose explicitly: `--secret-source-host LABEL` names one host whose
   ciphertext is used for the group, and the report says that the other
   hosts' values were **not** compared.
4. Values that differ become host vars only when the resource type has a
   field that already accepts variables; otherwise the resource is host-
   specific (no template invention). The variable reference is the **one
   form Sinter generates itself**: the whole field value is exactly
   `"{{ vars.<generated name> }}"`, the name from `[a-z][a-z0-9_]*` made by
   Sinter, never from observed data. This is the only exception to "never
   generate `{{`" (§46.7): observed **values** with `{{` stay refused, the
   generated reference is recognised by exact form, and the round trip
   loads recipe + vars and compares the resolved values with the IR
   (audit M-7).
5. Output: `common/<group>.yaml`, `hosts/<label>.yaml`, `vars/<label>.yaml`,
   an inventory fragment with group membership, and a bundle file
   referencing them (existing bundle format, §19.4). Generated, never merged
   into existing files.

### 7.3 Updating existing recipes

Existing recipes are never edited. `sinter snapshot render … --against
<existing recipe or bundle>` loads the existing model and writes an
additional report: candidates already declared (same id/type/key),
candidates not declared, and declared resources absent on the host. The
operator merges by hand. This keeps "the recipe is the operator's
declaration" (GOALS) intact.

## 8. D. Snapshots and differences

`sinter snapshot diff OLD NEW [--format text|json] [--lang ja|en]`

| Area | Compared | Not compared |
|---|---|---|
| packages | manual set membership | versions (never in D5; snapshot stores versions only as information) |
| units | enabled set, preset deviation | runtime state |
| accounts | user/group presence and the collected fields | GECOS, shadow fields |
| files | presence, kind, mode, owner, group, §5.2 state, content digest of classified text | content of secret files (see below) |
| links | presence, target | — |
| directories | presence, mode, owner, group | — |

- Secret files: ciphertexts differ on every encryption, and a plaintext
  digest must never be stored. Without an identity: `not compared
  (encrypted)`. With `--identity FILE` (same rules as `secrets decrypt`),
  both are decrypted in memory, compared, and only "same/different" is
  reported. No content, length difference or digest is printed.
- Different hosts or OS versions are compared only with `--cross-host`
  (explicit), otherwise exit 2.
- Exit codes: 0 no difference; **7** differences found (the existing
  "drift" code, §33); 2 invalid, unverifiable or mismatched inputs
  (schema, manifest, host mismatch). Owner decision OD-DSC-3.
- Output: English text, Japanese text, JSON (`sinter-discover-diff/1`,
  stable keys, no localised strings in keys, every item with
  `area`, `key`, `change`, `old`, `new` where values are allowed).
- Notifications: Sinter does not send them. Aiolos (or cron/systemd) reads
  the JSON and the exit code. The JSON schema is the integration contract;
  Sinter does not depend on Aiolos.
- Responsibilities: `audit` = declared recipe vs live host (desired-state
  drift); `plan` = what apply would change; `snapshot diff` = observed
  state vs observed state, with no recipe. None replaces the others; `audit`
  stays the compliance signal.

## 9. E. Plugin integration

### 9.1 Data-only collection definitions

A first-party plugin may carry a `[[type.discover]]` table (format 2
extension, introduced with D3, not in P1) that is **data only**:

```toml
[[type.discover]]
match_units    = ["nginx.service"]               # from OS profile unit list
config_roots   = ["{os.paths.confd}", "{os.paths.main_conf}"]
secret_refs    = [{ directive = "ssl_certificate_key", class = "tls_private_key" }]
emit           = "file"                           # M1 files -> built-in `file`
```

- No program, argv, shell or SQL; the collector uses Core-fixed reads
  (stat, read, walk) plus the plugin's **own registry observe templates**
  only when they are attested `observe` operations (existing C1 rules)
  **and** the registry records them as measured read-only on real hosts
  for that OS profile (a new registry attribute, D3; audit M-8). Other
  observe operations (for example ones whose side effects were never
  measured) are not run by discover. Validators, handlers and probes are
  never run by discover.
- A plugin-declared secret class must map to one Core class (§11.2); the
  Core disposition table is the upper bound and a plugin can only make it
  stricter, never `carry` where Core says `host`, `regenerate`,
  `reconfigure` or `never`.
- `secret_refs` only **points out** secret files found in parsed
  configuration (e.g. a TLS key path); it does not authorise collection.
  The operator still selects them explicitly (§11).
- Reverse parsing of product configuration into typed plugin fields
  (e.g. `nginx.site`) needs the dialect parsers of P2/P3; until then D3
  emits whole files (`file`) with the association recorded.

### 9.2 Per product

| Product | D3 approach | Plugin needed? |
|---|---|---|
| Chrony | `package` + `file` (`chrony.conf`) + `service`; `chrony.keys` = secret class `chrony_key`; OS-specific paths/unit names are observed, not mapped | **No** — existing resources suffice; an OS-profile table in discover data is enough |
| Nginx | config roots + include dirs from OS profile; `ssl_certificate_key` → secret pointer (collectable in S1 only when it lies in one of the two TLS key directories; other locations depend on OD-DSC-15) | yes (data) after P3 |
| Apache httpd | EL/Debian layouts; enable links as `link`; `SSLCertificateKeyFile`, `AuthUserFile` (htpasswd) → pointers | after P4 |
| Samba | `smb.conf` as file; passdb/secrets TDB never collected (§11.2) | after P5 |
| MariaDB | server drop-ins as files; credentials files pointed; DB users/grants need SQL observe (P6) | after P6 |
| Squid | main file (M4 candidate) | after P7b |
| firewalld | existing plugin types; zone XML files as files is a fallback; prefer observe templates of firewalld 0.3.0 | later; measured |
| KVM/libvirt, AWS | providers, not plugins (ADR 0006); discover of domains/instances is a provider `observe` concern | v1.19.0+ designs decide |

### 9.3 Does P1 block discover? Extension points P1 must keep

Finding: **no blocking design found** in `plugin-platform.md` P1
(format 2 parser/verifier, field kinds, `requires_core`, OS profiles,
registry data, `describe`). To keep it that way, P1 should keep these
properties; none adds work to P1:

| # | Property | Why discover needs it |
|---|---|---|
| E-1 | Unknown keys/tables in format 2 are refused (fail closed) and the `requires_core` namespace admits future capability names (e.g. `discover.collect@1`) without a format bump | adding `[[type.discover]]` later is an extension; older Sinter refuses it cleanly |
| E-2 | OS profile data (paths, units, packages, include dirs) is a read-only lookup by facts, usable outside the apply/publication pipeline | discover maps observed paths/units to products |
| E-3 | Field-kind validation is a pure function over a value with a closed error, no side effects | validating observed (untrusted) values before emitting typed fields |
| E-4 | The `secret` field kind accepts exactly the existing `{ secret: <relative path> }` reference of `secret_source` | discover-generated references work for plugin types |
| E-5 | Registry data stays digest-pinned with no new trust path for data files | discover definitions reuse the same trust |
| E-6 | "No OS profile matches" is an error **of the resource**, not a global refusal at plugin load | discover reports `unsupported` per host instead of failing the run |

## 10. F. Safety

| Concern | Rule |
|---|---|
| Read-only | plan-mode engine only (existing); every new observation is a fixed-argv discover-only shape with an explicit read-only measurement (files under `/var/lib/{dpkg,rpm,dnf}`, `/var/cache/dnf`, `/etc` unchanged; acceptance checks extended) |
| SSH host keys | existing strict check; discover offers no option to accept unknown keys |
| Secret exclusion | §46.3/§46.7 unchanged by default; deny list fixed and not reducible by globs (§5.4) |
| Content decision | positive classification required; unknown = excluded |
| Limits | per file 64 KiB (text); per secret 256 KiB (below the 1 MiB `MAX_CAPTURE` and the 16 MiB `MAX_SECRET_BYTES`); explicit secrets ≤128 per run; walk caps derived from the capture limit, truncation = `unsupported` (§5.4); `snapshot.json` ≤64 MiB; per-command capture 1 MiB (existing `MAX_CAPTURE`) unless a shape declares its own limit |
| Symlinks | walk with `-P`; reads with `nofollow` on the last component plus before/after `stat` equality (existing); a path whose parent components include a symlink is reported (`symlink component`) when the walk shows it. **Secret reads**: every path component checked before and after the read — no symlink, no group/other-writable directory; read as root only when every directory is root-owned, otherwise read as the single non-root owner U through `setpriv` (other mixes refused) — and the identities and the reading identity bound into the confirmation digest (§11.5 step 2; audit H-3, N-1) |
| Hard links | a regular file with `nlink > 1` is `unconfirmed` (content may be reachable under another name with a different deny decision) and is not read unless named explicitly; secrets with `nlink > 1` are refused |
| TOCTOU | before/after `stat` equality on kind, mode, owner, group, size, device, inode, mtime, ctime (existing); for secrets the same plus bytes read = size |
| Traversal | normalized absolute paths only (`valid_include_path`); walk output with NUL separators; non-UTF-8 or control characters in names → unsupported |
| Storage | snapshot dir 0700, files 0600, exclusive creation; secrets only as `.age` |
| Logs | no content, fragment or digest of excluded or secret material in output, provenance, stderr, records; secret reads are `sensitive` requests through `CaptureSecret` (§11.5) |
| Explanations | every exclusion has a reason class; `snapshot explain` |
| Apply | discover/snapshot never run plan/apply; the generated recipe header says "candidate, not applied"; MCP and tunnel cannot reach discover, snapshot or secret collection; local shell agents are addressed by OD-DSC-11 (§11.10) |
| Bulk opt-out | none. No `--dangerous`; secrets are selected one path / one account at a time (§11) |

## 11. Opt-in secret collection with age

### 11.1 Principle

Default stays **exclude**. A secret is collected only when the operator
(1) switches the run to `--secrets encrypt`, (2) names each secret
exactly, (3) names its class where Sinter cannot determine it, (4) names
the recipients explicitly, (5) chooses the purpose, and (6) confirms the
selection in the form decided by OD-DSC-11 (§11.10). The plaintext never
reaches a file on the controller, is encrypted in memory as soon as it is
read, and is zeroized on every exit path.

**SSH private keys are out of scope for S1 (R1, audit H-1).** FR-025's
mandatory design condition ("SSH private keys are not collected") and
DESIGN §46.3 ("Always excluded: … SSH host and user keys") stay in force:
`ssh_user_key` and `ssh_host_key` are class `never` for every purpose, and
`--include-secret` refuses them (exit 2) like any other deny-list path.
Whether a later stage may collect them for purpose A is Owner decision
OD-DSC-10 (§17); changing it would change FR-025's condition and §46.3,
and this document does not propose that.

> **2026-12-06, superseded by Owner #5 (OD-DSC-10 decided):** the SSH key
> ban above no longer holds. Default stays "not collected". User SSH private
> keys (single files or a whole `~/.ssh`) are collected only with
> `--allow-private-keys`; SSH host private keys additionally need
> `--allow-host-keys` and purpose `restore`, are for same-server migration
> or recovery only, and are never restored for purpose `deploy` or to a host
> with another label. Collection and restore permissions are separate. FR-025's
> condition and DESIGN §46.3 are updated consistently with the texts drafted
> in `migration-collect-restore.md` §16 (applied in MIG-E6). The per-item
> confirmation steps (2)–(3) above are replaced by whole-artifact encryption
> with permission-gated classes (that document §6, §9).

### 11.2 Secret classes

"Retrievable" and "restorable" are separate columns. Privilege: what the
read needs on the target. The class list is closed and owned by Core.

| Class | Typical source | Retrieval (read-only) | Privilege | Restore with existing resources | Portable to another host? |
|---|---|---|---|---|---|
| `tls_private_key` | key files in `/etc/ssl/private` or `/etc/pki/tls/private` only (S1; §11.4 step 1) | file read (§11.5) | root or the key's group | `file` + `content: {secret}`, owner/group/mode as observed; service reload via handler | only if the certificate is valid for the new host name; usually host-specific |
| `chrony_key` | `chrony.keys` | file read | root or `chrony` group | `file`, mode/group as observed; `chronyd`/`chrony` restart | yes within the same NTP authentication domain |
| `config_with_credentials` | a configuration file the classifier excluded for credentials | file read | file owner/group | `file` (whole file encrypted) | depends; reconfigure recommended for B |
| `api_key_file` | token/key files of services | file read | owner | `file` | prefer rotation for B |
| `htpasswd` | `AuthUserFile` targets | file read | root/web group | `file` (pattern of the `apache-htpasswd` example) | yes (users of an application) |
| `password_hash` | local shadow entry | `getent -s files shadow <name>` through `CaptureSecret`, `sensitive` fixed to true (§11.5) | root | `user.password_hash: {secret}` — only `$y$`/`$6$` accepted; others → unsupported | yes technically; policy decides |
| `mariadb_credentials` | client option files with `password=` (`/root/.my.cnf`, Debian `debian.cnf`) | file read | root | `file` | `debian.cnf` is machine-specific (maintenance account) → **not portable**; DB-side users need the P6 SQL channel |
| `ssh_user_key`, `ssh_host_key` | `~/.ssh/id_*`, `/etc/ssh/ssh_host_*_key` | — | — | — | **never collected** (FR-025, §46.3; OD-DSC-10) |
| `samba_credentials` | `passdb.tdb`, `secrets.tdb` (binary, version-bound; machine account secrets) | — | root | none | **never collected**; reset users via the future `samba.user` |
| `kerberos_keytab`, `wireguard_key`, other machine-bound keys | keytabs, interface keys | — | — | — | **never collected** |
| `age_identity` | age/Sinter identities, age plugin identities | — | — | — | **never collected** |
| plugin-declared | a plugin's `secret_refs` (§9.1) | file read | as above | the plugin's `secret` field or `file` | must map to one Core class; Core's disposition is the upper bound (§9.1) |

> **2026-12-06, superseded by Owner #5 (rows `ssh_user_key`, `ssh_host_key`,
> and for encrypted collection also `kerberos_keytab`, `wireguard_key`,
> `age_identity`):** these are no longer "never collected". In
> `migration-collect-restore.md` §6.2 they map to `private_key` (needs
> `--allow-private-keys`) or `host_identity` (SSH host keys and
> `/etc/krb5.keytab`: needs `--allow-private-keys --allow-host-keys` and
> purpose `restore`), restored through `file` + `{secret}`. `samba_credentials`
> stays never collected; `password_hash` keeps its row with the states of that
> document §7. The per-class `--secret-class` declaration is dropped.

### 11.3 Purpose and disposition

Purpose (`--secret-purpose`): **A** `restore` (same or replacement host,
recovery/migration), **B** `deploy` (new hosts from this host as a model),
**C** `common` (shared recipe for a group). Disposition per class:
`carry` (引き継ぐ), `host` (store as host-specific), `regenerate` (新規生成;
not collected), `reconfigure` (再設定を要求; not collected, report says
what to set), `never` (収集しない).

| Class | A restore | B deploy | C common |
|---|---|---|---|
| `tls_private_key` | host | regenerate | never (unless OD-DSC-7 allows a listed shared wildcard key: then carry) |
| `chrony_key` | carry | carry | carry (listed explicitly in the grouping file) |
| `config_with_credentials` | host | reconfigure | never |
| `api_key_file` | host | reconfigure | never |
| `htpasswd` | carry | carry | carry (listed explicitly) |
| `password_hash` | host | reconfigure | never |
| `mariadb_credentials` (`debian.cnf`) | host | regenerate | never |
| `ssh_user_key`, `ssh_host_key`, `samba_credentials`, `kerberos_keytab`, `wireguard_key`, `age_identity` | never | never | never |

A selection whose class has `regenerate`, `reconfigure` or `never` for the
chosen purpose is refused before contact (exit 2) with the disposition and
what to do instead.

> **2026-12-06, superseded by Owner #5:** the row `ssh_user_key`,
> `ssh_host_key`, … "never / never / never" no longer applies to SSH keys.
> For encrypted collection: user SSH keys = carry for `restore` and `deploy`
> with `--allow-private-keys`; SSH host keys = carry for `restore` only, with
> both permissions and an equal target label, never for `deploy`; purpose
> `common` is deferred with D4 (`migration-collect-restore.md` §6.2, §9.1).

### 11.4 Class determination (fail closed; audit H-2)

The class of each selected path is decided in three steps; any doubt
refuses. Nothing defaults to a collectable class.

1. **Deny list first.** Every path of the fixed deny list (§5.4: shadow,
   gshadow and their backups, SSH host and user keys, `authorized_keys`,
   `known_hosts`, `/etc/ssl/private`, `/etc/pki/tls/private`,
   `/etc/letsencrypt` (certificates there are reissued, not copied), age identities,
   keytabs, Samba TDB files, `machine-id`) is refused by
   `--include-secret` (exit 2). The only route to shadow data is
   `--include-password-hash NAME`, which reads one record through
   `getent`, never the file. Exception, by explicit class only: key files
   under `/etc/ssl/private` and `/etc/pki/tls/private` may be selected with
   `--secret-class tls_private_key` (they are the normal location of TLS
   keys); the content rules of step 3 still apply. **These two directories
   are the only places a TLS key can be collected from in S1** (audit
   N-7): a key elsewhere (for example a web server's own `ssl/` directory
   with a `*.key` or `*.pem` name, which the deny list of §46.7 covers) is
   refused even with `--secret-class`. Whether paths pointed to by a
   first-party plugin's `secret_refs` may be added is Owner decision
   OD-DSC-15 for D3.
2. **Path rule or explicit class.** A path rule (closed table per OS
   profile, e.g. the distribution's `chrony.keys` path → `chrony_key`)
   gives the class. Where no rule matches, the operator must give
   `--secret-class <class>` for that path (`--include-secret PATH
   --secret-class CLASS` pairs, positional pairing as in the CLI table);
   without it the selection is refused (exit 2). The class is part of the
   confirmation digest. A class given for a path that a rule already
   classifies differently is refused. **Declarable classes** (audit N-4):
   without a path rule the operator may declare only `config_with_credentials`,
   `api_key_file` (dispositions `host`/`reconfigure`/`never`) and
   `tls_private_key` (location-limited, above). `chrony_key` and
   `htpasswd`, whose disposition can be `carry`, may be declared only
   together with their format check in step 3; any byte outside the format
   refuses.
3. **Content check after the read, before encryption** (closed table; a
   match **refuses**; nothing is ever re-classified at this point, because
   the class is fixed by the confirmation):

| Content found anywhere in the bytes | Effect |
|---|---|
| `AGE-SECRET-KEY-1` or `AGE-PLUGIN-` (any case) | refuse (`age_identity`) |
| `-----BEGIN OPENSSH PRIVATE KEY-----`, or `PuTTY-User-Key-File` | refuse (`ssh_*_key`); a classic PEM key used for SSH cannot be told apart from a TLS key by content, so any path with a component named `.ssh` or matching `ssh_host_*` is refused by step 1, and TLS keys are collectable only in the two TLS key directories; the remaining gap is in §16 |
| first two bytes `0x05 0x02` (keytab) | refuse (`kerberos_keytab`) |
| a WireGuard-style `PrivateKey =` line with a 44-character base64 value | refuse (`wireguard_key`) |
| shadow-format records (`name:$…:` with ≥ 8 colon fields) | refuse |
| PEM private-key header (RSA/EC/PKCS#8/ENCRYPTED) where the confirmed class is not `tls_private_key` | refuse: class mismatch; the report names the stricter class (`tls_private_key`) so the operator can select the file again with the right class where that is allowed (audit N-8) |
| declared `tls_private_key` but no PEM private-key header | refuse (class mismatch) |
| declared `password_hash`: anything other than one `$y$`/`$6$` hash accepted by `passwd_hash` | refuse |
| `chrony_key`: any non-empty, non-comment line that is not `<key id 1–65535> <type token> <key value>` (type and value from chrony's documented character sets) | refuse (format) |
| `htpasswd`: any non-empty line that is not `<user>:<hash>` with the hash in an Apache-recognised prefix form (`$2y$`, `$apr1$`, `{SHA}`, `$5$`, `$6$`) | refuse (format) |

A refusal at step 3 discards the bytes (zeroized), writes nothing for that
secret, and is reported with the path and the reason class only. Because
the content check happens after the confirmation, a refusal there means
the confirmed selection cannot be completed: the run ends non-zero. With
OD-DSC-11 (a) the operator runs the collection again and confirms the
corrected selection; with (b) a new preview and a new signature are
needed (audit N-2).

> **2026-12-06, superseded by Owner #5:** step 1's refusal of every deny-list
> path by `--include-secret` and step 2's mandatory `--secret-class` no
> longer apply to encrypted collection. `--include-secret` accepts files and
> directories; classes are detected (path rules before contact, content rules
> after the read) and fail closed to the stricter class; only the forbidden
> set is refused unconditionally (`migration-collect-restore.md` §6). The
> content table of step 3 survives as the detection table of that document
> §6.2, where a match requires a permission instead of refusing.

### 11.5 Reading and encrypting without a plaintext file

Flow per secret, on the controller:

1. `harden_process()` once before the first secret read (core limit 0;
   non-dumpable on Linux). **Failure stops the run** before any secret is
   read (OD-DSC-8 proposal adopted in the text; audit L-4). On macOS the
   function only sets `RLIMIT_CORE` and returns true; a debugger of the
   same user is not prevented (§16).
2. **Path-component check (audit H-3).** Before the read, one new
   fixed-argv read-only shape `stat` with lstat semantics over every
   component of the absolute path (`/`, `/a`, `/a/b`, …, the file),
   returning kind, mode, owner, group, device, inode. Required:
   - no component is a symbolic link;
   - no directory component is writable by group or others (sticky
     world-writable directories such as `/tmp` are refused too);
   - the file is a regular file, `nlink == 1`, size ≤ 256 KiB, not
     writable by group or others.
   **Who reads (audit N-1).** The stat and the read are separate
   commands, so a directory owned by an unprivileged account could be
   swapped to a symbolic link between them and back. Therefore:
   - **all directory components owned by root** → the file is read as
     root (through `--sudo` or a root login). Only root can change such a
     path, so the window cannot be used.
   - **some directory component owned by a non-root account** → allowed
     only when every non-root component and the file belong to the **same**
     account U; the file is then read **as U**, not as root, through the
     existing `setpriv` identity switch of `TargetFs` (DESIGN §23.2;
     `setpriv` from util-linux required, otherwise refused). A swap by U
     can then only make Sinter read what U could read anyway: no privilege
     is gained. The content check, the after-read stat and the class
     format check still apply.
   - any other mix (components owned by several non-root accounts, or by
     a non-root account other than the file's owner) → refused.
   Otherwise refused with the reason class. The component identities
   (device, inode, owner, mode of each component) and the reading identity
   (root or U) are part of the confirmation digest (§11.9). The same check
   runs again **after** the read; any difference refuses and discards the
   bytes.
3. **Target logging check (audit M-3, N-5).** A command's output can be
   recorded on the target by sudo (`log_output`, I/O log plugins named in
   `sudo.conf`, forwarding to a log server) and by session recording
   (for example tlog configured as the account's login shell, or through
   SSSD's session-recording settings), and session recording can capture
   SSH exec channels too, also for a root login. Before the first secret
   read, measured read-only queries (each a fixed shape, measured per OS)
   check: the effective sudo policy for the connecting account (candidate:
   `sudo -n -l` and the `Defaults` it prints) when `--sudo` is used; the
   `Plugin` lines of `sudo.conf`; the connecting account's login shell
   (`getent -s files passwd <name>`, shell field) against known recorder
   programs; and the presence of session-recording configuration
   (`/etc/tlog/`, SSSD `session_recording` settings). **A root login is
   checked too** (only the sudo part is skipped). Recording detected →
   refuse the secret part of the run (exit 4, nothing read). Not
   determinable (for example a `sudo.conf` I/O plugin of unknown name, or
   a policy `sudo -n -l` does not show) → OD-DSC-14; the proposal is to
   refuse.
4. Read with a **new sensitive read**: the `dd … iflag=nofollow,nonblock
   count=1 status=none` form with `bs` = secret cap + 1 (a new fixed
   discover shape; a short read is detected by the size check), sent as an
   `ExecRequest` with `sensitive = true`, which already (a) stores
   `[redacted]` program/args/env in `CommandRecord` and (b) excludes the
   request from observation batching (`obsbatch::batchable` is false for
   sensitive requests). New executor capture mode **`CaptureSecret`**
   (implementation required, not existing; audit M-1):
   - SSH executor only. discover connects over SSH only; the local
     executor refuses `CaptureSecret` (exit 2), so the local reader-thread
     detachment of `join_with_budget` is never on a secret path.
   - stdout written into one pre-allocated `Zeroizing<Vec<u8>>` of
     capacity `cap + 1` (no reallocation, so no freed copies); ownership
     stays in the calling frame and is never moved into another thread.
   - the 8 KiB staging buffer of the read loop is a `Zeroizing` array (or
     zeroized with `zeroize::Zeroize`) and cleared on every exit;
   - **every exit path zeroizes**: success, read error, timeout, channel
     close, deadline, early return through `?`, and unwinding (drop of the
     `Zeroizing` owners); a test per path (S-17);
   - the `ExecObserver` (progress) is never attached;
   - stderr kept separately in a `Zeroizing` buffer, bounded, never shown
     (fixed message only);
   - the result type is not `Clone` and its `Debug` shows only lengths
     (today's `Output` derives both and is not used for secrets).
5. Content check of §11.4 step 3.
6. `encrypt_to_recipients(&plaintext, &recipients)`; plaintext zeroized
   immediately after. On any encryption error: that secret is refused,
   nothing is written for it, and the run's exit is non-zero; **no
   fallback** to plaintext or to exclusion-with-content.
7. Ciphertext kept in memory until publication (§11.8).

`password_hash` (audit M-2): discover does **not** reuse the existing
`account_getent`/`Output` path of `accounts.rs` (whose intermediate
`Output` is an ordinary growing `Vec` and whose `sensitive` flag is a
caller argument). It sends the same fixed `getent -s files shadow <name>`
argv through `CaptureSecret` with `sensitive = true` fixed; the hash
field is extracted inside the zeroizing buffer; all other shadow fields
are dropped there; `!`/`*`-locked or empty hashes are reported, not
encrypted. The path-component check does not apply (no path is read);
the sudo logging check does.

The target needs no age and holds no age key; nothing is written on the
target by Sinter (read-only stays true; `sudo` only for reading).

### 11.6 What must never carry plaintext (verified against the code)

| Channel | Today (code) | Needed |
|---|---|---|
| argv on the controller/target | discover argv contains the path only | unchanged; content never in argv |
| environment | baseline env | unchanged |
| `CommandRecord` (executor log) | stores program/args/env only, never stdout; sensitive → `[redacted]` | `sensitive = true` fixed for every secret read |
| observation batch cache | sensitive requests are not batchable | rely on it; test |
| SSH read loop buffers | 8 KiB stack buffer, growing `Vec` (reallocations), observer sees chunks | `CaptureSecret` (§11.5 step 4) |
| local executor | reader threads may be detached on timeout with an ordinary `Vec` | not used for secrets (refused) |
| `Output` type | `Debug` + `Clone` with raw `stdout` | not used for secrets, including `password_hash` |
| discover IR / provenance / snapshot | file content only for classified text; no digest of excluded content | secrets: path, class, disposition, the recipients in full (public), ciphertext SHA-256 and size; **never a plaintext digest** |
| errors / stderr / stdout | fixed messages, `sanitize_line` | fixed messages for every secret failure (no library error text) |
| debug output | no debug logging of outputs found in discover | a test that `{:?}` of every secret-carrying type shows no content |
| target sudo I/O logs and session recording | not considered today | §11.5 step 3 check; S-12 inspects them |
| snapshot / recipe | — | only `secret_ref` / `{ secret: … }` |

### 11.7 Recipients

- Only from the command line: `--recipient age1…` (repeatable) and/or
  `--recipients-file FILE` (repeatable; age `-R` format through
  `parse_recipients`). **No implicit `recipients.txt` search** (unlike
  `secrets encrypt`), no recipients from inventory, project or plugin data.
- Native X25519 recipients only (as `parse_recipients`); age 0.13.0 case
  rules apply: an upper-case recipient is refused with the existing fixed
  message, never case-folded.
- 1 to 16 recipients per run (stricter than the library's 256; OD-DSC-6).
- The preview, provenance and snapshot record every recipient **in full**
  (public data; audit L-6). The short display form of
  `secrets_cli::fingerprint` (first and last characters) is a display aid,
  not a fingerprint, and is not used as evidence.
- **Recipient allow-list** (OD-DSC-13): a controller file at a fixed
  system location (proposal: `/etc/sinter/discover-recipients`, the same
  path on Linux and macOS controllers), age `-R` format. Rules: regular
  file, owned by root, not writable by group or others, and **every path
  component owned by root and not group/other writable** (no symbolic
  link), checked with the held-descriptor walk of `plugin/protect.rs`:
  as there, the configured path is resolved **once** to its canonical form
  and the canonical path is checked (audit N-6). On macOS `/etc` is a
  symbolic link to `private/etc`, so the effective location is
  `/private/etc/sinter/discover-recipients`; checking the unresolved path
  would always refuse. **ACLs**: `protect.rs` does not inspect ACLs, and on
  macOS an ACL can let another account write a root-owned file. The
  allow-list check therefore refuses a file or directory that carries any
  ACL entry beyond its mode bits (extended ACL on macOS, POSIX ACL on
  Linux) and refuses when the ACL cannot be read; this check is new code,
  not present in `protect.rs`.
  Every recipient of the run must be listed. When the allow-list is
  mandatory (proposed together with OD-DSC-11 (a)), a missing or invalid
  file refuses the secret part of the run; when it is optional, a missing
  file means "no allow-list" and the preview says so. Because the file and
  its directories belong to root, a same-user process (for example a local
  AI agent) can neither add its own recipient nor replace or remove the
  file.
- Passphrase encryption is not offered for discover (scrypt per file is
  slow and memory heavy; interactive only).

### 11.8 Generated recipe and publication

For each collected file secret:

```yaml
  - id: file-etc-chrony-chrony-keys
    type: file
    sensitive: true
    depends_on: [pkg-chrony, dir-etc-chrony]
    notify: [restart-chronyd]
    with:
      path: "/etc/chrony/chrony.keys"
      content: { secret: "secrets/file-etc-chrony-chrony-keys.age" }
      owner: "0"
      group: "<observed gid>"
      mode: "0640"
handlers:
  - id: restart-chronyd
    service: "chronyd"
    action: restart
```

- Path, owner, group (numeric as discover does today), mode as observed.
- `directory` resources for parents that are not package-owned
  (`admin_added`), with observed metadata; package-owned parents get a
  `depends_on` to the package resource.
- `depends_on` only for **confirmed** relations (§5.3); `notify` and a
  handler only when the service association is confirmed; otherwise the
  report lists the suggested service and nothing is generated.
- `user` with `password_hash: { secret: "secrets/user-<name>-password-hash.age" }`.
- Whole-file encryption only: a configuration file with credentials is
  encrypted as a whole. Splitting template + secret values is left to
  first-party plugins later (typed `secret` fields). No guessed
  replacement, no partial redaction, no "remove the password line".
- The recipe header lists, for each referenced `.age` file, its relative
  path and SHA-256 (audit M-6, L-6), so a replaced ciphertext is visible
  in review and in version control diffs. It also says "candidate, not
  applied; contains references to encrypted secrets; review every item".
- Apply-side publication is the existing `file` path (staging in the
  destination directory, owner/mode before rename, metadata
  preservation); an SELinux label of a **new** file follows policy default
  (NOT VERIFIED for key directories; S-02).

Publication on the controller (one order; audit L-3):

1. All ciphertexts ready in memory.
2. A private staging directory is created exclusively beside the output
   (as the existing round trip does, §46.7), mode 0700; the recipe text and
   `secrets/*.age` are written there (0600, exclusive).
3. The round trip loads the staged recipe with `model::load_model`, which
   resolves and confines every `{ secret: … }` reference against the
   staged files; mismatch → nothing is published, the staging directory is
   removed (it holds only ciphertext and the recipe text).
4. Publication to the final location: `secrets/` created exclusively 0700
   (an existing `secrets/` refuses the run before contact, so a second run
   into the same directory fails with a clear message: choose a new output
   directory; audit L-10), each `.age` with `securefile::publish_new`
   (exclusive, no replacement, final symlink refused, no hard link at the
   final name), then the recipe, then provenance/snapshot.
5. A failure after some files were published names every published file
   (as today's partial-publish report); nothing is removed silently, and
   no plaintext exists anywhere to clean up.

> **2026-12-06, superseded by Owner #5:** collection no longer writes one
> `.age` per secret plus a recipe. It writes one streaming age artifact with a
> strict container and a non-secret sidecar; per-entry `.age` files and the
> `{ secret: … }` references are produced later, offline, by
> `sinter secrets restore-recipe` (`migration-collect-restore.md` §8, §11).
> The publication rules (exclusive, no plaintext anywhere, partial failures
> named) are kept.

### 11.9 Selection and preview

- `--include-secret PATH` (exact absolute path, repeatable, no globs),
  optional `--secret-class CLASS` right after a path (§11.4),
  `--include-password-hash NAME` (exact local user name, repeatable).
  These options are an error (exit 2) unless `--secrets preview` or
  `--secrets encrypt` is given (audit L-2), and `preview`/`encrypt`
  without at least one selection is an error.
- `--secret-purpose restore|deploy|common` required with `preview` and
  `encrypt`.
- `--secrets preview` contacts the host and runs only the
  path-component `stat` (§11.5 step 2) and the sudo logging check — no
  content read, no shadow read — and prints one line per selection (path
  or user, class and how it was decided, disposition for the purpose,
  owner/group/mode, size, why it is a secret), the recipients in full, the
  sudo logging result, and the **selection digest**: SHA-256 over
  Sinter's version (which fixes the class tables), the SSH host key
  SHA-256 of the connection (`Executor::host_key_sha256`; audit L-5), the
  host label, purpose, sorted selections with class, reading identity and
  every path component's identity, and recipients. Exit 0, nothing
  written.
- **How preview and collection are bound depends on OD-DSC-11** (audit
  N-2):
  - **(a) TTY confirmation**: a separate `--secrets preview` run is only
    informative and is **not** bound to a later run. `--secrets encrypt`
    performs its own preview inside the same run (path-component stat,
    logging check), shows it with the digest on `/dev/tty`, takes the
    confirmation, then reads; the after-read check compares with the
    identities **of that same run**. A change between confirmation and
    read is detected by that comparison; a change between an earlier
    informative preview and the run is simply what the operator sees and
    confirms. A refusal means: run again and confirm again.
  - **(b) signed approval**: `--secrets preview --approval-request FILE`
    writes the canonical selection (everything in the digest) as an
    approval request; the Owner signs it; `--secrets encrypt
    --secrets-approval FILE` verifies signature, namespace, validity and
    single use, recomputes the digest from the live stat **before any
    content is read**, and refuses on any difference (file replaced,
    component changed, recipient changed, host key changed). A refusal
    means: new preview, new signature.
- In default exclude mode the report lists each excluded secret with its
  class and the `--include-secret` line that would select it (path only).

> **2026-12-06, superseded by Owner #5:** `--include-secret` takes files and
> directories (recursive), `--exclude-secret` globs are added, and
> `--secret-class` is dropped. OD-DSC-11 is decided as (a): `--secrets
> encrypt` performs its own preview and TTY confirmation in the same run;
> option (b) is deferred (`migration-collect-restore.md` §9.1, §9.4).

### 11.10 Confirmation and who can trigger collection (audit H-4)

What is guaranteed: discover, snapshot and every secret option are **not
reachable through MCP, `sinter serve`, the tunnel or tunnel apply**
(discover is not an MCP tool; `mcp_boundary_tests.rs` has a refusal case;
regression tests are added for the new options and the `snapshot`
command). What is **not** guaranteed: a local program that can run
commands in the operator's shell — including an AI coding agent — is
indistinguishable from the operator at the operating-system level. With a
non-interactive digest confirmation such an agent could run preview, read
the digest, run encrypt, and choose a recipient it generated itself.

Options (Owner decision OD-DSC-11):

| Option | What it requires | Protects against | Limits |
|---|---|---|---|
| (a) TTY confirmation | `--secrets encrypt` opens `/dev/tty` (never stdin), shows the preview, and asks the operator to type `yes` **and** the last 8 characters of each recipient; no non-interactive mode; no `--secrets-confirm` | an agent that runs commands without a terminal (pipes, non-interactive shells) | an agent that drives a pseudo-terminal (expect-like tools) in the operator's session can still type; raises the bar, not a boundary |
| (b) Signed approval | a selection file (the preview's canonical form) signed by the Owner with `ssh-keygen -Y sign` and verified against a root-owned `allowed_signers` file, as the existing approved-execution design (ADR 0005); namespace `sinter-discover-secrets@1`; single use, validity ≤ 30 min, bound to the digest of §11.9 | any process of the operator's account that does not hold the signing key (keep it on a hardware token or another account) | needs the signing workflow; more setup |
| (c) Statement only | no technical control beyond (a) or the digest; §16 states the limit | nothing new | weakest |

**Recommendation:** (a) for S1, combined with a **mandatory root-owned
recipient allow-list** (§11.7), so that even a pseudo-terminal-driving
agent can only encrypt to recipients the Owner placed there; (b) as the
only way to allow non-interactive collection, if that is ever needed.
Option (c) alone is not recommended. Until OD-DSC-11 is decided, S1 is
not implemented.

**Preconditions of the allow-list protection (audit N-3).** Option (a)
with the allow-list protects only if both hold on the controller:

1. The operating account cannot become root without a human: no
   `NOPASSWD` sudo rule for it, and sudo's credential cache disabled
   (`timestamp_timeout=0`) or at least not shared with the terminal the
   agent uses; otherwise an agent can add its own recipient to the
   root-owned file with `sudo`. (An agent that drives a pseudo-terminal
   and is shown a password prompt it can answer defeats this too; the
   password must not be available to it.)
2. The Owner's age identities that the allow-listed recipients belong to
   are not readable unprotected by the same account: passphrase-protected
   (the existing hybrid form of `sinter secrets keygen --passphrase`),
   held by another account, or on hardware. Otherwise "can only encrypt to
   the Owner's recipients" gains nothing, because the agent can decrypt.

**If these preconditions cannot be met, choose (b)**, with the signing key
outside the operating account (hardware token or another account).

> **2026-12-06, decided under Owner #5** ("explicit local CLI operation by an
> authorised administrator"): (a) TTY confirmation for every encrypted
> collection; the root-owned recipient allow-list is mandatory when private
> keys, host keys or password hashes are selected, and enforced when present
> otherwise (OD-DSC-13). (b) is deferred, so non-interactive collection is not
> offered. The preconditions above stay documented operator duties
> (`migration-collect-restore.md` §9.4).

### 11.11 Not allowed

- No route from MCP, `sinter serve`, the tunnel, tunnel apply or an AI
  integration built into Sinter.
- No recipient from data the operator did not type, and (with OD-DSC-13)
  none outside the allow-list; no network destination; no upload. The
  only output is the local output directory.
- No bulk switch, no glob for secrets, no "all secrets" option, no
  default class.

### 11.12 Small reuse vs new safety work

| Part | Size |
|---|---|
| Encryption, recipient parsing, `.age` format, `secrets decrypt/list`, `{secret}` references, `password_hash` format validation, `harden_process`, `publish_new` | **reuse, small** |
| Secret classes, content table, disposition table, purpose, preview/digest, report lines | new, moderate, pure controller code |
| Path-component `stat` shape and before/after comparison; reading as the file owner through the existing `setpriv` identity switch | new, moderate (fixed argv + parser; reuse of `TargetFs` identity) |
| sudo output-logging detection | new, needs real-host measurement per OS |
| `CaptureSecret` in the SSH executor (pre-allocated zeroizing sink, zeroizing staging buffer, every exit path, no observer, non-Debug result) | **new safety work** in the executor (shared with apply); own review |
| Confirmation per OD-DSC-11 ((a) TTY + allow-list, or (b) signed approval reusing ADR 0005 verification) | new, moderate |
| Recipe writer support for `sensitive`, `depends_on`, `notify`, handlers, map values `{secret}`, header digests + round-trip comparison of these | new, moderate |
| Staged publication order and partial-failure reporting | extension of existing code |

## 12. CLI summary (proposal)

| Command / option | Meaning |
|---|---|
| `sinter discover <one host> --output F` | unchanged |
| `--profile packages,units,accounts,files,files-auto` | `files-auto` = bounded walk of the default roots (§5.4), off by default |
| `--include-path P` | exact path (today) or safe glob (§5.4) |
| `--exclude-path P` | safe glob; exclude wins |
| `--snapshot DIR` | write a snapshot (with or without `--output`) |
| `<selector of several hosts> --snapshot-dir DIR` | one snapshot per host |
| `--secrets exclude\|preview\|encrypt` | default `exclude` |
| `--include-secret PATH [--secret-class CLASS]`, `--include-password-hash NAME` | exact selections; the class is mandatory where no path rule decides it (§11.4) |
| `--secret-purpose restore\|deploy\|common` | required with preview/encrypt |
| `--recipient age1…`, `--recipients-file FILE` | explicit recipients |
| confirmation | per OD-DSC-11: (a) TTY confirmation only (recommended; no option), or (b) `--secrets-approval FILE` with an Owner-signed selection; a non-interactive `--secrets-confirm DIGEST` alone is **not** offered |
| `--identity FILE` (render, diff) | in-memory comparison of encrypted secrets (§7.2, §8) |
| `sinter snapshot verify\|explain\|render\|diff` | offline discover-snapshot commands; never contact a host |

> **2026-12-06, superseded in part by Owner #5:** the v1.18.0 CLI for the
> migration scope is in `migration-collect-restore.md` §9: `--include-secret`
> (files and directories), `--exclude-secret`, `--allow-private-keys`,
> `--allow-host-keys`, `--secret-purpose restore|deploy`, `--secrets-output`,
> `--snapshot FILE`, `--procedure FILE`; no `--secret-class`; restore through
> `sinter secrets inspect` and `sinter secrets restore-recipe`. The rows for
> `files-auto`, globs on `--include-path`, `--exclude-path`, `--snapshot-dir`,
> `--identity` on render/diff and `sinter snapshot …` remain deferred.

## 13. Verification plan (plan only; no VM started for this design)

Environments (local first, existing isolated VMs only, recorded per run):
a local Rocky Linux 10 aarch64 VM (native virtualisation), the Sinter-only
Ubuntu and Rocky x86_64 VMs on the shared Windows host (native x86_64), and
the Lima Rocky 10 build VM. Synthetic data only: generated keys, canary
strings, test users with synthetic hashes; no real credentials.

| # | Check | Target(s) | Pass criterion |
|---|---|---|---|
| V-01 | Chrony default install collected | Rocky, Ubuntu | `chrony.conf` = `package_default` and not emitted; package + service emitted |
| V-02 | Chrony modified config | Rocky, Ubuntu | `package_modified` (dpkg verify / rpm -V parsed); emitted as `file` with association |
| V-03 | Nginx default vs modified vs admin-added `conf.d` file | Rocky, Ubuntu | states default / modified / admin_added; drop-in and unit association confirmed |
| V-04 | `unconfirmed` cases | both | package without md5sums, unreadable file, ambiguous owner → `unconfirmed`, never emitted, reason printed |
| V-05 | RPM manual packages (measured form) | Rocky 9 and 10 | list equals the operator-installed synthetic packages; no file created or changed under `/var/lib/dnf`, `/var/cache/dnf`, `/var/lib/rpm` (incl. `-shm`, `-wal`, `.rpm.lock`), `/var/tmp/dnf-*`, `/run` locks; log appends to `/var/log/dnf*.log`, `/var/log/hawkey.log` recorded (OD-DSC-12); root and non-root runs |
| V-06 | Read-only proof | all | before/after snapshots of package DBs, `/etc`, `/usr/local`, `/var/lib/{dpkg,rpm,dnf}`, `/var/cache/dnf`, `/var/tmp`, `/run` lock files, `/var/log/dnf*`, `/var/log/hawkey.log`, systemd unit state; equal (log appends per OD-DSC-12) |
| V-12 | `dpkg-query -S` glob characters and walk truncation | Ubuntu | a file named with `*`/`[` is `unconfirmed`, never matched to another file; a root whose walk output exceeds the capture limit is `unsupported` with a warning |
| V-13 | Non-config digest change, missing file | both | `package_modified_nonconfig` and `package_file_missing` reported, never emitted |
| V-07 | Round trip | all | `audit` of the generated recipe on the unchanged source host: no drift |
| V-08 | Reproduction | second VM of the same OS | `apply` of the candidate on a fresh VM, then `audit` no drift; second `apply` reports no change (idempotence) |
| V-09 | Multi-host | two VMs of one OS with one deliberate difference | commonality report correct; nothing promoted without grouping file; promotion refused when the listed item differs |
| V-10 | Snapshot verify/render offline | controller | tampered `snapshot.json` (manifest mismatch, unknown key, `{{` inserted, path with `..`) refused, exit 2 |
| V-11 | Diff | controller with two snapshots | package version change ignored; config change reported; exit 0 / 7 / 2 as specified; JSON schema stable; JA/EN text |
| S-01 | Chrony key (synthetic) | Rocky, Ubuntu | collected only with exact selection + the OD-DSC-11 confirmation; `.age` 0600; restored on another VM; service starts; NTP auth with the key works between two VMs |
| S-02 | TLS private key (synthetic, self-signed) in `/etc/pki/tls/private` (Rocky) and `/etc/ssl/private` (Ubuntu); a key under the web server's own directory is refused even with `--secret-class` | Rocky (SELinux enforcing), Ubuntu | restored with observed owner/group/mode; label of the restored key acceptable to the service (Nginx starts and serves TLS) |
| S-03 | Password hash (`$6$` and `$y$` synthetic) | both | `user.password_hash` reference; login check with the synthetic password on the restore VM; `$1$` → unsupported |
| S-04 | Whole-file encryption of a config with a synthetic credential | both | content identical after restore; no partial edit |
| S-05 | Idempotence with secrets | both | second apply: no change; audit: no drift (audit decrypts with the test identity) |
| S-06 | Recipient errors | controller | missing, malformed, upper-case, too many, file unreadable → exit 2 before contact |
| S-07 | Class and purpose refusals (audit H-1, H-2, N-4, N-8) | controller + VM | SSH user/host keys and any deny-list path (`/etc/shadow`) via `--include-secret` → exit 2 before contact; path without rule and without `--secret-class` → exit 2; renamed synthetic age identity, keytab (magic `0x0502`), WireGuard-style key and OpenSSH key given as `api_key_file` → refused after the read, nothing written; PEM key declared `config_with_credentials` → refused as a class mismatch; `tls_private_key` without a PEM header → refused; a token file declared `chrony_key` or `htpasswd` that fails the format check → refused; `chrony_key`/`htpasswd` declared without a format-valid content is never carried; PEM key confirmed as another class → refused and the report names `tls_private_key` |
| S-08 | Path components and reading identity (audit H-3, N-1) — both options | VM + fake target | an intermediate directory that is a symlink → refused; group/other-writable directory → refused; components owned by two different non-root accounts → refused; all-root path → read as root; a path with directories and file owned by one account U → read as U (`setpriv`), and swapping a component to a symlink pointing at a root-only directory during the read → the read as U fails or the after-read check differs → refused, nothing written; `setpriv` missing → refused |
| S-08a | Binding with OD-DSC-11 (a) (audit N-2) | fake target + pseudo-terminal | the confirmation shows the in-run digest; the file replaced between the confirmation and the read (fault injection) → after-read check differs → refused; an earlier informative `--secrets preview` has no effect on the run; stdin piped instead of `/dev/tty` → refused |
| S-08b | Binding with OD-DSC-11 (b) (audit N-2) | VM + controller | file replaced, component changed, recipient changed or host key changed between the signed preview and `encrypt` → digest recomputed before any read differs → refused, nothing read; unsigned, expired or reused approval → refused (S-19) |
| S-09 | Abnormal end | VM | SIGINT/SIGTERM during read; SSH connection cut (network down on the VM side) during a secret read; result: no plaintext file anywhere, partial publication listed, exit non-zero |
| S-10 | Disk full | controller (small dedicated filesystem image on the external SSD) | publication fails cleanly; no plaintext file; partial `.age` files listed |
| S-11 | No plaintext temporary file | controller | file-system watch (open/create events) on the output directory, `TMPDIR` and the working directory during collection: only `.age`, YAML, JSON created; grep of every created file for the canary: 0 hits |
| S-12 | Log leakage (audit M-3, N-5) | all | canary absent from stdout, stderr, provenance/snapshot, `CommandRecord` dump, target `sudo`/journal logs (path may appear, content must not); with sudo `log_output` enabled on a test VM the secret part is refused before any read and `/var/log/sudo-io` holds no canary; same check with session recording where available: tlog as the login shell of the connecting account and of root (root login) → refused before any read; an unknown `sudo.conf` I/O plugin → refused (OD-DSC-14) |
| S-20 | Allow-list file on the controller (audit N-6) | macOS and Linux controllers | `/etc/sinter/discover-recipients` resolves to `/private/etc/...` on macOS and is accepted when root-owned; a file or directory with an extended or POSIX ACL → refused; ACL unreadable → refused; a recipient not listed → refused |
| S-13 | Tamper detection | controller | modified `.age` (bit flip) → `snapshot verify` manifest error; `decrypt` fails with the fixed message |
| S-14 | MCP / tunnel refusal | controller | no MCP tool or operate policy path reaches discover/snapshot/secret options (unit tests + MCP boundary tests) |
| S-15 | Source unchanged | VM | V-06 also for secret runs; secret files' and every path component's stat identical before/after; a component swapped to a symlink during the read (fault injection on the fake target) → bytes discarded, refused |
| S-16 | Core dump / dumpable | controller (Linux) | `harden_process` applied: core limit 0 and non-dumpable during collection; a simulated failure of `harden_process` stops before any read |
| S-17 | Zeroize on every exit path (audit M-1) | unit (fake/scripted SSH) | success, read error, timeout, channel close, deadline, early `?` return and panic unwinding each leave the sink and staging buffer zeroed (instrumented allocator or drop hook in tests); local executor refuses `CaptureSecret`; `{:?}` of secret-carrying types shows no content |
| S-18 | password_hash path (audit M-2) | unit + VM | the hash read goes through `CaptureSecret` with `sensitive` true regardless of the resource flag; no `Output` holds it |
| S-19 | Confirmation (audit H-4) | controller | with (a): stdin not a terminal → refused; wrong recipient characters → refused; with (b): unsigned, expired, reused or digest-mismatched approval → refused |

> **2026-12-06, superseded by Owner #5 (S-07):** the S-07 expectations that
> SSH user and host keys and `--secret-class`-less paths are refused no longer
> hold for encrypted collection. Keys are collected with `--allow-private-keys`
> (host keys also `--allow-host-keys` and purpose `restore`); classes are
> detected, not declared. Deny-list paths (`/etc/shadow` family) stay refused.
> The replacement tests are `migration-collect-restore.md` §15.1 (13.2, 13.3).

Acceptance harness: extend `discover-readonly` with V-06's wider
directory set and a secret run (S-01 subset + S-12 canary) as new check ids
(`discover-rpm-manual`, `discover-secret-encrypt`); the acceptance-impact
map must list the new areas.

## 14. Development plan

### 14.1 Stages

| Stage | Content | Secret work in the stage | Depends | Estimate (person-days, impl + tests) | Difficulty |
|---|---|---|---|---|---|
| **D1** | RPM manual packages (measured form), ownership and verify states incl. `unconfirmed`, unit ↔ package/drop-in association, `/usr/local` roots, bounded walk, safe globs, exclude, fixed deny list (Sinter's own text and patterns only; nothing taken from Enroll's lists or documents) | **S0**: secret classes + exclusion report with reason and selection hint (no collection) | real-host measurements of new shapes | 9–12 | M |
| **D2** | snapshot schema `/1`, `--snapshot`, `snapshot verify/explain/render`, untrusted re-validation, writer support for `depends_on`/`notify`/handlers/`sensitive`/`{secret}` | **S1**: `CaptureSecret` (SSH, every exit path), fail-closed class determination, path-component checks, sudo logging check, recipients (+ allow-list), purpose/disposition, preview + digest, confirmation per OD-DSC-11, encrypt, staged `.age` publication, generated references (file + password_hash); no SSH private keys | D1 (states); OD-DSC-10, OD-DSC-11, OD-DSC-14 decided | 8–11 + S1 10–14 | M / **H** (S1) |
| **D5** | `snapshot diff` (text JA/EN, JSON, exit 0/7/2), versions excluded | **S4**: encrypted comparison with `--identity` | D2 | 4–6 (+1–2) | L–M |
| **D4** | multi-host collection, commonality report, grouping file, common/host/vars/bundle output, `--against` report | **S3**: per-host secret storage, carry rules per purpose C | D2 | 7–10 (+2–3) | M |
| **D3** | `[[type.discover]]` data, Chrony via data table (no plugin), Nginx/Apache/Samba/MariaDB/Squid pointers | **S2**: plugin `secret_refs` pointers (selection still explicit) | plugin platform P1–P3 (Nginx) and later P4–P7 per product | 6–9 (Nginx first) + 2–3 per product | M–H |

> **2026-12-06, superseded by Owner #5 (§14.1 D2 row):** "no SSH private
> keys" in the S1 cell no longer holds; S1 moved to v1.18.0 in revised form
> (explicit key permissions, whole-artifact encryption, restore). See
> `migration-collect-restore.md` §6, §14.

### 14.2 Recommended order

**D1 (+S0) → D2 (+S1) → D5 (+S4) → D4 (+S3) → D3 (+S2)**

- D1 first: every later stage needs the `unconfirmed`-aware states.
- D2 before anything else that stores data; S1 belongs to D2 because the
  secret reference lives in the snapshot and the writer.
- D5 before D4: smaller, independent of grouping, and gives Aiolos the
  JSON contract early.
- D3 last: depends on the plugin platform being implemented (P1–P3 at
  least); the Owner's numbering D3 before D4 is kept as a name, not as the
  order.
- S1 needs its own independent audit (executor change shared with apply,
  secret handling) and starts only after OD-DSC-10, OD-DSC-11, OD-DSC-13
  and OD-DSC-14 are decided. D1 needs real-host measurement before its shapes are
  enabled (as §46.7 did).

### 14.3 Version impact

- **v1.18.0**: no discover implementation proposed. Only: keep the P1
  properties E-1…E-6 (§9.3), which cost no P1 scope; this document as the
  design record.
- **v1.19.0 candidate**: D1 + S0, D2 + S1 (Owner decision OD-DSC-1; S1
  only after its audit), D5.
- **later**: D4 + S3; D3 + S2 following the plugin platform stages; KVM and
  AWS discover belong to the provider designs (ADR 0006).

> **2026-12-06, superseded by Owner #5 (OD-DSC-1 partly superseded):**
> v1.18.0 now implements the MIG-E series: S1 in revised form (encrypted
> file/directory collection with explicit key permissions, selective password
> hashes) plus restore (new), D2 partially (single snapshot file), D1
> partially (RPM manual packages on measured OS versions only), S0 partially.
> D3 + S2, D4 + S3, D5 + S4 and the rest of D1/D2 stay in the v1.19.0 candidate
> or later. Item-level status: `migration-collect-restore.md` §14.2. None of
> D1–D5/S0–S4 is complete as a whole.

## 15. FR-025 and FR-067: proposed ledger update (for the lead)

No new FR number is proposed; the comparison and secret items stay inside
the two existing entries. The register is Japanese; the lead translates.

- **FR-025 (common Collector)** — status text proposal: "PARTIAL
  (`sinter discover`, v1.15.0: 4 collectors, one host, Debian manual
  packages). Designed extension (2026-12-03, revision R1,
  `docs/design/v1.18.0/discover-enroll-and-secrets.md`): RPM manual
  packages, package ownership/verify states with `unconfirmed`, unit
  association, bounded walk and safe globs (D1); stored versioned snapshot
  `sinter-discover-snapshot/1` with offline verify/explain (D2);
  multi-host collection (D4); snapshot comparison with exit 0/7/2 and JSON
  for external schedulers (D5); opt-in age-encrypted secret collection by
  exact selection, fail-closed class determination, path-component checks,
  explicit recipients, purpose and an Owner-decided confirmation
  (S0–S4). Forensics stays outside Sinter (DESIGN §1.4). Not implemented."
- **FR-025 mandatory design conditions** — unchanged wording proposed:
  "SSH private keys are not collected" stays. Add one clarifying sentence:
  "Passwords and tokens are never collected unconditionally; collection of
  other secrets is only by explicit per-item selection, encrypted with age
  in memory to explicitly named recipients, never stored in plaintext."
  If the Owner later decides OD-DSC-10 in favour of SSH keys for restore,
  that condition and DESIGN §46.3 must be changed explicitly in the same
  change; this proposal does not do it.

  > **2026-12-06, superseded by Owner #5:** OD-DSC-10 is decided in favour
  > of explicit permission. The replacement condition for FR-025 and the
  > replacement DESIGN §46.3 are drafted in `migration-collect-restore.md`
  > §16 and applied together in MIG-E6.
- **FR-067 (recipe candidates)** — status text proposal: "PARTIAL
  (`sinter discover --output`). Designed extension (same document): offline
  render from snapshots with untrusted re-validation (D2), generated
  `{ secret: … }` references for whole files and `password_hash` (S1),
  confirmed-only dependencies and handlers, common/host-specific split only
  by an operator grouping file (D4), plugin data definitions (D3) after the
  plugin platform. Existing recipes are never edited. Not implemented."
  Clarification for FR-067's "no secrets in candidates" intent: a
  candidate holds only a **reference** to an age ciphertext; the secret
  value is not embedded in the recipe.
- **Timing column** (audit §5): FR-025 "v2 or later" and FR-067 "v2.0 or
  later, or after FR-025's Collector" would change to "incremental from
  v1.19.0 (candidate, OD-DSC-1); forensics outside Sinter".
- Duplicates to avoid: FR-061 (secrets in templates/vars) is **not**
  touched — whole-file encryption needs no template secrets; the split
  form is future plugin work and would reference FR-061 only then.

## 16. Residual risks

1. **Memory is not disk.** Not writing plaintext to files does not prevent
   leakage through swap, hibernation images, crash dumps of the OS,
   debuggers attached by the same user, or memory copies inside libssh2,
   the kernel's socket buffers, the `age` crate's internal stream buffers
   (their zeroization is NOT VERIFIED) and the allocator. Mitigations:
   `harden_process` (a stop when it fails), short lifetime, pre-allocated
   zeroizing buffers on every exit path. **On a macOS controller
   `harden_process` only sets the core-file limit; it does not stop a
   debugger or another process of the same user from reading memory**
   (audit L-4). Recommendation to operators: encrypted swap / no
   hibernation on the controller. `mlock` is not proposed (limits,
   portability).
2. **Target side**: the secret is read by `dd` under `sudo` on the target.
   sudo and audit logs record the command line (path). **If sudo output
   logging or session recording is enabled, the content itself can be
   recorded on the target or on a central log server** (audit M-3); §11.5
   step 3 refuses when it is detected and the preview warns when it cannot
   be ruled out.
3. **age gives confidentiality, not origin authentication**: anyone with a
   recipient's public key can create a valid `.age` file. A replaced
   `.age` would be deployed by `apply`. The recipe header lists each
   `.age` SHA-256 so review and version control show a replacement.
4. **Snapshot tampering** (audit M-6): anyone who can write a snapshot
   directory can add any item that passes the classifier (for example a
   sudoers drop-in granting everything; it is not a credential, so it is
   "clean"). Render re-validation protects syntax and classification, not
   intent or origin. Every item of a generated recipe must be reviewed;
   snapshots must stay in private directories (§6.2 read-time checks).
5. **Local agents and recipients** (audit H-4, N-3): MCP and the tunnel
   cannot reach collection, but a program running commands as the
   operator can, unless OD-DSC-11 (b) is chosen with the signing key
   outside the operating account. With (a) plus the root-owned recipient
   allow-list it can at most encrypt to the Owner's recipients **only if**
   the account cannot become root without a human (no `NOPASSWD`, no
   usable sudo credential cache, no password available to the agent) and
   the Owner's identities are not readable unprotected by that account
   (§11.10). If either precondition fails, (a) gives no real protection
   and (b) must be chosen.
   > **2026-12-06, superseded by Owner #5 (risk 5):** OD-DSC-11 is decided as
   > (a) TTY confirmation plus a mandatory root-owned allow-list for key and hash
   > selections; signed approval (b) is deferred. The two preconditions above are
   > documented operator responsibilities, not a trigger that forces (b)
   > (`migration-collect-restore.md` §9.4, §17 R-4).
11. **Classic PEM SSH keys** (audit N-4): an SSH private key in the old PEM
    format stored outside `.ssh` and outside the `ssh_host_*` names cannot
    be told apart from a TLS key by content. S1 limits the damage by
    collecting TLS keys only from the two TLS key directories (root-owned,
    used for TLS by convention), but a PEM SSH key placed there would be
    collected as `tls_private_key`. This is the remaining gap against
    FR-025's "SSH private keys are not collected"; the preview names the
    class so the operator can see it.
    > **2026-12-06, superseded by Owner #5 (risk 11):** FR-025 no longer says
    > "SSH private keys are not collected"; it allows them with explicit
    > permission (`migration-collect-restore.md` §16.2). The new design detects
    > keys by path and content and gates them with `--allow-private-keys`; a
    > key in an unknown format is still encrypted (§17 R-5).
12. **Reading as the file owner** (audit N-1): for files under
    user-owned directories, the owner can make Sinter read another file
    the owner can read; this gains no privilege but can put unexpected
    content into a collected secret. Review of the recipe and the class
    format checks limit it.
6. **Classifier gaps**: default exclusion stays heuristic (§46.3); a secret
   not recognised could still be emitted as clean text. Review stays
   mandatory.
7. **Wrong association** could generate a handler that restarts a service
   unnecessarily; only confirmed associations generate handlers.
8. **Restoring host-specific secrets** to the wrong host (purpose misuse):
   the purpose table refuses the clear cases; the rest is stated in the
   preview and is the operator's responsibility.
9. **Ciphertext size** reveals the approximate plaintext size.
10. **dnf/rpm side effects** (audit M-4): log appends or lock/shared-memory
    files may be created by queries; the forms are enabled only after the
    measurement of §13 and OD-DSC-12.

## 17. Owner decisions requested

| Id | Question | Proposal |
|---|---|---|
| OD-DSC-1 | Target version for D1/D2/D5 | v1.19.0 candidate; v1.18.0 design only |
| OD-DSC-2 | Offline command name | `sinter snapshot …` (new top-level, offline only; described as "discover snapshot" to keep it apart from Skills snapshots) |
| OD-DSC-3 | Diff exit code for differences | 7 (existing drift code) |
| OD-DSC-4 | `files-auto` walk default | off; explicit `--profile files-auto` |
| OD-DSC-5 | Whole-snapshot encryption | deferred |
| OD-DSC-6 | Recipient limit for discover | 16 |
| OD-DSC-7 | Shared wildcard TLS key as `carry` for purpose C | allowed only per secret with explicit listing |
| OD-DSC-8 | `harden_process` failure for secret collection | stop (adopted in §11.5) |
| OD-DSC-9 | S1 independent audit before merge | required |
| OD-DSC-10 | Collect SSH private keys (user and host) at all, e.g. for purpose A only? (audit H-1) | **No** in S1 and in this design (FR-025 condition and DESIGN §46.3 unchanged). The alternative — host keys for same-host restore only, with an extra explicit option — would require changing FR-025's mandatory condition and §46.3 explicitly; not proposed |
| OD-DSC-11 | Confirmation of secret collection (audit H-4): (a) TTY confirmation with recipient characters typed, (b) signed approval (ADR 0005 mechanism), (c) statement only | **(a) + mandatory root-owned recipient allow-list for S1, provided the §11.10 preconditions hold on the controller (no `NOPASSWD`, no usable sudo credential cache, Owner identities protected); otherwise (b)**; (b) also if non-interactive collection is ever required; S1 is not implemented before this decision |
| OD-DSC-12 | May read-only queries append to package-manager logs (`/var/log/dnf*.log`, `hawkey.log`) or create lock/shared-memory files? (audit M-4) | log appends acceptable if measured and recorded; any change to `/var/lib/rpm`, `/var/lib/dnf`, `/var/cache/dnf` content or new cache directories → form not used (profile unsupported) |
| OD-DSC-13 | Recipient allow-list optional or mandatory | mandatory when (a) of OD-DSC-11 is chosen |
| OD-DSC-14 | sudo output logging or session recording that cannot be ruled out (also for a root login) | refuse (safer); alternative: warn in the confirmation |
| OD-DSC-15 | (D3) may TLS keys at paths named by a first-party plugin's `secret_refs` (outside the two TLS key directories) become collectable? (audit N-7) | not in S1; decide with D3, with the same path-component and format checks |

> **Status update 2026-12-06 (Owner #5; details in
> `migration-collect-restore.md`):**
>
> | Id | New status |
> |---|---|
> | OD-DSC-1 | **partly superseded**: the MIG-E scope (S1 revised, restore, D1/D2/S0 partial) is in v1.18.0; the rest stays v1.19.0 candidate or later (§14.2 there) |
> | OD-DSC-6 | applied: 1–16 recipients |
> | OD-DSC-8 | applied: `harden_process` failure stops collection and restore-recipe |
> | OD-DSC-10 | **superseded**: SSH private keys collectable and restorable with explicit permission; host keys need an additional permission, purpose `restore`, an equal target label, and are never restored for `deploy`; default stays not collected |
> | OD-DSC-11 | **decided**: explicit local CLI by an authorised administrator; (a) TTY confirmation for every encrypted collection; (b) deferred |
> | OD-DSC-12 | adopted as proposed for the RPM query (measured log appends acceptable) |
> | OD-DSC-13 | adopted: allow-list mandatory when keys or password hashes are selected, enforced when present otherwise |
> | OD-DSC-14 | adopted as proposed: refuse when recording is detected or cannot be ruled out |
> | OD-DSC-2, -3, -4, -5, -7, -15 | unchanged (belong to deferred stages) |
> | OD-DSC-9 | unchanged in spirit: the MIG-E series has an independent design audit and a P0 security audit (Owner #5 §12, §14) |

## 18. NOT VERIFIED (design time)

- Every new target command form (§5.1–§5.4, §11.5): output, exit codes,
  read-only effect, per OS version. Especially `dnf -C repoquery
  --userinstalled` (cache absence, locks, logs), `rpm -qf/-qc/-V
  --noscripts --nodeps` (no scriptlet runs; sqlite `-shm`/`-wal`, lock
  files), `dpkg --verify` (packages without md5sums), `dpkg-query -S`
  matching, `find -printf` field set and output size per entry,
  `systemctl show` `UnitFilePreset`, the path-component `stat` form, the
  sudo output-logging detection, the session-recording detection (tlog as
  login shell, SSSD session recording, `sudo.conf` I/O plugins; also for a
  root login), and reading as the file owner through `setpriv` for
  secret reads.
- On the controller: canonical-path resolution and ACL refusal of the
  allow-list on macOS and Linux.
- `age` crate internal buffer zeroization; libssh2 buffer handling.
- SELinux label of a newly created key file restored by `file`.
- Chrony/Nginx behaviour on restore (S-01, S-02) and the NTP
  authentication test setup.
- Enroll behaviour: only read from code and documentation; Enroll was not
  run. Web-page statements rest on the fetched pages, whose copies and
  digests are in the evidence directory of this revision.

## 19. Response to the independent audit (R1, 2026-12-03)

Audit: `AUDIT-DISCOVER-DESIGN.md` (CONDITIONAL GO; HIGH 4, MEDIUM 8,
LOW 10, NOT VERIFIED 5) on revision R0 (SHA-256 `a9bba96e…`).

| Finding | Change in this revision | Where |
|---|---|---|
| H-1 SSH private keys vs FR-025/§46.3 | SSH user and host keys removed from S1: class `never` for every purpose, refused by `--include-secret`; `--allow-host-identity` removed; OD-DSC-10 added (proposal: no); FR-025 update keeps the condition and adds a clarifying sentence; FR-067 "reference, not embedding" | §11.1, §11.2, §11.3, §12, §15, §17 |
| H-2 class by path, fail-open | three-step determination: deny list always refused (except `--include-password-hash` and explicit `tls_private_key` in the two TLS key directories), path rule or mandatory `--secret-class` (else exit 2, class in the digest), closed content table that refuses or upgrades, never downgrades; tests S-07 | §11.4, §11.9, §13 |
| H-3 confused deputy through path components | path-component lstat check (no symlink, owner root or file owner, no group/other write, file `nlink == 1`) before and after the read; component identities in the digest; tests S-08, S-15 | §11.5 step 2, §11.9, §10, §13 |
| H-4 "AI cannot reach" overstated | §11.10 rewritten: MCP/tunnel guaranteed, local shell agents not distinguishable; options (a) TTY, (b) signed approval, (c) statement; recommendation (a) + root-owned recipient allow-list, (b) for non-interactive; OD-DSC-11, OD-DSC-13; residual risk 5 | §11.7, §11.10, §16, §17 |
| M-1 zeroize on every exit path | `CaptureSecret` SSH-only (local executor refuses), ownership in one frame, zeroizing staging buffer, every exit path incl. timeout and unwinding; test S-17 | §11.5 step 4, §13 |
| M-2 `password_hash` via `Output` | `getent` sent through `CaptureSecret` with `sensitive` fixed to true; not the `accounts.rs` path | §11.2, §11.5, §11.6 |
| M-3 sudo I/O logs | detection before reading, refuse when detected, OD-DSC-14 when unknown; residual risk 2 corrected; S-12 extended | §11.5 step 3, §16, §17, §13 |
| M-4 dnf/rpm writes, `dpkg-query -S` glob | measured file set extended (logs, `/var/tmp/dnf-*`, locks, rpmdb sqlite files); OD-DSC-12; glob characters in a path → `unconfirmed`, exact-path line match only | §5.1, §5.2, §13 V-05/V-06, §17 |
| M-5 walk caps vs 1 MiB capture | truncated output → root `unsupported` + warning; caps set from measured bytes per entry; a per-shape capture limit if needed | §5.4 |
| M-6 snapshot tampering | read-time checks for verify/render/diff; render copies `.age` with the `publish_new` rules; header digests; residual risk 4 | §6.1, §6.2, §11.8, §16 |
| M-7 multi-host identity and `{{` | carry of secrets for purpose C needs `--identity` for in-memory comparison (or a designated source host); generated variable references are a fixed Sinter-made form, exempt from the value `{{` rule and checked by the round trip | §7.2 |
| M-8 plugin data widening execution/handling | only observe operations recorded in the registry as measured read-only may run from discover; plugin classes map to Core classes with Core's disposition as upper bound | §9.1, §11.2 |
| L-1 test count | corrected to 26 + 4 | §3.1 |
| L-2 option preconditions | `preview` or `encrypt` | §11.9 |
| L-3 round trip location | one order: private staging beside the output, round trip there, then publication | §11.8 |
| L-4 `harden_process` | failure stops; macOS limit stated | §11.5, §16 |
| L-5 digest binding | Sinter version and SSH host key SHA-256 included | §11.9 |
| L-6 recipient "fingerprint" | full recipients recorded; `.age` SHA-256 in recipe header | §11.7, §11.8 |
| L-7 undefined states | non-config file digest differences → `package_modified`(non-config) reported, not emitted; `missing` → `package_file_missing`; `files-auto` applies the others-read rule and the deny list | §5.2, §5.4 |
| L-8 source statement | licence from `pyproject.toml`/`LICENSE` (PyPI JSON licence field empty); code read at main HEAD after the 0.9.0 tag | §1, §2.2 |
| L-9 wording close to Enroll docs | §2.3 reworded; D1 note: Sinter's own text and patterns only | §2.3, §14.1 |
| L-10 naming and outputs | "discover snapshot" naming; `--snapshot` with `--output` also writes `F.discover.json`; second run into an existing `secrets/` fails | §6.1, §6.3, §11.8 |
| NV-1 web pages | page copies and SHA-256 added to the evidence directory | evidence |
| NV-2 Owner instruction text | the Owner items A–F and the secret instruction are the task instruction of 2026-12-03 given to the design author; they are restated by section (§5–§11) | — |
| NV-3, NV-4, NV-5 | unchanged: listed in §18 (NV-5 concerns the auditor's DESIGN.md copy; this design cites §46 at `1c11eb4`) | §18 |

### 19.1 Re-check findings (R2, 2026-12-03)

Re-check: `RECHECK-DISCOVER-DESIGN.md` (GO; SHA-256 `c9695360…`) on
revision R1 (SHA-256 `91c37d29…`). New findings N-1…N-8:

| Finding | Change in R2 | Where |
|---|---|---|
| N-1 owner-owned directories leave a stat/read window | directory components must be root-owned for a root read; if components and file belong to one non-root account U, the file is read **as U** through the existing `setpriv` identity switch (no privilege gain); any other mix refused; reading identity in the digest; S-08 rewritten to match | §11.5 step 2, §11.9, §13 S-08, §16 risk 12 |
| N-2 preview–collection binding per option | §11.9 distinguishes (a) in-run preview + TTY confirmation, bound by the same run's identities (separate preview informative only), and (b) signed preview request, digest recomputed from live stat before any read; §11.4 "preview again" replaced; S-08a and S-08b per option | §11.4, §11.9, §13 |
| N-3 allow-list preconditions | §11.10 states the two preconditions (no human-free root: no `NOPASSWD`, no usable sudo credential cache; Owner identities not readable unprotected) and "otherwise choose (b)"; §16 risk 5 and OD-DSC-11 updated | §11.10, §16, §17 |
| N-4 declared classes, classic PEM SSH keys | without a path rule only `config_with_credentials`, `api_key_file`, `tls_private_key` (location-limited) may be declared; `chrony_key`/`htpasswd` need their format check; residual risk 11 for PEM SSH keys | §11.4, §13 S-07, §16 |
| N-5 session recording, root login | check extended to `sudo.conf` I/O plugins, tlog as login shell, SSSD session recording; root login checked too; unknown → OD-DSC-14; NOT VERIFIED list extended | §11.5 step 3, §13 S-12, §17, §18 |
| N-6 macOS `/etc` symlink, ACLs | canonicalize once then check, as `protect.rs`; macOS location `/private/etc/sinter/discover-recipients`; any ACL beyond mode bits refused, unreadable ACL refused (new code); S-20 | §11.7, §13, §18 |
| N-7 TLS key locations | only the two TLS key directories in S1, stated in §11.2, §11.4, §9.2 and S-02; plugin `secret_refs` locations as OD-DSC-15 for D3 | §9.2, §11.2, §11.4, §13, §17 |
| N-8 "upgrade" wording | content table now only refuses; a PEM key under another confirmed class is a class mismatch and the report names the stricter class | §11.4 |
