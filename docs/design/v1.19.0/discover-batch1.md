# v1.19.0 batch 1, stream A2: discover takes over more configuration

Status: implemented on `work/v1.19.0-b1-a2` (local), awaiting independent
audit. Base: `docs/design/v1.18.0/discover-enroll-and-secrets.md` §5.2–5.3
and `docs/design/v1.18.0/migration-collect-restore.md` §13.

Scope of this batch:

| Item | Result |
|---|---|
| V19-MIG-04 service ↔ config | implemented, opt-in profile `unit-config` |
| V19-MIG-03 package ↔ config | Debian/Ubuntu implemented, opt-in profile `package-config`; RPM refused |
| V19-MIG-02 RPM manual packages | **not enabled** (`RPM_FORM_MEASURED` stays empty); measurement proposal in §4 |
| V19-MIG-18 inventory candidate | implemented, `--inventory-candidate FILE` |

The default `sinter discover` run is unchanged: the same commands, the same
recipe, provenance and snapshot bytes. The new behaviour runs only when the
new profile names or the new option are given.

## 1. Profiles and compatibility

`--profile` accepts two more names. `Profile::all()` (the default) does not
contain them.

- `unit-config` needs `units` (refused before contact otherwise, exit 2).
- `package-config` needs `packages` or `files`.

Output additions (additive only):

- the provenance (`sinter-discover-provenance/1`) and the snapshot
  (`sinter-discover-snapshot/1`) get one new top-level key `associations`,
  written **only** when an association profile ran. No existing key changes
  meaning or shape. No reader of either schema exists in the code base
  (checked: no parser, no `deny_unknown_fields`); readers that ignore
  unknown keys keep working. The schema identifiers are therefore not
  bumped.
- the candidate recipe gets additional `file`/`link` resources for certain
  associations (§2, §3). They load back through the existing round-trip
  check; no handler, `notify`, `depends_on` or `when` is generated.
- `unsupported` gets entries with the new kinds `unit-config`, `unit-file`,
  `drop-in`, `package-config`, `conffile`, `included-path-owner`; the CLI
  prints them as before.

`associations[]` entries:

| Key | Meaning |
|---|---|
| `kind` | `unit` or `package` |
| `owner` | unit or package name; empty when no package owns the path |
| `path` | the path (empty for the per-unit `environment_file` gap record) |
| `role` | `unit_file`, `drop_in`, `environment_file`, `conffile`, `included_path` |
| `state` | units: `confirmed`, `vendor`, `runtime`, `unconfirmed`; packages: `package_default`, `package_modified`, `package_file_missing`, `admin_added`, `unconfirmed` |
| `candidate` | a resource was generated for the path |
| `source_key` | that resource's `source_key` |
| `reason` | why it is not a candidate / unconfirmed |
| `handler_candidate` | for unit candidates: a handler the reviewer may add; never generated |

No digest, MD5 or content of any file appears in an association.

## 2. V19-MIG-04: unit file and drop-ins

For every service/timer resource the `units` profile emitted (units at their
vendor preset are not emitted and not inspected), one read-only
`systemctl show --property=FragmentPath,DropInPaths -- <unit>` (the existing
`systemd_timer` shape; parsed by `timer::parse_unit_files`, strict).

| Path | State | Candidate |
|---|---|---|
| fragment `/etc/systemd/system/<unit>` | `confirmed` | yes, collected like `--include-path` |
| fragment `/usr/lib/systemd/system/<unit>`, `/lib/systemd/system/<unit>` | `vendor` | no |
| fragment below `/run/systemd/` | `runtime` | no |
| fragment elsewhere | `unconfirmed` (+ unsupported) | no |
| drop-in `/etc/systemd/system/<unit>.d/*.conf` (direct child) | `confirmed` | yes |
| drop-in in the vendor `<unit>.d` | `vendor` | no |
| drop-in below `/run/systemd/` | `runtime` | no |
| type-wide (`service.d`), prefix (`a-.service.d`) or other drop-ins | `unconfirmed` (+ unsupported) | no |

- A drop-in list with any token that is not a usable absolute path (a path
  with a space is split by systemd's output) is refused as a whole; more
  than 64 drop-ins of a unit are refused as a whole.
- A candidate goes through `collect_file` unchanged: secret-name,
  permission, size, template and content classification apply; an excluded
  file stays `confirmed` with `candidate: false` and its exclusion in
  `unsupported` (path and reason only).
- `handler_candidate` (report only): "systemctl daemon-reload, then restart
  the unit". A generated handler would restart services on apply; the
  reviewer decides (Owner decision OD-B1A2-2).
- `EnvironmentFile=` is a known gap: one `environment_file` record with
  `state: unconfirmed` per unit and one warning. Unit text is not parsed.
- Not in this batch: package ownership of unit files (`dpkg-query -S` on the
  fragment), unit files of units not emitted, timers' service units.

## 3. V19-MIG-03 (Debian): conffiles and ownership

Read-only forms (new `DiscoverQuery` shapes, fixed argv, operand after `--`):

- `dpkg-query -W -f=${Conffiles}\n -- <package>` for every manual package
  of the `packages` profile (at most 1024 packages);
- `dpkg-query -S -- <path>` for every `--include-path` (files profile);
  paths with `*`, `?`, `[` or `]` are never sent (the operand is a pattern)
  and are `unconfirmed`;
- the existing `stat` and `dd iflag=nofollow,nonblock` reads (≤ 64 KiB).

No `debsums`, no `dpkg --verify` (it reads `md5sums` of every file, not only
conffiles, and its output is a second format to measure), no `md5sum` on
the target: the MD5 is computed in memory by Sinter (`src/discover_md5.rs`,
RFC 1321 vectors tested) from the bytes the existing read returns, compared
with the recorded digest, and dropped. MD5 decides only "shown as changed or
not", never a security property.

Classification of a conffile:

| Condition | State | Candidate |
|---|---|---|
| current MD5 equals the recorded one (file stable across the read) | `package_default` | no |
| differs | `package_modified` | yes (via `collect_file`, all exclusions apply) |
| absent | `package_file_missing` | no |
| `obsolete`, `newconffile`, secret-like name, not readable by others, > 64 KiB, symlink, not a regular file, unreadable, changed during the read, more than 4096 compared | `unconfirmed` | no |
| conffiles answer failed, truncated, or any unparsable line / unknown flag / two digests for one path | whole package `unconfirmed` | no |

Secret-like names (`secret_name`) and files not readable by others are not
read at all, not even for the comparison.

`--include-path` ownership (the file itself is taken in exactly as before):

| `dpkg-query -S` answer | State |
|---|---|
| exit 1, empty stdout, exactly `dpkg-query: no path found matching pattern <path>` | `admin_added` |
| exit 0, every line `<pkg>[:arch][, …]: <path>` with exactly the queried path, one package | that package's conffile state, or `unconfirmed` ("owned, but not a configuration file") |
| diversion lines, other paths, two or more packages, other exits, truncated or non-UTF-8 output | `unconfirmed` |

RPM family: the `package-config` profile is `unsupported` with a reason and
runs no `rpm`, `dpkg-query` or `debsums` command, also when the test-only
"measured" switch of MIG-E5 is on (tested).

Bounds: the executor's capture limit (truncation → unconfirmed), 1024
packages, 4096 comparisons, 64 KiB per compared file, 64 drop-ins per unit.

## 4. V19-MIG-02: proposal for the RPM read-only measurement (not enabled)

`RPM_FORM_MEASURED` stays empty; no RPM code path was added. Proposal for the
Owner to approve a measurement:

### 4.1 Candidate forms

| Question | Form | Notes |
|---|---|---|
| user-installed packages | `dnf -C -q repoquery --userinstalled --qf '%{name}\n'` (existing MIG-E5 form) | `-C`: cache only, no metadata refresh |
| owner of a path | `rpm -qf --qf '%{NAME}\n' -- <path>` | rpmdb read only |
| config files of a package | `rpm -qc -- <pkg>` | rpmdb read only |
| changed from package | `rpm -V --nodeps --noscripts --nomtime -- <pkg>` | reads files and rpmdb; no scripts |
| alternative without dnf | `rpm -qa --qf '%{NAME} %{REASON}\n'` is **not** available (reason lives in dnf's history DB), so user intent needs dnf |

Why they should not modify the databases: `rpm -q*`/`-V` open the rpmdb
read-only (`O_RDONLY`; with the sqlite backend of EL9/EL10 a read
transaction). `dnf -C` does not download or rebuild metadata and
`repoquery` does not start a transaction. Known risks the measurement must
rule out: sqlite `-shm`/`-wal` creation or growth under `/var/lib/rpm`,
`.rpm.lock` creation, `/var/lib/dnf/history.sqlite*` access-time-only vs.
content change, dnf writing `/var/cache/dnf/*.solv`/`*-filenames.solvx`
or `expired_repos.json` even with `-C`, `/var/tmp/dnf-<user>-*` for non-root,
and appends to `/var/log/dnf.log`, `/var/log/dnf.librepo.log`,
`/var/log/hawkey.log`, `/var/log/dnf.rpm.log`.

### 4.2 Measurement procedure (per OS version and architecture)

Run in a dedicated test VM (Rocky Linux 9 and 10, x86_64 and aarch64),
never on a shared host's OS:

1. Quiesce: stop `dnf-automatic.timer`, `dnf-makecache.timer`,
   `packagekit` for the measurement window (restore afterwards); record
   their states.
2. Before: for every regular file under `/var/lib/rpm`, `/var/lib/dnf`,
   `/var/cache/dnf`, `/var/tmp` (dnf-* only), `/run` (dnf/rpm locks) and the
   log files above: path, size, SHA-256, mtime, ctime, inode; plus the
   directory listings (new files count as change). Use `find -xdev -printf`
   and `sha256sum`, written to the evidence directory outside these trees.
3. Run each candidate form 3 times as root and 3 times as a non-root login
   (with and without `sudo`), with a warm cache and with an empty cache
   (`/var/cache/dnf` moved aside in the VM only): record exit status,
   stdout/stderr byte counts and digests.
4. After: repeat step 2; diff.
5. Verdict per form: any change below `/var/lib/rpm`, `/var/lib/dnf`,
   `/var/cache/dnf` (content, new file, `-wal`/`-shm`, lock file) makes the
   form unusable on that version. Log appends: the Owner ruled they are
   **not broadly allowed**; the proposal is to treat any log append as a
   failure unless the Owner approves a specific, recorded exception per
   form and version (path, size of the append, content class). Non-root
   creating `/var/tmp/dnf-*` → the non-root form is not used.
6. Without cache: the expected result is a non-zero exit (→ `unsupported`),
   never an empty list.

Only after a recorded PASS is `(ID, major, arch)` added to
`RPM_FORM_MEASURED` (and, for the ownership/verify forms, a separate
measured list), with the evidence path in the commit.

Owner decision needed: OD-B1A2-1 (approve this measurement plan, its VMs and
the log-append rule).

## 5. V19-MIG-18: inventory candidate

`--inventory-candidate FILE`: a new inventory YAML (mode 0600, never over an
existing file, checked before contact like `--snapshot`) with exactly one
host. It is not read by any command; the header says so.

- Name: the host label; for the generic labels `cli-host` and
  `inventory-host` the first label of the host name the target reported
  (if it is a valid inventory name and not an address), else
  `discovered-host`; a comment says the name was taken from the host.
- Values: only what the operator stated (`--host`/inventory address,
  `--port`, `--user`); nothing from the OpenSSH client configuration, no
  `identity_files`, no `known_hosts`, no secret.
- OS facts as comments.
- Rendered and loaded back with the inventory parser before anything is
  collected or written; a candidate that does not load back (e.g. an
  address the inventory refuses) publishes nothing (exit 4).
- `--secrets preview` refuses it (writes nothing).
- It is written last; a write failure leaves the other outputs complete and
  says so (exit 5).

## 6. Tests

`src/discover_assoc_tests.rs` (fake host, synthetic data): opt-in and
dependency checks, default run unchanged (no new command or key), unit
fragments/drop-ins per place, refused drop-in lists, credential drop-in not
emitted, conffile states incl. cache, secret-like and unreadable conffiles
never read, unconfirmed answers, both parsers, RPM fence with and without
the test switch, inventory candidate naming/writing/refusals.
`src/discover_md5.rs`: RFC 1321 vectors and block boundaries.

## 7. Needs real-host verification

- `dpkg-query -S` exact answers (diversions, "no path found" text, exit
  codes) and `${Conffiles}` format with `obsolete`/`remove-on-upgrade` on
  Debian 12/13 and Ubuntu 24.04/26.04;
- `systemctl show --property=FragmentPath,DropInPaths` on those systems for
  admin, vendor, linked (`systemctl link`) and masked units;
- the time cost of one `dpkg-query` per manual package over SSH.
