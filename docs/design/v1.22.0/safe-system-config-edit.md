# Safety rules re-evaluated: content rules instead of directory refusals, and one limited administrator allowance

- Status: **DESIGN r2 (Phase 2-B, 2026-12-21).** Replaces r1 (Phase 2-A, commit d7e0da96). Implementation in
  v1.22.0 Phase 2-B (Track G2). Needs the post-integration independent audit.
- Owner decisions applied: Phase 2-B §2 (permanent principle, now DESIGN.md §1.5/§1.6), OD-S1 to OD-S4 as
  re-decided in Phase 2-B §10 (they override the r1 recommendations), audit findings P2A-F02 (rules per
  setting), P2A-F03 (whole-file vs partial writes), P2A-F04 (scope fixed before V0).
- Code surveys (read-only, verbatim code): `audit-artifacts/v1.22.0-phase2a/safety/GUARD-SURVEY.md`
  (GS-01..21) and `GUARD-SURVEY-2.md` (GS-22..56, allowance mechanisms), base `cdbeac1d`.

## 1. What was wrong

1. `file_merge` (`src/model/file_merge.rs:47-66`) and `ini_file` (`src/ini_file.rs:333-361`) refused every
   partial edit below `/etc/dnf`, `/etc/yum*`, `/etc/yum.repos.d`, `/etc/distro.repos.d`, `/etc/rpm` and
   `/etc/pki/rpm-gpg` at load, and `ini_file` also below `/etc/NetworkManager` and `/usr/lib/NetworkManager`.
   Ordinary settings (`install_weak_deps`, `max_parallel_downloads`, `automatic.conf`, plugin switches,
   `NetworkManager.conf`) were refused, and the messages pointed to types that cannot do the job.
2. The danger the rule was meant to stop (switching package signature checks off) was **not** stopped for
   whole-file writes: `file`/`template` could write `gpgcheck=0`, and `file_merge` could write
   `[trusted=yes]` or `Acquire::AllowInsecureRepositories "true"` into `/etc/apt`. Same result, different
   treatment by resource type only.
3. `dnf_repository` refused `gpgcheck: false` outright (GS-17): no way for an administrator with an internal
   unsigned mirror except a whole-file write that no rule checked.
4. Two per-feature switches existed with different binding: `crypto_policy` `allow_weaker` (bound through
   `declared_with`) and the top-level `allow_writable_parents` list (GUARD-SURVEY-2: **not bound into any
   approval digest**).

## 2. Classification of every rule (GS-01..56)

Classes (Owner Phase 2-B §3.2): **A** allow as normal, **B** safe default + limited administrator allowance
(§4), **C** a warning is enough, **D** Sinter trust boundary, not liftable, **E** remove or merge.
**S** marks a structural rule (correctness, not a permission; kept). "v1.22.0" says what changes now.

| Rule | What | Class | v1.22.0 |
|---|---|---|---|
| GS-01, GS-02 | partial-edit refusal of DNF/YUM/RPM trees | **E** (replaced) | removed; replaced by the content rule `package-trust` (§3) for every writer |
| GS-03 | `ini_file` refusal of NetworkManager trees | **E** → A | removed; `file` and `file_merge` never had it |
| GS-17 | `dnf_repository` `gpgcheck`/`repo_gpgcheck: false` refused | **B** | allowed with `package-trust` |
| (new) | weakening package trust in DNF/YUM/RPM/APT config by any writer | **B** | `package-trust` (§3) |
| GS-18, GS-37 | `crypto_policy` LEGACY / weaker sub-policies | **B** | `allow_weaker` migrated to `crypto-policy-weaker` (§5); FIPS stays as today (C) |
| GS-14 | writable / foreign-owned parents | **B** | top-level `allow_writable_parents` migrated to `writable-parent` (§5); now bound into approvals |
| GS-53 | tunnel `HIGH_PATHS` gaps | **C** | `/etc/crypto-policies`, `/etc/tuned`, `/etc/distro.repos.d`, `/etc/rpm`, `/etc/pki/rpm-gpg`, `/var/lib/rpm`, `/var/lib/dpkg`, `/proc`, `/sys` classed `high` |
| GS-33 | account names with `.` refused | **A** | `.` allowed inside a name (not first, not `.`/`..`), host behaviour → V0 |
| GS-38 | `sysctl` names with `/` refused | **A** for `/` | allowed (the sysctl.d spelling of a dotted interface name); `*` stays refused |
| GS-24 | object type replacement (e.g. `resolv.conf` symlink → file) | B | **future** (P2); the misleading `on_conflict` text in recipe-format is corrected now |
| GS-43 | backups refused when they cover secrets | B | **future** (P2: exclude secrets instead of refusing) |
| GS-13 | xattr / IMA replacement refusal | B | **future** (no IMA host evidence; NOT VERIFIED) |
| GS-15, GS-19, GS-23, GS-25, GS-29, GS-32, GS-39, GS-54 | partial-edit limits, protected/Essential packages, other accounts' trees, non-empty directory removal, reverse dependencies, account renumbering, module stream switch, connection risk | B | unchanged in v1.22.0 (existing alternative or host-owned protection; no survey demand); recorded as future allowance candidates |
| GS-34 | password fence measured-OS gate (e.g. RHEL ids) | B (gate) / D (fence) | unchanged; a measured OS can be added after real-host evidence |
| GS-26 | no mask/unmask in `service` | A | `service.masked` (Track R) |
| GS-27, GS-28, GS-35, GS-40, GS-48 | timer vendor units, several package instances, `$y$` on EL9, on-disk forms, controller file limits | C / S | unchanged |
| GS-30, GS-41, GS-42 | exact package names, platform gates, nm field scope | A (already) | unchanged |
| GS-20 | credential redaction | C | unchanged (also applies to the new findings: key names only, never values) |
| GS-21 | one owner per path | S | unchanged |
| GS-47 | reserved env names (`PATH`, `LANG`, `LC_ALL`, `HOME`) | **S** | unchanged: Sinter parses tool output under its fixed environment (DESIGN v4.2 closure); the survey's "A for LANG" is not adopted |
| GS-04..12, GS-16, GS-22, GS-31, GS-36, GS-44..46, GS-49..52, GS-55, GS-56 | MCP/tunnel type, path, value, sensitivity and plan refusals; repository credentials in files; shared-directory gate; protected accounts; postgresql self-lockout; refused project defaults; NOPASSWD sudo; identifiers from facts; approval gates; plugin trust; restore rules | **D** | unchanged; the MCP and tunnel gates additionally refuse `accept_risk` (§4.4) |

Findings outside the rules, recorded for later: `/etc/systemd/system.conf` changes need `daemon-reexec`
(Sinter runs `daemon-reload`); a refused sysctl key can be written as a `file` in `/etc/sysctl.d` through the
tunnel (classed `high`, not refused) — both P2.

## 3. The content rule `package-trust`

### 3.1 Which files

| Format | Paths (exact literal path after `validate_path`) |
|---|---|
| DNF/YUM INI | `/etc/dnf/dnf.conf`, `/etc/yum.conf`, `/etc/dnf/libdnf5.conf.d/*.conf`, `/etc/yum.repos.d/*.repo`, `/etc/distro.repos.d/*.repo`, `/etc/dnf/repos.override.d/*.repo` |
| RPM macros | `/etc/rpm/macros`, `/etc/rpm/macros.*` |
| APT one-line sources | `/etc/apt/sources.list`, `/etc/apt/sources.list.d/*.list` |
| APT deb822 sources | `/etc/apt/sources.list.d/*.sources` |
| APT configuration | `/etc/apt/apt.conf`, `/etc/apt/apt.conf.d/*` |

`*` is one path component. Every other path, including the rest of `/etc/dnf`, `/etc/yum`, `/etc/rpm`,
`/etc/pki/rpm-gpg`, `/etc/apt` and NetworkManager, is ordinary configuration with no special rule.

### 3.2 What counts as weakening (a "finding")

| Format | Finding |
|---|---|
| DNF/YUM INI | in any section: `gpgcheck`, `pkg_gpgcheck`, `localpkg_gpgcheck`, `repo_gpgcheck`, `sslverify` with a false value (`0`, `false`, `no`, `off`, any case, surrounding blanks ignored) |
| RPM macros | `%_pkgverify_level` set to `none` or `digest` |
| APT one-line | an option `trusted=yes`, `allow-insecure=yes`, `allow-weak=yes` or `allow-downgrade-to-insecure=yes` in the `[...]` options of a `deb`/`deb-src` line |
| APT deb822 | field `Trusted`, `Allow-Insecure`, `Allow-Weak` or `Allow-Downgrade-To-Insecure` with value `yes` |
| APT configuration | `Acquire::AllowInsecureRepositories`, `Acquire::AllowDowngradeToInsecureRepositories`, `Acquire::AllowWeakRepositories`, `APT::Get::AllowUnauthenticated` true; `Acquire::https::Verify-Peer` / `Verify-Host` (also per-host `Acquire::https::<host>::…`) false; in the flat `A::B "v";` form and in nested `A { B "v"; };` scopes |

A file of one of these formats that Sinter cannot parse with confidence (unbalanced braces, an unknown
construct that contains one of the key names) is a finding as well: unknown or unparsable trust configuration
is treated on the safe side (it needs the allowance, it is not refused forever).

### 3.3 Decision: findings added by this change

For every writer of such a path — `file`, `template`, `file_merge` (all modes), `ini_file`, `dnf_repository`
(its generated file) — Sinter computes the file content **before** (the current content; empty when absent)
and **after** the change, and the findings of both. The rule applies when the after-content has a finding
that the before-content does not have (same file, same section/field/key). Existing weak settings that the
change does not touch never block it, and a change that only strengthens or removes weak settings is
ordinary. Removing a DNF key `gpgcheck`/`repo_gpgcheck`/`pkg_gpgcheck`/`localpkg_gpgcheck`/`sslverify` that
was true is a finding (upstream DNF defaults are not all true).

- When: `plan` (exit 4 with the usual "would refuse at apply" wording) and again at `apply` on the content
  actually published. `dnf_repository` with a literal `gpgcheck: false` is decided at load.
- Without the allowance: refused, naming the file, the section/field and the rule, never a value:
  `ini_file /etc/dnf/dnf.conf: [main] gpgcheck would switch package signature checking off (rule
  package-trust). Declare accept_risk: [package-trust] on this resource and run with --accept-risk
  package-trust if you mean it.`
- With the allowance (§4): applied; `plan` lists it.
- The same parser is used for the check and for nothing else that interprets the file differently; for INI
  files it is the parser `ini_file` already uses (no second interpretation).
- Dynamic values (expressions) are decided after resolution, at plan; sensitive resources show the key only.

### 3.4 What becomes ordinary

`ini_file` and `file_merge` on `/etc/dnf/dnf.conf`, `automatic.conf`, `plugins/*.conf`, `vars/*`,
`protected.d/*`, `modules.d/*`, `*.repo`, RPM macros, `/etc/apt/**` and NetworkManager configuration are
ordinary partial edits, with the existing generic rules (one owner per path, symlink and parent checks,
partial-edit limits). Recommended types stay recommended: `dnf_repository` for repositories, `dnf_module`
for module state, `nm_connection` for connection profiles (and the docs say why), but they are no longer the
only way.

### 3.5 Scope and limits (Phase 2-B-R1)

The rule is not a guarantee of OS-wide package trust. It covers the five writers above on the exact §3.1 paths
(compared as declared, after `validate_path`) for the §3.2 settings, in plan and again in apply. Removing a whole
repository section is not a finding; removing `[main]` is (its true trust keys count as removed, R1 fix D-1).
Not covered: other paths (incl. the target of a symlinked trust directory, `#include`d files, DNF variables,
keyrings), settings outside §3.2, other writers (`link`, `command`, `package`, plugins), deleting a file, and
the removal of a true key when the content before cannot be read (it then counts as empty). Deleting a trust file
or a `repos.override.d` section stays ordinary (Owner decision OD-R1-1, 2026-12-22: not refused across the board;
further measures only with concrete grounds and a compatibility analysis). A symlinked trust directory is refused,
and the refusal says to replace the link with a real directory (R1). How DNF 4, RPM and APT read the result is a
real-host (V0) item; DNF 5 is not covered by V0 and is not claimed. The full list, with the tests per item, is
`phase2b-r1-safety-mapping.md` §4-§5.

## 4. The limited administrator allowance (`accept_risk`)

### 4.1 Rule identifiers (closed list in v1.22.0)

| Id | Rule | Replaces |
|---|---|---|
| `package-trust` | §3 | the GS-01/02 refusal (for its real purpose) and GS-17 |
| `crypto-policy-weaker` | `crypto_policy` LEGACY and weaker sub-policies (GS-18/37) | `allow_weaker: true` |
| `writable-parent` | publishing below a writable or foreign-owned parent (GS-14) | top-level `allow_writable_parents` |

An unknown id is a load error listing the valid ids.

### 4.2 Recipe and run

```yaml
resources:
  - id: internal-mirror
    type: dnf_repository
    accept_risk: [package-trust]
    with:
      name: internal
      baseurl: https://mirror.example/el9/
      gpgcheck: false
```

```
sinter plan  site.yaml --accept-risk package-trust
sinter apply site.yaml --accept-risk package-trust
```

- `accept_risk` is a resource-level key (beside `with`, like `when`), a literal list of ids, no expressions,
  allowed on the types the rule applies to only (`package-trust`: `file`, `template`, `file_merge`,
  `ini_file`, `dnf_repository`; `crypto-policy-weaker`: `crypto_policy`; `writable-parent`: `file`,
  `template`, `file_merge`, `ini_file`, `directory`, `link`). Handlers and loops: the declaration is copied to
  every loop item of that resource; not allowed on handlers.
- `--accept-risk <id>` is repeatable, on `plan` and `apply` only; on `audit`/`validate`/other commands it is
  a usage error. It is not a project default and not an environment variable.
- Effect: per resource and per id, only when both are present. A declaration whose flag is missing, or a
  flag that no resource declares, is reported in plan ("declared but not enabled for this run", "enabled but
  no resource declares it"); the rule then refuses as without an allowance. When that refusal ends the
  plan, no run report is printed; the refusal itself names the missing half ("this run does not enable it:
  run with --accept-risk <id>" / "this resource does not declare it"), in plan and in apply (V0, Phase 2-C).
- `plan` (text): one line per used allowance: `allowance package-trust on internal-mirror (host web01):
  dnf_repository internal sets gpgcheck false`. JSON: `"allowances": [{"rule", "resource", "host",
  "reason"}]` per host. A plan that uses none prints nothing new.

### 4.3 Binding and records

- The declared list is in `declared_with`-side data of the frozen resource (only when present), and the
  enabled-and-used ids are added to the applied body (only when present): existing digests do not change.
- `apply --approval`: a different set of `--accept-risk` flags, or a different declaration, is
  `approved_plan_mismatch` before any change of that resource.
- The run report of `plan` and `apply` (text and JSON) lists the used allowances; the local approval record
  binds them through the digest.

### 4.4 Trust boundary

- MCP manifests (`check_mcp_manifest_authority`) and tunnel requests (`policy` value refusals) refuse any
  resource with `accept_risk`, by key, before load. Neither has a way to pass `--accept-risk`
  (`sinter serve`, the runner and MCP tools never construct it). An allowance can therefore only come from a
  person or program running the terminal CLI with the operator's credentials.
- Sinter cannot tell a human at the terminal from an automated agent using the same account. Requiring both a
  recipe declaration and a run flag makes the allowance visible in the recipe, the plan and the run report;
  organisations that want a human gate use the existing `plan --approval-request` / `apply --approval` flow,
  which binds the allowances.
- Nothing here lifts approval integrity, authentication, secret protection or the D rules of §2.

## 5. Migration of earlier switches (no compatibility shim kept)

| Old | New | Old form after v1.22.0 |
|---|---|---|
| `crypto_policy` `with.allow_weaker: true` | `accept_risk: [crypto-policy-weaker]` + `--accept-risk crypto-policy-weaker` | load error: "allow_weaker was replaced in v1.22.0: declare accept_risk: [crypto-policy-weaker] on this resource and run with --accept-risk crypto-policy-weaker" |
| top-level `allow_writable_parents: [/srv/app, …]` | `accept_risk: [writable-parent]` on each resource that publishes below such a parent + `--accept-risk writable-parent` | load error naming the listed paths and the new form |
| `dnf_repository` `gpgcheck: false` (refused) | `accept_risk: [package-trust]` + flag | — (newly possible) |
| a whole-file `file` that writes `gpgcheck=0` (accepted silently) | same + `accept_risk: [package-trust]` + flag | plan refuses with the message of §3.3 |

The repository's examples, tests, tutorials, CHANGELOG and the en/ja docs are updated in the same change, with
before/after recipe examples. Recipes that use none of these forms are unaffected (tested).

## 6. Tests (macOS, fake targets)

1. Every §3.1 format × every §3.2 finding × every writer: refused without the allowance, applied with it,
   message names key and rule only; strengthening and untouched-existing-weak cases ordinary.
2. Partial edits of `dnf.conf [main]` (`install_weak_deps`), `automatic.conf`, `plugins/*.conf`,
   `NetworkManager.conf`, `.repo` files, `/etc/apt/apt.conf.d` with ordinary keys: no allowance needed (the r1
   refusals are gone).
3. Unparsable APT configuration containing a trust key: needs the allowance.
4. `accept_risk` without flag / flag without declaration / unknown id / wrong type / on a handler: messages.
5. Approval: digest unchanged without allowances; mismatch when the flags differ.
6. MCP and tunnel refuse `accept_risk`; no tool or runner path passes the flag.
7. Migration: old `allow_weaker` and `allow_writable_parents` give the new error; the new forms work.
8. GS-33 dotted account names, GS-38 sysctl `/`, GS-53 new `high` classes.
9. Plan/apply/audit consistency, idempotence (second apply no change), sensitive resources show no values.

Real hosts (group VM-EL / VM-Ubuntu of the acceptance plan): `ini_file` `install_weak_deps=False` in
`dnf.conf` and its effect; `dnf_repository` with `gpgcheck: false` and the allowance; APT
`[trusted=yes]` refused/allowed; dotted user name with `useradd` on EL and Ubuntu; SELinux label of edited
files kept.
