Sinter Design

Status: Design Draft v4.2
Implementation language: Rust

GOALS.md defines project direction.
This document defines externally observable v0.1 semantics.

Implementation details may vary only where this document explicitly leaves them internal.

1. Design authority

Priority when requirements conflict:

safety

truthful behavior

GOALS.md

DESIGN.md

normative schema and semantic tables

acceptance tests

implementation convenience

Tests do not override the specification.

1.1 v4.2 closure note

v4.2 is a bounded specification-closure revision of v4.1.

It changes no v0.1 feature scope. It closes the remaining pre-implementation ambiguity around:

the effective target execution identity under --sudo

deterministic command environment construction

It also synchronizes stale examples/handler wording with already-normative v4.1 semantics.

1.2 Handler types note (after v4.2)

Handlers now have a type (§4.3, §18). The original handler is the type service and keeps every v4.2 semantic unchanged; a handler without a type is a service handler.

This revision separates three things, and a statement in §4.3 or §18 belongs to exactly one of them:

IMPLEMENTED: what this version of Sinter does today.

PLANNED: designed and accepted, not implemented. A planned feature is not available: a recipe that uses it is rejected at validation, never run and never ignored.

UNCHANGED LIMIT: a restriction that this revision keeps.

Planned features are listed so that their boundaries are fixed before they are built. They must not be read as available.

1.3 Resource Plugin note (v1.9.0, Owner decision 2026-11-01)

§38 adds restricted, data-only Resource Plugins (design E3-H). It uses the same three labels as §1.2. IMPLEMENTED: reading and verifying the plugin root (step 1) and, in step 2, recipe activation, the two execution channels, plan/apply/audit, results and the MCP refusal; in step 5 the release's registry of first-party catalogs lists its first catalog, firewalld 0.1.0, after it was confirmed on real hosts (§38.1, §38.4). No existing resource type, JSON key or exit code changes. The §36 prohibition on plugins is narrowed only as §36 states, and GOALS §16 records why.

1.4 Future directions note (non-normative)

Two possible future features are recorded outside this specification, in the project's future feature register: a common read-only Collector for configuration, diagnostics and forensic collection from selected inventory hosts (FR-025), and generating candidate Sinter recipes from what a Collector collected on existing hosts (FR-067). As recorded on 2026-11-09, neither was designed, accepted or implemented, and this note specifies nothing: no recipe, CLI, output or exit-code contract is changed by it, and validate, plan, apply and audit are unchanged. If either is taken up it needs its own design and Owner approval, and it must not change the observe and mutate contract of §38 or let audit run arbitrary commands.

Current state (corrected in v1.19.0): FR-025 and FR-067 were taken up as `sinter discover` (§46), released in v1.15.0; its encrypted collection and restore (§46.8, v1.18.0 MIG-E) were released in v1.18.0. Its measured-environment gate (`COLLECT_MEASURED`, `FENCE_MEASURED_OS`) admitted only Rocky Linux 10 aarch64 up to v1.19.0, so the released linux-x86_64 binaries refuse encrypted collection and the `password_locked` / `password_aging` expiry fence on every supported OS (CHANGELOG 1.18.0); v1.20.0 adds Rocky Linux 9 / 10, AlmaLinux 9 / 10 and Ubuntu 24.04 / 26.04 on x86_64 (§46.8). The paragraph above is kept as the record of 2026-11-09.

Possible future Resource Plugin candidates (recorded 2026-11-09; none designed, scheduled or prioritised): SELinux (`semanage` fcontext, port and boolean; state audit; the SELinux part of FR-060 / RW-024), LVM (PV, VG, LV, growing a volume; state audit), advanced systemd management (timers, sockets, drop-ins, masking, beyond the built-in `service` type), `subscription-manager` (RHEL registration state, repositories), `authselect` / `realm` (authentication profiles, AD / LDAP joining), `update-crypto-policies` (system crypto policy), `tuned-adm` (performance profile), Podman (containers, pods, networks, volumes, Quadlet units) and `pcs` (Pacemaker / Corosync cluster configuration). NetworkManager (`nmcli`, FR-024) and auditd follow firewalld as the next planned plugins. Each candidate would be a §38 plugin with its own measured first-party catalog and Owner approval. They must not re-implement what a built-in type already manages, must not force SELinux to be enabled, must not be fixed to RHEL when the tool exists elsewhere, and are not a precondition of the Tunnel work; destructive LVM operations (shrinking, removing, reformatting) need a separate safety design before any catalog may offer them. Forensic collection and attack surface management are outside Sinter and are developed as separate tools (Owner direction, 2026-11-09); the forensic use named for FR-025 above is therefore not planned inside Sinter.

v1.15.0 P0 note (2026-11-19, Owner decisions D-1, D-2, D-6): timers and NetworkManager are no longer Resource Plugin candidates. They are designed as the built-in types `systemd_timer` (§42) and `nm_connection` (§45), because both need Core work a data-only plugin cannot express; sockets, drop-ins and masking remain plugin candidates. The Collector and recipe candidates named above are designed as `sinter discover` (§46) within the limits stated here. The text above is kept as the record of 2026-11-09; §47 lists every change.

1.5 Safety and usability principle (Owner decision 2026-12-21, v1.22.0 Phase 2-B; permanent)

Sinter exists to let a system administrator bring a host to the configuration the administrator intended, safely and efficiently. Safety must not be put so far ahead that it blocks ordinary administration or overrides the administrator's own judgement. Defaults are safe; an operation whose risk the administrator has understood and explicitly accepted is not forbidden for everyone.

Every safety rule of Sinter follows these points:

- Ordinary administration needs no special permission.
- An operation that needs care keeps a safe default and admits a limited, explicit allowance by the administrator (§1.6).
- What an administrator allowed is kept apart from what an AI would widen by itself: no MCP tool, tunnel request or other remote path can grant or widen an allowance.
- Unreasonable old behaviour is not kept only for compatibility; it is replaced with a migration path and a clear error for the old form.
- A refusal states the rule, why, and the correct way to do the operation.
- Users are not made to take steps or approvals that add no safety.
- Sinter's own approval mechanism, authentication, secret protection and trust boundaries are kept; they cannot be lifted by an allowance.

Sinter does not decide the operational answer for the administrator.

1.6 Limited administrator allowance (v1.22.0)

A safety rule that is classified "B" (safe default plus limited allowance) has a stable rule identifier. The allowance takes effect for one resource only when both of the following hold, and only through the terminal paths (`sinter plan` / `sinter apply`, with or without `--approval`):

- the resource declares it: `accept_risk: [<rule-id>, ...]` (the scope: which rule, on which resource);
- the run enables it: `--accept-risk <rule-id>` (repeatable) on `plan` and `apply`.

A declaration without the run flag, or the flag without a declaration, changes nothing and the rule refuses as before, naming the missing half. `plan` lists every allowance it used, per resource and host, with the rule and the reason the rule would otherwise refuse. The allowances used are part of the applied digest of the resource only when present (existing digests are unchanged), so `apply --approval` refuses (`approved_plan_mismatch`) when the run flags differ from the approved plan. The run report of `plan` and `apply` (text and JSON) records them, and with `--approval-request` / `--approval` the local approval record binds them through the digest. MCP manifests and tunnel requests that carry `accept_risk` are refused, and those paths have no way to pass the run flag. The detailed rule list and the migration of earlier per-type switches are in docs/design/v1.22.0/safe-system-config-edit.md.


1.7 Purpose of audit (Owner decision 2026-12-24; permanent)

audit is not a read-only variant of plan. plan says what apply would change. audit verifies the system: that it agrees with the declared configuration, and that what was built is running as expected.

Two uses have equal rank: checking a host after apply, and accepting an existing server that Sinter never configured, with audit alone and no apply before it.

One definition serves both. What a recipe already declares is what audit checks; an expectation that is not configuration (a port that answers, a name that resolves) belongs beside the resource it is about. A second file that repeats the configuration as tests is to be avoided.

Status. The first column is what this version does (IMPLEMENTED); the second is a design goal: not designed in detail, not accepted for a release, not available. A recipe cannot ask for it, and audit must say so rather than let a PASS suggest it.

| Subject | IMPLEMENTED | Design goal |
|---|---|---|
| Packages | installed or absent (`package`), module streams (`dnf_module`) | - |
| Files and attributes | type, content, owner, mode, link target; managed parts of a file | validity of a whole live configuration |
| Services | active, enabled, masked, manager reload pending; a managed file newer than the last start or reload (reported as not confirmed, §72.4) | proof, per service, that the present configuration is loaded |
| Processes | a declared program file is running (§72) | - |
| Ports and listening state | declared port, address and service (§72) | - |
| Network | NetworkManager profiles and their activation (`nm_connection`), firewalld permanent and runtime; a declared interface and a declared TCP destination (§72) | - |
| DNS | a declared name resolves, to the declared addresses (§72) | - |
| HTTP response | one declared GET gets the declared status (§72) | - |
| Users and groups | declared attributes and membership | - |
| Kernel parameters and modules | persistent and running value (`sysctl`), loaded (`kernel_module`) | - |
| Mounts | a declared mount, its type and options (§72) | - |
| Agreement between resources | manager reload, last file that wins (`sysctl`), loaded configuration (`nginx.site`, `apache.vhost`) | wider, per subject |

Limits that every step towards the goal keeps:

- Read-only. audit never restarts, reloads, repairs or writes, and runs no command of the recipe's choice (§28.6, §36).
- A check that sends traffic runs only when the recipe declares it, with its destination and time limit. No standard port or default setting is assumed; a customised one is not an error.
- What could not be observed is reported as such and never as good.
- Drift from the declared configuration and an abnormal running state are different results and are shown apart.
- Observed values keep the sensitivity rules of §31; exit codes and JSON grow only by addition.
- No resident monitoring, schedule or notification.

Each check needs its own design and approval before it is built. Candidates and their order: `docs/design/v1.23.0/approval-summary-backup.md` §3.

2. Six v0.1 contracts

Sinter v0.1 is defined by:

Recipe Contract

Evaluation Contract

Planning Contract

Execution Contract

Operation Contract

Information Contract

3. Reference environment

The mandatory v0.1 integration target is:

Ubuntu 24.04 LTS amd64
systemd
apt
OpenSSH server
/bin/sh
sudo -n

Controller reference environments:

macOS Apple Silicon
Ubuntu 24.04 LTS amd64

Unknown or untested platforms must not be presented as verified v0.1 support.

4. Canonical recipe schema

v0.1 has one canonical recipe structure.

4.1 Top level

Canonical YAML shape:

version: 1

vars:
  app_name:
    value: nginx
    sensitive: false

include:
  - recipes/base.yaml

resources:
  - id: nginx_config
    type: template
    with:
      path: /etc/nginx/nginx.conf
      source: templates/nginx.conf
      mode: "0644"
    when: facts.os.family == "debian"
    depends_on:
      - nginx_package
    notify:
      - nginx_restart

handlers:
  - id: nginx_restart
    service: nginx
    action: restart

backup:
  paths:
    - /etc/nginx/nginx.conf

Top-level fields allowed:

version

vars

include

resources

handlers

backup (optional; §4.12)

targets (optional; §19.2)

All other top-level fields are validation errors.

4.2 Resource entry

Every resource entry has exactly these common fields:

id: required string

type: required string

with: required map, may be empty only if the resource schema permits

when: optional expression string

loop: optional static list

depends_on: optional list of resource IDs; the ID of a loop stands for all its instances (§6)

notify: optional list of handler IDs

sensitive: optional boolean, default false

No resource-specific field may appear outside with.

Unknown fields are errors.

4.3 Handlers

A handler is a delayed action that runs once, after normal traversal, when a resource that definitely changed notified it (§18).

IMPLEMENTED: a handler has

id: required string

type: optional string, default service. The values are service, ca_trust and command; this version implements all three (see below)

sensitive: optional boolean, default false

for the type service,

service: required static string

action: required enum restart | reload

for the type ca_trust, nothing more: a ca_trust handler has only id, type and sensitive,

and for the type command,

with: required map with program (required static absolute path), args (optional static list of strings, default empty) and timeout_seconds (optional integer, default 300)

A handler that has no type is a service handler. type: service is the same handler as no type. A recipe written before handler types existed means exactly what it meant.

IMPLEMENTED: a type that is not one of the three values, or a type that is not a string, is rejected at validation with a plain error. Such a handler is never frozen, never queued by a notification and never reported as run. No type is skipped or treated as a success.

IMPLEMENTED: the fields a type does not define are rejected. In particular only a command handler has a with block, a command handler has no service and no action, a ca_trust handler has none of the three, and no handler has a privilege field.

UNCHANGED LIMIT: handlers do not support

when

loop

register

depends_on

notify

Handler IDs must be unique and must not collide with resource IDs. A notify that names an unknown handler is an error. Handlers never notify and never depend on each other, so handlers cannot form a cycle.

UNCHANGED LIMIT: a handler is never a general resource, and a handler never runs a shell. The programs a handler may run are the fixed tool of the type ca_trust and the one program of a command handler, both below, each run directly.

IMPLEMENTED: type ca_trust refreshes the system CA trust store with the operating system's own tool. The tool is chosen from the target's detected OS family (facts.os.family, the same identity that selects the package manager), never by checking which binary exists:

debian: /usr/sbin/update-ca-certificates, with no arguments. --fresh is not used; the existing store is not rebuilt.

redhat: /usr/bin/update-ca-trust extract.

The program and its arguments are fixed; nothing in the command line comes from the recipe, no shell is involved, and the run's executor, mutation permit and baseline environment are used. The timeout is 300 seconds and is not configurable. Output capture is bounded like every other command.

IMPLEMENTED: the placement, owner, mode and backup of the certificate files remain the duty of the file resources that notify the handler. The handler places nothing.

IMPLEMENTED: ca_trust is refused, never replaced by another command, in these cases. If a resource notifies a ca_trust handler and the target's OS family has no known tool (neither debian nor redhat), the run is rejected when the target is connected, before any resource runs (plan, apply and audit alike). If the run has no root (neither a root login nor --sudo) the handler fails without running anything. If the tool is not executable on the target the handler fails without running anything; the tool is checked when the handler runs, because an earlier resource may install it.

IMPLEMENTED: the result is the exit status of the tool. Exit status 0 is succeeded. It does not mean that any particular certificate is trusted; nothing is verified beyond the exit status. A non-zero status or a signal is failed, and an outcome that cannot be established (a timeout or a lost connection) is indeterminate and is not retried. A program that may have started is never reported as not run; nothing is rolled back. In output the handler has the type ca_trust, the action refresh, and no service: the service field is the empty string and no unit name is invented.

IMPLEMENTED: type command runs one program after a change. The program is an absolute path (the managed-path rule of §4.10: no . or .. component, no repeated or trailing separator, no NUL), never searched for in PATH. The arguments are an exact list: at most 64 entries of at most 4096 bytes each, no NUL. Every value is static text; a value that contains {{ is rejected, because the handler would run it literally. timeout_seconds is an integer from 1 to 3600, default 300; anything else (zero, a negative number, a non-integer, a string, more than 3600) is rejected. The program is run directly with those arguments, never through a shell, with the baseline environment of §10 and the run's executor and mutation permit. These limits belong to the command handler only: the command resource (§10) keeps its own and rejects no recipe it accepted before.

IMPLEMENTED: a command handler has no cwd, env or success_codes (they are rejected as unknown fields, so they can be added later without changing what a recipe means). It runs in the default working directory of a command, and exit status 0 is the only success.

IMPLEMENTED: the result of a command handler is the exit status of the program. Exit status 0 is succeeded. Any other status or a signal is failed, even if the program had begun to change something, and an outcome that cannot be established (a timeout or a lost connection) is indeterminate and is not retried. If the program is not an executable file on the target the handler fails and runs nothing; this is checked when the handler runs, because an earlier resource may install it. Nothing is rolled back. In output the handler has the type command, the action run, and no service (the service field is the empty string). The report never lists the arguments, and a failure reason names the program (not for a sensitive handler) and carries the first line of the program's standard error, which is withheld for a sensitive handler. A sensitive handler, or one notified by a sensitive resource, is redacted like every other.

IMPLEMENTED: ca_trust introduces no privilege escalation. Every handler runs with the privilege of the run (§21). A ca_trust handler requires root and fails when the run does not have it; it never escalates by itself, and a root login needs no --sudo.

IMPLEMENTED: a command handler follows the same rule as the command resource: it runs with the privilege of the run (a root login, or --sudo) and never escalates by itself. It does not require root in advance: a program that needs root and does not have it fails with its own exit status. There is no privilege field.

IMPLEMENTED: plan and audit never run any handler type. Output keeps the documented handler keys; the type is reported additively.

4.4 Variables

Canonical variable form:

vars:
  name:
    value: <Sinter value>
    sensitive: false

Allowed fields:

value: required

sensitive: optional boolean, default false

Variable names must be unique after include expansion.

Duplicate variable names are validation errors.
There is no override precedence in v0.1.

4.4.1 Typed variable schemas (v1.18.0 V2)

A declaration may add a schema: `type` and constraints. Without `type` the type is inferred from `value` exactly as before, and no constraint may be written (a constraint without `type` is a validation error).

vars:
  app_port: { type: int, min: 1, max: 65535, value: 8080 }
  log_level: { type: string, enum: [debug, info, warn], value: info }
  db_host: { type: string, format: fqdn, required: true }
  vhosts:
    type: list
    max_items: 64
    items:
      type: map
      fields:
        server_name: { type: string, format: fqdn }
        root: { type: string, format: abs_path }
        tls: { type: bool, optional: true }
    value: []
  extra_opts: { type: map, values: { type: string }, optional: true }

Types (closed): string, int, float, bool, list, map; they are the value types string, integer, float, boolean, list, map, and there is no implicit conversion (an integer is never a float or a string). Constraints (closed), by type: string: enum, format; int: min, max, enum; list: items, max_items (1..1024); map: fields (a closed set of keys; an entry may say `optional: true`, meaning the key may be missing) or values (any key, every value of one schema), not both; float and bool: none. Formats (closed, judged by Sinter's own parsers, no regular expressions): name (the inventory name rule), fqdn (at most 253 characters, no trailing dot, at least two labels of 1-63 letters, digits and hyphens not starting or ending with a hyphen, last label not all digits), ipv4, ipv6 (the standard textual forms, abbreviations included, no zone), ip, cidr (an address, `/`, a prefix within the family, no host bit set), abs_path (the managed path rule of §4.10), port (a decimal string 1..65535 without sign or leading zero), duration (`<digits><unit>` parts with units d, h, m, s, each at most once and in that order). A schema nests at most 8 levels of lists and maps.

Declaration fields: value, sensitive, required, optional. With `type`, `value` may be left out when the variable is `required` (some later layer must give a value, else exit 2 `required_missing`) or `optional`. `optional: true` means: when no layer gives a value the variable is Absent (never null). It needs `type` and excludes `required`, `value` and `sensitive`. A `value` written with `type` must match the schema at load.

Checks. Every layer is checked for the exact declared type as before (§19.5, §19.6); the final value after all layers (recipe default, bundle, environment and variables files, `--var`; through the tunnel the request's files) is checked against the whole schema in the static gate, before any resource is evaluated with it and before anything connects, at the CLI, the tunnel request tool, the approver and the runner. Violations, all exit 2: schema_type_mismatch, schema_enum, schema_range, schema_format, schema_unknown_field, schema_missing_field, schema_limit, required_missing. A message names the variable, a path inside it whose keys come from the schema (`vhosts[2].root`; a key of an open `values` map shows as `[<key>]`, an unknown key is not named) and the kind of constraint, never a value; for a sensitive variable only the class and the name. Variables are checked in name order and the first violation is reported, so the result is deterministic.

Bounds of a typed value (schema_limit): at most 8 levels of nested lists and maps, 1024 list elements (or max_items), 1024 map keys, 65536 bytes per string. The work of a check is linear in the size of the value. An untyped declaration keeps its previous behaviour (no new bound). The whole value of a typed variable is also bounded at 262144 bytes (256 KiB, design §6.3) of its canonical form, measured with the shared typed canonical form of the approval binding (`src/canonical.rs` `canonical_value`, LOW-3 stage 1; no second encoding); more is `schema_limit`, never truncated.

Absent variables. An optional variable without a value is Absent (§7.9): only `defined()` and `??` read it, and a reference rooted at it stays Absent along its keys and indexes (`vars.opt.k ?? d` is `d`). A reference to an optional variable must be guarded in the text, whether or not a run gives it a value: inside `defined(...)`, as a non-last operand of `??`, or after `defined(<it>)` in an `&&` chain or `!defined(<it>)` in an `||` chain. Any other reference in a `when`, a `changed_when`, an interpolation or a template body is exit 2 `absent_unguarded` at load. A missing key of a map value (an optional field) is a run-time `missing_key` as before. An Absent variable is not part of `vars` of the model, of provenance or of the display and tunnel resolved-variables digest (`sinter-resolved-vars/1`, unchanged as OD-L3-3 requires; a value given later adds an entry there, so the two are still told apart). A local approval binds it explicitly (§43.4): never omitted.

Tunnel and approvals. The schema is recipe text, so the recipe set digest of a tunnel request binds it. Sensitivity is unchanged: a schema never makes a variable sensitive or not.

4.5 Includes

include is an ordered list of relative or absolute recipe paths.

Rules:

expansion is depth-first in declaration order

each canonicalized file may be included at most once per invocation

attempting to include the same canonical file twice is a validation error

include cycles are validation errors

relative paths are relative to the including recipe

included documents must use the same recipe version

all includes are expanded depth-first in declaration order before the including document's own resources and handlers

included variables join one global namespace

duplicate variable/resource/handler IDs are errors

no include parameters or namespaces exist in v0.1

4.6 YAML restrictions

v0.1 YAML rejects:

duplicate mapping keys

aliases

anchors

merge keys

custom tags

non-finite floats

4.7 TOML restrictions

TOML datetime values are rejected.

TOML values must map directly to the common Sinter value model.

4.8 Common value model

Supported semantic values:

null

boolean

signed 64-bit integer

finite IEEE-754 double

UTF-8 string

ordered list

string-keyed map

No implicit numeric/string coercion is performed by the expression system.

For v0.1, user-defined variable values may not be null. Null is reserved for schema-defined optional fields and internal/result values. This keeps YAML and TOML variable semantics equivalent.

4.9 Static target identifiers

The following fields must resolve from literal/static recipe values before target observation:

resource id

file/directory/template/link path

package name

service name

handler service

include path

loop input

dependency IDs

handler IDs

Facts and registered results may not be used to form these identifiers.

A variable used in one of these fields may take its value from a variables file (§19.5). That value is a literal fixed for each (recipe, host) execution before anything connects, so the identifier is still static for the execution; it may differ between hosts.

4.10 Canonical filesystem path syntax

Managed filesystem paths and command guard paths must be absolute UTF-8 paths.

v0.1 rejects paths containing:

. components

.. components

repeated / separators other than the leading root separator

a trailing / except for /

NUL

No lexical cleanup is performed to turn an ambiguous path into an accepted one.

Filesystem ownership-conflict checks use the validated canonical textual path.

4.11 Conflicting ownership

After static expansion, v0.1 rejects multiple stateful resources that manage the same exact filesystem path.

This applies across:

file

template

directory

link

No field-level ownership merging exists in v0.1.

4.12 Backup declaration

`backup` is an optional top-level map. Its one required field is `paths` (the others: §40.6, §40.12, §40.13), a non-empty list of target paths to copy before apply mutates anything:

backup:
  paths:
    - /etc/ssh/sshd_config
    - /etc/nginx

Each path is a static target identifier (§4.9): a literal canonical absolute path (§4.10), never interpolated. `/` is rejected. A path may appear only once across the include graph; declarations from included files are merged in include-expansion order.

Semantics:

validate checks the declaration only; it never contacts a target or checks path existence.

plan lists each declared path as planned; it observes nothing and creates nothing.

apply copies every declared path, in order, on the target before the first resource is evaluated. Any backup failure aborts the invocation before any resource runs (exit 5); a partially written run directory is left in place and named in the error.

audit ignores the declaration; backups are not desired state.

Store: with --sudo `/var/lib/sinter/backups/`, otherwise `<target-user-home>/.sinter/backups/`, on the target; below it, since v1.24.0, `<host>/latest/` or, with `timestamp: true`, `<host>/<run-id>/` (§40.13). Inside that directory the original absolute path is reproduced. `<run-id>` is `<UTC YYYYMMDDTHHMMSSZ>-<8 hex>`, one per invocation and shared by all its targets; when several recipes run (§19.3) it is suffixed `-<NN>-<recipe>` per recipe. Backups run only for executions selected by target resolution (§19.2). Store directories created by Sinter are mode 0700; every ancestor of the run directory and of each source path must pass the §23 trust check, except that a source path below a directory that does not exist yet is absent (v1.14.1): the first ancestor the walk cannot accept must not exist (decided by single `stat`s as the invocation, so a parent that cannot be read stays a failure), and every ancestor above it must pass the §23 walk; nothing is read or created for it, and no store directory is made for it. An existing run directory is a collision and fails. A declared path that contains, or lies inside, the store fails. A recipe or a project file can name another store on the target (§40.6), and choose a directory per host (§40.12).

Copy rules: a regular file in another account's tree is copied as §40.7 says, and nothing else in such a tree is copied. Elsewhere, regular files, directories (recursively) and symlinks (as links, never followed) are copied; mode (including POSIX ACLs), ownership and timestamps must be preserved or the backup fails; other extended attributes and SELinux labels are preserved on a best-effort basis. Other object types fail. An absent path, including one whose parent or a higher directory does not exist yet (above), is recorded as absent and is not a failure; a directory resource of the same recipe can then create the missing directories. Before v1.14.1 a missing parent made the backup, and so apply, fail before any resource ran.

Backup content is never read by the controller and never appears in any output; only paths, object kinds and store locations do.

A backup is not a rollback. Sinter never restores one on its own and never prunes; since v1.24.0 an operator can list the copies and put one file back (`sinter backup`, §40.13).

Backups that overlap known secrets are refused (v1.18.0 MIG-BACKUP-SAFETY, Owner decision OD-PRE-02, released in v1.18.0). A backup store is plaintext on the target (mode 0700 is not encryption), and the backup runs before any resource, so a declared path over a secret file would copy that secret: on the first apply when it already exists, on every later apply after Sinter wrote it. plan and apply therefore refuse, with exit 2 (`backup_covers_secret`) and before the connection, the facts, the backup store, any copy, secret read, observation or change, a recipe whose `backup.paths` entry equals, contains or lies inside (whole path components) a known secret. Known secrets are: (1) the files a resource of the run writes as a secret — a `file`, `template`, `file_merge`, `systemd_timer`, `sysctl` or `dnf_repository` that is `sensitive`, references a sensitive variable anywhere (its `when` included), has secret content, or reads the register or result of such a resource (transitively, a template body included), at its path; a `kernel_module` with the same condition, every file it owns; a `user` with `password_hash`, `/etc/shadow` and `/etc/shadow-`; and, with no path known before the run (up to v1.23.0 every declared backup conflicted; the areas of v1.24.0 are below), a `postgresql_role` with `password_verifier` (stored in the data directory) and a secret `hostname`, `locale`, `timezone`, `tuned`, `crypto_policy`, `nm_connection` or `dnf_module`; (2) the host's own secrets, with no resource: the shadow files (`/etc/shadow`, `/etc/shadow-`, `/etc/gshadow`, `/etc/gshadow-`; since v1.24.0 also `/etc/security/opasswd`) and the SSH host private keys (so `/`, `/etc` and `/etc/ssh` are refused; files below `/etc/ssh` such as `sshd_config` are not), and a declared path the secret-name classification of `discover` names as a secret (`ssh_host_*`, `id_*`, a path in a `.ssh` directory, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`), except public key material (`authorized_keys`, `known_hosts`) and, since v1.21.1 (G2-PEM), a declared `*.pem` or `*.pub` file itself, whose content decides instead (before v1.21.1 `*.pub` passed by its name alone): plan and apply read it on the target (after the parent walk of a backup, before any store or copy) and refuse it with `backup_covers_secret` unless it is only public certificates or public keys (the shared classifier `collect_class::public_key_material`; a private key, a certificate with its key, an unknown or corrupt block, unreadable content or a non-regular file is refused; absent passes), and, fail closed, a declared `.ssh` directory itself and a declared path that is or lies inside a directory named `private` (such as `/etc/pki/tls/private`). `state: absent`, `when`, `--skip-resource` and `--skip-recipe` do not lift it (an earlier run may have written the secret). The engine checks it when it is built and again when it runs, for every caller (CLI, approval re-plan and apply, MCP, operate runner); for a bundle or an inventory the CLI also checks, per host and before any host is contacted, each recipe's backups against the secrets of every recipe that host runs and of every recipe left out with `--skip-recipe` (with a variables file, as frozen for that host). The message names the backup path and the resource or the class of secret, never a resource's secret path or a value. validate warns (for each recipe on its own; the per-host check across a bundle's recipes is made by plan and apply) and exits 0; audit takes no backup: its engine (CLI and MCP) is built without the backups and is never refused. There is no override and no silent exclusion: remove the path or declare narrower paths. Compatibility: a backup of `/etc` or `/etc/ssh`, or of a key file named directly, is refused since this change; name the configuration files instead. The classification is by name (for `*.pem` and `*.pub` by content since v1.21.1): it refuses a public file named like a key (`/etc/app/id_map.conf`) and misses a secret under another name. Declaring a wider directory instead is not a safe workaround: the directory is copied whole and its content is not classified. This is a check for known secrets, not a secret detector; backups are not encrypted and Sinter offers no encrypted backup, so the operator must keep secrets out of `backup.paths` (Owner instruction #9, BS-C01/BS-C02). Not covered (documented): a secret no resource of the run writes and that is not one of the host's own secrets above (a secret written by another recipe in a separate run, a user's private key below a declared home directory, files written by `command`, plugins or packages, a key under another name), and a hard link or bind mount of a secret placed into a backed-up tree outside Sinter. Encrypted backup is a future candidate. Design: `docs/design/v1.18.0/migration-collect-restore.md` §23.9. Tests: `src/backup.rs`, `src/restore_engine_tests.rs`, `src/main.rs` (bundle gate), `src/timer_engine.rs`, `tests/cli_backup_secret.rs`.

Secrets whose file is not known (v1.24.0). The type of the resource still says where it can write, so only a backup that is, contains or lies inside that area is refused; `/etc/sudoers` next to a sensitive `hostname` is accepted. The areas (`backup::Area`) hold what the resource writes and what the system's own tool for it writes. For all of `hostname`, `locale`, `timezone`, `tuned`, `crypto_policy`, `nm_connection`, `dnf_module`, `selinux_boolean`, and a `kernel_module` whose files are not known: `/var`, `/run` and `/boot`; and the fixed paths of each type below `/etc` (for example `/etc/hostname`, `/etc/hosts`, `/etc/machine-info`; `/etc/NetworkManager`, `/etc/sysconfig/network-scripts`, `/etc/resolv.conf`; `/etc/tuned`, `/etc/sysctl.d`, `/etc/default`; `/etc/selinux`). For a `postgresql_role` the secret is in the data directory of a cluster, which an administrator can put anywhere: every path outside `/etc` conflicts. A path below `/etc` does not, since `/etc` holds static configuration and `initdb` needs a directory the `postgres` account owns, unless a part of its name contains `postgres`, `pgsql`, `pgdata` or `pg_`; a data directory below `/etc` under another name is a known limit. A type without an entry can write anywhere, so every backup conflicts. The refusal names the resource, the area and `encrypt: true`, which is accepted for each path by itself.

5. Ordering

Sinter uses one deterministic ordering rule.

includes expand depth-first in declaration order

resources retain declaration order after include expansion

loop instances retain list order

dependency edges may delay a resource until dependencies finish

among simultaneously eligible independent resources, original expanded declaration order wins

handlers execute in handler declaration order, but only if notified

No lexical sorting by ID is used.

6. Static loops

A loop is a literal/static ordered list.

Size bound (v1.18.0, E0 recheck finding R-3). Each loop instance copies the declaration's `with` and its item, so the loops of one load may expand to at most 16 MiB in total: every instance counts 1,024 bytes plus the size of its `with` and its item (string bytes, map key bytes, 8 per scalar and per container). More is the load error `loop_expansion_limit` (exit 2; `valid: false` from the MCP validate tool), raised before any instance of the offending loop is copied. At most 16,384 instances of a tiny body fit; loop semantics are otherwise unchanged.

Example:

- id: base_pkg
  type: package
  with:
    name: "{{ item }}"
    state: present
  loop:
    - curl
    - jq

Loop rules:

loop input must be statically known

empty list expands to zero resources

loop + register is forbidden in v0.1

resource ID for loop element N becomes <id>[N], with N zero-based

generated IDs participate in duplicate checks

a dependency on the parent loop ID is a dependency on every instance (v1.20.0, below); a dependency on one generated ID is a dependency on that instance

facts and register values may not alter loop count or order

Dependencies on a loop (v1.20.0). Before v1.20.0 a dependency on the parent loop ID was refused; every recipe that loaded before loads as before, with the same order and the same plan, model and approval digests.

- In `depends_on`, and only there, the ID of a loop is replaced by the IDs of its instances in item order (for a loop of a plugin resource, by the expanded parts of every instance) before ordering, skips, plans and approvals look at it. They see plain resource IDs, so a failed, blocked, indeterminate or unknown instance blocks the dependent as it does when its ID is written. `allow_skipped` applies to every instance. An instance listed several times counts once; an instance listed on its own and through its loop must have the same `allow_skipped`, otherwise the recipe is refused: neither entry may weaken the other.
- A loop without items counts as satisfied, and the load warns: `<id>: depends_on names the loop <loop>, which has no items; the dependency counts as satisfied`.
- A self-dependency and a cycle are judged on the declarations as written, so a loop without items hides neither.
- An ID that is both a loop and another resource may not be named in `depends_on`.
- `resources.<loop id>` is refused: a loop has no result. `backup.resources` keeps its own rule.
- Bound: the loop IDs of one load may stand for at most 65,536 dependencies and 16 MiB of ID bytes; every mention counts in full, before duplicates are removed. More is the load error `loop_dependency_limit` (exit 2), raised from the counts before any dependency is made. IDs written one by one are not counted, so no recipe that loaded before is affected, and the size bound of the expansion (above) is unchanged. Measured at the bound (release build, Apple silicon): loading 0.02 s and 15 MB, the same as with the IDs written out.
- A refusal of `--skip-resource` / `--skip-recipe` names the first 20 broken dependencies and the number of the others; its JSON holds all of them.

7. Expressions

v0.1 uses a deliberately small expression language.

The implementation may use a maintained Rust expression library only if configured to exactly satisfy these semantics.

7.1 Expression inputs

Expressions may read:

variables

facts

allowed registered results

item while expanding/evaluating a loop instance

the current command result in changed_when

7.2 Operators

Required operators only:

==

!=

<

<=

>

>=

&&

||

!

parentheses

No user-defined functions exist in v0.1.

Since v1.18.0 (E0) the closed list is extended by §7.9: `in` / `not in`, `??`, `is null` / `is not null`, the subscript `[ ]` and member access on structured values, and a closed list of functions. There are still no user-defined functions and no arithmetic.

7.3 Namespaces and variable evaluation

Names are resolved only through these explicit namespaces/symbols:

vars.<name>

facts.hostname

facts.os.name

facts.os.family

facts.os.version

facts.arch

registers.<name>.<field>

item inside a loop instance

result.<field> inside changed_when

Bare variable names are not allowed.

Since v1.18.0 (F1, §11) `facts.` also names the facts of the closed list in §11 (for example `facts.cpu.count`, `facts.os.id_like`); an unknown fact name is an error when it is evaluated.

Since v1.18.0 (E0) a reference may continue into a structured value (§7.9): vars.<name>.<key>, vars.<name>[0], vars.<name>["key"], item.<key>, template.<name>[1].<key>; registers.<name>["field"] is registers.<name>.<field>. The name outputs is a reserved root and refused ("not available in this version"). `probes` was reserved in the same way until v1.18.0 F3, which made it the root of the declared probes (`probes.<name>.<field>`, §11), and `resources` until v1.18.0 W1, which made `resources.<id>.<field>` a reference (§9.1).

v0.1 variable values are literals only. Variable values are not expressions and do not interpolate other variables. Therefore variable forward references and variable cycles do not exist. A variables file (§19.5) may replace a declared variable's literal for a run, per host or group; the replacement is a literal of the same type and is fixed before anything connects.

Template-local values are exposed only as template.<name> and do not shadow vars, facts, registers, or item.

7.4 Comparison semantics

Equality/inequality are defined only for values of the same semantic type, except integer and finite float may be compared numerically.

Ordering operators < <= > >= are defined only for:

integer/float numeric pairs

UTF-8 strings using Unicode scalar-value lexicographic order

Ordering null, boolean, list, or map is an evaluation error.

Equality of null is supported only for schema/result values where null can occur.
Lists and maps are not comparable in v0.1 expressions.

Any comparison with Unknown produces Unknown.

7.5 Boolean strictness

when and changed_when must produce boolean.

No truthiness coercion exists.

7.6 Short-circuiting

Boolean operations short-circuit left to right.

Therefore:

false && X

returns false without evaluating X.

true || X

returns true without evaluating X.

An undefined value in an unevaluated branch does not cause an error.

7.7 Undefined versus Unknown

Undefined means a referenced name does not exist.
Evaluating an undefined name is an error.

Unknown means a known producer/value exists but cannot be known in the current mode.

Unknown is not null, false, skipped, or failure.

For boolean operations, evaluation is left-to-right and short-circuiting:

false && Unknown => false

true && Unknown => Unknown

Unknown && false => false

Unknown && true => Unknown

true || Unknown => true

false || Unknown => Unknown

Unknown || true => true

Unknown || false => Unknown

!Unknown => Unknown

When the left operand is Unknown, the right operand is evaluated only as needed to determine whether the result can be resolved by the table above. An error encountered in an operand that must be evaluated remains an error.

Comparisons involving Unknown => Unknown.

7.8 Interpolation

Strings may contain interpolation tokens:

"{{ vars.app_name }}"

If the entire string is one interpolation expression, the expression result retains its type.

If interpolation is embedded in surrounding text, inserted values must be scalar and are converted to strings using documented canonical formatting.

Literal {{ is written as \{{.

Sensitive values used in interpolation make the resulting value sensitive.

7.9 Values, references, operators and limits (v1.18.0 E0)

Status: implemented in v1.18.0 (E0). Design: docs/design/v1.18.0/vars-facts-when-register-template.md §4. Ansible compatibility is not a goal.

Values. An expression value is Known, Unknown or Absent.
- Known: a value, with its sensitive flag (§31.3).
- Unknown (§7.7): a value that exists but cannot be known in the current mode. It may carry a reason (register_not_run, apply_time_value, fact_unavailable, probe_unavailable, probe_stale, output_unknown) and the producer after which it becomes known; the reason is for records and messages only and never changes a result. Unknown is never read as a concrete value: every operator and function below gives Unknown for an Unknown operand, and && / || follow the §7.7 table.
- Absent: a missing map key or a list index past the end. Absent is not null. It can be read only by defined(x) and x ?? y; anywhere else it is an error (missing_key, index_out_of_range). Absent stays Absent through the rest of a reference chain. Absent never leaves the evaluator, so nothing that treats a missing value as Unknown can mistake one for the other.

References. root ( "." name | "[" index "]" )*, where the root is one of §7.3 and an index is a non-negative integer literal or a string literal (no computed index). A key of a map is read with .name or ["name"] (any key, including one with spaces or non-ASCII characters); an element of a list with [n]. Reading a key of a list or of a scalar, or an index of a map or of a scalar, is a type_error. A subscript follows only a reference (not a parenthesized expression or a function call). facts.<path> keeps its dotted fact name; subscripts may follow it.

Operators and functions (closed list, precedence from low to high: ||, &&, !, comparison / in / is, ??, primary):
- x in list: some element equals x (the == rule of §7.4; every element must be comparable with x, otherwise type_error, so the result never depends on where a match is). "k" in map: the map has the key (left side a string). "s" in str: substring (both strings). Any other right side is a type_error. x not in y is !(x in y).
- x ?? y ?? ...: the first operand that is neither Absent nor null; the next operand is evaluated only when needed. Unknown gives Unknown and an error stays an error (neither takes the default). If every operand is Absent the result is Absent.
- x is null / x is not null: tests null; Absent is an error.
- defined(x): false for Absent, true otherwise (null is defined), Unknown for Unknown. The argument must be a reference. An undeclared variable is still an error (§7.7 undefined), not false.
- length(x): elements of a list or map, Unicode scalar values of a string.
- lower(s), upper(s), trim(s), starts_with(s, p), ends_with(s, p): strings only.
- version_compare(a, op, b): a and b are digits separated by dots (each part at most 18 digits), compared part by part numerically, a missing part counting as 0 (1.0 == 1). This is not the full RPM or dpkg ordering. Anything else is invalid_version. op is one of the string literals "<", "<=", "==", "!=", ">=", ">".
- keys(m), values(m), items(m): in key order (lexicographic by code point); items gives maps {key, value}.
There is no truthiness (§7.5: when: vars.list is an error; write length(vars.list) > 0) and no implicit type conversion ("8080" == 8080 and 1 in ["1"] are errors, as before). Comparison stays non-chaining.

Types at load. A type error that the text shows is a load error (exit 2): a literal operand of in or of a function of the wrong type, the arity of a function, defined() of a non-reference, an unknown function name, and in when and in with values the declared type of a whole variable (vars.<name> without accessors; a variables file may replace a value only by one of the same type, §19.5) given to in or to a function. The operators of v0.1 (==, <, &&, !) keep their run-time type checks, so a recipe that loads today still loads. A value whose type is not known before evaluation (a key of a map, a fact, a register field) is checked when it is evaluated.

Errors. Error is distinct from false and from Unknown. New messages start with a stable code: expression_too_long, expression_too_deep, evaluation_limit, missing_key, index_out_of_range, invalid_subscript, invalid_version, unknown_function, reserved_namespace, type_error. When the value or expression is sensitive only the category is shown; a key of a sensitive map is never echoed, and no message carries a value.

Sensitivity. As §31.3: the result of in, ??, defined, length and every function is sensitive when any value it read is sensitive (also when ?? falls through an Absent of a sensitive map). Static sensitivity (derived_sensitive, diagnostics redaction) sees references inside every new construct.

Limits.
- One expression (a when, a changed_when, or the inside of one {{ }}) is at most 4096 bytes: expression_too_long, at load.
- Nesting of parentheses, !, and function arguments is at most 32 levels, and a reference has at most 32 keys/indexes after its name: expression_too_deep, at load. The parser counts before it recurses, && / || chains are flat, so parsing, evaluating and dropping an expression cannot exhaust the stack (design finding Z-2; the read-only MCP tools parse AI-supplied manifests of up to 4 MiB).
- One evaluation of one expression takes at most 10,000 steps (one per node visited, plus one per element an in compares or keys / values / items produces): evaluation_limit, a run-time error.
- A reference reads its value in place and never copies it, so it costs the same whatever the size of the value. All evaluation of one load of a recipe, and of one run (plan, apply or audit) on one host, shares a total budget of 20,000,000 work units: one per step, plus one per value node and one per 8 bytes of string that an evaluation compares, scans, builds or copies out (the result of an expression, text put into an interpolated string). Exceeding it is evaluation_limit (at load: exit 2, a diagnostic in the MCP validate tool; in a run: an error), and every later evaluation in the same load or run fails too. Many small expressions over a large value therefore cannot add up to unbounded work (E0 audit finding M-1). Measuring a value for this budget never walks more than the budget left, and the left side of `in` is charged at least once, also against an empty list (recheck finding R-1). Plan and apply have separate budgets and do not see the same work: in plan a register is Unknown, so an expression over it is nearly free, while apply charges the size of the real register value (up to 1 MiB of captured output). A recipe that plans successfully can therefore stop in apply with evaluation_limit; the stop happens while evaluating that resource, before any change to it, with the earlier resources already applied, like any other run-time expression error (recheck finding R-2). The default 20,000,000 is kept.

Not changed by E0: has_interpolation and the operate policy's literal checks (a value with {{ }} is not a literal whatever is inside it, so S-1, S-3, S-4, A-1 and F-1 still refuse such values through the tunnel); the namespaces available in each context (§7.3, design §4.4); the register rules (§10.5); template bodies render only {{ }} (§26.4). Recording the four outcomes of a condition (true / false / unknown / error), new namespaces (probes, resources, outputs), optional variables (Absent variables) and provenance of values come with later steps (W1, F1, F3, F4, V1, V2). V2 (§4.4.1) adds Absent optional variables and makes a reference rooted at an Absent value stay Absent along the rest of its keys and indexes (before V2, `vars.environment.x` without `--env` was an error even inside `??` or `defined()`).

7.10 Values known before connecting (v1.20.0)

Every value of `with` that loop items and variables decide is evaluated and checked when the recipe is frozen for a host, before anything is contacted, by the rules a run applies to the same value. Before v1.20.0 a wrong value (`state: "{{ item.state }}"` giving `runing`) was found only when the resource ran, after the resources before it had changed the host.

- What is checked: that each value evaluates (a missing key, an index past the end and a type error are refused), and the type's own rules for the values it gives: `state`, booleans, an empty or ill-typed `owner`, `group` or link target, and for the types with a checked specification (accounts, `ini_file`, `file_merge`, `sysctl`, `systemd_timer`, `dnf_repository`, ...) that whole check. `command` is checked for evaluation only. Plugin types and the resources they expand into keep their own checks.
- What is left to the run: a value that reads a fact, probe, register, resource result or template field, and a variable the recipe does not declare (a component that another recipe includes is validated on its own this way; a run refuses it as before). Every check of a run stays.
- `when` (D-01). It is evaluated first, with what is known. False in every run: the resource is skipped as before and none of its values is judged. True in every run, or no `when`: all of the above. Not decided before the run, or an error in its evaluation (which stays the resource's error in plan, OD-W2): a value that does not evaluate is left to the run, a value that does and is not accepted is refused. `defined()`, `??`, `&&` and `||` keep their meaning: a missing key is not null, and what short-circuiting leaves out is not evaluated. The structural checks (unknown and required fields, literals, the syntax and types of `when`) never depend on `when`.
- Report: exit 2. One problem is reported by its own message; more are listed together, numbered, at most 20, with the total. A message names the resource and the field, never the value; for a sensitive resource or value it has no details.
- The evaluation uses its own budget, the same size as a run's. What it cannot finish is left to the run and never refused for that, except `mode`. The load then warns, so that a recipe is not taken for fully checked: `static_checks_deferred: the values of <n> resource(s), the first is <id>, were not checked before connecting ...`. The first word is stable. The warning holds no value and no expression, and a refusal found before the limit carries the same text at its end. Without it every resource was checked as described here.
- Load warnings (this one, a dependency on a loop without items, and the older ones) are shown by `validate`: in text on stderr, in JSON as `warnings` (with `warnings_omitted` beyond 50), and with the same two keys in the answer of the MCP tool `sinter_validate_manifest`, only when there are any. `plan`, `apply` and the other MCP tools do not repeat them: they check every value themselves.

`mode` as an expression. The `mode` of `file`, `directory`, `template`, `ini_file` and `file_merge` may be an expression of `item` and variables. It must give a four-digit octal string, or null for "not set". Facts, probes, registers, resource results and sensitive values are refused whatever `when` says. The resolved mode is kept with the resource: it is in the plan record and in the approval binding (only for a `mode` written as an expression, so the digests of other recipes are unchanged), and a run refuses a mode that evaluates to anything else. Resources expanded from a plugin still need a literal. The operate policy is unchanged: through the tunnel a mode that is not written out is refused, whatever it resolves to (S-1).

8. Evaluation phases

Phases:

A. parse and schema validation
B. include expansion
C. static variable assembly
D. static loop expansion
E. dependency/handler graph validation
F. target connection and capability detection
G. fact observation
H. per-resource runtime evaluation
I. per-resource observation/mutation/verification

Recipe structure is frozen after phase E.

9. Conditions

when is evaluated immediately before the resource would otherwise be considered.

Results:

true: continue

false: resource disposition = skipped_by_condition

Unknown in plan: resource remains unknown; no mutation occurs

Unknown in apply: fail before mutation

expression error: fail

Resource-specific values not needed for a false condition are not evaluated.

9.1 Resource results, allow_skipped, condition records and plan errors (v1.18.0 W1)

Status: released in v1.18.0 (not verified on a real host). Design: docs/design/v1.18.0/vars-facts-when-register-template.md §12; OD-W1, OD-W2 and OD-W3 as recommended (design §18.1); approval paths per Owner instruction 2026-12-06 #4 §3.5.

Resource results. resources.<id>.<field> (or resources.<id>["field"]) reads the result of a resource that runs before this one in the same run. The fields are closed: status (a string: succeeded, failed, indeterminate, skipped, guard_satisfied, blocked), changed (a boolean) and skipped_reason ("when_false" for a skip by its own when, otherwise null; read it with `is null` or `?? ""`, because null is not comparable with a string). Any other field is unknown_field, and nothing may follow the field (type_error); resources and resources.<id> are not values. The id must be listed directly in depends_on (the register rule, §10.5), otherwise the recipe is refused at load (exit 2); a loop instance (x[0]) or a resource a plugin expands cannot be named. A reference may be written in a when, in a with value ({{ }}) and in a template body (syntax 1 {{ }}, every parsed expression of syntax 2; {% raw %} and comments are text); changed_when may not read one (like registers). Plan reads only what it can know: changed is the plan's prediction where plan has one (a file whose content differs: true), the status of a resource that runs is known only after apply ran it, and every field of a resource whose plan is unknown (a command plan does not run) is Unknown apply_time_value; a skip, a block and a satisfied guard are decided in plan. Apply reads what it did. Values of a sensitive resource are sensitive. Audit has no resource results: a when that reads one is not_auditable. The view is filled from the results before the resource, so a condition never reads its own result or a later one.

allow_skipped (OD-W1). A depends_on entry may be a map { id: <id>, allow_skipped: <bool> } (closed keys; the plain string form keeps its meaning, including a repeated plain entry; an id listed both as a map and again is refused). allow_skipped: true treats only skipped_by_condition of that dependency as satisfied; failed, indeterminate, blocked and unknown stay as in §14. A skip notifies no handler. The accounts rules of §14 (a producer that is skipped does not count) follow the same edge.

Condition records (design §12.3). Every resource whose when was evaluated gets condition: { result: true | false | unknown | error, reason, inputs } in the plan and apply JSON and in the MCP plan: reason is the Unknown reason code (fact_unavailable, apply_time_value, ...) or the error category, never a value; inputs lists the names the condition reads, and is "<redacted>" when the resource or a value read is sensitive. A resource without when has no condition key (the JSON shape of other results is unchanged). The text output is unchanged (it already says "condition evaluated to false" and "condition is Unknown in plan (reason)"). Audit JSON and the tunnel host plan carry no record (no approval format change).

Plan errors (OD-W2). A when that cannot be evaluated in plan (missing_key, index_out_of_range, a run-time type_error, the per-expression step limit) is that resource's failed result with condition.result = error; the resources that depend on it are blocked_by_dependency, every other resource is still planned, and the plan ends plan_error (exit 4). The run-wide evaluation budget (§7.9) is not one expression's error: once it is used up the plan stops as before. Apply is unchanged (the run stops at the failing resource).

Static types (OD-W3). In a when, besides the §7.9 load checks, a comparison whose two sides have known, incompatible types (a declared variable type, a literal, resources.<id>.status as a string, resources.<id>.changed as a boolean), a non-boolean operand of &&, || or ! and a non-boolean condition are refused at load (exit 2). Values whose type is known only when evaluated are checked then, as before.

Approval paths. A resource that reads resources.<id>.* anywhere, or a depends_on entry with allow_skipped, is refused with refused_until_approved_plan_binding before any contact on every approval path, by the shared rule facts::binding_refusals (also behind facts::approval_path_refusals): plan --approval-request and apply --approval (approval_path_check), the tunnel request tool, approver, co-sign and runner (policy::refusals), and the engine itself (a run with an approval binding or context, the approval re-plan; on those runs no resource result is in scope at all). Unlike F3, sinter approve refuses it too although it never sees the recipe: the request writer lists a marker (unbound:resources.<id>, unbound:allow_skipped.<id>) in the resource's existing fact_refs, and the request check (write_request and sinter approve) refuses a marker; an older Sinter refuses it as an unknown fact. This refusal rests on the markers, not on the recipe, which sinter approve never sees (audit W1 L-1): a request without markers (hand-made with the controller key; an older Sinter cannot write resources.* or allow_skipped at all) is stopped later by the static check of plan --approval-request and apply --approval (approval_path_check, before any contact; the approval stays unused), by the engine guards (Engine::new_approval_replan before connecting, and any run with an approval context), by the content digest (the re-plan's content carries the markers, so it differs from an unmarked approval's content_digest), and on the tunnel by the approver, co-sign and runner, which read the request's recipe again and detect it independently (policy::refusals). A plan with an error (OD-W2) is never approved: the local request and sinter approve refuse it through approved_plan::unusable (plan_failed), the tunnel request tool and runner through policy::plan_refusals, the tunnel approver through unusable. The request, approval and record formats are unchanged; old OD-R2 (allow resource results through the tunnel after AB1) is revoked.

Change record (like §47; OD-W3 and OD-W2 change existing behaviour). §7.3: resources is no longer a reserved root (outputs stays reserved). §9 and §14: a dependency may be written as a map with allow_skipped; when: false still blocks a plain dependent. A recipe whose when compares values of incompatible known types, or uses a non-boolean operand of a logical operator, loaded before and failed when evaluated; it is now refused by validate, plan and apply at load (exit 2). A plan whose when fails at run time used to stop the whole plan with an error; it now reports the resource as failed, plans the rest and exits 4. Existing when forms keep their results; a recipe without resources.* and allow_skipped produces the same plan, apply and approval content as before (the frozen form of a resource gains allow_skipped / resource_refs keys only when they are set).

10. Command resource

Canonical shape:

- id: probe
  type: command
  with:
    program: /usr/bin/example
    args: ["--check"]
    cwd: /tmp
    env:
      MODE: check
    timeout_seconds: 30
    success_codes: [0]
    creates: /var/lib/example/ready
    removes: null
    changed_when: "result.exit_code == 0"
    register: probe_result

10.1 Required/optional fields

program: required static string

Optional:

args: list of strings, default []

cwd: static string or null, default null

env: string map, default {}

timeout_seconds: integer 1..86400, default 300

success_codes: non-empty list of integers 0..255, default [0]

creates: static absolute path or null

removes: static absolute path or null

changed_when: expression or null

register: identifier string or null

register_limit_bytes: integer 1024..1048576, default 65536, only with register (v1.18.0 R1, §10.5.1)

creates and removes are mutually exclusive in v0.1.

There is no failed_when in v0.1.

10.2 Guard semantics

If creates exists before execution:

command is not executed

execution = succeeded

change = none

disposition = guard_satisfied

dependencies are considered satisfied

register receives a structured not_executed result

If removes does not exist before execution, the same semantics apply.

This is distinct from when: false, which skips dependents under v0.1 dependency rules.

10.3 Exit status

After actual execution:

exit code in success_codes => execution succeeds

any other exit code => execution fails

A failing command is conservatively classified:

change = possible

unless Sinter can prove the command did not begin.

10.4 changed_when

changed_when is evaluated only after successful actual execution.

It may read only:

result.executed

result.exit_code

result.stdout

result.stderr

result.stdout_complete

result.stderr_complete

It may not read result.changed or result.execution, preventing self-referential change evaluation.

If absent:

successful executed command => change = changed

If present:

true => changed

false => none

Unknown/error => execution fails, change = possible

10.5 register

Register names are global and unique.

A register producer must not be inside a loop.

A consumer of a register must directly list the producing resource in depends_on.

Transitive dependency is insufficient.

Registered result fields:

executed: boolean

exit_code: integer or null

stdout: captured string or null

stderr: captured string or null

stdout_complete: boolean

stderr_complete: boolean

changed: boolean or null

execution: string enum

If output exceeds capture limits:

displayed output may be truncated

registered stdout/stderr become unavailable

corresponding complete flag is false

attempts to use incomplete output in expressions produce an error, not a truncated value

Guard-satisfied command registers:

executed = false

exit_code = null

stdout = null

stderr = null

complete flags = true

changed = false

execution = "succeeded"

10.5.1 Registers of every Core type (v1.18.0 R1)

Status: released in v1.18.0 (not verified on a real host). Design: docs/design/v1.18.0/vars-facts-when-register-template.md §13; OD-R1 as recommended (64 KiB); old OD-R2 revoked by Owner instruction 2026-12-06 #4 §3.5 (design §18).

Producers. with.register may be written on every built-in resource type (src/registers.rs CORE_TYPES); outside command it is taken out of with when the model is frozen, so no type's checks, change digests or runners see it. A plugin type and a handler have no register (refused as an unknown field). The rules above hold for every type: names unique across types, no register inside a loop (also for an empty loop), consumers list the producer directly in depends_on, the producer always runs before them. The name must be a non-empty string.

Fields. registers.<name>.<field>, with registers.<name>["field"] the same field, has a closed set: status (succeeded, failed, indeterminate, skipped, guard_satisfied, blocked: the W1 labels; a result whose verification is unknown makes every field Unknown, as for W1), changed (a boolean; for command its own meaning above), skipped (true only for a skip by the producer's own when), reason (null, or a code: when_false, dependency_blocked, guard_satisfied, execution_failed, execution_indeterminate, verification_failed; never free text), and per type observed.<field> and result.<field> (registers.<name>.observed.<field> or registers.<name>.observed["field"]; observed and result alone are not values): file and template kind and sha256; directory kind; link kind and target; package installed; service active_state; every other type none. command keeps executed, exit_code, stdout, stderr, stdout_complete, stderr_complete and execution with their meaning. A field the producer's type does not have is refused at load (exit 2, unknown_field), wherever it is written (when, a with value, a template body; syntax 2: every parsed expression). Deviation from the design examples, recorded: package gives installed, not versions (the package query Core runs has no version, as for F3 probes).

Observation. observed.* is taken right before the producer and result.* right after it (apply, a producer that did not fail), only when some resource reads that register, and only with observations Core already uses, without a mutation permit: the lstat of the path after the parent trust walk (kind: file, directory, symlink, absent, other; a path below a missing directory is absent), sha256sum of a regular file (null when it is not one), readlink of a symbolic link (null when it is not one), the package query, systemctl show. A field that cannot be taken, or holds a string over 4 KiB or a list over 1,024 elements, is unavailable: Unknown register_field_unavailable, never truncated, so apply fails a resource whose when or value needs it before changing it. A producer that did not run (skipped, blocked, a satisfied guard) has observed.* and result.* null and, for command, the structured not-executed result (execution not_run when skipped or blocked). Compatibility change: the register of a command its own when skipped used to be undefined, so reading it was an undefined register error that failed the reader in apply; now a reader with a plain depends_on is blocked by the skip and one with allow_skipped runs.

Plan, apply, audit. Plan knows observed.* unless an earlier resource of the run is planned to change (or is unknown, or failed) in a way that may alter it: a file, directory, link or template on, above or below the producer's path, any other type, and for a producer without a path (package, service) any earlier change; then it is Unknown apply_time_value. Plan also knows changed where it predicts it, skipped, and the status and reason of a skip, a block or a satisfied guard; result.*, the status of a resource that runs and command output are Unknown (apply_time_value; register_not_run for command fields). An expression that needs one is Unknown: the resource is unknown in plan (a when, a with value, a template body whose rendering is Unknown, which no longer fails the plan) and plan never runs a command for a register. Apply knows everything it did. Audit knows only observed.* (it observes the producer when it reaches it and runs nothing); every other field is Unknown, so a resource that needs one is not_auditable.

register_limit_bytes (command, OD-R1). A literal integer 1024..1048576 (default 65536), only with register: the bytes of stdout and of stderr the register keeps. Longer output (as output over the 1 MiB capture limit, or non-UTF-8 output) is null with its complete flag false, and using it is an error. Before R1 a register kept up to the capture limit; set register_limit_bytes: 1048576 for that. result.stdout in changed_when is unchanged.

Secrecy. Every field of the register of a sensitive producer (sensitive: true, a sensitive input, a sensitive command) is sensitive, and so is every value computed from it (DESIGN §31.3). No register value is put in a text or JSON document, a condition record's inputs of a sensitive condition, a reason or an approval.

Approval paths. A resource that reads registers.<name>.* (any producer type, any field, anywhere) is refused with refused_until_approved_plan_binding before any contact on every approval path, by the shared rule facts::binding_refusals: plan --approval-request and apply --approval (approval_path_check), the tunnel request tool, approver, co-sign and runner (policy::refusals; the approver, co-sign and runner read the request's recipe again, so they detect it independently), and the engine itself (a run with an approval binding or context and the approval re-plan, where no register is in scope at all). sinter approve, which never sees the recipe, refuses the marker unbound:registers.<name> the request writer lists in the resource's existing fact_refs; an older Sinter refuses it as an unknown fact. As for W1 (§9.1), that refusal rests on the marker: a request without it (hand-made with the controller key) is stopped by the static check of plan --approval-request and apply --approval, the engine guards, the content digest (the re-plan's content carries the marker) and, on the tunnel, by the approver, co-sign and runner. A producer whose register nobody reads is not refused. The request, approval and record formats and the tunnel's privileges are unchanged; command stays refused on the tunnel.

10.6 OS-boundary semantics

If cwd is omitted, the command starts in the target login user's home directory for non-sudo execution and /root for invocation-level sudo execution.

Commands start from a clean environment. Controller environment variables, SSH session environment variables, login-shell initialization, and arbitrary target-user environment variables are not inherited.

The v0.1 baseline command environment is exactly:

PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

LANG=C.UTF-8

LC_ALL=C.UTF-8

HOME=<effective target user's home>

For a non-sudo invocation, HOME is the connected/local target user's home as resolved by the reference platform account database.

For a --sudo invocation, HOME=/root.

The recipe env map is then added to this baseline.

The baseline names PATH, LANG, LC_ALL, and HOME are reserved in v0.1 and may not be supplied by recipe env; collision is a validation error. This avoids implementation-dependent precedence.

No other environment variable is implicitly supplied to a command resource.

Guard paths use non-following path inspection:

expected object present => present, including a dangling symlink as an object

confirmed ENOENT/ENOTDIR => absent

permission denied or otherwise uninspectable => error

stdout/stderr are captured as bytes first. A captured stream is usable as a string/register field only if it is valid UTF-8 and complete. Non-UTF-8 output makes that string field unavailable and its complete flag false; raw bytes are never silently replacement-decoded into a complete registered value.

If a process terminates by signal:

exit_code = null

execution = failed if termination is positively known

change = possible if execution began

11. Facts

Required v0.1 facts:

hostname

os.name

os.family

os.version

arch

Facts are immutable for one invocation after collection.

Facts may affect:

when

non-identity desired values

template content

They may not affect static target identifiers or recipe structure.

Since v1.18.0 (F1 + F4; design `docs/design/v1.18.0/vars-facts-when-register-template.md` §8 and §11): further facts, their records and the per-resource binding of what each resource read.

- Names (closed list, `src/facts.rs` `FactName`): `os.version_major` (as before), `os.id`, `os.id_like` (a list), `kernel.release`, `kernel.version`, `cpu.count`, `memory.total_bytes`, `swap.total_bytes`, `swap.free_bytes`, `virtualization.type`, `virtualization.container`, `boot.firmware` (`uefi` / `bios`), `uptime_seconds`, `boot.id`. `os.id` and `os.id_like` come from the `/etc/os-release` read of the required facts; the five required facts and their values are unchanged.
- Collection (closed `FactQuery`, fixed argv, no shell, no recipe value): `/usr/bin/head -c 65537 -- <file>` for `/proc/sys/kernel/osrelease`, `/proc/sys/kernel/version`, `/proc/meminfo`, `/proc/uptime` and `/proc/sys/kernel/random/boot_id`; `/usr/bin/nproc --all`; `/usr/bin/systemd-detect-virt --vm` and `--container` (exit 0 with a name of systemd's list, or exit 1 with `none`); `/usr/bin/stat -c %F|%a|%u|%g|%s|%d|%i|%y|%z -- /sys/firmware/efi` (an lstat: a symbolic link is not followed; a directory is UEFI; the absence contract of `targetfs::interpret_stat` is BIOS: a non-zero exit other than 127, empty stdout and exactly one complete stderr line `stat: cannot statx '/sys/firmware/efi': No such file or directory` (or `Not a directory`; also with the program written `/usr/bin/stat`, the older subject `cannot stat '...'`, and the uutils suffix ` (os error 2)` / ` (os error 20)`), each meaning that no directory is there; a link or any other kind or answer is unavailable). A run makes only the queries of the facts its resources reference (`when`, `with` values and their interpolations, `changed_when`, template bodies; `FactRefs`, computed when the model is frozen), each once, after the target filesystem is set up; a read-only run batches them with its observations (§69). A recipe that references none runs none (the command counts of earlier versions are unchanged). A fact referenced somewhere else is not collected and reads as Unknown.
- Limits and parsing: every answer is at most 64 KiB (a required fact over the limit is the connection error, exit 3, a failed required read always was). The parsers are strict (one line where one is expected, plain decimal numbers, `kB` units, no repeated key, the boot id in its canonical lower-case form, no diagnostic on stderr). Anything else makes the fact `unavailable` with a cause code (`command_failed`, `exit_status`, `diagnostic`, `too_large`, `not_utf8`, `malformed`, `missing`, `unknown_value`, `not_installed`, `not_collected`), never a guessed value, and never stops the connection.
- An unavailable fact is Unknown with the reason `fact_unavailable` (fact and cause, no raw answer): plan shows the resource as unknown, apply fails that resource before its change, and audit reports an error for the resource whether the fact is read in `when`, in a `with` value or in a template body (never compliant, drift, not auditable or not applicable; the same for a stale fact). Three-valued logic applies (§7.7): an expression whose result depends on the fact stays Unknown through `!`, `||`, `&&` and `in`; one whose result does not (`x || true`, `x && false`) is decided as usual, and the Unknown is never read as false or as a default.
- Records (§11.2 of the design): each collected fact has a record with its `source`, `collected_at` (UTC milliseconds and the monotonic offset from the start of the collection), `generation` (0: the snapshot taken when the run connected; facts are not collected again in this version) and `status` (`ok`, `unavailable` with a cause, `stale` with the resource id). The plan, apply and audit JSON and the MCP plan carry `fact_records` (name, source, generation, volatile, status, the value of an `ok` fact or the cause; v1.18.0 R0, Owner decision OD-2 plan A: the real-host MCP outputs `sinter_plan_host` and the tunnel run result `sinter_get_run` drop the value of `boot.id` and set `"value_withheld": true`, in `mcp::withhold_fact_values` only, so the facts the run holds, SR1's host identity, the inputs and approval digests and the CLI documents are unchanged, and no digest replaces the value; `kernel.version` and `uptime_seconds` are shown as before; a `boot.id` read only for SR1 is `unlisted` and never shown); the collection time stays in the record and the snapshot and is not printed, so the documents of the same state stay byte-identical (batched or not, audit policy modes, the two MCP eras).
- Invalidation (§11.3, closed table): a `hostname` resource that ends `changed` or `possible` makes `facts.hostname` stale for the rest of the run; reading it is Unknown `fact_stale` (known after that resource). The other facts describe the running system, which no resource changes before a reboot.
- `inputs_digest` (§11.5): when each resource is evaluated, the facts it references are recorded as one canonical body (schema `sinter-resource-inputs/1`: each fact's name and status with its value in the typed canonical form of `src/canonical.rs`, and an empty probe list; no time, no source) and digested with the controller key (`canonical::keyed_digest`, HMAC-SHA256). The local approval request and record carry it per resource with the fact list (`fact_refs`) and `inputs_schema`; since AB1 (v1.18.0 LOW-3 stage 2) the apply compares it right before each resource (`inputs_changed_since_plan`, §43.4). The tunnel binds it unkeyed (request `/3`, approval `/4`, §43.4).
- Approval paths (§11.7, §11.8; SR1 since v1.18.0 LOW-3 stage 2): the apply of an approval path no longer collects facts or reads controller files again. The re-plan (`Engine::new_approval_replan`, the local `apply --approval` and the operate runner's preflight) always reads `boot.id`, whatever the recipe references, and fails closed when it cannot (`snapshot_host_unproven`); it reads every controller file of the model before any contact (a file it cannot use is refused there: `refused_controller_file`), and its report hands an `ApprovalSnapshot` (controller memory only: the `FactSnapshot` of generation 0 and the controller files; no probe: an approval path refuses a recipe with probes, below) to the apply. The apply (`Engine::new_approved_apply`, which takes the snapshot by value; an apply with an approval or a pinned host key built any other way refuses to start, `snapshot_required`) reads only `hostname` and `boot.id`, stops before any change when either differs (`snapshot_host_changed`; an unreadable boot id is `snapshot_host_unproven`), evaluates with the snapshot's facts and refuses a model that does not read the very same controller files (`snapshot_mismatch`). Locally the approval is spent and the ledger records `mismatch`; the runner reports the host `failed` (the re-plan's refusal is the run's `mismatch`). With that, the local path (`plan --approval-request`, `sinter approve`, `apply --approval`) accepts the facts F1 adds; a volatile fact (`uptime_seconds`, `swap.free_bytes`) is refused anywhere in a resource, `when` included, because `inputs_digest` binds its value (`refused_volatile_fact`), and a name that is no fact is `refused_unknown_fact`. Since AB1 (tunnel request `/3`, approval `/4`) the tunnel request tool, approver, co-sign and runner follow the same rules: `refused_until_snapshot_reuse` is lifted (design §11.7; the runner's re-plan proves the host and boot, the request binds `inputs_digest` and the applied digest per resource, and the runner compares them before each change), a volatile fact is `refused_volatile_fact` and an unknown name `refused_unknown_fact`. `refused_until_approved_plan_binding` is produced since F3 for a recipe that declares probes (below), since W1 for resource results and allow_skipped (§9.1) and since R1 for register reads (§10.5.1). The six facts above stay usable on every path. `boot.id` read only to prove the host (not referenced by the recipe) is not listed in `fact_records` (SR1 LOW-1). The CLI plan and apply without an approval, audit and MCP refuse nothing here.
- Controller files (SR1, design `low3-approval-binding.md` S2-4, S2-11): a template body and a `file` `source` are read at most once per load (`src/ctlfile.rs`): at most 16 MiB per file and 64 MiB per load (the same file named twice counts once), never truncated (over a limit is refused), the last component opened with `O_NOFOLLOW`, a regular file only, and refused when it changed while it was read (size, mtime, ctime, inode before and after, and the name still naming that inode). The bytes are kept in memory only (`Zeroizing`), shared by every model frozen from the load, and no content, path of a sensitive resource or unkeyed digest of a file is written, logged or recorded. A template is read when the recipe is loaded (its checks, the facts it references and every run use these bytes, AUDIT-F1F4 L-4); a `source` when a run first needs it. Outside an approval path a symbolic link is still followed (approval paths refuse it), and a file over the limit or changed while read is a load error (template) or the run's error for that resource (`source`), where a 16 MiB or larger file used to be read whole (compatibility change). The content read from a `source` is as sensitive as its resource (`sensitive` or derived from another field), so its diff is redacted then (S2-10, the part SR1 owns); since AB1 the bytes are bound through the applied digest of their resource (§43.4). Encrypted secret files (`content: {secret}`) are read once per run on an approval path (AB1, SR1 LOW-2): the re-plan reads each, the apply uses only those bytes (a secret the re-plan did not read is `snapshot_mismatch`). Since AB1 the buffer of one file is allocated once and never grown (a growing buffer would leave unzeroed copies), and all controller-file bytes alive in the process together are limited to 256 MiB (`refused_controller_file`, process limit; released when the bytes are dropped).
- Probes (v1.18.0 F3; design §10, Owner instruction 2026-12-06 #2 §4): `probes:` in the top-level recipe declares at most 64 closed, read-only observations, read as `probes.<name>.<field>` (`src/probes.rs`, `src/probes/collect.rs`). Types and fields: `path`, `file`, `directory`, `symlink` (`kind`, `uid`, `gid`, `mode`, `size`, `mtime`, `empty`, `target`; `read: { max_bytes 1..65536 }` adds `content`, `digest: true` adds `sha256`), `package` (`installed`, `instances`), `service` (`exists`, `load_state`, `active_state`, `enabled`), `mount` (`is_mountpoint`, `source`, `fstype`, `options`), `free_space` (`avail_bytes`, `size_bytes`, `fstype`); keys and fields are closed and checked when the recipe loads (an undeclared probe, an unknown field, `content`/`sha256` outside a `when` are load errors; in a `syntax: 2` template body every parsed expression counts, control tags, filters and function calls included; text inside `{% raw %}`…`{% endraw %}` and inside `{# … #}` comments is not parsed and is not a reference: it is neither counted nor checked, raw writes it as written and a comment writes nothing, RECHECK-FINAL-INTEGRATION I-R1). Deviations from the design, recorded: `package` gives no versions or architectures (the APT status answer has no version), `service` no `sub_state` (the existing four-property `systemctl show` is reused), path probes give `uid`/`gid` and no names. Observation (fixed argv, no shell, the declared path or name the only recipe value, no mutation permit): the path `lstat` after the parent trust walk of §23 (a link is `kind: symlink`, never followed; a path below a missing directory is absent); every later observation of the probe (`find`, `readlink`, `dd`, `stat -f`, the entries and re-checks) runs through `TargetFs::observed` as the identity that walk settled (inside an unprivileged account's tree, that account, FS-3); the directory is `lstat`ed again after `find`, since `find` started on a link prints nothing; `empty` by `find <dir> -mindepth 1 -maxdepth 1 -print -quit`; `target` by `readlink`; `content`/`sha256` from a regular file only, by `dd if=<p> iflag=nofollow,nonblock bs=<n+1> count=1` after a size check and between two `lstat`s that must agree with each other and with the length read; `package` and `service` through the existing package query and `systemctl show`; `mount` by `head -c 262145 -- /proc/self/mountinfo` (strict parser, octal escapes); `free_space` by `stat -f -c %a|%S|%b|%T -- <p>` on a non-link, with the object re-checked after it. Each command is capped at 30 s (`TargetFs::set_observation_timeout`); no probe of the collection starts after 120 s and no re-read starts after 256 re-reads or 120 s of re-reading in a run (`budget_exhausted`; the budgets are checked before each probe, so a probe already started finishes its commands and can go past them); one probe after the other. A probe that cannot be taken is `unavailable` with a closed cause (`permission_denied`, `untrusted_parent`, `incomplete`, `too_large`, `not_utf8`, `malformed`, `changed_during_observation`, `observation_failed`, `unsupported_platform`, `absent`/`symlink` for `free_space`), never absent: the expression is Unknown `probe_unavailable` with the F1 handling (plan unknown, apply fails the resource before its change, audit error in `when` and in a value). Freshness: the probes are taken with the facts in phase G, before any resource, stored in `Facts.probes` and so in the plan/apply snapshot; after a resource whose change is `changed` or `possible`, a `file`/`directory`/`link`/`template` makes the probes on, above or below its path stale and every other type makes every probe stale (conservative); a stale probe is Unknown `probe_stale` (known after apply). `refresh: on_use` re-reads the probe in apply right before each resource that reads it (the generation grows); plan always uses the snapshot. Records: `probe_records` in the plan, apply and audit JSON (name, type, source, refresh, volatile fields, identity `root`/`uid N`, generation, status, the non-sensitive field values or causes; no collection time) only when probes are declared. `content` and `sha256` are `SensitiveValue`s: kept for the expressions, never in a record, a JSON document, a `Debug` form, a reason or an approval. Approval paths (option B): a recipe that declares probes is refused with `refused_until_approved_plan_binding` before any contact by `plan --approval-request` and `apply --approval` (`approval_path_check`), by the tunnel request tool, approver, co-sign and runner (`policy::refusals`, via `facts::approval_path_refusals`), and by the engine itself (`Engine::new_approval_replan` and the reused-snapshot apply refuse before connecting; a run with an approval binding or context refuses before any resource). `sinter approve` cannot meet one: no request with probes can be written. The request and approval formats are unchanged; probes are not in `inputs_digest` (its probe list stays empty). MCP (OD-F2 (a)): `check_mcp_manifest_authority` (and so `check_operate_manifest`) refuses `read` and `digest`; `sinter_plan` refuses every probe; `sinter_plan_host`/`sinter_audit_host` accept a probe only when its path is inside the target profile's new `probe_paths` (absolute globs, at most 64, empty by default: no probe of any type) and not a path the operate policy always refuses (`package` and `service` have no path, so `probe_paths` cannot bound them, and they are refused over MCP), and only when no probe is read outside a `when`; no probe value is in an MCP document (the host plan builder has no probe field). The tunnel needs no `probe_paths` because it refuses every probe.
- PostgreSQL data directory (v1.18.0 PG1a; design §15.3, §15.5; the dedicated `postgresql_cluster` resource, PG1b, is not part of v1.18.0, Owner instruction 2026-12-06 #4 §3.1): the probe type `postgresql_data_dir` (`path`, `major_version` 1..9999 required, `owner` and `group` account names, `postgres` by default, `refresh`) gives `state`, `initialized`, `pg_version`, `uid`, `gid`, `mode`. Observation: the directory by the probe `lstat` (parent walk); when it is a directory, `owner` and `group` are resolved (`getent`; a failure is `owner_lookup_failed`; nothing is resolved for an absent directory) and owner, group and mode (`0700` or `0750` only) compared; only then are its entries looked at, by `lstat`s run as the identity the directory's parent walk settled (inside an unprivileged account's tree, that account through `setpriv`, FS-3): the first entry (`find -print -quit`), `postmaster.pid`, `PG_VERSION` (read without following, at most 16 bytes; longer is not a version), `global` and, when it is a directory, `global/pg_control`; `global` and the directory are `lstat`ed again at the end and must be the same unchanged objects (`changed_during_observation`). Classification (`classify_pg`, the order of §15.3): `symlink` → `not_empty_unrecognized` for any other non-directory → `absent` → `bad_ownership` → `running` → `empty` → `version_mismatch` → `initialized` → `not_empty_unrecognized`; `initialized` is true when `PG_VERSION` equals the major version and `global/pg_control` is a regular file (so also while `running`). `unobservable` is never a value: any failed observation makes the whole probe unavailable (§15.5), so a guard like `state == "absent" || state == "empty"` is Unknown, not false. `lost+found` is not an exception. The PGDG examples (`examples/bundles/postgresql-pgdg17/04_initdb.yaml`, `examples/recipes/postgresql-pgdg17.yaml`) guard `initdb` with that condition and keep `creates`; the generic form has no re-check right before the command and turns an error state into a skip, which the examples say. The dedicated resource `postgresql_cluster` (PG1b: the re-check of §15.4, the `runuser` argv, `ALWAYS_REFUSED`) is not implemented.

12. Plan contract

Plan is a preview, not an approved artifact.

PLANNED (v1.15.0, §43.4, D-4): an Owner approval may be bound to the digest of a plan. The plan itself stays a preview and is never replayed: apply re-observes, and the approval can only make apply stop when the result differs.

Plan:

validates and freezes recipe structure

connects to target

validates required capabilities

gathers facts

walks resources in deterministic order

evaluates conditions

performs observation-safe resource inspection

calculates known ChangeSets

does not execute command resources

does not run systemctl daemon-reload or any other service/manager mutation (§28.6)

propagates Unknown from command registers

displays known, skipped, and unknown outcomes

Observation capabilities may not internally call mutation capabilities.

Acceptance tests must combine execution-interface instrumentation with external state observation.

13. Apply contract

Apply:

validates and freezes recipe structure

connects and validates capabilities

gathers facts

processes resources in deterministic dependency order

evaluates when

resolves required runtime values

observes current state immediately before mutation decision

computes ChangeSet

mutates only when required

verifies required state

records result

queues eligible handlers

synchronizes the systemd system manager at the consumer boundaries defined in §28.3

stops immediately on failed or indeterminate normal resource

if normal traversal contains no failed or indeterminate resource, enters the handler phase and executes legitimately notified handlers in handler declaration order; condition skips and condition-derived dependency blocks do not suppress this phase

stops on first failed or indeterminate handler

A previous plan is never reused as current state.

14. Dependency semantics

A dependency is satisfied by:

verified/successful stateful resource

successful command

command not executed because a creates/removes guard is already satisfied

A dependency is not satisfied by:

when condition false

failed resource

indeterminate resource

verification failure

If a dependency is not satisfied:

dependent resource is not executed

disposition records blocked_by_dependency

when: false on a producer therefore blocks its dependents in v0.1.

Plan and the accounts a resource uses (F-3). Order is declaration order plus depends_on; no dependency is ever added implicitly. Apply looks up an owner, group or primary group for real, after the resources that run before it have applied. Plan therefore defers (unknown until apply) a resource whose owner, group or primary group is created by a user/group resource that runs earlier in the execution order, whether or not it is listed in depends_on. An earlier resource counts only if its state is present and its when is true (or cannot be decided in plan); a resource that is absent, skipped, blocked because a resource it depends on (directly or through a chain) is skipped, or that runs later does not count, and the unknown-account error stays in plan and in apply. A user without group whose same-named group certainly runs earlier is refused in plan, as in apply. Deferral exists only in plan.

Dependencies also define order. Sinter never reorders resources. A resource that produces systemd manager input (§28.2) must be ordered before the service resource or handler that consumes it, by depends_on or declaration order. A producer declared after its consumer does not cause the consumer to be redone; only the end-of-run synchronization (§28.3) still happens.

Accounts and services created by a package are not inferred. A package resource is not treated as a producer of a user, group or unit: Sinter never guesses from a package name what accounts or units it creates, and it does not add an implicit dependency between a package and a user/group/service that happens to name a matching account or unit. A package creates what its own maintainer scripts create, which differs by package, version and distribution and cannot be proven before it runs; guessing would make plan optimistic and could order resources on a dependency that does not exist. Such a producer is therefore declared explicitly, as a user or group resource, or as a command whose effect is visible through a creates guard, and ordered with depends_on — see the accounts/paths example in examples/quick. Since the release after v1.15.0 the operator can also declare the accounts on the package itself (`creates_accounts`, §49.2); that is a declaration, not an inference, and it only defers a plan-time lookup.

15. Result model

Every resource result contains independent dimensions.

Execution:

not_run

succeeded

failed

indeterminate

Change:

none

changed

possible

Verification:

not_applicable

not_performed

verified

failed

unknown

Disposition:

normal

skipped_by_condition

guard_satisfied

blocked_by_dependency

blocked_by_fail_fast

Reason/context fields must identify why execution did not occur or why certainty was lost.

Human labels are derived from these structured dimensions.

16. Retry contract

Sinter performs no automatic retry of mutation operations in v0.1 after:

timeout

SSH disconnect after dispatch

lost response after mutation dispatch

any other indeterminate completion

This rule applies to all mutation types, not only command resources.

Read-only observation may be retried internally only when doing so cannot transform an unknown mutation into an assumed success.

A new explicit sinter apply invocation is a new reconciliation attempt.

17. Fail-fast contract

v0.1 is fail-fast.

On the first failed or indeterminate normal resource:

no later normal resource executes

no delayed handler executes

no new systemd manager reload starts (§28.7)

pending handlers are reported

remaining resources are marked blocked_by_fail_fast

On the first failed or indeterminate handler:

no later handler executes

remaining pending handlers are reported

A killed Sinter process cannot guarantee reporting of in-memory pending notifications.

17.1 Invocation aggregate status

skipped_by_condition, guard_satisfied, and blocked_by_dependency caused solely by a condition-skipped producer do not by themselves make the invocation fail.

If no resource is failed or indeterminate, normal traversal completes and the handler phase runs for handlers legitimately queued by successful changed resources.

A successful invocation with such skips exits 0.

When fail-fast is triggered by a failed/indeterminate resource, all resources not yet processed are marked blocked_by_fail_fast, even if they would also have an unsatisfied dependency. Fail-fast reason takes presentation precedence.

18. Handler contract

IMPLEMENTED: the handler types this version runs are service, a delayed service action; ca_trust, a delayed refresh of the system CA trust store; and command, a delayed run of one program. The rules below apply to every handler type.

They execute only if notified by a resource that:

definitely changed

succeeded

passed required verification

Multiple notifications to the same handler are deduplicated.

Handlers run in handler declaration order, never in notification order, and the first failed or indeterminate handler stops the phase (§17).

The type service (IMPLEMENTED):

Allowed actions:

restart

reload

Handler execution order:

manager synchronization if pending (§28.3)

fresh observation of the handler's service (§28.4)

restart or reload action

verification

Handler verification:

restart: service must be active after action

reload: command/action must report success and service must still be active after action

The manager synchronization that may precede a handler (systemctl daemon-reload) is a separate operation from the handler's restart or reload action. It reloads unit definitions only and never restarts or reloads the service. To apply a changed unit definition to a running process, a restart handler (or a reload handler when the unit supports ExecReload) must be notified.

A failed or indeterminate manager synchronization before a handler makes that handler failed or indeterminate without running its action; later handlers do not run.

systemctl daemon-reload is not a handler type and none is planned: the manager synchronization of §28 already performs it. A ca_trust handler is unrelated to it: it neither causes nor needs a manager reload.

The types ca_trust and command (IMPLEMENTED): see §4.3. Each runs once, in handler declaration order, after the resources that notified it; a service handler that must see the refreshed trust store is declared after the ca_trust handler.

IMPLEMENTED since v1.25.0: §74 records an owed `service`, `ca_trust` or `command` handler on the target, and the next apply makes up for it. The rest of this paragraph holds for plugin handlers, for a run without the lock of §73 and for earlier versions. UNCHANGED LIMIT: a handler is not retried and is not recorded across runs (narrowed for plugin config types by the load check of §38.19). If a run stops before the handler phase, or a handler fails, the notification is lost: the next apply finds the resource already correct and notifies nobody. The run reports the handlers that did not run (handlers_pending); the operator must perform their action by hand. This holds for every handler type. For ca_trust it means a stale trust store until someone runs the refresh by hand (update-ca-certificates on debian, update-ca-trust extract on redhat). For a command handler it means running the program by hand with the arguments of the recipe.

IMPLEMENTED (ca_trust and command): the result is the exit status of the program, not a state observation; a failed or indeterminate result stops the phase like any other handler, a program that may have started is never reported as unchanged, and nothing is rolled back.

Handlers cannot notify anything else.

If a normal resource changes and then fails verification, no handler is enqueued.
This does not imply that manual recovery is unnecessary.

A subsequent apply does not guarantee replay of notifications lost in an earlier failed invocation.

19. SSH contract

v0.1 accepts only hosts whose keys are already present in the selected known_hosts file.

There is no interactive host-key enrollment UI.

Default known_hosts source:

~/.ssh/known_hosts

An explicit CLI option may select another file.

Unknown host key => connection failure.
Changed host key => connection failure.
No insecure fallback exists.

Host-key identity is selected by the connection port:

Default port 22 uses the portless `host` known_hosts identity.

A non-default port requires the explicit `[host]:port` known_hosts identity.

A portless `host` entry must not authorize a connection to a non-default port.

An explicit matching-identity mismatch must never be bypassed by another host form.

Hashed (`|1|...`) known_hosts entries are matched against the same exact identity.

A presented key listed on any `@revoked` line of the selected file is refused.

When known_hosts already records one or more key types for the identity, those host-key algorithms are negotiated first; the presented key must still match exactly.

19.1 OpenSSH client configuration (CLI only)

For a CLI SSH target, Sinter asks the installed OpenSSH client to evaluate its configuration (`ssh -G <host>`, no connection) and inherits HostName, User, Port, IdentityFile, IdentitiesOnly, IdentityAgent, HostKeyAlias and the first UserKnownHostsFile. When a HostKeyAlias is set it replaces `host` in the known_hosts identity.

Host-key policy settings are never inherited (StrictHostKeyChecking, UpdateHostKeys, CheckHostIP, GlobalKnownHostsFile); this section never weakens §19.

A ProxyJump or ProxyCommand for the host is a connection error; Sinter never silently connects directly instead.

`--no-ssh-config` disables inheritance. When no `ssh` client is installed, built-in defaults apply.

Precedence per field: explicit CLI option > inventory host field (§19.2) > OpenSSH configuration > built-in default ($USER, 22, ~/.ssh/known_hosts, ~/.ssh/id_ed25519, id_ecdsa, id_rsa).

Private keys are never decrypted by Sinter; an encrypted key is usable only through ssh-agent.

Key selection and authentication, as implemented. The list of key files is taken whole from the first source that names any: `--identity` (repeatable, also with `--host`) replaces the inventory host's `identity_files` (§19.2), which replace the OpenSSH `IdentityFile` list; lists are never merged. Each inventory host can therefore have its own keys. For a host without `IdentityFile` the OpenSSH client reports its own default key list, so the built-in list above applies only with `--no-ssh-config` or when no `ssh` client is installed. Authentication tries ssh-agent first: agent keys whose public key matches a selected key file's `.pub` are offered first, only those with IdentitiesOnly, and `IdentityAgent none` disables the agent. Then each selected key file that exists is tried without a passphrase. An unencrypted key file therefore works directly, and a passphrase-protected key only when it is loaded in ssh-agent; Sinter never asks for or accepts a passphrase. SSH password and keyboard-interactive authentication are not supported. With `--sudo`, sudo runs non-interactively and never asks for a password (§21).

MCP target profiles never consult the OpenSSH configuration.

19.2 Inventory, host groups, recipe targets (CLI)

An inventory defines which hosts exist. It never selects a host for execution.

Inventory file (YAML, or TOML by extension), passed to plan/apply/audit with `--inventory <path>` (alias `--hosts`):

hosts:
  web01:
    address: 10.0.0.11
    user: ubuntu
  db01:
    address: 10.0.0.21
    port: 2222
groups:
  web:
    hosts: [web01]

Host fields, all optional: address (default: the host name, which may be an OpenSSH `Host` alias), port, user, known_hosts, identity_files. `groups.<name>.hosts` is a non-empty list of defined hosts without repeats. Names match `[A-Za-z0-9._-]`, start alphanumeric, at most 64 characters. Unknown fields, undefined group members, an empty host set, and parse errors are validation errors (exit 2). There are no nested groups, variables, patterns, dynamic inventory, per-host sudo, or implicit "all" group. An inventory file never carries variables: per-group and per-host variable values come from a separate variables file (§19.5), which may only refer to hosts and groups the inventory defines and never selects, adds or removes a host.

A recipe names the hosts it may run on with a top-level `targets` map:

targets:
  groups: [web]
  hosts: [db01]

The selected set is the union of the named hosts and the members of the named groups. At least one name is required. `targets` may appear only in the recipe that is run, never in an included file. `targets` has no effect without an inventory; an explicit `--host` (or localhost) keeps the single-target behavior.

Target resolution fails closed. With `--inventory`, before anything connects:

a recipe without `targets` is an error (exit 2) — an inventory never implies "all hosts";

a target name the inventory does not define is an error (exit 2);

a selection that matches no host is an error (exit 2);

every selected host (and only selected hosts) is resolved per §19.1; two selected hosts resolving to the same address and port are an error (exit 2).

`--host` and `--inventory` are mutually exclusive (exit 2).

A selector argument (§39.2, not in v1.9.0) is the one exception to the first of these rules: one plain recipe without `targets` runs on exactly the hosts the selector names. Everything else in this section still holds for it, and an inventory alone, or `--limit`, never selects a host for such a recipe.

`--limit <ITEMS>` narrows a run with `--inventory` to some of the hosts the recipes' `targets` select. It never adds a host: the hosts that run are those a recipe targets and `--limit` names. `<ITEMS>` is a comma-separated list (at most 256 items of at most 64 characters, one `--limit` option only); each item is a host name, a group name, `host:<name>`, `group:<name>`, or a pattern. A bare name that is a host and also a group is ambiguous and an error — write `host:<name>` or `group:<name>`. A pattern uses `*` (any run of characters) and `?` (one character), matches host names only, and may be written with `host:`; quote it so the shell does not expand it. There is no exclusion (`!`). `--limit` needs `--inventory` and is exit 2 with a single target (`--host` or the local host).

`--limit` fails closed, with exit 2 and before any `ssh -G`, connection or command: an empty list or item, a character outside the name rules, a name that is neither a host nor a group of the inventory, a pattern that matches no host, and an item that reaches no host any recipe's `targets` select (it would run nothing). The hosts are chosen once, by evaluating `--limit` against the target resolution and before any host is resolved; the unfiltered selection is not passed on, and `ssh -G` (which may run local commands through an OpenSSH `Match exec`), the connection and the variables of a host left out by `--limit` are never evaluated. A recipe of a bundle that no host remains for is skipped: no value from the variables file or from a host is applied to it, no model is built for running it, no execution is planned for it and no `ssh -G` runs for its hosts. It is still held to what does not depend on a variable's value: it is parsed as a document when the bundle is loaded (syntax, schema, includes, declarations, its `targets` against the inventory) and `Prepared::check_structure` freezes it with its own defaults and keeps every failure except one that may depend on what a variable holds. A field that references a declared variable and fails its static check with the defaults is left out (the field is given no value), unless it fails whatever the variables hold: the check evaluates the field once more with a neutral value of its declared type for every non-sensitive variable, trying every combination of the boolean variables the field names because a boolean can decide which side of `||` or `&&` is evaluated (`Tolerance::may_depend_on_values`), so an undeclared variable, a fact or register, a sensitive value and a variable of another type are kept, and no message is inspected. The resource's other checks, and those of the other resources, go on. What is not judged, and is made when a host runs the recipe, is only what a variable's value decides: such a field, a conflict over a path or a name that such a field takes part in (`ownership_may_depend_on_values`), and a template file a variable chooses (its body is read only when the default resolves to a file, and a failure there is not judged). A field whose literal part is invalid whatever the variable holds (`rel/{{ vars.x }}`) is not refused either: only the evaluation is judged, not the checks that follow it. Known limits of the evaluation: at most 8 boolean variables named by one field are combined (a field naming more is left undecided), and only booleans are varied, so a comparison that decides which side of `||` or `&&` is evaluated (`vars.x == "a" || vars.x`) can still be refused although another value would make it valid. Unknown resource types and fields, duplicate ids, `depends_on`/`notify` references and cycles, secret references, undeclared variables, literal fields (`owner`, `group`, `mode`, `content` with `source`, `state`, `creates` with `removes`) and conflicts between literal paths or names are kept. A freeze that runs a recipe does not use this tolerance: there the first failing check fails, as before. It is listed as skipped (text `SKIP   recipe not run: --limit leaves no host for it`, JSON `excluded_by: "limit"` on its `resolution` entry and `null` counts in a `validate` bundle document). The ban on overriding a sensitive variable still covers the variables it declares. Text output prints a `limit:` line, marks the hosts left out `SKIP excluded by --limit (matched: …)` and counts them; JSON output adds the `limit` array and `excluded_by: "limit"` on those hosts, and keeps their `reasons`. Without `--limit` the output, the checks and the order are unchanged. By design `--limit` does not cover: the duplicate-address check among the hosts that run (hosts left out are not compared); a misspelled variable name in the layer of a host left out; and the drift of the hosts left out (an `audit` that exits 0 says nothing about them). `excluded_by` is an open set of values (`"limit"`, and `"selector"` for a selector, §39.2).

19.3 Recipe bundles

A bundle lists recipes to run as one invocation:

version: 1
name: web-stack
recipes:
  - common.yaml
  - nginx.yaml

A file whose top level has `recipes` is a bundle. Paths are relative to the bundle file. Each listed recipe must exist, load, and validate; a recipe may be listed once (see nested bundles below). A bundle adds no targets: with an inventory each recipe is resolved against its own `targets` (§19.2), and a recipe without `targets` fails the whole invocation before anything runs. Without an inventory, every recipe runs, in order, on the one explicit target.

Nested bundles (released in v1.16.0; Owner decision of 2026-11-26, which replaces the rule "bundles do not nest"). An entry of `recipes` may itself be a bundle:

version: 1
name: site
recipes:
  - os                                  # a bundle directory: os/bundle.yaml
  - ../postgresql-pgdg17/bundle.yaml    # a bundle file
  - 90_backup.yaml                      # a recipe of this bundle

- Expansion. When the bundle is loaded, before an inventory is read, a host is resolved or anything is contacted, every nested bundle is expanded where it is listed, depth first in declaration order, into one flat ordered list of recipes. Everything after loading works on that list as on a flat bundle: executions are recipe-major in that order (§19.4), the plan of a bundle carries per host from one recipe to the next across sub-bundle boundaries (§49.1), partial runs and their backups (§40.8, §49.6), `--limit` and selectors, `recipe_vars` (§40.5) and the output. A nested bundle has no `targets` and no `vars` of its own, as a top bundle; nothing a parent bundle declares changes a recipe below it. With an inventory every recipe is resolved against its own `targets`.
- Paths. An entry is relative to the directory of the bundle file that lists it, as the file was reached (an absolute entry is allowed). A directory is an entry only when it is written as a name without an extension (`os`, `sub/os`: the grammar of §40.2, no `.`/`..` component) and holds exactly one `bundle.yaml`, `bundle.yml` or `bundle.toml` whose top level has `recipes` — the bundle-directory rule of §40.2, without any search; any other directory entry (`./os`, `../os`) is exit 2 and must name the bundle file. A file with a top-level `recipes` is a bundle wherever it is listed.
- Identity. Every file is identified by its canonical path (`realpath`: symbolic links, `.`, `..` and repeated separators resolved); a file that cannot be canonicalised is exit 2.
- Cycles. A bundle that is already being expanded (same canonical path) is exit 2 naming the whole chain, e.g. `bundles form a cycle: site.yaml -> os/bundle.yaml -> site.yaml`; a bundle that lists itself is the one-element case. A symbolic link or another spelling cannot hide a cycle.
- Duplicates. The same recipe reached twice anywhere in the expansion is exit 2 naming both chains (`recipe shared/x.yaml is reached twice: site.yaml -> a/bundle.yaml -> shared/x.yaml and site.yaml -> b/bundle.yaml -> shared/x.yaml`); listed twice by one bundle keeps the message `is listed more than once`. The same bundle reached through two parents (a diamond) is refused the same way. Nothing is de-duplicated silently.
- Limits. At most 8 bundle levels below the top bundle, at most 256 recipes in the whole expansion, and at most 64 entries in one bundle (this last one also applies to a flat bundle; there was no limit before). Exceeding any is exit 2 when the bundle is loaded.
- Labels. A recipe of the top bundle keeps its label, the file stem. A recipe of a nested bundle is labelled `<bundle>/<stem>`, where `<bundle>` is the nested bundle's `name` (default: its file stem; for a bundle directory, the directory's name), and deeper levels are joined with `/` (`os/net/10_hosts`). The top bundle's own name is never part of a label. A nested bundle whose default name is not a valid name (`[A-Za-z0-9._-]`, starting alphanumeric, at most 64 characters) must set `name`. Labels are shown in text output (resolution, execution headers, summaries) and are `recipe` in JSON.
- Naming a recipe (`--skip-recipe`, the recipe part of `--skip-resource recipe/id`, a `recipe_vars` key): the full label matches first; a nested bundle's full label (`--skip-recipe os`, `--skip-recipe os/net`) names every recipe below it (`--skip-recipe` only); only when neither matches does a file stem match, and then only when exactly one recipe of the run has it, so `03_package` keeps working while it is unique. A stem several recipes share is exit 2 listing their full labels; a name that is both a recipe's label and a nested bundle's label is exit 2. A resource id never contains `/`, so `--skip-resource pg/03_package/pkg` is split at its last `/`. Two recipes with the same full label (two `x.yaml` in different directories listed by one bundle) are refused as before (`rename a file to tell them apart`).
- Backups. Each recipe's backup run directory is `<run id>-<position>-<label>` with `/` and other characters outside `[A-Za-z0-9_-]` replaced by `_`; the position makes two labels that read the same once replaced two directories.
- Output. JSON keeps every key of a flat bundle and adds: in `bundle` of plan/apply/audit, `recipes` (per recipe, in run order: `recipe`, `path` relative to the top bundle's directory when the file is below it, else the canonical path, and `bundle`, the label of the nested bundle it came from or `null`); in each `resolution` entry and each `recipes` entry of `validate`, `bundle`; in `validate`, `nested_bundles` (`bundle`, `path`) when there is one. `validate` text says `ok: bundle site: 10 recipe(s) from 2 nested bundle(s)` and lists every recipe by its label.
- File rules. When the top bundle was found by name (§40.2), every nested bundle file is held to the §40.1 file rules like a member.

Tests: `src/bundle.rs` (expansion, paths, cycles, duplicates, diamond, limits, bundle directories, label matching), `src/skips.rs`, `src/main.rs` (the shipped `examples/bundles/site` planned, audited and applied on fake hosts; backup run ids), `tests/cli_multihost.rs`, `tests/cli_recipe_vars.rs`, `tests/cli_recipe_resolve.rs`, `tests/cli_skips.rs`, `tests/example_recipes.rs`. NOT VERIFIED on a real host: nothing of the expansion contacts a host, but the shipped `site` example has not been run against a real target.

19.4 Multi-target execution

Executions are (recipe, host) pairs: recipes in bundle order, hosts in name order within each recipe. They run one at a time.

plan and audit are read-only and attempt every execution.

apply fail-fast: during apply, an execution whose exit code is not 0 — for any reason: validation (2), connection or capability (3), plan (4), backup or apply failure (5), indeterminate outcome (6) — stops the sequence. The failed execution keeps its own result or error. Every later execution, whether a later host of the same recipe or any execution of a later recipe, is reported as not run with the name of the failed execution as its reason: it is never contacted, and neither its backups nor its resources run. Executions completed before the failure keep their results; nothing is rolled back.

The invocation exit code is the most severe exit code among executions that ran, in the order 6, 5, 4, 3, 2, 7, 8, 0 (8 only from a strict audit, §33); not-run executions contribute none. A partial failure never exits 0. The summary counts executions that exited 0, exited non-zero, and were not run.

Text output shows the target resolution (MATCH with reasons / SKIP per host and recipe) before running and an execution summary after (`plan` and `apply` from v1.24.0: with `-d`; without it only recipes that run on no host and executions that failed or did not run, §72.5a). JSON output is one document for the invocation with the resolution and, per execution, the recipe, the target identity (inventory name, address, port, user), status, exit code, the single-target document or error, and an execution-level backup record (§4.12): null when the recipe declares no backup or in audit; otherwise its status (planned, completed, failed, not_started, not_run) with run id, run directory and per-path entries — never content.

`validate` accepts every target option and ignores it; it reads no inventory and no variables file — except with `--vars-file`, when it runs the static gate of §19.5 (and then reads the variables file and, with `--inventory`, the inventory) and still contacts no host. With `--vars-file` and `--inventory`, `--limit` narrows that check to the selected hosts exactly as it does for `plan`; the success output adds `limit` and `variables.targeted_executions` (JSON) or a line `ok: --limit … selects N of M execution(s)` (text). An explicit `--limit` is checked by `validate` with or without `--vars-file`: without a variables file `validate` reads the inventory, resolves each recipe's `targets` and evaluates `--limit` as `plan` does before it connects (a bad `--limit`, a broken inventory, a recipe without `targets` and `--host` with `--inventory` are exit 2), resolves no variable beyond loading the recipes some host runs, and contacts nothing. Without `--limit` or a selector (§39.2), `validate` reads no inventory and ignores the other target options.

19.5 Variables files (common, group and host variables)

A variables file gives recipe variables (§7.3) other values for a run, in common, per inventory group, and per host. It is passed to plan/apply/audit — and to validate, which then runs the static gate below without contacting any host — with `--vars-file <path>` (relative to the current directory, like `--inventory`). Without `--vars-file` nothing in this section applies and every behavior, output and error is exactly as before.

version: 1
vars:                 # common: every host
  app_port: 8080
groups:               # inventory group names
  web:
    app_port: 8081
hosts:                # inventory host names (--host: the --host string; local target: localhost)
  web01:
    app_root: /srv/web01

File. A regular file of at most 1 MiB, UTF-8, YAML (`.yaml`, `.yml`) or TOML (`.toml`) by extension; any other extension is an error. The top level allows exactly `version` (required, 1), `vars`, `groups` and `hosts`; each layer is a map of variable name to value; `groups` and `hosts` map a name (§19.2 name rules) to such a map. Variable names are `[A-Za-z0-9_]`, 1–128 characters. Values are literals (§7.3): never null, never interpolated (`{{ … }}` is plain text). Unknown keys are errors; nothing is ignored. There is one variables file per invocation.

Overrides. Every variable the file names must be declared by at least one recipe of the invocation (the recipe, or any recipe of the bundle, includes included). For every recipe that declares it, the value must have the type of the declared default (string, integer, float, boolean, list, map; integer and float are distinct), and a variable declared `sensitive: true` cannot be overridden at all. A recipe that does not declare a name is not affected by it; recipes of a bundle that declare the same name receive the same value. Before v1.18.0 a bundle had no variables of its own and there was no command-line variable layer; since v1.18.0 V1 a bundle may give defaults and `--var` gives single values, both described with environments in §19.6.

Precedence, lowest to highest: the recipe default, `vars` (common), `groups`, `hosts.<name>`. The group layer of a host is every inventory group that contains the host, independent of which `targets` selected it. Group order never decides anything: when two of the host's groups give the same variable different values (type and value compared), it is an error for every host the run selects unless `hosts.<name>` sets that variable.

Modes. With `--inventory`, every `groups` key and every `hosts` key must name an inventory group or host (checked even for hosts no recipe selects), and a host's name is its inventory name. With `--host <H>` or on the local target there is no group membership: a non-empty `groups` layer is an error (a one-host inventory gives a single host its groups), `vars` applies, and `hosts.<H>` applies where `<H>` is the `--host` string (`localhost` for the local target); other `hosts` entries are ignored. Tunnel apply has rules of its own (§24.6, variables files through the tunnel); these modes are unchanged by them.

Scope of the checks with `--limit`. Without `--limit` every check above covers every layer, as before. With `--limit`, what is structure stays global and is checked for the whole file and inventory: the file's syntax and schema, the inventory, that every `groups` and `hosts` key names an inventory group or host, the common layer, the single-target `groups` rule, and the ban on overriding a sensitive variable in any layer (a value for a host that does not run is still a value in the file, so a sensitive variable is refused wherever it appears). What is specific to a host is checked only for the hosts that run: the types and names of that host's own layer and of the layers of the groups it belongs to, the group conflicts that affect it, and its frozen model. A wrong value that only an unselected host or a group of unselected hosts would receive does not stop the run, and nothing about those hosts is contacted either way.

Per-host models. Every (recipe, host) execution is frozen (static target identifiers §4.9, conflicting ownership §4.11, template and secret-reference checks, the recipe-wide env merge) with its own variable values, from the recipe as loaded; nothing evaluated for one host is reused for another, except that executions of one recipe with identical overrides may share one frozen model. With a variables file, a recipe's default values are frozen only for executions that override nothing, so a placeholder default that would fail static validation is accepted when every execution overrides it. Variables files resolve before anything connects; identifiers still never depend on facts or registers (§36).

Static gate. Before anything connects, in this order: every recipe is loaded; the inventory is loaded; the variables file is read; targets are resolved; the file is checked against the recipes, the inventory and the mode; every execution's model is frozen. The checks of the file run in stages, and a stage runs only when every earlier stage found nothing: (1) a file that cannot be read, is not a regular file of at most 1 MiB with a supported extension, is not UTF-8 or does not parse is one problem and stops at once; (2) every schema problem is collected and all are listed; (3) every override problem (names, types, sensitivity, layers against the inventory and the mode, group conflicts) is collected; (4) every execution is frozen and the first static failure of each is collected, identical messages being reported once with their hosts. Stages 3 and 4 each list at most 50 problems, then a count of the rest. One problem anywhere is exit 2 for plan, audit and apply alike, and then no `ssh -G` runs, no host is contacted and no local executor starts. Binding each frozen model to the (recipe, host) execution it was frozen for is an internal consistency check, not a check of the file: with an inventory it runs after the selected hosts are resolved (§19.1), which may run the local `ssh -G`, and before any execution connects; a mismatch is exit 2 and no host is contacted. Only when every execution of every host passes does target resolution (§19.1) and execution (§19.4) begin. Runtime failures — expressions over facts or registers, template rendering, secret decryption, connection, privilege, the target's own state — remain per execution, and apply stays fail-fast without rollback (§19.4). With `--vars-file`, a freeze-time error of a recipe (for example a duplicate resource id) is reported after every recipe, the inventory and the variables file have loaded, so it can follow a later recipe's parse error; without `--vars-file` the order is unchanged.

validate. `validate <recipe> --vars-file <path>` runs exactly the static gate above, by the same code: the recipes are loaded unfrozen, the inventory (only with `--inventory`) and the variables file are read, targets are resolved, and every (recipe, host) execution is checked and frozen with its own values. `--host` and `--inventory` stay mutually exclusive (exit 2) in this form; without `--vars-file` `validate` ignores every target option as before. Without an inventory the target is the `--host` string, or `localhost`. It then stops: no `ssh -G` runs, no host is contacted, nothing is written. The problems, their order and their exit code (2) are those of plan, apply and audit, and none carries a value from the file. What `validate` does not check, because it needs `ssh -G` or a connection or happens only while running, is: how OpenSSH resolves the `--host` address, two inventory hosts resolving to one address, ProxyJump/ProxyCommand, `USER` or `HOME` not being set (`--user is required when USER is not set`, `HOME is not set`), and the runtime failures listed above. On success it prints the usual document plus `ok: variables file <path> checked: N execution(s)` (text) or a `variables` object with `file` and `executions` (JSON); its warnings cover every checked execution, each listed once, at most 50 per recipe (`warnings_omitted` counts the rest). Because a recipe's default values are used only by executions that override nothing, a default that fails on its own is accepted by `validate --vars-file` when every execution overrides it, as in plan; `validate` without `--vars-file` still reports it.

Diagnostics never contain a value from the variables file, nor any part of one. A syntax error is reported with a fixed description, the file and, when the parser provides a position, the line and column (a TOML syntax error without one is reported without a position); invalid UTF-8 is reported with the line and column where it starts; a structural YAML problem found after parsing (duplicate key, anchor, alias, merge key, unsupported tag, out-of-range number, several documents) or a TOML datetime or non-finite number is reported with a fixed description and no position. A YAML core tag written with the default `!!` handle on a node of its kind is accepted (`!!str`, `!!int`, `!!float`, `!!bool` or `!!null` on a scalar, `!!seq` on a sequence, `!!map` on a mapping); any other tag, a core tag on another kind of node and a value its tag does not accept are unsupported. Schema and override errors name only the layer, group, host, variable, recipe and types, besides metadata that is never a value from the file: the variables file's path, the inventory's path (for a group or host it does not define) and, for a file that cannot be read, the operating system's error text; an unknown top-level key, and a key that is not a valid variable, group or host name, is never shown. Keys in name positions that are valid names are shown as names (for example an undeclared variable), so a value must never be written as a key. A static check that fails on a field whose value references a variable supplied by the file is reported by resource id and type, the field and check (with the other resource for an ownership conflict), and the variables with their layers, and states that the value is withheld; its original message is not used. Whether a check depends on such a variable is decided from the recipe (which fields reference which overridden variables) and from the stage of the check, never by reading the error text. A check that evaluates no value (field names, enumerations, literal syntax, references between resources) keeps its message; a check that is not attributed to a field is treated as depending on every overridden variable the resource references.

Secrets. A variables file is plaintext and is not a place for secrets; it cannot override a sensitive variable, and it never changes how encrypted secret references (`content: { secret: … }` and the like) are confined, opened or redacted. A value that passes the checks is an ordinary non-sensitive value: like any non-sensitive recipe variable it appears in plan diffs, run results, identifiers and runtime messages. `sensitive: false` declares that a value may be displayed; it does not make a value safe to display. Template bodies and secret files are read when each model is frozen and again at run time, as without a variables file.

19.6 Environments, command-line and bundle variables, provenance and the resolved-variables digest (v1.18.0 V1)

Environments. A project file (§40.1) may declare the environments of its recipes:

```yaml
environments:
  dir: ./environments          # default ./environments
  names: [dev, stg, prod]      # closed list, at most 64
  common: common               # optional: environments/common.yaml is the base of every environment
  bind:                        # required for every name
    dev:  { inventory: ./inventories/dev.yaml }
    stg:  { inventory: ./inventories/stg.yaml }
    prod: { inventory: ./inventories/prod.yaml }
```

An environment file is a variables file of §19.5 (`version`, `vars`, `groups`, `hosts`); for each stem exactly one of `<stem>.yaml`, `.yml`, `.toml` must exist in `dir` and is held to the §40.1 file rules. Names are 1–64 characters of `A-Z a-z 0-9 _ -`, starting with a letter or digit; `common` is not a name; unknown fields are exit 2. Every name needs `bind.<name>.inventory` (`environment_unbound` when the project file is loaded); a bind for a name not listed is `environment_unknown`. `environments` and the top-level `inventory` exclude each other. A list of inventories per environment is not supported.

`--env <name>` (plan, apply, audit, validate, `vars explain`), fail closed:
- With `environments`, `--env` is required (`environment_required`): there is no default environment and nothing falls back to one; only the named environment's file and the common file are read.
- A name not listed is `environment_unknown`; `--env` without `environments`, or with `--no-config`, is `environment_not_configured`.
- The environment selects its bound inventory. `--inventory` naming another file is `environment_inventory_mismatch`; naming the bound file is accepted. `--host` is `environment_host_refused`. A selector names hosts of the bound inventory, and the implicit-apply rule of §40.4 applies.
- Recipes of a project without `environments` are not affected: no `--env` is asked for.

Precedence, lowest to highest: the recipe default; a bundle's `vars` (inner bundle first, the outermost bundle strongest); the files, in the order environment common, environment, project `vars_files` (or the recipe's `recipe_vars` files), `--vars-file`, each with the layers of §19.5 (`vars` < `groups` < `hosts`, a later file wins inside a layer); `--var`. Values are replaced whole; lists and maps are never merged; types must match the declaration exactly. Environment files are the base of every recipe and may be combined with `recipe_vars` (OD-V3); their names are then checked once against every recipe of the run.

Environment values cannot be shadowed by a later file (OD-V8, option b+). A value an environment file gives that any later file (project `vars_files`, `recipe_vars`, `--vars-file`) overrides for a host, in any layer, is exit 2 `environment_value_shadowed`, naming the files and layers and no value. The environment's own file may override the common file, and `--var` may override any file. A per-host value is written in the environment file's own `hosts`.

The built-in `vars.environment` (OD-V2, OD-V9) holds the `--env` name: read-only, declared by no one, a string, layer `environment (--env)`. The name `environment` is reserved with or without environments: a recipe declaring it is `reserved_variable_name` at load; a variables or environment file or `--var` giving it is `environment_reserved` (a bundle cannot give it, since no recipe declares it). Without `--env`, `vars.environment` is Absent: `defined(vars.environment)` is false and `vars.environment ?? "x"` gives the default; read unguarded it is `absent_unguarded`: before contact in a field frozen before contact (such as `path`), and when the resource is evaluated in a field evaluated at run time (such as `content`), as for any absent variable (E0).

`--var NAME=VALUE` (repeatable): one YAML flow literal read by the quiet parser of the variables files (no value in any diagnostic). The type must equal the declaration (`--var port=8080` is an integer, `--var 'name="8080"'` a string; no conversion); null and the empty value are refused. A name no recipe of the run declares is exit 2 whatever `strict_vars` says; a sensitive variable and `environment` are refused; at most 64 options and 64 KiB per value; a name given twice is refused. The value never appears in a diagnostic or in the `variables` JSON; there is nothing like it through the tunnel.

Bundle variables. A bundle may hold `vars: {name: value}` (at most 1024): defaults for variables that a recipe of that bundle's subtree declares (a bundle declares nothing; an undeclared name, a type different from the declaration and a sensitive variable are exit 2). A bundle without `vars` behaves as before.

Provenance. Every variable of every execution carries its layer (`recipe default`, `bundle <label>`, `vars`, `groups.<g>`, `hosts.<h>`, `command line`, `environment (--env)`), its file and that file's SHA-256, and the layers it overrides (labels and files only, never values). `sinter vars explain <recipe|bundle> [selector] [--env <e>] [--var …] [--vars-file …] [--format json]` runs the static gate of plan and shows, per execution, each variable's final value (`<redacted>` for a sensitive one), type, layer, file with SHA-256 and overridden layers; nothing is contacted and ssh is not run.

Resolved-variables digest. Per execution, `resolved_vars_digest` is the SHA-256 of the canonical object `{schema: "sinter-resolved-vars/1", environment, recipe, host, vars: [{name, type, sensitive, layer, file_sha256, value | value_hmac | null}]}` (sorted by name). A sensitive value is left out (`null`): in this version a sensitive variable can only hold its recipe default, which the recipe text binds; local approvals use `value_hmac` with the controller key instead (§43.4). The digest of a run is the SHA-256 of `{schema: "sinter-resolved-vars-run/1", environment, executions: [{recipe, host, digest}]}` in run order. It is computed from the models that run, so it covers exactly the values applied.

The unkeyed digest is not a protection of values: a non-sensitive value with few possibilities (a port, `true`/`false`, an environment name, a short `--var` value) can be guessed from it by trying candidates. Non-sensitive values are shown by plan diffs and `vars explain` anyway; only the keyed form (local approvals) resists guessing (AUDIT-V1 L-4).

Output. With `--env`, `--var` or `--expect-vars-digest`, plan, apply, audit and validate print `vars: environment <e>, <n> variable(s), digest sha256:<run digest>` before anything connects and add `variables` to the JSON (`environment`, `resolved_vars_digest`, `variable_count`, and per execution `recipe`, `host`, `resolved_vars_digest` and the provenance entries without values); the text shows `environment: <e> (--env)`, the environment files and the bound inventory, and `resolved.environment` names them. Without these options the output is unchanged. `--expect-vars-digest <hex>` stops the run before contact with `vars_digest_mismatch` when the run digest differs.

The terminal has no run record beyond the command's output; the tunnel's runs (§24.6) keep the request with its environment.

20. Remote argv contract

command represents program + argv, not a shell command string.

Remote execution must preserve exact argv values without unintended shell evaluation.

Limited exception (FS-2, §23.5). The staging, publication and cleanup of a file or a link run as steps of one fixed shell script that is a constant of the Sinter binary (`src/fsstage.sh`, run as `sh -c <script> sh <operation> <arguments…>`). It is the only shell script Sinter sends to a target. The text is never built at run time, never extended, and is not a way to run a recipe's shell: every value reaches it as an argument, so no value can become shell syntax. A test pins the SHA-256 of the script, and the command log names it by that digest instead of repeating it. Nothing else in Sinter uses a shell string; this exception does not widen the argv contract anywhere else.

The same limited exception covers, with the same rules (constant text, SHA-256 pinned by a test, logged by digest, every value an argument), the backup-tree script `src/fsbackup.sh` (§40.7), since v1.23.0 the backup-directory script `src/fsdedup.sh` (§40.12), since v1.24.0 the check-and-replace script of sudoers and sshd_config files `src/fsaccess.sh` (§40.14), since v1.25.0 the script of owed handlers `src/owed.sh` (§74), and, since v1.18.0 P2 (Owner decision OD-P11), the validation-tree script `src/fsvtree.sh` (§38.18): `make`, `put` and `discard` of the private staged tree a plugin validator checks. It never renames anything to a live name, never publishes, never follows a symbolic link and never reads a file (its only input is `put`'s standard input). Since v1.25.0 the exception also covers `src/applylock.sh` (§73), which holds the lock of an apply; it is the only one that stays for the whole run, and it is not in the command log. No other script is added. Two shell parts are shared by several of these scripts, inside the SHA-256 of each: `src/fslabel.sh` (labels) and `src/ondisk.sh` (what waits for the disk, §24.6a).

The implementation may choose its encoding mechanism internally.

Acceptance tests must include:

empty argument

spaces

single quote

double quote

newline

$()

semicolon

leading hyphen

Unicode

NUL bytes are rejected during validation/runtime value construction.

program must be an absolute path in v0.1.

21. sudo contract

v0.1 supports root escalation only.

Privilege escalation is enabled only by the invocation-level CLI flag:

--sudo

Without --sudo, every target-side resource observation, mutation, verification, command, and handler runs as the connected/local target execution user. Sinter never retries a permission failure with sudo.

With --sudo, every target-side resource observation, mutation, verification, command, and handler runs with effective UID 0 through the root privilege boundary using non-interactive sudo -n.

Sinter asks sudo for root explicitly: every wrapped command is sent as `sudo -n -u root -- …`, over SSH and locally alike (a target user that is already root is not wrapped; see below). Without -u root, sudo runs a command as the sudoers `runas_default` user, which is root only by default; a site that sets another user would make every command run as that user while Sinter treats the run as root. With -u root, sudo either runs the command as root or refuses it; a refusal is never turned into running the requested operation as another user, and nothing is retried through sudo (the only command that can follow a failed first command is the read-only diagnostic described below, run without sudo as the connected user only to word the error; the run still stops). A refusal of the first command (the connect probe) is reported at connect (see below) and nothing is applied. A rule that allows root for some commands only is refused at connect when it does not allow that first command; when it does, a later command that the rule does not allow fails like any other command failure. The user's sudoers rule must therefore allow running commands as root. Checked on real hosts (Ubuntu 24.04 with sudo 1.9.15p5, Rocky Linux 10.2 and 9.8 with sudo 1.9.17p2, Ubuntu 26.04 with sudo-rs 0.2.13; the sudo command line on all four, Sinter itself on all but Rocky Linux 9.8): a NOPASSWD rule with `(root)`, `(ALL)`, `(ALL:ALL)` or `(#0)`, or with no Runas_Spec when `runas_default` is root (its default), runs the command as root; `(ALL) NOPASSWD: ALL` did so also with `targetpw` or with `rootpw` set (the other forms were not combined with them). When `runas_default` is another user (sudo 1.9; the visudo of sudo-rs 0.2.13 rejects `runas_default` as an unknown setting), a rule with `(ALL)` is not refused and the command runs as root; a rule that allows only another user, or a rule with no Runas_Spec, is refused. Other sudo versions, other sudoers features (such as `!authenticate`, `requiretty` or LDAP sudoers) and other locales were not checked, and nothing is claimed for them. What Sinter guarantees is the request it makes (the argument vector); it does not measure the effective uid of a wrapped command, and the --sudo flag by itself is not a measurement of any uid. Only the connected user's uid is measured, without sudo, to learn whether there is anything for --sudo to add (next paragraphs).

This rule applies even when a particular operation would not otherwise require root privilege. For example, a command resource executing /usr/bin/id -u under --sudo must observe effective UID 0.

Controller-side work remains under the controller process identity. In particular, parsing, include loading, local source-file reading, template rendering, planning logic, and output rendering are not made root merely because the target invocation uses --sudo.

A target user that is already root (effective UID 0 on the target, learned from the target and never from the controller) is already the identity --sudo asks for. Sinter then runs every target-side operation directly, without sudo and without needing a sudo executable, under exactly the same environment and working directory contract, whether or not --sudo was given. --sudo is accepted there and changes nothing else; in particular the backup store location follows the flag as before. Conversely, whether an operation needs root (for example user password_hash) is decided by the effective identity of the target operations, not by the flag: it holds for a root login and for --sudo.

There is no per-resource sudo field, automatic privilege escalation, or permission-denied escalation in v0.1, and no mixed target execution identity except the one case of §23.2: for a managed filesystem path inside an unprivileged account's directory tree, Sinter's own file operations on that path run as that account (never commands, handlers, packages, services or any other resource kind), and never as anyone with more privilege than the invocation. The only thing Sinter reads about the target user's privilege is its effective user id, once per invocation, and only to know whether --sudo has anything to add; it never selects, probes for or changes a privilege.

When the first command through the sudo -n wrapper fails, Sinter names a cause only when sudo's own sentence names it: sudo not installed, sudo asking for a password, or sudoers refusing the user. On the hosts checked, sudo 1.9 under `-n` says "a password is required" for a rule that needs a password and also for a user without a rule, for a rule that allows only another user or only other commands, and for a rule without a Runas_Spec under a non-root `runas_default`; sudo-rs says "interactive authentication is required" for a rule that needs a password and words the cases tried (no rule, a rule for another user only, a rule for other commands only) as a refusal (`I'm sorry <user>. I'm afraid I can't do that`). The classic refusal wording (such as "is not allowed to execute" or "is not in the sudoers file") is recognized too but was not seen under `-n` on those hosts. The mere presence of stderr, or its absence, names nothing, because that command failing on its own looks the same as the wrapper failing. For any other failure that completed, Sinter runs one diagnostic without sudo, only on this failure path: the same read check as the plain target user. If the user can read the file, the failure lies in running through sudo and its cause is reported as not identified, with no statement about the operating system; if the user cannot read it either, it is reported as an unreadable /etc/os-release; any other answer is reported as not settled. A command that did not complete is reported as that. The diagnostic is not a retry through sudo: it uses no privilege and asks for no password. What a command wrote to stderr is never copied into a message; only the exit status or signal is. Sinter never asks for a password and never retries.

plan may note, on a planned change, that it needs root when the target user is not root and --sudo was not given (a package, user or group change; creating, replacing or removing an entry in a directory the target user cannot write). The note is information only: it adds no status, field or exit code, runs no command beyond the observations plan already makes, and is omitted whenever the fact is not certain.

Privileged target operations use non-interactive sudo, asked for root explicitly (sudo -n -u root).

No TTY-dependent password prompt is supported.

The environment contract is:

command resources use only the fixed baseline environment defined in §10.6 plus explicit non-reserved recipe env

controller, SSH-session, sudo, login-shell, and arbitrary target-user environment variables are not inherited

Sinter does not depend on caller PATH for privileged executable identity where a fixed absolute program is required

cwd follows the deterministic §10.6 rule

recipes must not assume arbitrary caller shell initialization

Failure to obtain root privilege is a hard error before privileged mutation.

22. Timeout contract

Every remote or command operation is bounded.

Command default timeout: 300 seconds.

If timeout occurs after remote dispatch and Sinter cannot prove the remote operation did not execute:

execution = indeterminate

Sinter stops and does not retry.

Terminating the local SSH client process is not treated as proof that the remote process stopped.

Captured stdout and stderr each have a fixed v0.1 maximum of 1 MiB.

23. Filesystem trust boundary

Sinter v0.1 applies a parent-path trust check to every managed filesystem mutation, privileged or unprivileged.

Trusted principals are:

root

for a non-sudo invocation, the target execution user

Every parent path component must be demonstrably non-writable by principals outside that trusted set under effective Unix permission/ACL semantics available on the reference platform.

For a --sudo invocation, root is the only trusted principal for privileged publication paths.

If Sinter cannot inspect effective writability or security metadata needed to establish this property, the operation is rejected before mutation. "Could not inspect" is never treated as "not present" or "safe".

Sinter does not claim safety against a hostile root administrator.

Parent symlinks are rejected for all managed filesystem mutation paths in v0.1.

One kind of directory that others can write is accepted as a parent: a shared directory (§23.4), the sticky directory owned by a trusted principal such as /tmp and /var/tmp. A directory that others can write without the sticky bit, or that another account owns, is still refused. A recipe can list a directory that others can write without the sticky bit in `allow_writable_parents`; it is then accepted as the direct parent of a `file`, `template` or `file_merge` run as root, for publishing or removing a whole file only, and audit observes a path below any such direct parent without following links (§63).

The final path component is inspected without following an unexpected symlink.

These checks apply to:

read

create

replace

chmod

chown

delete

link manipulation

23.2 Another account's directory tree

The rule above refuses a parent owned by an account that is neither root nor, for a non-sudo invocation, the target execution user. For an invocation that is root (a root login, or --sudo) Sinter supports exactly one extension, so that a recipe such as a directory /home/mogemoge/page owned by mogemoge needs no option and no --sudo:

The path is inside the tree of account U when the first untrusted ancestor D of the path is a directory owned by an unprivileged uid U (not 0), every ancestor above D is trusted by the rule of §23 (a shared directory of §23.4 above D counts as trusted: D may be an entry of /tmp, in which case the rule for such a D below applies), D is not group- or other-writable and carries no extended access metadata, no shared directory lies below D, and no ancestor below D is a symlink or is owned by a third uid.

Inside the tree of U, every file operation Sinter performs on the path after the parent walk (observing, creating, writing, renaming, chown, chmod, removing) runs as U: real, effective and saved uid and gid are U's, supplementary groups are U's, capabilities are dropped and no_new_privs is set (setpriv from util-linux; if it is missing the operation fails, nothing is done as root instead). U's primary group is taken from the account database, never from the group of D. A hostile U can therefore redirect Sinter only to what U can already write itself.

Because the operations run as U, only entries owned by U are supported in the tree: a new entry without a recipe owner belongs to U (except in a tree directly inside a shared directory, where an `owner` is required: see below) and its group is U's primary group; an owner other than U, or an existing entry owned by someone else that would have to be preserved, is refused in plan and in apply with the same reason, and nothing is handed to another uid. An account without an entry in the account database and a second foreign owner below D are refused; a backup of a path in such a tree is refused except for the regular file of §40.7. A non-root invocation is not changed: its trusted principals remain root and the target execution user.

A tree directly inside a shared directory (FS-3 C-1). When D is itself an entry of a shared directory (§23.4: /tmp, /var/tmp), any local account could have made D before the recipe's author did, and nothing says it is the directory the recipe means. What Sinter wrote there would belong to U, and U could read it and replace it afterwards; with `owner` left out the recipe gives nothing to compare U with. Sinter therefore manages an entry in such a tree only when the recipe sets `owner`: an entry that would be created, replaced or changed (a file or template, its content or its metadata; a directory, new or with changed metadata) without an `owner` is refused in plan and in apply with the same reason, before anything is written, even when the entry already exists and belongs to U (U may have made it too). An `owner` other than U is refused as above, so a squatted directory is refused for any owner but its own account's; with `owner` equal to U the operation runs as U as above. The check is made where a change is decided with the owner the recipe asked for: an entry that already matches is not a write and is not refused, and audit, which never writes and does not manage an owner that is not named, is unchanged. A link and `state: absent` carry no content and have no owner: they run as U as before. The refusal says how to proceed: make the directory with a directory resource (it is then root's, and a directory another account made first is refused as a directory by the entry gate, §23.4), or use a root-owned location such as /opt or /srv. A sensitive resource's refusal names neither the path nor a uid. Paths below /home/<user> and below any other directory that is not an entry of a shared directory are not affected.

Observation follows the same order in plan, apply and audit. The parent walk is the first thing done for a path and is always the invocation's own: it reads only the ancestors, never the path. A path is observed (its type and metadata, a link's target, a content digest) only through a parent chain the walk accepted, and inside the tree of U that observation is done as U like every other operation there. So nothing of a path that another account controls is ever read as the invocation, and nothing only the invocation could read can be reached through it. When the parent chain does not exist yet, the path is absent (nothing was read), so a directory planned earlier still lets a file below it plan as a creation. When the walk refuses the parent, nothing at the path is observed, whether or not a change would be needed: plan reports the refusal apply would give, or leaves the resource Unknown, with that reason, when an earlier planned change could alter what the walk saw; audit reports an observation error (never drift) and reads nothing behind the refused parent. Paths in one directory share one walk until something is mutated. Each resource starts as the invocation's own identity again. This does not apply to the guard paths (`creates`, `removes`) of a command resource, which are not managed paths and are still read as the invocation.

23.3 Explicit trust exception (DEFERRED / NOT IMPLEMENTED)

Status: DEFERRED / NOT IMPLEMENTED. Nothing in this section is part of the contract, the parser, the CLI or the engine, and no syntax is reserved.

Principle. Sinter does not ask for options to do what Linux lets an account do safely. Ordinary operations in an unprivileged account's tree (§23.2) and in sticky shared directories such as /tmp and /var/tmp are to work without any exception, apart from the owner a tree directly inside a shared directory needs (§23.2, FS-3 C-1). A future, explicit exception is considered only for a legitimate operation that Sinter's conservative safety decision still refuses on a host the operator administers.

Candidate notation (undecided, not a specification, not a YAML or parser form): a single line such as `trusted: on`.

Requirements for such a mechanism, if it is ever built:

- one line for the operator, without describing parent directories, owners or operation kinds; the detailed verification stays inside Sinter;
- not needed for ordinary operations;
- not an unconditional force: Linux permissions, symlink attack protection, time-of-check/time-of-use protection and path boundaries stay in force; which refusal conditions may be relaxed is decided when it is designed;
- independent of the authority to run a recipe and of authorization of external callers such as MCP.

Timing. Not now. FS-2 (§23.4) is done; first the dependency items are fixed. Only if refusals remain that ordinary fixes cannot resolve is the need reassessed; if there is no need, it is not implemented.

23.4 Shared directories

A shared directory is a directory that a trusted principal owns (root; for a non-sudo invocation also the target execution user), that has the sticky bit, and that group or others can write: /tmp, /var/tmp, /dev/shm. It is accepted as a parent without any option, and the properties are judged, not the path. It is not accepted inside another account's tree (§23.2), when another account owns it, or when the sticky bit is missing.

What the sticky bit guarantees is only that an account cannot remove or rename an entry it does not own. An entry owned by a trusted principal therefore cannot be replaced by anyone else. It does not restrict creation (any account can take a name first), it does not make the content of another account's entry safe to read, and it does not stop an account from linking a file it cannot read into the directory when the kernel allows that. Sinter relies on nothing else: not on protected_symlinks, protected_hardlinks or protected_regular.

Entry gate. When the direct parent of a managed path is a shared directory, the entry itself is judged first, by lstat (a final symlink is never followed), in plan, apply, audit and backup:

an absent entry passes;

an entry owned by anyone but a trusted principal is refused, whatever its type: it is not read, changed or removed, and a `state: absent` does not remove it;

a regular file with more than one hard link is refused: the other name may lead to a file nobody should read through this path.

The observation of the entry itself (type, owner, mode, size) is that gate lstat, not a second one: what plan and audit report about an entry directly in a shared directory is the metadata of the entry the gate judged, never of one that appeared after it. A read of its content or link text runs the gate again first, and is not made at all for an entry that was absent when the gate looked. Before a change or a removal, apply looks at the entry once more and refuses, as drift, if it is not the object that was observed (another inode, owner or type).

The refusal is the same in plan (exit 4, or Unknown when an earlier planned change could alter the path), apply (failed, nothing touched) and audit (an observation error, never drift); a sensitive resource names neither the path nor the uid. A file with more than one hard link stays refused, and the message says how to find the other names. The gate applies only to the entry directly in a shared directory: below a directory of another account the operations run as that account (§23.2) and the gate does not apply. The directory of another account itself, as the managed path, is refused by the gate; the paths below it can be managed when the recipe sets `owner` (§23.2, FS-3 C-1: the directory may be one that account made before the author did).

Ownership. In a shared directory Sinter manages only entries owned by a trusted principal. A recipe that asks for any other `owner` there is refused in plan and apply with the same reason, because the entry would be refused on the next run. (Below a directory of another account the rule of §23.2 applies instead.) `group` is not restricted.

Publication. A new file or template in a shared directory is published exclusively: the content, owner, mode and extended attributes are fixed on a private staging file, which is then hard-linked at the final path (`ln -T`, link(2)). The link fails with EEXIST if anything is there, and nothing is replaced, followed or fallen back to: a name another account took first leaves that entry untouched and the resource fails. The staging directory is made, proven, filled, published from and removed by the steps of the fixed staging script (§23.5), not by commands that name it again. An existing entry of a trusted principal is replaced by a rename, which is safe because nobody else can replace it. A new link is created with `ln -sT`, a new directory with mkdir, both of which fail on an existing name and never create anything inside a directory the name points to. A file system without hard links cannot create files in a shared directory.

SELinux and file systems. The staging directory is made inside the shared directory, so staging and final path are on the same file system (checked before anything is written) and link(2) needs nothing else. A new file gets the SELinux type of the policy before it is published (§23.6, v1.25.0); the context of a file that is replaced is copied to the replacement as before (§24.3), and a hard link keeps the context of its inode. Sinter relabels no existing object.

Backup. A file or a link directly in a shared directory is backed up after the gate, as any other path. A directory directly in a shared directory is refused before anything is read or made for it: the gate judges the directory only, and the recursive copy would read, as root, what other accounts put below it. A directory anywhere else is backed up as before.

Concurrency that this does not cover: a process with CAP_FOWNER (root) that removes the entry between a check and the operation, at the moment another account takes the name. Sinter does not defend against a hostile root.

23.5 Staging, publication and cleanup script (FS-2, I4/I5)

Why. Staging a file in a directory that others can write, with separate commands that each name the staging directory again (`mktemp`, `chown`, `chmod`, `dd`, `mv`, `rm`, `rmdir`), lets another account swap the name between two commands, so a later command works on something the first did not make. Measured on a real host this succeeds (a separate-command sequence redirected 114 of 1500 runs, `find -execdir` 161 of 1500). It is the same cause everywhere the staging name is used again, and it is closed only by one process that opens the directory once and keeps working on the open directory. That process is the fixed script of §20.

Steps. `stage <dir> <dir-id|-> <mode> <uid> <gid> [xattr-name xattr-value…]` (content on standard input), `fetch <dir> <dir-id|-> <mode> <uid> <gid> <url> <sha256> <max-bytes> <seconds> [xattr-name xattr-value…]` (v1.25.0: the content comes from `/usr/bin/curl` over https through a pipe, never more than `max-bytes`, and stays only when its SHA-256 is `sha256`; exit 6 otherwise) and `stagelink <dir> <dir-id|-> <target>` make the staging directory `.sinter-stage.XXXXXXXX` in `<dir>`, prove it is Sinter's own before anything is written, fill it, and leave it in place, answering `<name> <group> <dir-id> <payload-id>`. `publish <new|replace> <file|link> <dir> <dir-id|-> <name> <group> <dir-id> <payload-id> <base>` proves the directory again, gives the payload the final name `<base>` in the pinned `<dir>` (`new`: `ln -T`, which fails with EEXIST and replaces nothing; `replace`: `mv -T -f`), and removes the staging directory. `discard <dir> <dir-id|-> <name> <group> <dir-id>` proves the directory and removes it without publishing. `<dir>` is opened once as file descriptor 4 and the staging directory once as descriptor 5; the final name is `/proc/self/fd/4/<base>` and every other name is relative to the staging directory that was entered. No step resolves the staging name again as a path.

Identity of the staging directory. As root it is the random group G (3.0e9 to 4.0e9) the directory was created with (`setpriv --regid G --clear-groups mktemp -d`): the kernel gives it that group at creation and no other directory can be given it by anyone who is not root. The script enters the directory and checks owner, group G, mode 0700, that it is empty and that it is the directory the name leads to, before it writes. Later steps check owner, G and the recorded device:inode. As an unprivileged account (a non-sudo login, or the account of another user's tree, §23.2) there is no such attribute, so staging is refused unless the directory is one nobody else can rename entries in. The script refuses, before anything is written to it (exit 3, a `REJECT:` line on standard error; a refusal that comes after the staging directory was made leaves that empty directory behind and says so — nothing is removed on a refusal): a directory with the setgid bit (a directory made in it inherits its group, so G could not identify it — this refusal is of this staging only, not of setgid directories, which every other operation manages as before), a root run without `setpriv` (util-linux), and an unprivileged run in a directory others could change.

A directory nobody else can change (`trusted_dir`). Its owner is root or the account the script runs as — the owner of a directory can rename or unlink any entry in it, with or without the sticky bit, so a directory of any other account never qualifies — and either it has the sticky bit (another account then cannot rename or unlink an entry it does not own, and the staging directory is owned by the script's account) or neither group nor others can write to it (the group digit also covers an ACL mask). The mode is read as four octal digits; a mode that cannot be read is not trusted.

Cleanup. The payload name is removed first. The staging directory is then removed by name, in the parent the script holds open (descriptor 4), in one of two ways, and otherwise left and reported:

- the parent is such a directory: `find -P . -maxdepth 1 -name <name> -type d -user <me> (-gid G | -inum N) -empty -delete` (unchanged);
- any other parent (group- or other-writable without the sticky bit, as in §63, or a parent whose mode could not be read), only as root and only when the staging directory has the group identity G and its device:inode is known: `find -P . -maxdepth 1 -mindepth 1 -name <name> -type d -user 0 -gid G -inum N -empty -delete`, which removes at most the one entry that is, when it is checked, an empty directory named exactly `<name>`, owned by root, with group G and the staging directory's inode. An unprivileged run, or a run without G, removes nothing there.

Both are a single traversal that never follows a symlink, never recurses and uses no wildcard (`<name>` is `.sinter-stage.` and letters and digits only). Whether the staging directory is gone is read only from the directory the script holds open (descriptor 5: its link count is 0 after removal, `CLEANUP:clean`; otherwise `CLEANUP:left:<path>`; unreadable, `CLEANUP:unknown`), never from a name: a name can be missing because the directory was moved, and present because another account created one. The staging directory is held open, so its inode number cannot be reused while the script runs.

Why the second way is safe in a directory others can write to. (a) Only root can create a directory owned by root with the random group G (see "Identity of the staging directory" above), so no other account can produce an entry that matches. (b) If another account renames the staging directory away, nothing matches its name, it is left and reported where descriptor 5 now reaches it. (c) If another account swaps a directory of its own in between `find`'s checks and its removal (unlinkat of the name with AT_REMOVEDIR), what is removed is an empty directory directly in the parent, which that account could remove itself (the parent is writable and not sticky); a non-empty directory, a file or a link at the name is never removed (AT_REMOVEDIR fails), nothing outside the parent is touched, and Sinter gains no effect there that the account did not already have. (d) The outcome is read from descriptor 5, so a swapped name never turns a staging directory that is still there into `clean`.

The path in `CLEANUP:left:` and `CLEANUP:link-remains:` is the one descriptor 5 reaches (`readlink /proc/self/fd/5`). In a directory others can write to, another account can rename the staging directory, also to a name with a newline; a path with any control character is therefore printed as the fixed placeholder `?` (Sinter reports "under a name with control characters, not shown"), so the answer is always one line and cannot carry a second, forged one.

Answer. The exit code is the primary outcome only: 0 done, 3 refused (no existing entry changed or removed, nothing published; a `stage` refused after its directory was made leaves that empty directory), 4 the publication itself failed (nothing published), 5 the operation is done but a second name of the payload remains or the cleanup state is unknown; any other code means a step failed — for `publish` that is indeterminate, because only 3 and 4 prove that nothing was published. The directory argument must be an absolute path. The last line of standard output is the cleanup result: `CLEANUP:clean`, `CLEANUP:left:<path>` (an empty staging directory is still there, possibly under another name), `CLEANUP:link-remains:<path>` (the payload could not be removed: a second name of the file stays in the staging directory), or `CLEANUP:unknown`; `<path>` is absolute or the placeholder `?`. It must be the only line of the output that starts with `CLEANUP:`. Anything else, including a second `CLEANUP:` line, is read as `unknown`.

Results. Sinter keeps the publication result and the cleanup result apart. `clean` and `left` never undo a publication: the resource succeeded, and `left` adds a note with the path. `link-remains` and `unknown` after a publication are a failed resource with `change: changed` that names the path (the file is published; a person has to look). A refusal, a failed staging step and a failed publication are failures with `change: none`, with the cleanup result in the reason. A step that was lost (signal, indeterminate completion) is indeterminate and is not followed by any cleanup that could destroy evidence. A staging directory that was left is never removed by a later run or by an automatic sweep: it is reported by path.

What this does not claim. Between the moment the script reads a candidate and the moment `find` removes it (microseconds inside one traversal) the name could in principle be swapped. This needs the ability to rename entries in the parent, which a trusted parent does not give another account; the reach of such a swap is one empty directory that matches owner, group or inode. A hostile root, and a hostile owner of a trusted parent, are outside the model (§23.4). The script's behavior was verified on Rocky Linux 10 (bash as `sh`, coreutils 9.5, findutils 4.10); dash, busybox, older coreutils, POSIX ACLs and network file systems were not exercised on a real host.

23.6 SELinux type of what Sinter makes (v1.25.0; Owner ruling 2026-12-27)

Rule. A new object gets the type that the policy of the host, with its local rules, gives its final path (`matchpathcon`), and has it before it is at that path. An existing object keeps its whole context, also when its content is replaced: Sinter never runs `restorecon` on it without a declaration (`selinux_fcontext` with `relabel`). Only the type is set, as `restorecon` does; the SELinux user stays that of the creating process; in the targeted policy it matters only for who may create or relabel a file, not for what a service may read. A rule the recipe declares goes first because it is part of the policy when the file is made after it.

One place. The shell functions in `src/fslabel.sh` are a constant part of the staging script (§23.5) and of the unpacking script, inside the SHA-256 that a test pins; no writer has code of its own. The staging step takes `new:NAME` or `keep:NAME` and answers with one word more, so a file costs no further remote command. `settle` does the same, and the sync, for a staged file that `cp -a` wrote to (restore). Directories are made with `mkdir -Z`, only after the parent walk (§23.1) saw a label; a host without labels sees the commands it saw before. A link is staged there instead of made in place; where staging is refused it keeps the type of its directory, with a note.

Unknown is said. No `matchpathcon`, no answer of the policy or a refused `chcon` leaves the object with the type it was made with, and the result has a note (`mkdir -Z` ends with 0 then, so its warning counts; the backup store, which only root reads, gets no note); the change itself stands. `<<none>>` in the policy and a mount without labels of its own are no failure.

Audit. See §72.4a. Design and measurements: `docs/design/v1.25.0/r2-files.md`.

24. File metadata contract

24.1 Existing regular file

If owner/group/mode are omitted, Sinter must preserve the existing owner/group/mode across content replacement.

If explicitly specified, Sinter manages them.

24.2 New regular file

Defaults when omitted:

owner: effective target user for unprivileged path, root for privileged path

group: primary group of that owner

mode: "0644"

A recipe should specify more restrictive mode for sensitive files.

If the resource is sensitive, or its evaluated content/template output is sensitive, and mode is omitted for a new file, default mode is "0600".

This derived sensitivity rule applies even when the resource's explicit sensitive field is false.

24.3 Publication metadata

Before a new/replacement file becomes visible at the destination path, Sinter must establish the final access-control metadata necessary to prevent a temporarily over-permissive file.

At minimum this includes mode and ownership that are managed or required by the defaults above.

24.4 Unsupported security metadata

For v0.1, before replacing an existing file Sinter must determine whether security-relevant ACL/xattr/SELinux metadata that can affect access or labeling is present on the reference platform.

If such metadata is present and cannot be safely preserved, Sinter refuses content replacement.

If Sinter cannot perform the required inspection, it also refuses content replacement.

It must not silently treat inspection failure as absence or silently discard security-relevant metadata.

Missing program (v1.22.0). The inspection needs `/usr/bin/getfattr` (package `attr`) on the target. Sinter looks for it when a run connects. Without it every resource that reads or writes a path, and `backup.paths`, is refused before it changes anything, and plan, apply and audit say so once for the target (`target_notices`). Sinter never installs it on its own. When a `package` resource of the recipe that installs `attr` runs earlier, plan reports the later path resources as `unknown` instead of refusing them, and names that resource; without one the refusal is certain in plan, whatever else runs before (§29.1). After such a resource succeeded, apply looks for the program once more, drops every verdict reached without it, and runs the full inspection on the later resources; a program still missing or an unsafe path is refused as before. No inspection is skipped and no earlier verdict is reused. `sinter apply --require-target-tools` (terminal only) stops with exit 3 before the backup and the first change when the program is missing and no earlier resource is sure to install it. Details: `docs/design/v1.22.0/target-dependencies.md`.

Attribute rule (one judgement for content replacement, the §23 parent walk and encrypted collection, `Xattrs::unsafe_attr`): ACLs, `trusted.*` and `security.*` attributes are refused, except, by exact name, the SELinux label `security.selinux` (preserved on replacement) and `security.sehash` (v1.18.0 migration design R3 F-6). `security.sehash` is the digest `restorecon`/`setfiles -D` records on a directory of the specfile entries used to label its tree; it needs CAP_SYS_ADMIN to write, grants or changes no access and no labelling permission, and is not security-relevant metadata in the sense above. It is not copied to a replacement object (a stale digest would only make a later `restorecon -D` skip a relabel); restorecon recomputes it. `user.*` attributes are preserved.

24.5 Atomic publication

Regular-file content replacement requires same-filesystem atomic rename semantics.

If Sinter cannot provide atomic publication, it fails.

There is no non-atomic fallback.

Atomic visibility is required.
The data of the staged file is on the disk before the rename (`sync -d` of that one file, v1.25.0). After a power cut a file that existed has the old content or the new one, never an empty or partial one, on a disk that keeps what it confirmed. Which of the two is not promised: the rename itself is not synced, so the last seconds, also of an apply that ended, can be lost; a new file can be missing. The next apply writes it again. Not covered: new directories and links, plain backup copies, and files that programs started by a recipe write. There is no transaction over several files.

24.6a A failed write is a failure (v1.25.0 R2). Where Sinter promises that something is on the disk, it waits with `src/ondisk.sh`, which can tell when it did not get there: `fsync` of the file or directory by GNU `sync` (on Ubuntu 26.04 under the name `gnusync`, which that release installs), chosen by what `--version` says and never by the name alone; with any other `sync`, `fdatasync` for a file, and `syncfs` and then `fdatasync` for a directory. `syncfs` alone can miss a failed journal, so for a whole tree GNU `sync` asks for its top directory before and after it. The `sync FILE` of uutils coreutils is `sync(2)` and never reports an error, so it is not used, nor is `sync` without an operand. A failure is final: nothing is tried a second time to confirm it, because Linux reports a failed write once. A directory that its file system cannot sync alone (`EINVAL`) gets `syncfs`. Before publication a failure changes nothing at the final path; after it, the result is a failure that says what is in place. Which places wait: §40.12, §40.14, §74, `archive` of `directory`. Design: `docs/design/v1.25.0/r2-sync.md`.

24.6 Pre-publication validation (file, template; file_merge since v1.21.0)

A file, template or (v1.21.0) file_merge resource may declare an optional validate block:

program: required absolute path of the checking program
args: optional list of strings
timeout_seconds: optional integer, default 300

Apply runs `<program> <args...> <staged payload path>` as the operation's own identity, argv-only (no shell), against the staged file the fixation step produced in the private staging directory (§23.4). It is never run against the production path, and it runs after staging and before the publication step, so the destination cannot have been changed yet.

Exit 0 permits publication; the ordinary publication then proceeds unchanged. A non-zero exit, a signal, or a transport failure before completion refuses the content: the staged object is discarded and nothing is published (failed, change none). A timeout or lost response is unresolved: nothing is published and no cleanup runs that could destroy evidence (indeterminate, change none — the publication was provably not dispatched).

The command is a validator, not an apply step: Sinter never carries its stdout/stderr into the result for a sensitive resource, and the production path is never named in a sensitive resource's reason. No tool-specific adapter exists; the recipe names the program and its arguments. Without validate, behavior is unchanged.

file_merge (v1.21.0) uses the same declaration rules, the same placeholder lowering and the same step of the shared publication path; there is no second implementation. The staged file is the whole result, the unmanaged bytes included, so an error that was there before also refuses the change. One thing differs: the output of the command is never carried into a result, sensitive or not, because a checker may quote a line this resource does not manage; the reason names the exit code and says that the output is withheld. As for file, the command does not run when no content is published: plan, audit, a compliant resource and a metadata-only change.

Because the recipe names any absolute program and any arguments, a validate block is command-equivalent: it runs a program of the recipe's choice on the target with the operation's identity (with `sudo` when the run uses it). Through the tunnel (ADR 0005, `sinter mcp --profile operate`) it is therefore refused like a `command` resource (ADR 0003 §5.3; finding F-1, fixed in v1.17.1, P0): the operate policy refuses every resource whose `with` contains the key `validate`, whatever its value (also `null`, also built from variables), on the key's presence before and independent of any evaluation, with the reason "`<id>: validate runs a program on the target and is refused through the tunnel like a command resource (ADR 0003 §5.3)`". The refusal runs wherever the policy runs: the request tool (`sinter_request_apply`, before any host is contacted and before a request is stored), the approver CLI (before anything is shown as signable) and the runner (after the claim and before any contact, also for a validly signed approval made before the fix; the run ends `refused` with nothing contacted or changed). As defence in depth, the operate class of such a resource is high. No policy setting re-enables it. The terminal (`sinter apply`, `plan`, `audit`) is unchanged, and a read-only plan, also through MCP, never runs the validator (it runs only at publication). A fixed validator defined by Core for a first-party program profile (plugin-platform §13.1 item 4) is a different form and needs its own Owner decision before it is accepted through the tunnel; a validator the recipe names stays refused.

The same holds for the environment of a program Sinter runs for a resource (v1.17.1, P0-R1, audit A-1): the `env` of a `package`, `dnf_module` or `command` resource, and the recipe-wide `env:` merged into it, has free names apart from `PATH`, `LANG`, `LC_ALL` and `HOME` and is set after `sudo`, so names such as `LD_PRELOAD`, `PYTHONPATH` or `APT_CONFIG` make it command-equivalent for the package manager run as root. Through the tunnel every resource whose frozen `env` is not empty (anything other than absent, `null` or `{}`) is refused at the same three points and before any contact, with "`<id>: env sets environment variables of a program run with the write identity on the target (for example the package manager) and is refused through the tunnel like a command resource (ADR 0003 §5.3)`", and its class is high. The terminal is unchanged.

Further value rules through the tunnel (v1.17.1, P0-R2 and P0-R3, re-check S-1…S-5), enforced at the same three points before any contact, each with its own reason; the terminal is unchanged:

- `mode` of a `file`, `template` or `directory` with the setuid or setgid bit (04000/02000) is refused (it can give local accounts the owner's privileges, also on an existing file whose metadata only is managed); a mode others can write (o+w) is high; a `mode` that is not a literal four-digit octal string is refused and high.
- `user`: membership (primary `group` or `groups`) of a root-equivalent group is refused — `root`, `wheel`, `sudo`, `admin`, `docker`, `lxd`, `incus`, `incus-admin`, `libvirt`, `libvirtd`, `kvm`, `disk`, `shadow`, `adm`, `systemd-journal`, `tty`, `input`, `kmem`, `video`, `staff`, `sys` (names of the Red Hat and Debian families together; a name a host lacks is harmless to refuse); a login `shell` outside a fixed list (`sh`, `bash`, `dash`, `zsh`, `ksh`, `tcsh`, `csh` under `/bin` or `/usr/bin`, `/usr/bin/fish`, `nologin`, `false`) is refused; a `user` or `group` named `root` is refused. These values must be literals. Any `groups_absent` (v1.19.0 C, removing supplementary membership) is refused through the tunnel, whatever its value.
- `sysctl`: kernel parameters that make the kernel run a program as root or weaken a protection local accounts rely on are refused (`kernel.core_pattern`, `kernel.core_pipe_limit`, `kernel.modprobe`, `kernel.hotplug`, `kernel.poweroff_cmd`, `kernel.usermodehelper.*`, `kernel.keys.*`, `fs.suid_dumpable`, `fs.protected_*`, `kernel.unprivileged_bpf_disabled`, `kernel.yama.ptrace_scope`, `kernel.kptr_restrict`, `kernel.dmesg_restrict`, `kernel.perf_event_paranoid`, `kernel.randomize_va_space`, `kernel.sysrq`, `kernel.modules_disabled`, `kernel.kexec_load_disabled`, `vm.mmap_min_addr`, `user.max_user_namespaces` and a few more; the list is `REFUSED_SYSCTLS` in `src/operate/policy.rs`); the name must be a literal.
- High-risk paths (`HIGH_PATHS`) also cover configuration that root runs or loads: logrotate, tmpfiles.d, udev, polkit, NetworkManager dispatcher scripts, modules-load.d, `rc.local`, `init.d`, `update-motd.d`, shell start-up files, `sudo.conf`, XDG autostart, dracut, GRUB, `/boot`, `fstab`, `nsswitch.conf`, `/etc/sysconfig`, `/etc/default`, audit, SELinux, SSSD, Kerberos, dnf and rpm configuration, container daemons, system binary and library directories and `/root`. A path allow-list glob that is very broad (at most one fixed component, such as `/etc/**`) or that covers a high-risk path gets a warning from the runner at start and from the approver CLI before signing; the policy stays valid.
- `dnf_repository` is refused through the tunnel as a type (v1.17.1, P0-R3, re-check S-5; fail closed): its `baseurl`, `mirrorlist`, `metalink` and `gpgkey` are free, so a repository and key of the recipe's choice could replace an allowed package, whose scriptlets run as root. Reason: "`<id>: dnf_repository is refused through the tunnel: its repository URLs and signing key are free, so packages from another source could run scripts as root (apply it on the terminal)`". A per-target allow-list of repository URLs is future work (ADR 0005 §11). The terminal is unchanged.
- P0-R3 also adds to `HIGH_PATHS` anacron, incron, at, rsyslog and syslog-ng, D-Bus (`/etc/dbus-1`, `/usr/share/dbus-1`), xinetd and inetd, `/etc/kernel` (install hooks), initramfs-tools, depmod.d, `/usr/lib/modprobe.d`, `/usr/lib/sysctl.d`, acpi, `/etc/network`, all of NetworkManager, dhcp and dhclient, ppp, openvpn, `resolv.conf`, `hosts`, NFS exports, firewalld, nftables, iptables, AppArmor, snmp, `/etc/yum`, the trust stores (`/etc/pki`, `/usr/share/pki`, `/etc/ssl`, `ca-certificates`, `/usr/local/share/ca-certificates`) and `/usr/local/lib`, `lib64`, `libexec`; to the privileged groups `kmem` and `video`; and to the refused kernel parameters `fs.binfmt_misc.*` and `vm.unprivileged_userfaultfd`. v1.22.0 (GS-53) adds `/etc/crypto-policies`, `/etc/tuned`, `/etc/distro.repos.d`, `/var/lib/rpm`, `/var/lib/dpkg`, `/proc` and `/sys` (`/etc/rpm` and `/etc/pki/rpm-gpg` were already covered), and the tunnel refuses any resource that declares `accept_risk` (§1.6). Widening `HIGH_PATHS` turns some changes that were `low` into `high` (a deny-list of high-risk paths stays incomplete by nature; allowing a path grants what the root programs reading it can do).
- The root of every tree entry of `HIGH_PATHS` (an entry `/x/**`) is high itself (v1.17.1, register item V118-L3-HIGHPATH-ROOT): `/x/**` matches only below `/x`, but a `directory` or `file` whose path is `/x` (for example `/etc/systemd`, `/root`, `/etc/pam.d`, `/usr/local/bin`, `/etc/yum.repos.d`) can change its owner, group or mode, and whoever owns that directory can replace the configuration root loads below it. A trailing slash (`/x/`) is high as well; a sibling that only shares the prefix (`/xy`) is not. The rule only adds high classes (nothing that was high becomes low, no refusal changes), and the path allow-list warning also samples the roots, so an allow-list that names `/x` itself warns. Parent directories above a root (such as `/etc` or `/usr/local`) are not covered by this rule (open item); keep them out of the path allow-lists.

Variables files through the tunnel (v1.18.0 Z0, finding Z-1; fail closed). A published variables file named by a tunnel apply request passes a static gate of its own, for every target of the request at once and before any model is frozen or any host is contacted, at the request tool, the approver CLI (prepare and co-sign) and the runner (after the claim, before any contact). The gate uses the override checks of the terminal's static gate (§19.5) by the same code, with the tunnel's targets in place of an inventory: the hosts are the operate policy's targets and there is no group membership. Any problem refuses the whole request with a message that starts `vars_refused: variables file <name> cannot be used through the tunnel:` followed by every problem (at most 50 listed), each with its own reason code and none carrying a value from the file:

- `vars_groups_layer`: any `groups` entry, also one with no variables (the tunnel has no group membership, so the layer could not be applied). An absent `groups` key and `groups: {}` are no layer.
- `vars_unknown_host`: a `hosts` key that is not a target of the operate policy (names are compared exactly, so `Web01` is not `web01`). The entry of a policy target that the request does not name is ignored: it is not used, and its names and types are not checked, so one published file can serve requests for a part of the targets.
- `vars_undeclared`: a name the recipe does not declare, in `vars` or in the `hosts` entry of a requested target. The terminal's tiers (an error only with `--strict-vars`, for a certain typo or never for another recipe's name, otherwise a warning; §40.5) do not apply: through the tunnel there is no `strict_vars` choice and a warning would not reach the person who signs, so every such name is refused (a certain typo still gets `did you mean …?`).
- `vars_type` and `vars_sensitive`: a value whose type differs from the declared default (in `vars` and the requested targets' entries) and an override of a sensitive variable (in every layer, also the entry of an unrequested target), as on the terminal.

Values are then applied as before: the recipe default, `vars`, then `hosts.<target>`. Before Z0 the tunnel silently left out a `groups` layer and undeclared names; a request or a validly signed approval made then is refused by an updated approver and runner. The terminal (`sinter plan`, `apply`, `audit`, `validate` with `--vars-file`, `--inventory`, `--host` or the local target, `--strict-vars`, `recipe_vars`) and its messages are unchanged. Group membership through the tunnel would need group names in the policy's targets, a separate design.

Environments through the tunnel (v1.18.0 V1, OD-V4; fail closed). The policy decides a target's environment: `[targets.<t>] environment = "<name>"`, and optionally `[operate] environment_common = "<stem>"` (both 1–64 characters of `A-Z a-z 0-9 _ -`; a target's environment may not be the common stem). An environment's files are published in a recipe root as `environment-<stem>.yaml`, `.yml` or `.toml`, exactly one per stem. `sinter_request_apply` takes an optional `environment`:
- `environment_required_by_target`: a target whose policy names an environment, requested without one;
- `environment_mismatch`: a request naming another environment than the target's;
- `environment_not_configured`: a request naming an environment for a target whose policy names none;
- `environment_file_missing` / `environment_file_ambiguous`: no published file, or more than one, for a stem;
- an environment file named as the request's `vars` is refused (the policy alone picks a target's environment).
The request (schema `sinter-operate-request/2`) carries `environment` and `environment_files` (each with its text and SHA-256), in the order the policy derives (`environment_common`, then the environment), never chosen by the requester. The approver checks every rule above, that the files are exactly the policy's stems in that order (`environment_files_mismatch`) and that each equals its published file; the runner checks the same rules without reading the published files. The files pass the gate above together with the request's `vars` (environment files first, the precedence of §19.6), including `environment_value_shadowed` (a later file may not override an environment value), `environment_reserved` and every Z0 reason; a file that does not parse is `vars_refused` with `vars_parse` (Z0 LOW-2). Each host plan carries its `resolved_vars_digest` (§19.6, unkeyed; sensitive values left out, since sensitive resources are refused through the tunnel); the approver and the runner recompute it from the request and refuse a difference. The approval body (schema `sinter-approval/3`) adds `environment` and each host's `resolved_vars_digest`, and `vars_digest` is the digest of the list of files (`[{name, sha256}]`, environment files first, then `vars`). Every refusal comes before any host is contacted, at all three points. The tunnel offers nothing like `--var`. Since v1.18.0 AB1 the request is `sinter-operate-request/3` and the body `sinter-approval/4`: each host plan's `resolved_vars_digest` is the typed `sinter-resolved-vars/2` (the type of every nested value is bound, so `[1.5]` and `["1.5"]` differ: L3S1-L2), and each resource's `observed` carries its unkeyed `applied_digest` and `inputs_digest` inside the change digest (§43.4). These unkeyed digests hold only non-sensitive values and facts (the policy refuses sensitive resources, controller files and secrets, and no unkeyed applied digest is made for them); a reader of a request can rebuild the rest of a body from the recipe it carries, so a low-entropy fact value (`cpu.count`, `memory.total_bytes`, `kernel.release`, `virtualization.type`) can be recovered from `inputs_digest` by trying candidates (AUDIT-AB1-STAGE2 AB1-L4). Facts are not secret (plan output and `fact_records` show them); `boot.id` is 128 random bits. Keying them would need a key the approver and the runner share; to be reconsidered at the next tunnel format change. Requests `/1` and `/2` and approvals `/2` and `/3` are refused by this version with a message that names an older Sinter (they are bound to the Sinter version anyway). The display digest of plan/apply JSON stays `sinter-resolved-vars/1`.

25. Safe file replacement

Required conceptual sequence:

validate trusted parent path

lstat final object

capture state required for managed/unmanaged metadata preservation

create a protected staging object on the destination filesystem

write complete bytes

establish required publication metadata

revalidate protected parent/final-path assumptions

atomically rename into place

apply only metadata that is safe after publication

re-observe and verify desired state

clean staging artifacts

Failure to clean an unpublished staging artifact is reported as an apply failure without rolling back an already verified published destination. If publication and verification succeeded, the result must still truthfully record change=changed and the cleanup failure.

For SSH + sudo, Sinter must not use an unprivileged staging file that remains replaceable by that user and then ask root to trust it.

The exact safe staging protocol is an internal implementation choice, but the above property is mandatory.

26. Filesystem resource semantics

26.1 file

Fields in with:

path: required static absolute path

state: present | absent, default present

content: optional UTF-8 string

source: optional controller file path

owner: optional static user name or numeric ID

group: optional static group name or numeric ID

mode: optional quoted four-digit octal string, or (v1.20.0) an expression of item and variables that gives one (§7.10)

content and source are mutually exclusive.

If state=present and target is absent while neither content nor source is supplied:

Sinter creates an empty file using new-file metadata defaults.

If state=absent:

absent target => unchanged

regular file => remove

any other object type => fail

Relative source is relative to the declaring recipe file.

In a directory other accounts can write to for which the resource has the allowance `writable-parent` in effect (§1.6, §63; before v1.22.0 the recipe listed it in `allow_writable_parents`), only a whole publication or a removal is supported; a metadata-only change and `validate` are refused (§63.2). The same holds for `template` and `file_merge`; `directory` and `link` are refused in such a directory.

26.2 directory

Fields:

path: required static absolute path

state: present | absent, default present

owner/group/mode optional

If state=present:

absent => create exactly that directory, parent must already exist in v0.1 (since the release after v1.15.0, `parents: true` also creates the missing parent directories, under the rules of §49.3)

new-directory defaults when omitted: owner = effective target user (root under --sudo), group = that owner's primary group, mode = "0755"

directory => manage requested metadata

other type => fail

If state=absent:

absent => unchanged

empty directory => remove

non-empty directory => fail

other type => fail

No recursive creation/removal in v0.1.

26.3 link

Fields:

path: required static absolute path

target: required string when state=present

state: present | absent, default present

Parent must already exist.

If state=present:

absent => create symlink

symlink to same target => unchanged

symlink to different target => replace symlink atomically; if atomic replacement cannot be provided, fail with no non-atomic fallback

non-symlink => fail

Relative symlink targets are allowed and interpreted exactly as filesystem symlink targets, relative to the link's parent.

If state=absent:

absent => unchanged

symlink => remove

non-symlink => fail

On file, directory and link (v1.18.0 MIG-E4, released in v1.18.0): the optional literal `on_conflict: replace | refuse` (default `replace`, the behaviour above). With `refuse` an existing object whose managed dimensions differ (content, owner, group, mode, link target, or another object type) is a plan conflict and apply fails that resource before any change; an equal object is unchanged (§46.8).

26.4 template

Fields:

same managed destination fields as file

source: required

vars: optional map of literal values exposed under template.<name> (evaluated under syntax 2, §26.4.1)

syntax: optional, 1 (default) or 2 (§26.4.1)

Template-local values do not shadow global namespaces.

Rendering happens on the controller.

Template functions are limited to interpolation and the small expression/value access model documented by Sinter.

Only {{ expression }} interpolation is rendered; \{{ is a literal {{. A Jinja statement tag ({% ... %}) or comment tag ({# ... #}) is not supported: an opener outside an interpolation that is followed by the closer of its own kind (%} for {%, #} for {#, outside any interpolation) before another opener of that kind is a validation error naming the resource, the source file and the line and column, and is never published verbatim. An opener with no such closer is plain text and is published as written; so is a {# directly after $ (a shell ${#var}). A literal {% is written {{ "{%" }}.
No arbitrary function execution exists.

Published output uses the file replacement contract.

26.4.1 template syntax 2 (v1.18.0 T1)

with.syntax selects the template syntax: absent or the literal integer 1 is the behaviour above; the literal integer 2 selects syntax 2; any other value is a load error (exit 2). The value is part of the evaluated with and therefore of the approved applied body (low3-approval-binding), so an approval cannot be replayed under the other syntax. Syntax 1 behaviour is unchanged, with one fail-closed correction in both syntaxes: an interpolation whose value is a list or a map is an error (a body that was a single such interpolation used to publish an empty file).

Under syntax 2 the with.vars values are evaluated like other with values (design OD-T2); their keys must not start with __.

Syntax 2 is implemented in Sinter (src/resources/template2.rs; no Jinja engine, design OD-T1 option A). Constructs: {{ expr }} with up to 8 filters (default, join, length, lower, upper, trim, indent, sort, items, keys, values, quote, string); {% if %} / {% elif %} / {% else %} / {% endif %}; {% for x in e %} and {% for k, v in e %} with an optional {% else %} and loop.index, loop.index0, loop.first, loop.last, loop.length; {# comments #}; {% raw %} ... {% endraw %}; the - trim marker on any tag. include, import, from, extends, block, macro, call, set, with, filter, autoescape, do, break and continue are refused with the line and column (template_unsupported; design OD-T3). There is no file, environment, program or network access and no extension function.

Every expression is an E0 expression (§7.9) evaluated by the same evaluator, under the same per-expression and per-load budgets; template2 adds no canonicalisation of its own. A loop variable is rewritten to template.__<name> before E0 parsing; loop names are plain ASCII names, must not equal a namespace, keyword, function or outer loop name (no shadowing, design OD-T5), and the __ prefix is reserved. An if condition must be a boolean (no truthiness), a for source must be a list (k, v pairs from items() or two-element lists), and {{ }} output must be a scalar; anything else is template_type_error. Types the text shows are load errors; the rest fail at render time before anything is published.

Limits (design OD-T4): body 1 MiB (template_too_large), block depth 16 (template_too_deep), 100,000 loop iterations per render (template_iteration_limit), a fuel of 1,000,000 units (one per template node, loop iteration and filter, plus the node count of every evaluated expression and a share of the size of filtered values; template_fuel_exhausted), 4 MiB output (template_output_limit), at most 8 filters and indent at most 64. These are deterministic. A 2-second wall-clock limit (template_timeout) is only a safety net and is not deterministic. Exceeding a limit is an error; output is never truncated.

Load-time checks cover every branch and loop body: undeclared vars.*, undefined template.*, register references without a direct dependency, unguarded optional variables (a defined(vars.x) condition guards its own branch), and the facts read (bound into an approval like any fact reference; volatile facts are refused on approval paths).

Unknown anywhere in a render makes the whole content Unknown (never empty and never success). A sensitive value read anywhere (condition, loop source, output) makes the whole content sensitive; for a sensitive template, errors carry only the code, line and column and category. The render function is visible only inside the resources module: plan, apply and audit reach it through one entry point (render_template_body), so there is one template execution path. The tunnel and MCP still refuse template resources (source is refused), and {{ }} is still not a literal for the operate policy.

27. Package resource

Reference implementation: Ubuntu 24.04 apt.

Fields:

name: required static package name

state: present | absent, required

timeout_seconds: optional integer 1..3600, default 300 (since v1.17.0; §27.3)

v0.1 does not support version pinning.

Plan:

queries installed package state; for an install on apt, `sinter plan` also runs the read-only install simulation of §27.4 (since v1.22.0)

does not run apt update

Apply:

present: install only if absent

absent: remove package only if installed

package purge is not performed

apt never refreshes repository metadata. On dnf an install runs cache-only
against a private snapshot of the target's metadata cache (mode 0700, under
/var/tmp), and the snapshot is never the live cache. When an enabled
repository has no cached metadata (a host that has never run dnf, or a
repository added since the last refresh), Sinter populates the target's own
metadata cache once — the operator's `dnf makecache`, fetching only absent
metadata (metadata_expire=-1) and downloading no package payload — then
rebuilds and re-verifies the private snapshot; a repository that still
cannot be made complete fails closed before any package mutation. Whether a
payload's signature is trusted remains dnf's and the repository's business
(gpgcheck), and every transaction payload is identity-verified from its rpm
header before the cache-only install runs.

Package observation distinguishes cleanly installed, absent, and unsupported/inconsistent states.

If dpkg/apt reports a half-configured, unpacked-but-not-configured, broken, or otherwise non-clean state, v0.1 fails and does not attempt automatic repair.

Sinter does not run an explicit apt lock retry loop. Each apt mutation is bounded by the package mutation timeout (`timeout_seconds`, default 300 seconds, §27.3); a lock-related non-success or timeout is reported according to normal failure/indeterminate rules.

Package maintainer scripts may have side effects outside Sinter's complete predictive control.

27.1 Recipe-wide default environment

A recipe may declare a top-level env map of strings. It is a base for the environment Sinter gives to package and command resources — the only resources that run an external process with an environment. It is never passed to a connection step, a package or service query, a file operation, or a service management command.

Precedence is per variable name: a name the resource sets in its own env overrides the recipe default; every other name of the default still applies. The default never replaces an explicit resource value. Merging happens when the resource is frozen, so the merged map is an ordinary env value: interpolation and sensitivity behave exactly as if the resource had written it (a value derived from a sensitive variable makes the inheriting resource sensitive and is redacted everywhere).

Names are case-sensitive, as on Linux; Sinter passes exactly the names given and does not fold case (HTTP_PROXY and http_proxy are distinct; dnf/apt honor both). The names PATH, LANG, LC_ALL and HOME are reserved and rejected, because Sinter always sets the baseline itself. env may be declared only in the recipe that is run, never in an included file. The inventory has no host variables (§19.2); a per-host or per-group env value is expressed by interpolating a variable whose value a variables file sets per host or group (§19.5), or with a separate recipe or include.

27.2 RA2-01 revision (2026-12-01): packages with several installed instances

The DNF observation is `rpm -q --queryformat '%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}\n' -- NAME` (exact argv; rpm expands `\n`). It replaces the earlier single `%{NAME}` record, which could not express an installonly package (`kernel-core`) with several versions installed: such a host always failed `present` as "named a different package". `|` cannot occur in these tags, and `%{EPOCH}` prints `(none)` when the package has no epoch.

An exit-0 answer proves installation only when the capture is complete (no truncation), stderr is empty, stdout is valid UTF-8 without CR, non-empty and ends with the terminator (a missing final newline is a truncated record), and every record has exactly five fields: NAME exactly equal to the requested name (no prefix or substring; rpm also accepts `name-version` operands, whose records then name another package and are refused; for DNF's arch-qualified `NAME.ARCH`, see §27.3, NAME equals the name part and ARCH the architecture part), EPOCH `(none)` or 1-10 digits, VERSION and RELEASE non-empty RPM version tokens (letters, digits, `. _ + ~ ^`), ARCH a plain architecture or rpm's `(none)`. An identical record twice is an error. Every record is validated: a valid record never excuses an invalid one, and the first record is never taken on its own. The parsed records (name, epoch, version, release, arch) are kept internally for a later version-pinning contract.

Several distinct records are a valid installed set: several versions of one architecture (installonly) and several architectures of the name. The package resource has no architecture or version field; a bare `name` is matched exactly. (Superseded by §27.3 for DNF's `NAME.ARCH`: it was refused at observation from v0.4.0 to v1.21.x, which was a regression.)

`present` is met by a valid installed set of any size. It never removes, upgrades or reinstalls any instance.

`absent` with more than one installed instance is refused before anything is dispatched past the observation: a plan error in plan, a failed result with no change in apply, on DNF4 and DNF5 alike. The DNF4 exact removal (`rpm -e` on one NEVRA) removes exactly one installed package, and the DNF5 `dnf remove NAME` asks dnf to remove every installed instance of the name (for kernels, a set that contains the running kernel, which dnf protects), so neither can honestly remove a set; the operator removes the extra instances first. With exactly one instance `absent` behaves as before.

Absence keeps the narrow positive contract (exit 1, stdout exactly `package NAME is not installed\n`, stderr empty); an rpm database error, a signal or an indeterminate completion stays an observation error. The APT observation is unchanged (one `${Status}` record; several installed architectures are refused as before). Audit uses the same observation; the Tunnel Apply change record carries only the installed/absent summary, so its digest is unaffected.

27.3 v1.22.0 Phase 2-D: DNF arch-qualified names (`NAME.ARCH`)

On DNF targets `name` may be DNF's and rpm's arch-qualified form `NAME.ARCH` (`glibc.i686`). One rule (`platform::split_rpm_arch`) splits a requested name at its last `.` only when the suffix is exactly one of rpm's architecture names (`platform::RPM_ARCHES`: `noarch`, the x86, x86-64 (including `_v2`..`_v4`), Arm, POWER, IBM Z, RISC-V, LoongArch and MIPS names; never `src`/`nosrc`) and the name part is not empty; otherwise the whole text is the name (`python3.11`). The text itself is unchanged everywhere it leaves Sinter: the rpm observation operand, the dnf install operand, the approval digest and the report. The split is used only to read rpm's and dnf's answers, which carry name and architecture separately (`platform::rpm_request_matches`):

- observation: every record has NAME equal to the name part AND ARCH equal to the architecture; rpm filters by the operand, so a record of another architecture (or of the whole text as a NAME) is an observation error. The absence marker is `package NAME.ARCH is not installed` (the operand verbatim). Several versions of one `NAME.ARCH` follow §27.2;
- install (DNF-01): a top-level transaction row must carry the name and the architecture; a top-level row of the name for other architectures only is refused before any change with its own reason (`installs NAME.OTHER instead of the requested architecture`), and no row at all is dnf's no-match refusal. Sinter adds no rule on which architecture may be installed;
- removal: the DNF4 exact removal's identity query must answer the name and architecture, so the NEVRA operand is that one instance; the DNF5 removal gate's requested row is the row of that name and architecture, and a row of another architecture of the name is an unexpected removal (refused);
- package side effects: the requested package is the row or inventory entry of that name and architecture; the same name for another architecture is another package.

APT names are always matched verbatim (no split); `pkg:arch` stays an invalid name. Version pinning and NEVRA selectors remain out of scope.

27.3 Package mutation timeout (since v1.17.0)

`timeout_seconds` is the execution limit, in seconds, of the one command that changes packages: `apt-get install` / `dnf -C install` for present; `dpkg --remove`, the DNF4 `rpm -e` lock wrapper, or the DNF5 `dnf remove` for absent. It is a literal YAML integer in 1..3600 (the `command` handler ceiling); omitted means 300, the value of every earlier release. A string (also a quoted number or an expression), a float, a boolean, null, zero, a negative value or a larger value is a schema error at load, and the value is checked again before the resource runs, before anything is dispatched. The limit is the same on apt and dnf.

It does not apply to plan or audit (which never run a mutation), to package queries, or to the preparation steps, which keep their fixed limits (dnf snapshot check, dry run and removal preview 120 s; `dnf makecache` and the payload download 600 s; the exact removal's dependency verifications 300 s each).

When the limit runs out the mutation's completion is Indeterminate: the result is execution indeterminate, change possible, verification unknown, with a note that the package command may still be running on the target. Nothing else is sent to that target (R2-02), the command is never re-run, and fail-fast stops the run. The next run re-observes the package from scratch.

The field is part of the resource's `with`, so it is in the Tunnel Apply model and change digests (ADR 0005 §4.2): a different value is a different approval. The runner has no run-wide deadline; its signed cancellation still stops a run before the next resource, and the per-resource limit cannot exceed 3600 s.

27.4 Side effects of an install (since v1.22.0)

An install can make the package manager also install, change the version of, or remove other packages (normal dependency resolution: APT `Conflicts`, DNF obsoletes). Sinter never refuses an install for this and never decides for the administrator (§1.6); it reports what it can establish, beside the result (`package_side_effects`), never in the result's change, diff or applied digest. Normative details and limits: `docs/design/v1.22.0/package-side-effects.md`.

Plan, apt, terminal CLI only (`sinter plan` and the re-plan of `sinter apply --approval`, `Engine::with_plan_package_simulation`): one `apt-get [-o APT::Install-Recommends=…] -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -s install <name>`, the install's own resolution argv, through a read-only channel that accepts only that exact argv shape (no mutation permit is involved). A plan over MCP, the tunnel or the operate runner keeps its observation-only command set (no package manager) and reports the preview as not determined. `-s` takes no lock and changes nothing; the empty cache values keep apt from writing its binary caches. Plan, dnf: nothing is run; the preview is "not determined" (plan adds no metadata refresh and no resolution).

Apply (install only): the versioned installed-package list (`dpkg-query -W` / `rpm -qa`, read-only) before the install; the preview right before it (apt: the same simulation with the resource's `env`; dnf: the `--assumeno` table the install already resolved, no extra resolution); after the install has finished (whatever its exit status) the list again, the difference as the actual changes, and a comparison of that prediction with the actual changes. The comparison covers every package, the requested one included, by kind, name, architecture, version before and version after: `match` only when every field was known on both sides and equal; `partial` when nothing contradicts but a field was not known on both sides (listed in `not_compared`); `differs`; `unknown` when one side is not determined. For rpm a missing epoch and epoch 0 are the same version; nothing else is equated. The three moments (plan preview, prediction right before the change, actual) are labelled apart in text and JSON; an apply from an approved plan shows its own prediction, never as the approved plan's preview. When the install's completion is indeterminate nothing more is sent (R2-02) and the actual changes are not determined. An answer that is not complete and recognized is "not determined", never an empty set. Names of a sensitive resource are redacted; counts are shown. Audit reports no side effects. `state: absent` is unchanged.

28. Service resource

Reference manager: systemd.

Fields:

name: required static unit name

state: optional running | stopped

enabled: optional boolean

At least one of state/enabled must be present.

Omitted fields are unmanaged.

Apply ordering when both are managed:

desired state

enabled

order

running

true

enable if needed, then start if needed

running

false

disable if needed, then start if needed

stopped

true

stop if needed, then enable if needed

stopped

false

stop if needed, then disable if needed

When only one field is managed, only that dimension is changed.

Verification checks every requested dimension after mutation.

Missing unit => fail, except in plan when the service has a direct dependency on a package resource whose planned state is present; in that one case plan reports the service as deferred/unknown until dependency apply. In apply, a missing unit after a changed package dependency is handled by the discovery reload of §28.5.

Masked unit when running requested => fail.
Static unit with enabled field requested => fail.

A systemd failed unit is not equivalent to clean stopped.

running requested: Sinter may issue one start operation; if not active afterward => verification failure

stopped requested: Sinter issues stop/reset only as required by the documented systemd adapter and must verify inactive and not failed; it does not silently report an existing failed state as satisfied.

28.1 Manager synchronization

Sinter synchronizes the systemd system manager automatically by running systemctl daemon-reload when required by §28.2. There is no resource type, handler action, or recipe option for it, and a manual daemon-reload command resource is normally unnecessary.

daemon-reload is not a restart. It reloads the manager's unit definitions; running processes keep their old configuration. Manager reload (daemon-reload), systemctl restart <unit>, and systemctl reload <unit> are three distinct operations.

Only the system manager is managed. The user manager (systemctl --user, ~/.config/systemd/user, /etc/systemd/user, user.conf) is never managed and Sinter never passes --user. Sinter does not run daemon-reexec.

28.2 Reload triggers

A reload is required when either holds:

(a) A file, template, or link resource really changes (content create/change/remove, symlink create/replace/remove) a systemd manager input:

a unit file (*.service, *.socket, *.target, *.timer, *.path, *.mount, *.automount, *.swap, *.slice, including template units such as foo@.service)

a drop-in (<unit>.d/*.conf, the type-wide service.d/*.conf form, or the prefix form such as foo-.service.d/*.conf)

an alias, mask, .wants, or .requires link

located directly in one of the manager's own unit load path roots, or the system manager configuration /etc/systemd/system.conf or system.conf.d/*.conf in the finite table /etc, /run, /usr/lib, /usr/local/lib under systemd/system.conf.d.

Sinter reads the load path roots read-only with systemctl show --property=UnitPath, parses the quoted-array output strictly, and compares paths lexically. It does not assume /etc/systemd/system. The query is made only when a managed path's file name has the shape of unit, drop-in, or link input. If it cannot be run or parsed, the resource fails before any mutation (plan: plan error). Sinter never guesses.

(b) A fresh observation (§28.4) reports NeedDaemonReload=yes for a unit the recipe uses: a service resource, the service of a notified handler, or a managed unit file or drop-in that names a single unit.

Metadata-only changes (chmod/chown), directories, ordinary application configuration, /etc/systemd/journald.conf, user.conf, and /etc/systemd/user/... never require a reload.

28.3 Enforcement points

Synchronization is enforced at three points:

before a service resource observes and decides, which is before its already-matches early return

before each notified handler runs

at the end of a successful apply, so that a unit update with no consumer is still synchronized

One reload covers every change pending at that moment. For the order unit A, service A, unit B, service B, two reloads occur, one per consumer boundary; there is no at-most-once-per-run rule. With nothing pending and NeedDaemonReload=no, zero reloads occur: a second unchanged apply issues none, and a notify restart caused by ordinary configuration issues none.

If NeedDaemonReload=yes remains after a reload, apply fails as unresolved. There is no retry loop, and at most one reload occurs per cause (pending input, observed staleness).

28.4 Observation

Service and handler observation requests exactly four properties, each exactly once: LoadState, ActiveState, UnitFileState, NeedDaemonReload (systemctl show --property=LoadState,ActiveState,UnitFileState,NeedDaemonReload -- <unit>). Missing, duplicate, invalid, or truncated properties, non-zero exit, and non-UTF-8 output are failures; NeedDaemonReload is never defaulted to no.

After a reload the service is re-observed, and only that fresh state decides start, stop, enable, and disable. enable and disable keep systemctl's own native implicit reload (Sinter does not use --no-reload), and Sinter observes again after them before deciding whether start is still needed. This includes a unit that ran before: when enable links an alias whose name systemd holds as not-found, the reload can leave the unit inactive although its process still runs, and a declared `state: running` then starts it.

28.5 Package boundary

Apply never reloads merely because a package changed. If a changed package that the service explicitly depends on (state present) leaves the unit not found, Sinter performs exactly one discovery reload and re-observes. If the unit is still not found, the service fails with no retry.

28.6 Plan and audit

plan is read-only. It never runs daemon-reload, enable, disable, start, stop, restart, or reload. If an earlier resource in the plan changes managed systemd input (§28.2 (a)), or the manager currently reports NeedDaemonReload=yes (observed only), later service resources are reported unknown/deferred (status ?, reason deferred/unknown until manager synchronization at apply), not unchanged and not failed. The reloads apply would perform are reported separately (§28.8) with phase planned, execution not_run, and unknown true. Pending handlers are listed as before; no handler IDs are invented.

audit is read-only and never reloads. Manager synchronization is an independent drift dimension, manager_reload (observed: daemon-reload pending (NeedDaemonReload=yes); desired: manager synchronized). It is reported on a service resource even when active and enabled match, and on a managed unit file or drop-in resource that names a single unit. It is separate from content/mode/owner drift and from state/enabled drift. NeedDaemonReload=yes is never treated as repaired. NeedDaemonReload=no is a limited observation, because systemd compares mtimes and paths, not content hashes; it is never presented as proof that the loaded definition equals the bytes on disk. A managed input that cannot be mapped to one unit (a template, a type-wide or prefix drop-in, system.conf) is reported with a note that manager consistency is not verified. An unobservable NeedDaemonReload or UnitPath is an observation error (aggregate indeterminate), never no_drift. link resources have no manager facet in audit.

The commands allowed in audit gain exactly two read-only shapes: systemctl show --property=LoadState,ActiveState,UnitFileState,NeedDaemonReload -- <unit> (replacing the former three-property shape) and systemctl show --property=UnitPath. PLANNED (v1.15.0, §47.1): further read-only shapes are added for the new types; §47.1 lists them and which of them audit uses.

28.7 Failure semantics

daemon-reload exits non-zero => failure. The dependent service resource or notified handler does nothing (no start, enable, restart, or reload). Earlier successful file, template, and link results stay changed, nothing is rolled back, and the reload is never retried in the same run. Aggregate status is apply_failed.

Timeout, signal, or lost response => indeterminate. It is never reported as success nor as unchanged. Aggregate status is indeterminate.

Reload succeeded but the fresh observation failed => the reload is kept in the report as executed and changed, and the consumer fails (verification failed).

A run that stopped (earlier failed or indeterminate resource, or a failed handler) does not start a new reload. If managed input had changed, the report states that the reload was not run and the manager is unsynchronized; the operator re-applies or runs systemctl daemon-reload manually. Sinter keeps no persistent journal, so it cannot remember across runs that a previous apply stopped before its reload; a later run reloads only when it observes NeedDaemonReload=yes or makes a new change.

28.8 Reporting

plan and apply JSON documents carry a top-level manager_reloads list, always present and possibly empty. Each entry has: phase (resource, handler, final, planned), trigger (pending_input, observed_stale, package_discovery), causes (resource IDs), consumer (service resource ID, handler ID, or null), execution, change, verification (existing value sets of §15), unknown, sensitive, and reason. Text output has a manager reloads (systemd daemon-reload) section. For sensitive causes or consumers the reason is redacted; unit names, paths, and stderr never appear for sensitive resources.

The closed enumerations of §15 (execution, change, verification, disposition), the handler states, and the aggregate statuses are not extended. Exit codes are those of the existing statuses (apply_failed, indeterminate).

28.9 Limits

A reload acts on the whole system manager: it also loads other pending on-disk edits and re-runs generators, and it does not restart services.

systemd rate limits (ReloadLimit*) and authorization can make a reload fail.

NeedDaemonReload cannot see an external edit with the same or a backward mtime.

Path comparison with UnitPath roots is lexical. Aliases such as /lib versus /usr/lib are not equated, and an unrecognized path does not trigger a reload by itself. A unit file shadowed by a higher-priority root still triggers a reload. A fragment linked from outside the load path is noticed only through NeedDaemonReload.

Reloading system.conf does not guarantee that every directive takes effect.

Behavior on each supported distribution is validated separately; this section does not itself claim that validation.

29. Plan representation of future-created state

Plan describes current observations and intended Sinter operations, but does not pretend to know external side effects of dependencies.

Example:

package resource plans installation of nginx

dependent service unit is currently missing

The service plan is reported as:

current: missing
desired: running
status: deferred/unknown until dependency apply

A service resource is likewise reported unknown/deferred when an earlier resource in the plan changes managed systemd manager input, or when the manager currently reports NeedDaemonReload=yes for it (§28.6). Plan runs no daemon-reload.

This exception applies only when the service directly depends on a package resource whose desired state is present. Across the recipes of a bundle, where `depends_on` cannot be written, recipe order takes that place under the conditions of §49.1.
Otherwise a missing service unit is a plan error for a requested service state.

Apply re-observes the service after package application. A changed package dependency that leaves the unit not found causes exactly one discovery reload (§28.5).

29.1 Refusals plan can predict

For a file, directory, link or template change it plans, plan runs the same read-only checks apply runs before the mutation, with the same predicates: the parent path trust check (§23), for a content replacement the security metadata check of the replaced file (§24), and for directory state absent whether the directory has an entry (apply removes only an empty directory; observed with find <dir> -mindepth 1 -maxdepth 1 -print -quit). A refusal is a plan error (exit 4) carrying apply's reason when no earlier resource planned in the run can change what plan observed: no earlier file, directory, link or template planned to change or unknown whose path is this path or an ancestor of it (for the emptiness check, also a path below it), and no earlier package, command, service or user planned to change or unknown, whose effect on paths plan cannot know. A command skipped now because its creates or removes guard holds counts as one when an earlier planned change can alter the guard path, since apply may then run it. A guard path with a symlinked ancestor counts as alterable by any earlier planned change, because the guard is observed through the symlink while the change may name the resolved path. A group changes no path and no input of these checks, so it defers nothing. When the recipe declares backup paths, apply creates the backup store (/var/lib/sinter and /var/lib/sinter/backups with --sudo; $HOME/.sinter and $HOME/.sinter/backups otherwise) before the first resource: plan treats the first of those directories that does not exist as an earlier planned change, and the directories that exist, the other privilege mode's store and every other path as unaffected. Otherwise the change is reported with a note and apply decides. Apply still runs every check itself.

30. Verification requirements

Stateful resources require verification after mutation.

For any state=absent filesystem resource, verification requires confirmed non-existence using non-following inspection. Inaccessible/uninspectable is not absence.

For present state:

file: path type + managed content + managed/default metadata

directory: type + requested/default metadata

link: symlink target

package: installed/absent state

service: requested active/enabled state, observed after any manager synchronization (§28.3)

template: same as file

If no mutation was needed, execution=succeeded and verification may be represented as verified from the observation that established unchanged state.

Command verification is not applicable beyond exit/result semantics.

31. Information contract

31.1 Sensitive variables

A variable with sensitive: true produces a sensitive runtime value.

31.2 Sensitive resources

A resource with sensitive: true makes all resource-specific desired values, command output, diff content, and resource diagnostics sensitive unless a field is explicitly known safe by the implementation.

Conservative redaction wins.

31.3 Propagation

Derived values are sensitive if any evaluated input contributing to them is sensitive.

This applies to:

interpolation

list/map composition

template output

comparison and boolean-expression results

command args/env/cwd if derived from sensitive data

error context derived from sensitive values

If any evaluated command input is sensitive, including program, args, cwd, or env, the entire command execution becomes sensitive. Its stdout, stderr, register value, ChangeSet details, and diagnostics are sensitive regardless of whether the command itself was explicitly marked sensitive: true.

No external-program information-flow analysis is attempted; this conservative whole-command rule is the v0.1 boundary.

Identifiers required for operation such as resource IDs must be static and must not be built from sensitive values.

Managed paths may not be built from sensitive values in v0.1.

31.4 Runtime versus presentation

The execution engine may hold sensitive plaintext in memory when required to perform the requested operation.

Presentation/serialization must use separately sanitized representations.

No logger may receive raw sensitive values.

31.5 Sensitive diff

For sensitive content:

content: changed
diff: redacted

Hashes and sizes are redacted by default.

32. Diff contract

Text diff is allowed when:

both contents are valid UTF-8

neither value is sensitive

each side is <= 256 KiB

Otherwise content difference is summarized.

Terminal control characters are escaped/sanitized before display.

33. CLI exit codes

Stable v0.1 meanings:

0: invocation completed successfully

2: validation/schema error; also an approval that was declined or could not be asked for (`sinter approve`, `sinter backup restore`)

3: target connection/capability/security error

4: plan could not be completed safely

5: apply failed

6: apply became indeterminate

7: audit detected drift, or a declared check found the running state unhealthy (§72), with no observation error

8: strict audit (`sinter audit --audit-policy strict`) found not-auditable resources or checks that are not confirmed (§72), with no drift and no error

Plan finding desired-state differences still exits 0.

Exit 8 exists only for `audit --audit-policy strict`. The observed audit statuses are unchanged (a not-auditable resource stays not auditable), command resources and handlers are still never run, and without the option, or with `--audit-policy default`, the exit codes are as before. Error (6) and drift (7) take precedence over 8.

With an inventory or a bundle (§19.4) the exit code is the most severe execution exit code (6 > 5 > 4 > 3 > 2 > 7 > 8 > 0).

34. Acceptance tests

Tests must include normative fixtures rather than only round-tripping two frontends.

34.1 Schema fixtures

A table of YAML/TOML fixtures must define expected typed IR for:

all common value types

omitted fields/defaults

invalid duplicate fields

invalid YAML aliases/merge

invalid TOML datetime

invalid mode

conflicting ownership

static-identifier violations

34.2 Ordering/evaluation

Tests must verify:

include depth-first declaration order

loop list order

independent resource declaration order

direct register dependency requirement

false condition

guard_satisfied versus skipped_by_condition

Unknown short-circuit table

undefined behavior

loop + register rejection

34.3 Plan safety

Using both instrumented executor and external target observation, verify plan does not:

write

rename

chmod/chown

create/delete

install/remove package

change service state

run systemctl daemon-reload

upload staging file

execute command resource

Observation implementation must itself be audited/tested not to hide mutation.

34.4 Idempotency

For file, directory, link, package, and service:

Second apply against desired state must invoke zero corresponding mutation operations.

34.5 File safety

Tests must cover:

parent symlink rejection

untrusted writable parent rejection

final symlink conflict

staging replacement attempt

metadata preservation

sensitive new-file mode default, including sensitivity derived from content

unsupported security metadata refusal

inability to inspect required security metadata => refusal

failure before publication leaves old file

failure after atomic publication reports changed + failure if later verification/metadata fails

no non-atomic fallback

Controlled failure-injection points are required around publication.

34.6 SSH/sudo

Real disposable Ubuntu 24.04 SSH target tests must cover:

without --sudo, /usr/bin/id -u reports the target execution user's UID

with --sudo, /usr/bin/id -u reports 0

files created through target operations have the owner required by the invocation/resource contract

known host success

unknown host failure

changed key failure

sudo -n success

sudo denied

privileged file read/replace/verify

special argv exactness

non-UTF-8 stdout/stderr behavior

signal termination behavior

timeout after dispatch classified indeterminate

no automatic mutation retry

34.7 Command

Tests must cover:

controller/SSH/sudo sentinel environment variables are not implicitly inherited

baseline PATH, LANG, LC_ALL, and HOME have the exact specified values

recipe attempts to override reserved baseline environment names are rejected

explicit non-reserved env values are passed exactly

default success_codes

custom success_codes

creates guard

removes guard

guard producer dependency satisfaction

non-zero failure => possible change

changed_when true/false/error

output capture overflow and refusal to treat truncated output as complete register data

sensitive env echoed to stdout/stderr remains redacted in normal, verbose, register presentation, diagnostics, and structured output

34.8 Handlers

Tests must cover:

one source change -> one handler

multiple source changes -> one deduplicated handler

no source change -> no handler

source verification failure -> no handler

fail-fast before handler phase -> handlers not run, pending list reported

handler failure -> later handlers blocked

next apply does not promise replay of lost prior notification

unrelated condition-skipped resource does not suppress legitimately queued handler execution or successful exit

34.9 Package/service boundary

Tests must cover:

inconsistent/half-configured package state => failure without automatic repair

apt lock/non-success bounded by operation timeout

all four state/enabled service combinations

failed unit is not accepted as clean stopped

missing service is deferred in plan only for direct present-package dependency

package apply followed by service re-observation, with no stale service observation reused

unit file/drop-in/link/system.conf change followed by a service or handler => one reload before the consumer, fresh four-property observation, then the action

metadata-only, directory, ordinary-config, journald.conf, and user-manager changes => no reload

unchanged second apply => zero daemon-reload invocations

unit A, service A, unit B, service B => two reloads

failed, timed-out, or unresolved reload => consumer does nothing, earlier changes stay changed, no retry

stopped run with changed unit input => reload not run and reported as such

plan and audit never reload; plan defers dependent services as unknown; audit reports manager_reload drift independently of content and state drift

UnitPath or NeedDaemonReload unobservable => failure before mutation in apply/plan, ERROR in audit

34.10 Result truthfulness

Test:

unchanged verified state

successful change

failure without mutation

failure after mutation

indeterminate mutation

blocked dependency

fail-fast blocked resource

35. Implementation stages

Stage 0:

canonical schema

YAML/TOML parsers

normative IR fixtures

static validation

expression semantics tests

Stage 1:

execution capability boundary

LocalExecutor

SshExecutor

known_hosts policy

sudo -n

disposable Ubuntu 24.04 target

Stage 2:

file resource

path trust checks

safe staging/publication

metadata preservation/defaults

sensitive model

ChangeSet

validate/plan/apply vertical slice

Stage 3:

directory

link

template

Stage 4:

apt package

systemd service

sequential re-observation

Stage 5:

variables

facts

when

static loops

includes

Stage 6:

command

guards

register

Unknown

Stage 7:

dependency hardening

delayed service handlers

fail-fast/indeterminate integration

Stage 8:

CLI polish

full acceptance matrix

documentation

v0.1 release audit

36. Implementation-agent prohibitions

An autonomous implementation agent must not:

invent alternate schema

keep legacy recipe syntax

silently ignore fields

use YAML/TOML-specific semantics

make target identifiers dynamic

execute commands during plan

run systemctl daemon-reload, or any other service/manager mutation, during plan or audit

use systemctl --user or manage the user manager

guess systemd unit load paths instead of reading UnitPath

treat NeedDaemonReload=no as proof that the loaded definition equals the file on disk

treat Unknown as false, skipped, or unchanged

reuse stale plan observations during apply

infer success from SSH client termination

retry indeterminate mutations

use interactive sudo

enroll unknown SSH keys automatically

disable host-key verification

truncate managed files in place

use non-atomic fallback for file publication

trust an unprivileged staging file during root publication

follow privileged parent symlinks

discard unsupported security metadata silently

change omitted owner/group/mode on existing files

make recursive directory deletion implicit

add shell as a separate v0.1 resource

add generic handlers, roles, plugins, orchestration, or scripting (amended 2026-11-01: the restricted, data-only Resource Plugins of §38 are the one exception to "plugins"; everything else in this line is unchanged)

let a plugin definition name a program, argv, environment, working directory or standard input (§38.3)

run a plugin operation through any channel other than the two of §38.8, or a mutate operation without the mutation permit

accept a capability catalog that is not a reviewed first-party catalog of the release (§38.4)

present an attested observe operation as technically proven read-only (§38.13)

add inventory features beyond §19.2–19.5 (no variables in the inventory file, nested groups, patterns, implicit all-hosts selection, dynamic inventory, or parallel execution; host and group variables exist only as the variables file of §19.5)

add automatic rollback or restore of §4.12 backups (the in-run pre-image restore of plugin config types, Owner decision OD-P4 of 2026-12-05, §38.19, is not a backup restore and is the only automatic restore)

introduce Rhai

classify implementation stubs as completed behavior

weaken acceptance tests to fit incomplete implementation

37. Definition of done

A v0.1 feature is complete only when:

canonical syntax exists

externally observable semantics are defined

local behavior is tested where applicable

SSH behavior is tested where applicable

plan behavior is tested

mutation behavior is tested

verification behavior is tested

failure and indeterminate behavior are tested

second-apply mutation absence is tested for stateful resources

sensitive output behavior is tested where applicable

The v0.1 release is complete only when the mandatory acceptance matrix passes on the documented reference environment.

38. Resource Plugins (E3-H)

38.1 Status

Adopted by the Owner on 2026-11-01 for v1.9.0 (GOALS §16).

IMPLEMENTED (step 1): §38.3–§38.6 and the value check of §38.9.

IMPLEMENTED (step 2): activation (§38.7), the execution channels (§38.8), result classification (§38.10), plan/apply/audit with the existing results and exit codes (§38.11) and the MCP refusal (§38.12). Verified against a scripted target only.

IMPLEMENTED (step 5): the first first-party catalog in the release registry, firewalld 0.1.0 (SHA-256 `27741bcc6b72dfbf69d918282fb454c324e7229b764873334a5c6c0af04707ff`), with its plugin definition firewalld 0.1.0 (`firewalld.service`, present only, runtime and permanent, no reload, no removal, no zone or interface change; SHA-256 `47f33f171d239103cbb97450d17b57c857ce22436620ddf809fdd2be94948544`). Both files are kept under `plugins/first-party/`. Its seven operations and their exit codes were measured directly with `firewall-cmd`, and the plugin was run through Sinter, on Rocky Linux 9.8 (firewalld 1.3.4), Rocky Linux 10.2 (firewalld 2.4.3) and Ubuntu 24.04 (firewalld 2.1.1) on 2026-11-01; the trust-file checks of §38.5 were confirmed on the same three as Linux controllers. Released in Sinter v1.9.0.

IMPLEMENTED, released in Sinter v1.12.0 (firewalld 0.2.0, 2026-11-09): the operand class `port_spec`, the field kinds `port_spec` and `port_single` and per-type `deny` rules (§38.3, §38.6, §38.9), and the second first-party catalog in the release registry, firewalld 0.2.0 (SHA-256 `d32ac3947279ec2581a7049f9fa931d29c904c91ea2484cafaa6759fe09c3641`), with its plugin definition firewalld 0.2.0 (SHA-256 `e5819cfe0e2c017648f628a27d0ed6e4a18ed402f3ff6de072e61a724f0aa99a`), both under `plugins/first-party/`. It keeps the seven operations of 0.1.0 unchanged and adds 14 (service removal, ports and protocols, runtime and permanent). Its types: `firewalld.service` (present or absent), `firewalld.port` (one port, present or absent), `firewalld.port_range` (present only) and `firewalld.protocol` (present or absent), each with runtime and permanent facets; removing the `ssh` service or `22/tcp` is refused by its `deny` rules, which are exact matches and do not cover an SSH server on another port, another zone, rich rules, sources or interfaces. A range has no `absent` because firewalld answers a query for a range that is only partly allowed with "no" and removing such a range removes nothing; ports are closed one by one with `firewalld.port`, which firewalld does by splitting the range. The 14 new operations were measured directly with `firewall-cmd`, and these plugin bytes were run through Sinter, on Rocky Linux 9.8 (firewalld 1.3.4), Rocky Linux 10.2 (2.4.3) and Ubuntu 24.04.5 (2.1.1) on 2026-11-09, with identical results on all three and no change from any observe operation. firewalld 0.1.0 is unchanged and stays registered; both can be pinned in one trust file, and a recipe enables one of them. Released in Sinter v1.12.0 (2026-11-12).

NOT VERIFIED: other OS or firewalld versions (Sinter does not check the version); the release acceptance with this registry on its other five target labels; a mutation whose outcome is unknown because Sinter's own timeout expired, on a real host (covered by tests only: with the daemon stopped, `firewall-cmd` gave up by itself and the result was a failure that may have changed something); POSIX ACLs on a macOS controller (§38.5).

IMPLEMENTED, released in Sinter v1.12.0 (PM-2, 2026-11-10): the first-party files embedded in Sinter and the read-only commands `sinter plugin list` and `sinter plugin verify` (§38.15).

IMPLEMENTED, released in Sinter v1.12.0 (C1, 2026-11-11): partial mutate permission (§38.4, §38.6, §38.11). Verified against a scripted target and through the CLI on macOS and Linux controllers; not run against a real firewalld. On Linux, the root test suite, which includes the plugin install, remove and C1 tests, passed on Ubuntu 24.04 x86_64 as a non-root user (2026-11-11 and 2026-11-12, strict mode); RHEL-family and root-run controllers are not verified.

IMPLEMENTED, released in Sinter v1.12.0 (PM-3, 2026-11-11): `sinter plugin install` and `sinter plugin remove` (§38.16). Verified on macOS and Linux controllers. On Linux, the root test suite, which includes the plugin install, remove and C1 tests, passed on Ubuntu 24.04 x86_64 as a non-root user (2026-11-11 and 2026-11-12, strict mode); RHEL-family and root-run controllers are not verified.

UNCHANGED LIMIT: no code runs from a plugin; third-party catalogs are not supported; plugin types are not offered through MCP (§38.12); Command Audit expectations cannot use plugin types in v1.9.0.

IMPLEMENTED (v1.18.0 P1, 2026-12-03; Owner decisions OD-P1, OD-P2, OD-P3, OD-P8, OD-P9): plugin file format 2, its field kinds, `requires_core`, OS profiles as first-party registry data, expansion of format-2 resources into built-in resources with a Core-set origin record, the stable reason codes, and `sinter plugin describe` (§38.17). The release registries of format-2 plugins and registry data are empty: no product plugin is registered before its real-host measurement. Verified with unit and integration tests against a scripted target on macOS and Linux controllers (§38.17); no real host.

IMPLEMENTED (v1.18.0 P3, 2026-12-05; Owner decisions OD-P5, OD-P10, OD-P11, and OD-P4 and OD-C9 approved 2026-12-05): format-2 config types, the core renderer `render.nginx@1`, `expand@2` OS-profile references, per-host `path_under` roots, the read-only load check, and the first registered format-2 plugin, nginx 0.1.0, for Rocky Linux 10 aarch64 only (§38.19). Verified with tests against a scripted target on macOS and Linux controllers and with the distribution's nginx on Rocky Linux 10 aarch64 (native virtualization, SELinux enforcing).

IMPLEMENTED (v1.18.0 P2, 2026-12-04; Owner decisions OD-P5, OD-P11): the managed-publication pipeline of plugin configuration files, the validation-tree script `fsvtree.sh`, the include scanner and placement rules, the operation class `validator`, the SELinux label check and the `worker_generation` effect probe (§38.18). No resource reaches the pipeline before a product renderer exists (P3); verified with unit tests against scripted targets and with the script itself on macOS (stand-ins) and Linux aarch64 (real tools); no real host.

38.2 Layers

Core: the engine, the Core-fixed rules of §38.6, the two execution channels, the mutation permit, result classification, sensitivity, provenance and exit codes. Code, reviewed and released with Sinter.

Capability catalog (data): the operations a plugin may use. Each has a program, an argv template with typed operand slots, a timeout, a closed exit-code map and, for observations, an optional closed standard-output map, and a class: observe or mutate.

Resource plugin (data): resource types made of fields, prechecks and facets that name catalog operations. A plugin is never the basis of safety.

Trust file (data, Owner): the root of trust, on the controller.

Recipe: enables plugins and uses their types.

38.3 File formats

All three files are TOML with `format = 1`; any other format number is refused before anything else is read, and unknown keys are refused.

trust.toml: `[[catalog]]` entries with `id`, `version`, `sha256`, `attested_observe` (observe operations the Owner attests are read-only) and `allowed_mutate` (mutate operations apply may run); `[[plugin]]` entries with `id`, `version`, `sha256`.

catalogs/<id>-<version>.catalog.toml: `id`, `version`, and `[[op]]` entries with `id`, `class` (`observe` or `mutate`), `program`, `argv`, `timeout_secs`, `slots` (`{ name = { class = "ident", max_len = N } }`, or class `port_spec`), `exit` (exit code -> state) and, for observe only, `stdout_map` (trimmed output template -> state).

plugins/<id>-<version>.plugin.toml: `id`, `version`, `catalog = { id, version }`, and `[[type]]` entries with `name` (`<plugin id>.<name>`), `fields` (`ident`, `port_spec`, `port_single`, or `enum` with `values`), `precheck` (`{ op, expect }`), an optional `deny` (a list of `{ field = value, ... }` combinations the type refuses) and `[[type.facet]]` with `name`, `observe`, `want` (a state, or `field:<enum field>`) and `ensure` (state -> mutate operation).

A plugin file has no key for a program, argv, environment, working directory or standard input. Files must not contain secrets.

38.4 Versions, digests and first-party catalogs

Identifiers are `[a-z][a-z0-9_]*` (at most 32 bytes); versions are `MAJOR.MINOR.PATCH` without leading zeros. A plugin is used only when the trust file has an entry with its exact id and version and the SHA-256 of the exact bytes read equals that entry. A catalog is used only when, in addition, the same id, version and SHA-256 appear in the release's registry of reviewed first-party catalogs, which is compiled into Sinter. A catalog that the trust file pins but the registry does not list is refused: third-party catalogs need a separate safety review and Owner approval and are not supported in v1.9.0. (Owner decision of 2026-12-16, ADR 0011 §9: third-party catalogs are admitted only through a separate trust store, `third-party.toml`, whose admission rules are those of ADR 0011 §9; the trust file and the registry rule of this paragraph are unchanged by that decision. Until the third-party loader stage of v1.19.0 is implemented, the loader behaves exactly as this section states.) The digest of a catalog is checked against the trust file and the registry before the catalog is parsed. The registry is an ordered list of (id, version, SHA-256) entries; it has two entries, firewalld 0.1.0 (v1.9.0) and firewalld 0.2.0 (§38.1); firewalld 0.3.0 is the third entry from v1.15.0 (registered in P7-R2 after its real-host measurement, §44.7). Their files are kept in the repository under `plugins/first-party/catalogs/`, and a test checks that the registry lists exactly those files with their digests and nothing else. A new catalog, or a new version of one, needs its own measurements on real hosts and its own entry.

An operation is usable only when the trust file lists it under the list of its own class (`attested_observe` for observe, `allowed_mutate` for mutate). An operation listed under the other class, listed twice, or not defined by the catalog is an error; an operation the catalog defines but the trust file does not list loads and stays disabled.

Partial mutate permission (C1, Owner decision of 2026-11-11; released in v1.12.0). Observe and mutate permissions are separate. Every observe operation a type uses (prechecks and facet observations) must be attested, otherwise the whole plugin is refused at load, as before. A mutate operation a type uses that the trust file does not allow does not refuse the plugin: it is still a mutate operation of the catalog and is verified like any other (argv, slots, the fields that fill them), but it stays disabled, and no call can be built from it (§38.8). Allowing some mutate operations is never a permission for the others, for another type, or for the plugin as a whole. With such a trust entry the plugin is usable for audit, which runs observe operations only. plan and apply refuse a run before anything is contacted (no `ssh -G`, connection, backup, observation or change) when any resource it will execute could need a mutate operation that is not allowed (§38.11).

38.5 Plugin root and file protection

The plugin root is a controller directory holding trust.toml, catalogs/ and plugins/. Its location comes only from the operator's configuration (§38.7), never from a recipe, a plugin file or MCP input.

The configured path is resolved once (it may contain symbolic links) and then walked again from / one component at a time without following symbolic links, so a link introduced after resolution is refused. Each check is made on the opened descriptor:

every ancestor of the root: owned by root or the invoking user, and not writable by group or others unless sticky

the root, catalogs/ and plugins/: directories owned by root or the invoking user, not writable by group or others

each file: a regular file opened without following a final symbolic link (and without blocking on a FIFO), owned by root or the invoking user, not writable by group or others, at most 64 KiB

A file is read from the checked descriptor. Its device, inode, size, modification time and change time must be identical before and after the read, otherwise the file is refused as changed while it was being read; a replacement by rename is therefore either invisible (the original bytes are used) or refused, and the replacement's bytes are never used. The digest is computed over exactly the bytes that are parsed. Every failure is a refusal (exit 2); nothing falls back. ACLs are not inspected directly. On Linux a POSIX ACL entry that grants write to another user or group shows in the group bits of the mode through the ACL mask, so the mode check refuses it (confirmed on Rocky Linux 9.8 and 10.2 and Ubuntu 24.04, 2026-11-01); on macOS ACLs do not show in the mode, so since v1.19.0 R7 (D-R6-2) the extended ACL of every checked directory, ancestor below the checked range, file, lock file and new temporary file is read from its descriptor (`acl_get_fd_np`): an allow entry for anyone (also this user, also one that only children inherit) with write, append, add-file, add-subdirectory, delete, delete-child, write-attributes, write-extended-attributes, write-security or change-owner is refused, as is an ACL that cannot be read or has an entry of an unknown kind; deny entries (macOS puts `everyone deny delete` on the home folder and its standard folders) and no ACL are accepted. The entries are listed with `acl_get_entry` up to `ACL_MAX_ENTRIES` (128); only its documented end (-1 with `EINVAL`, errno cleared before each call) ends the list, and any other result, a NULL from `acl_get_fd_np` other than `ENOENT` (also one without errno) and the `_FILESEC_REMOVE_ACL` marker are refused (v1.19.0 R8, R7-ACL-N01). The ACL is never changed or removed: the refusal says which object to fix. On a non-Unix controller plugins are refused.

Root ownership is not required: a root owned by the user (for example under the user's configuration directory) is accepted.

38.6 Verification rules (Core-fixed)

A data file can tighten these rules (shorter limits, fewer operations) but not loosen them.

programs: directly under /usr/bin or /usr/sbin; shells, interpreters, privilege tools (sudo, su, setpriv, pkexec, ...), remote and transfer tools (ssh, scp, curl, ...), and general file tools (cp, mv, rm, tee, dd, ...) are refused

argv: at most 16 tokens; a literal is 1–128 printable ASCII characters without spaces or braces; a whole-token slot `{name}` only after a literal `--` (which may appear once); otherwise a slot only as `--option={name}`; every slot used exactly once and declared

slots: at most 4, class `ident` with `max_len` 1–64, or class `port_spec` with `max_len` 1–16 (§38.9). A field fills only slots of its own class: an `ident` or `enum` field fills `ident` slots, a `port_spec` or `port_single` field fills `port_spec` slots

deny: at most 8 entries per type; each names one or more declared fields, each with a value the field would accept; a resource whose values equal every pair of one entry is refused (exit 2 at load when every value is a literal, otherwise when its values are evaluated, before any command runs). A deny rule can only refuse; it never widens what a type accepts. It guards against an obvious lockout (for example removing the service or port of the SSH connection); it is not the safety argument and cannot cover every path (a custom SSH port, a rich rule, a source binding)

timeout: 1–120 seconds

exit map: 1–16 entries, codes 0–255 in canonical decimal, states `[a-z][a-z0-9_]*`; a mutate operation maps only to `ok` and has no output map; an observation with an output map maps its exit codes only to `ok`

observe lint: an observe operation whose literal tokens look like a change (`--add…`, `--remove…`, `--set…`, `reload`, `start`, ...) is refused. The lint is a denylist and supplementary; it is not the safety argument

types: `<plugin id>.<name>`, never a built-in type name; 1–16 types, 1–8 fields, at most 8 prechecks, 1–8 facets; a precheck uses an enabled observe operation and expects a state it can report; a facet observes through an enabled observe operation, wants a state that operation can report (or an enum field whose every value it can report), and has a mutate `ensure` operation for every wanted state (enabled or not: a disabled one makes plan and apply refuse the resources that could need it, §38.4, §38.11); every slot of every operation a type uses is filled by the field of the same name; enum values must fit the shortest slot they fill

enabling: each plugin at most once per run

38.7 Activation

A recipe enables plugins explicitly with `plugins: [{ id, version }]` (a non-empty list, each id once, an exact `MAJOR.MINOR.PATCH` version), in the top-level recipe only: an included file that declares `plugins` is refused. Without it nothing in §38 applies, no plugin file is opened, and every behavior is exactly as before; a type named like a plugin type is an unknown resource type. With it, the plugins are loaded and verified once, before any resource is expanded, and a resource type `<plugin>.<name>` is accepted only when an enabled plugin provides it; its fields must be exactly the type's and each literal value a valid value (a value with `{{ }}` is checked when it is evaluated, before any command for that resource runs).

The plugin root is `--plugin-root <dir>` (validate, plan, apply, audit, the read-only `sinter plugin list` and `sinter plugin verify` of §38.15, and `sinter plugin install` and `sinter plugin remove` of §38.16) or, when absent, `$XDG_CONFIG_HOME/sinter/plugins` when that variable is an absolute path, else `$HOME/.config/sinter/plugins`. For validate, plan, apply and audit it is opened only when the recipe enables a plugin; `sinter plugin list` and `sinter plugin verify` open it without a recipe, only to read it (§38.15); `sinter plugin install` and `sinter plugin remove` open it without a recipe to write it as §38.16 describes. Nothing in a recipe, a variables file, a plugin file or MCP input can choose it. Only the CLI provides a plugin root; every other loader (MCP, `secrets list --recipe`, library callers) refuses a recipe that enables plugins.

Controller identity: the files and directories must be owned by root or by the invoking user (§38.5). When the controller runs as root (for example through sudo), only root-owned plugin files are accepted, whatever HOME points to.

38.8 Execution channels and the mutation permit

Two channels run plugin operations: an observe channel, used by plan, audit and apply, and a mutate channel that requires the existing `&MutationPermit`. Neither accepts a program or argv: each takes a call value only the plugin module builds, from a verified operation of the matching class that the trust file enabled, with every operand checked again. There is no generic execution channel for plugins, audit never obtains a permit (unchanged), and audit refuses a mutation-capable target. Requests use the baseline environment, never a tree identity, and the run's executor (so `--sudo` applies as for every other command). The mutation permit's construction is unchanged.

38.9 Operands and sensitivity

An operand (implemented check) is 1 to the slot's `max_len` bytes (at most 64), starts with an ASCII letter or digit and continues with letters, digits, `_`, `.` or `-`; it is checked when a resource is validated and again before dispatch. It can never be an option, a list, a path, an assignment or shell syntax. A `port_spec` operand is `PORT/PROTOCOL` or `LOW-HIGH/PROTOCOL`: ports 1–65535 in canonical decimal (no leading zero), LOW < HIGH, PROTOCOL one of `tcp`, `udp`, `sctp`, `dccp`, at most 16 bytes; it is checked at the same two points by its own class and can likewise never be an option or shell syntax. A `port_single` field accepts only a `port_spec` value without a range (`80/tcp`). A resource's values must be exactly the type's fields. Error messages name the field and never show the value. A plugin resource marked sensitive follows §31 (redacted command records, no values in output). Parser messages about data files drop quoted values.

38.10 Result classification

An observation maps an exit code listed in the operation's exit map to its state, and, with an output map, maps the trimmed output to a state only when it equals one template exactly. Anything else (an unlisted exit code, unrecognized or truncated output, a signal, an unknown completion) is an error for observations. For a mutate operation, an unlisted exit code is a failure that may have changed the target (change `possible`); a signal, a timeout, a lost connection or any transport failure after dispatch is Indeterminate (change `possible`, never `none`): the run stops (fail-fast, §17), nothing is retried, and the next run observes first. When an earlier facet of the same resource definitely changed, the change is `changed`. After a successful mutation the facet is observed again and must have the wanted state; otherwise the resource fails (or is Indeterminate when it cannot be observed). A failed precondition or observation before any mutation is a failure with no change. Standard error is never shown, and standard output only through the closed map.

38.11 plan, apply, audit, JSON and exit codes

plan and audit run prechecks and observe operations only; apply runs a facet's mutate operation only when its observed state differs from the wanted state. plan reports a pending facet as a change with a summary diff (`facet=state`) and lists the operations apply would run; an observation that fails in plan is a plan error. audit reports each differing facet as drift (dimension = facet name), and a failed precondition or observation as an error. The existing statuses and exit codes are used (§33): validation and plugin verification errors 2, plan errors 4, apply failures 5, Indeterminate 6, audit drift 7, audit errors 6, strict audit unchanged (plugin types are auditable). No JSON key is added or changed: the provenance is carried in the existing `notes` of plan/apply results and `reason` of audit results, as one line `plugin=<id>@<version> plugin_sha256=<hex> catalog=<id>@<version> catalog_sha256=<hex> registry=first-party`, followed by `observed=`, `would_run=`, `ran=` and `verified=` lists of operation or facet names. A sensitive resource keeps every §31 redaction. In plan's change analysis (§23) a plugin change counts as an opaque change.

Permissions before anything runs (C1). For plan and apply, a plugin resource needs, for each of its facets, the ensure operation of every state it may want: one operation when the wanted state is a literal enum value, and every value's operation when the value is computed (`{{ }}`, a variable, a loop item), because it is only known when evaluated. The decision is static: it never depends on what a target reports, so a resource already in its wanted state still needs its operations. When any resource of any execution of the run (every recipe of a bundle, every host of an inventory, after the exclusions of `--skip-recipe` and `--skip-resource`) needs an operation the trust file does not allow, the whole run is refused with exit 2 before `ssh -G` or any contact with a host, naming the resource, its type and the operations, never a value. plan refuses exactly when apply would, so a successful plan never promises a change apply would refuse. The engine checks the same again before any backup, observation or change, and the mutate channel refuses a disabled operation a third time. audit is not refused: it runs observe operations only. validate is unchanged (it does not know whether the recipe will be applied or audited).

38.12 MCP boundary

Resource Plugins and connection providers (Tunnel, Gateway, MCP) are separate layers. In v1.9.0 MCP refuses plugin types: a manifest that declares `plugins` is refused by every manifest tool before anything is loaded, and MCP's loader has no plugin root, so a plugin type is an unknown resource type there. Since v1.18.0 P1 every manifest tool also checks the loaded model and refuses a model with plugins, a plugin type, or any resource that carries a plugin origin record (§38.17), and the document parser refuses the origin key in every recipe; in v1.18.0 plan and audit of plugin types stay refused through MCP (Owner decision OD-P8). The MCP tool list is unchanged. MCP can never select the plugin root or the trust file. Exposing plugin types through MCP is decided with v2.0 (caller identity, target authorization, approval-based apply that includes plugin provenance in the approved digest).

38.13 Limits of the non-mutation guarantee

Sinter enforces which operations can run: only operations of reviewed first-party catalogs, pinned and attested by the Owner, and in plan and audit only observe operations. It cannot prove that an attested observe operation is read-only on the host: a misclassified operation would change the host during audit. For daemon-based tools (firewalld, NetworkManager) the change is made by the daemon, so isolating the client process would not prevent it. Digests, signatures and argv rules do not prove non-mutation. This is a documented residual risk; it must not be described as a technical guarantee.

38.14 Change history

2026-11-01: section added (Owner decision adopting E3-H; GOALS §16). §1.3 added; §36 prohibition on plugins narrowed to the data-only Resource Plugins of this section and four related prohibitions added.

2026-11-01 (step 2): §38.7, §38.8, §38.10–§38.12 implemented and made precise (activation in the top-level recipe only, the CLI-only plugin root, root-run controllers, the change states of failed and unknown mutations, provenance in existing `notes`/`reason`, the MCP refusal). The release registry stays empty.

2026-11-01 (step 4, real hosts): §38.5 ACL sentence made precise from measurements on Linux controllers.

2026-12-03 (v1.18.0 P1, not released): §38.17 added (format 2, field kinds, `requires_core`, OS profiles, expansion and origin record, reason codes, `describe`); §38.1 status and §38.12 (the model-level MCP check) updated. Format 1, the trust file, the catalog registry, C1, `install`/`remove` and the protected reader are unchanged.

2026-12-05 (v1.18.0 P4-R1, not released): §38.20 updated to Apache 0.2.0 (OS profiles el9/el10/el10a/ubuntu2404/ubuntu2604 with operation variants, OD-A1 one-time safe start, OD-A3 typed `redirect`/`proxy`/`listen`/`enabled` with port prechecks, OD-A4 static runtime checks; Debian out of scope).

2026-12-05 (v1.18.0 P4, not released): §38.20 added (Apache 0.1.0 for Rocky Linux 10 aarch64, `render.apache@1`, probe `child_generation`, `server_root` include resolution, restore classes and reason prefixes).

2026-12-05 (v1.18.0 P3, not released): §38.19 added (config types, `render.nginx@1`, `expand@2`, per-host `path_under`, the load check narrowing the handler limit of §18 for config types, nginx 0.1.0 for Rocky Linux 10 aarch64); §38.1 status, §38.18 (first validator, `date` probe command, emitted reason codes) updated. Format 1, the trust file, C1, `install` (refuses format 2), the tunnel and MCP refusals are unchanged. Owner decisions OD-P4 and OD-C9 (2026-12-05): the restore of §38.19 (merged per failed handler notification, restore codes `restore_impossible` and `restore_failed` added), audit runtime drift without a running master, and the §36 note that this restore is not a backup restore.

2026-12-04 (v1.18.0 P2, not released): §38.18 added (publication pipeline, `fsvtree.sh`, include scanner and placement rules, `validator` class, label check, effect probe); §20 names the third fixed script; §38.1 status updated. Format 1, format 2 as in §38.17, the trust file (one optional list added), C1, `install`/`remove`, the tunnel and MCP refusals are unchanged.

2026-12-03 (v1.18.0 P1 R1, not released): §38.17 updated after the independent audit of P1: one id namespace for resources, plugin resources and expanded parts (M-1); OS profiles require an os-release `ID` allow list (M-2); unit names compared after `.service` completion (L-1); `describe@1` and `fields@1` always declared (L-2); expansion types need OS support and an unresolvable origin fails closed (L-3); format-1 messages kept for unsupported formats and invalid TOML (L-4).

2026-11-01 (step 5): firewalld 0.1.0 added to the release registry from the step 4 measurements (§38.1, §38.4); what is not verified listed in §38.1.

2026-11-09 (firewalld expansion, not released): operand class and field kind `port_spec` and per-type `deny` rules added to §38.3, §38.6 and §38.9; candidate firewalld 0.2.0 kept under `plugins/candidates/`, not in the release registry until its new operations are measured on real hosts (§38.1).

2026-11-09 (firewalld 0.2.0 registration, not released): the field kind `port_single` added (§38.3, §38.6, §38.9); firewalld 0.2.0 measured on three real hosts, its plugin split into a single-port `firewalld.port` and a present-only `firewalld.port_range`, and both files moved to `plugins/first-party/` with a second release registry entry (§38.1, §38.4).

2026-11-10 (PM-2, not released): §38.15 added: the first-party plugin files embedded in Sinter, and the read-only commands `sinter plugin list` and `sinter plugin verify`; the loader and the trust contract unchanged.

2026-11-11 (PM-2 review, not released): §38.7 names the read-only plugin commands as users of the plugin root; no contract changed.

2026-11-11 (PM-2 F-5, not released; Owner decisions of 2026-11-11): `sinter plugin verify` with nothing to verify is exit 2 (`nothing_verified`), no longer a success; `sinter plugin list` keeps exit 0 for an unset or absent root. The root existence check no longer follows a final symbolic link, as the Common rules already said: a dangling link is refused (exit 2) for both commands; a link to an existing directory is still opened (§38.5).

2026-11-11 (PM-3 lock mode, not released; Linux combined acceptance Stage B): every file Sinter creates in the plugin root is opened with mode 0600 (the mode argument of `openat` had been left out, so `.lock` was created with mode 000 on Linux and refused every later install or remove); `.lock` of this user is kept at exactly 0600 (§38.16).

2026-11-11 (PM-3 R1, not released; independent review R1-01, R1-02): §38.16 states when a change counts as made: after its link, rename, removal or directory creation, whatever the following fsync does.

2026-11-11 (PM-3, not released; Owner decisions of 2026-11-11): §38.16 added: `sinter plugin install` and `sinter plugin remove`; §38.7 names them as users of the plugin root.

2026-11-11 (C1, not released; Owner instruction of 2026-11-11): partial mutate permission. A mutate operation the trust file does not allow no longer refuses the plugin; it stays disabled, and plan and apply refuse, before anything is contacted, every run with a resource that could need one (§38.4, §38.6, §38.11). Observe attestation, the digests, the registry, the plugin root and the MCP boundary are unchanged. `sinter plugin verify` reports such operations in `mutate_not_allowed`; `trust-incomplete` now means a missing observe attestation (§38.15).

2026-11-12 (release preparation for v1.12.0, not released): the status lines of §38.1, §38.15 and §38.16 say the features are to be released in v1.12.0 and record the Linux controller verification (root test suite on Ubuntu 24.04); firewalld 0.1.0 is marked as released in v1.9.0. No contract changed.

2026-11-13 (post-release): the status lines of §38.1, §38.4 (the C1 paragraph), §38.15 and §38.16 say the features are released in v1.12.0 (2026-11-12); the verification facts are unchanged. No contract changed.

38.15 Plugin management (read-only)

Status: IMPLEMENTED, released in Sinter v1.12.0 (PM-2, 2026-11-10; reports aligned with C1 on 2026-11-11). `install` and `remove` are §38.16; the trust contract of §38.4–§38.6 is unchanged by these commands.

Embedded first-party files. Sinter carries the exact bytes of every first-party plugin definition and of the catalog it names (`src/plugin/bundle.rs`, from `plugins/first-party/`), each with its SHA-256. The catalog digests are those of the registry (§38.4); the plugin digests are listed beside them. Before either command reports, the bundle is checked: every entry hashes to its digests, every embedded catalog is in the registry with the same digest, and every registry entry is embedded; otherwise the command refuses (exit 2). A test checks that the registry, the bundle, its bytes and the repository files agree. Embedding grants nothing: the loader never reads these bytes, and a plugin is used only from the plugin root, pinned by the trust file, with its operations attested or allowed there, and enabled by a recipe (§38.7).

`sinter plugin list [--plugin-root DIR] [--json]` shows every embedded plugin and every plugin the trust file pins, ordered by id and numeric version, with: `available` (embedded in this Sinter), `installed` (pinned by the trust file and its file present) and one status: `available` (not installed), `installed`, `trust-incomplete` (installed, but the trust file leaves out an observe operation the plugin's types use, so the loader refuses it, §38.4, §38.6), `missing-file`, `digest-mismatch` (a file differs from its pin or from the embedded file), `not-trusted` (files present, or the catalog not pinned), `refused` (a file or directory fails the checks of §38.5), `unsupported-by-this-sinter` (pinned but not embedded) or `unknown` (the root or trust file could not be read); and the attested observe and allowed mutate operations against the catalog's totals. A missing root (or an unset one) is nothing installed (exit 0); an unsafe root, a dangling symbolic link as the root, or an invalid trust file is exit 2.

`sinter plugin verify [ID@VERSION...] [--plugin-root DIR] [--json]` verifies the named plugins, or every plugin the trust file pins, with these checks in order: `embedded`, `trust_plugin`, `trust_catalog`, `plugin_file`, `plugin_digest_trust`, `plugin_digest_embedded`, `catalog_file`, `catalog_digest_trust`, `catalog_registry`, `catalog_digest_embedded` and `load` (the loader itself, `load_with`, with the release registry). Each check is `pass`, `fail` or `skip`. The status is `ok`, `not-installed`, `not-trusted`, `missing-file`, `digest-mismatch`, `refused`, `unsupported-by-this-sinter`, `load-refused` or `unknown`; the observe operations the plugin's types use but the trust file does not attest are listed (`required_not_enabled`; the loader refuses the plugin while any is listed), and so are the mutate operations they use but the trust file does not allow (`mutate_not_allowed`; the plugin loads, and plan and apply refuse the resources that could need them). Exit 0 when the root and trust file are sound, at least one plugin was verified and every verified plugin is `ok`, otherwise 2. Nothing verified is not a success: an unset root, an absent root, a root without `trust.toml`, or a trust file that pins nothing (without named plugins) is exit 2, with the JSON field `nothing_verified` set to `root-unset`, `root-absent`, `trust-absent` or `nothing-pinned` (otherwise `null`) and the reason on standard error. A malformed ID@VERSION is exit 2 with nothing on stdout.

Common rules. The plugin root is resolved as in §38.7. Both commands only read: the root, its directories and files are opened by the protected reader of §38.5 and the trust file is parsed by the loader's parser; whether a path exists is asked once without following a final symbolic link only to tell "missing" from "refused", and nothing compared or parsed comes from outside the protected reader. Neither command creates, changes or removes a file or directory, trusts, enables or installs a plugin, reads a recipe or contacts a target. With `--json` stdout carries one JSON document (`format` 1) with states only; messages, which may name paths, go to standard error. The commands are CLI only: MCP has no plugin tool (§38.12). Installation and removal are §38.16.

With partial mutate permission (§38.4, C1) the loader refuses a whole plugin only when its trust entry leaves out an observe operation one of its types uses: `list` reports that as `trust-incomplete` and `verify` lists those operations in `required_not_enabled`. Mutate operations the types use but the trust file does not allow do not refuse the plugin; `verify` lists them in `mutate_not_allowed`, and the plugin's status stays `installed` (`list`) or `ok` (`verify`).

38.16 Plugin installation and removal

Status: IMPLEMENTED, released in Sinter v1.12.0 (PM-3, 2026-11-11; Owner decisions D-2, D-4 and D-5 and four details of 2026-11-11). On Linux, the root test suite, which includes the plugin install, remove and C1 tests, passed on Ubuntu 24.04 x86_64 as a non-root user (2026-11-11 and 2026-11-12, strict mode); RHEL-family and root-run controllers are not verified.

`sinter plugin install ID@VERSION [--allow-mutate OP[,OP...]] [--allow-mutate-for TYPE[,TYPE...]] [--yes] [--dry-run] [--plugin-root DIR] [--json]` writes one first-party plugin of this Sinter and its catalog into the plugin root and trusts them. `sinter plugin remove ID@VERSION [--yes] [--dry-run] [--plugin-root DIR] [--json]` takes them out again. The plugin root is resolved as in §38.7. Neither command reads a recipe, contacts a target or enables a plugin (a recipe does, §38.7); both are CLI only (no MCP tool, §38.12) and Unix only.

What is written. Only the exact bytes embedded in this Sinter (§38.15), after the bundle is checked against the release registry; a version this Sinter does not embed is refused. Nothing is fetched and no other input becomes a file. The file names are built by Sinter from the validated id and version.

Confirmation and attestation (D-2). Each command first plans without changing anything and shows the plan: the directories and files it would create or remove, the trust entries, every observe operation of the catalog with the residual risk of §38.13, and the mutate operations that would be allowed or stay not allowed. install's confirmation is the Owner's attestation that those observe operations are read-only (`attested_observe`); it is not a technical guarantee. On a terminal the Owner types `yes`; without a terminal `--yes` is required, otherwise nothing changes (exit 2). `--yes` never allows a mutate operation. Mutate operations are allowed only by name (`--allow-mutate`) or per resource type (`--allow-mutate-for`, every ensure operation of that type, listed in the plan); without them none is allowed and the plugin is usable for audit only (C1, §38.4). There is no option that allows every operation. `--dry-run` shows the plan and changes nothing (exit 0).

Trust file (D-4). install appends its `[[catalog]]` and `[[plugin]]` entries at the end and never changes an existing byte; an entry that already exists must be identical (same digest, the same attested and allowed operations), otherwise install refuses: it never widens or narrows a permission, which the Owner changes by editing the file. remove rebuilds the file without the plugin's entries (and without its catalog's entry when no other trusted plugin uses that catalog), keeping the other entries in their order; the previous content is kept in `trust.toml.prev` (mode 0600), and the plan says when the rewrite drops comments or formatting. Every new trust file is parsed with the loader's parser before it is written and must read back as exactly the old entries plus (install) or minus (remove) the ones named; the limit of 64 entries of each kind and the 64 KiB file limit are checked first. The plugin is checked with the loader afterwards (`sinter plugin verify`).

Writes. Every write goes through a directory opened and checked as in §38.5 (from `/`, one component at a time, without following a symbolic link). A new file is written to a private temporary file (mode 0600, set on its descriptor whatever the umask, and checked there; on macOS an inherited ACL entry that lets anyone change it is refused), fsynced, and hard-linked to its name, which fails when the name exists: an existing plugin or catalog file is never replaced. An existing file with exactly the embedded bytes is kept as it is; with any other bytes, or as a link, it is refused. The trust file is replaced by a fsynced temporary file renamed over it. Directories are fsynced after each change. Missing directories (the root's missing ancestors from the deepest existing one, which must pass the ancestor checks, the root, `catalogs/`, `plugins/`) are created with mode 0700, set on their descriptors; existing directories keep their mode and owner, and an unsafe one is refused. One writer at a time: `<root>/.lock` (a regular file of this user, mode exactly 0600, never through a link) is locked with `flock` without waiting; a second writer is refused (exit 2). A lock file of this user with any other mode, such as the mode 000 an earlier build created on Linux, is set back to 0600 on that file itself (`fchmodat` without following a link) and then used. Under the lock the command plans again and refuses when anything changed since the plan was shown.

remove. Only a plugin the trust file pins with this Sinter's digest is removed. Each file to remove must be exactly the pinned first-party bytes, otherwise nothing changes (exit 2); a plugin file present but not pinned is refused. A catalog that another trusted plugin uses, or whose use cannot be told (that plugin's file cannot be read or does not match its pin), is kept with its entry. Order: `trust.toml.prev`, then the new trust file (from here the loader no longer uses the plugin), then the files, each read again and removed only when it still has the expected bytes.

Exit codes (D-5, §33). 0: installed or removed, nothing to do (already installed with the same permissions, or not installed), or a dry run. 2: refused, and no change is left: when install fails before the trust file is written it removes what this run placed and the directories it created (2 when that succeeds). That undo runs while the run still holds the root's `.lock` (v1.19.0 R7, D-R6-4), and removes only a file or directory that is still provably its own (opened from the root's descriptor without following a link, the recorded device and inode, one hard link, this user, the bytes written); anything else stays and the result is 5. The lock file is never removed: a new root that failed keeps the root, its lock file and the ancestors it created (reported as kept, result 2), so another process never holds a lock on a file that was removed or replaced. 5: a failure after a change began (the trust file was written, or something could not be undone); the report lists what was created, written or removed. A change counts as made as soon as its link, rename, removal or directory creation took place, even when the fsync that should make it durable (or a later check) then fails: a file or directory install placed is then undone like any other, only when it still has exactly the bytes this run wrote (2 when the whole undo succeeds, otherwise 5); a trust file that was linked or renamed is in effect, so the failure is partial (5) and nothing is undone (after a crash the file may be the new or the previous one); remove reports a file removed before a failed fsync as removed (5), and a failure after only `trust.toml.prev` was updated is still 2, since the loader never reads that file and `trust.toml` is unchanged. With `--json` stdout carries one JSON document (`format` 1: `result` `planned`, `installed`, `removed`, `nothing-to-do`, `refused` or `partial`, the operations, the directories and files, `trust` `unchanged`, `created`, `appended` or `rewritten`, and the verification status); the plan and messages go to standard error.

UNCHANGED LIMIT: the loader, the trust contract (§38.4–§38.6) and the protected reader are unchanged; a plugin installed by hand works as before. The root test suite, which exercises `flock` and hard links, passed on a Linux controller (Ubuntu 24.04); its default-ACL test passes without checking when `setfacl` or a trusted home is missing, so default ACLs count as verified only where its log shows it ran. Not verified: RHEL-family controllers, root-run controllers (sudo), file systems without hard links (install then refuses).

38.17 Plugin file format 2 and expansion (v1.18.0 P1)

Status: IMPLEMENTED (v1.18.0 P1, 2026-12-03). Design: `docs/design/v1.18.0/plugin-platform.md` §2, §2.1, §3, §6.1.1, §11 P1; ADR 0008. The publication pipeline, staged-tree validation, validators, effect probes, renderers and every product plugin are later phases (P2 and after) and are not part of this section.

Format 2. A plugin file with `format = 2` is data, like format 1: no key may hold a program, argv, environment, working directory, standard input or a file path. It declares `requires_core` (Core capabilities `name@N`; this Sinter provides `describe@1`, `expand@1`, `facet@1`, `fields@1`, `os_profile@1`), `registry` (first-party registry data files by name and SHA-256), an optional `catalog`, `doc = { en, ja }`, and 1–16 types. Every table refuses unknown keys. A capability name this Sinter does not know (for example a future `discover.collect@1`) or a newer version refuses the plugin before anything is contacted (exit 2); a feature used without its capability declared (a catalog without `facet@1`, an expansion without `expand@1`, a profiles file without `os_profile@1`) is refused as well. Every format-2 plugin must declare `describe@1` and `fields@1`, because every format-2 plugin carries doc text and every type declares fields (P1 audit L-2). Format 1 is read exactly as before; only a file whose header reads `format = 2` takes the format-2 path, and every other file (a format other than 1 or 2, invalid TOML) is refused by the format-1 path with its format-1 message (P1 audit L-4).

Trust and registries. A format-2 plugin file is used only when the Owner's trust file pins its exact bytes (§38.4, unchanged) and this Sinter's first-party format-2 registry lists them (Owner decisions OD-P1, OD-P3: embedded first-party plugins only; no third-party format-2 plugin in v1.18.0). Registry data files are resolved only against the data registry compiled into Sinter, by file name and SHA-256; nothing is read from the plugin root for them, so there is no new trust path. Both registries are empty in this release. A catalog named by a format-2 plugin follows §38.4 unchanged.

Types. A type is either a facet type (format-1 facets, prechecks and `deny` over a first-party catalog; its fields must be format-1 kinds without format-2 parameters and it is verified by the format-1 rules, C1 included) or an expansion type (`[[type.expand]]`), never both. Every type and field has `doc = { en, ja }`. Field kinds: the format-1 kinds plus `name` (`[a-z0-9][a-z0-9_-]*`, at most `max_len` ≤ 64), `int` (`min`..`max`), `bool`, `size` (digits with an optional `k`/`m`/`g`), `path_under` (an absolute path in normal form strictly below the OS-profile root `root` of every profile the type supports), `list` of one scalar kind (`max_items` ≤ 64) and `secret` (exactly `{ secret: <relative path> }`, the reference text rules of `content: { secret: … }` in `src/secret_source.rs`; no sink exists in P1). A field may be `optional` with a `default` that must itself be valid. Checking a value is a pure function with a closed error; messages name the field, never the value. Examples (`[[type.example]]`) must validate or the plugin is refused.

OS profiles. A registry data file of `kind = "os_profiles"` defines up to 16 profiles: `family` (`facts.os.family`), `os_id` (a required, non-empty allow list of the `ID` of the target's `/etc/os-release`, for example `["rocky", "almalinux", "rhel"]` or `["ubuntu"]`), `version_major = [min, max]`, optionally `version_id` (v1.18.0 P4-R1, AUDIT-P4R1 L-4: a list of exact os-release `VERSION_ID` values inside the major range; when given, any other version does not match), `arch` (x86_64, aarch64, ppc64le, s390x) and tables of `paths`, `units` and `packages` with checked values; two profiles that could match the same host (same family, a shared `os_id`, overlapping versions and architectures) are refused. The family alone would put Fedora, Amazon Linux and CentOS Stream under `redhat` and Debian with Ubuntu (P1 audit M-2); a profile matches only a target whose os-release `ID` it lists, compared exactly, and a target without an `ID` matches no profile. The `ID` is read from the same `/etc/os-release` read as the other facts; it is not a recipe fact. A type's `os` names the profiles it supports (all of the file when empty). Selection is a read-only lookup by facts. When no supported profile matches the target, the resource fails with `os_unsupported: …`, no change, nothing observed or run for it (also not by observation prefetch); audit reports an error for it. It is an error of the resource, never a refusal of the plugin at load. An expansion type must have OS support (a format-2 plugin with an expansion type and no profiles file is refused, `plugin_refused`), and a resource with an origin record whose OS support cannot be resolved from the model (plugin, type or profiles missing) fails with `os_unsupported` too: no OS support never means every OS (P1 audit L-3).

Expansion and origin record. While the recipe is loaded, a resource of an expansion type is replaced by the built-in resources its type lists. P1 allows `package` (keys `name`, `state`) and `service` (keys `name`, `state`, `enabled`) parts only; a value is a literal or exactly `{field}` (a whole field value of a compatible kind); OS-profile references, embedded braces and `{{ }}` are refused. The plugin resource's values must be literals (a `{{ }}` value is refused with `schema_refused`). Each part gets the id `<plugin resource id>/<part>`, inherits `when`, `depends_on`, `notify` and `sensitive`, depends on the part before it, and carries an origin record `{plugin_resource_id, plugin_id, plugin_version, plugin_sha256, plugin_type}` that only Core sets. A `depends_on` naming the plugin resource names all its parts. The built-ins' own rules apply unchanged. A recipe that writes `plugin_origin`, at the resource level or in `with`, of any type, is refused at load. A part that manages the same package or unit as another resource of the recipe is refused at load; packages compare by their static name and units by their static name after systemctl's `.service` completion (`nginx` and `nginx.service` are one unit; P1 audit L-1). Resource ids, plugin resource ids (and their loop instance ids) and the ids of expanded parts are one namespace: an id used by a plugin resource and by any other resource, loop, expanded part or handler, in the entry recipe or an include, is refused at load (`schema_refused: duplicate resource id`) before a `depends_on` is resolved, so a dependency can never silently change its target (P1 audit M-1).

Boundaries. The operate policy refuses every resource with an origin record through the tunnel, whatever its built-in type and whether or not the model still names plugins, at request, approver prepare and runner claim (ADR 0005 §11 M-8 extended); `class_of` makes it high. The origin record is part of the resource's entry in the approval digest (`desired.plugin_origin`); resources without one keep their previous digest entry. MCP refuses such a model (§38.12). Every plan, apply and audit result of an expanded resource carries the note `provenance: expanded_from=<id> plugin=<id>@<version> plugin_sha256=<hex> plugin_type=<type> registry=first-party`.

Reason codes (plugin-platform §2.1). New messages of the plugin platform start with a stable code: `plugin_refused` (verification, trust, registry, `requires_core`; exit 2), `schema_refused` (a value, field, expansion or origin key; exit 2) and `os_unsupported` (at the resource). The other codes of plugin-platform §2.1 are reserved for later phases. Format-1 messages are unchanged, also for a pinned file with an unsupported format or invalid TOML (`plugin: …: unsupported format N (this Sinter reads format 1)`, `invalid format: missing or invalid catalog reference`); the format-2 refusals carry the new codes.

`sinter plugin describe ID@VERSION [TYPE] [--lang en|ja] [--json]` shows a first-party plugin of this Sinter: types, fields with kinds and documentation, OS profiles, facets or expansion parts, prechecks, operations of its catalog, examples, `requires_core` and whether this Sinter provides it, the reason codes and the MCP and tunnel position (`refused`). It reads only the files embedded in Sinter, opens no plugin root, reads no recipe and contacts nothing; exit 0, or 2 for a plugin or type this Sinter does not have. Text labels are English; `--lang` selects the language of the plugin's own documentation; JSON carries both. `sinter plugin list --json` additionally reports `plugin_format` and `types` of embedded plugins.

NOT VERIFIED: any real host (no product plugin exists); OS-profile references in expansion parts and per-host selection of `path_under` roots (P2); the `plugin` component of the approval digest (plugin-platform §8.4, designed, not enabled); `describe --plugin-root` and `sinter plugin verify` reporting of format-2 specifics; `sinter plugin list` and `describe` of an embedded format-2 plugin and a build-time check that every registered plugin's examples validate (no format-2 plugin is registered; P1 audit L-5, to be done before the first registration); Japanese labels of `describe` (P1 audit L-6, with the generated Skills of plugin-platform P8). P1 provisional constraints that later phases lift by design (plugin-platform §15.2): expansion parts `package`/`service` with literal or `{field}` values only, literal plugin resource values (no `{{ }}`), the collision refusal, and `path_under` below the roots of every supported profile.

38.18 Managed publication of plugin configuration files (v1.18.0 P2)

Status: IMPLEMENTED (v1.18.0 P2, 2026-12-04). Design: `docs/design/v1.18.0/plugin-platform.md` §6.3–§6.8, §10, §11 P2; ADR 0008 §3.2, §3.10, §3.12; threat model TP-11…TP-25. No product renderer exists yet (P3), so no recipe resource reaches the pipeline in this phase; the code paths below are exercised by tests only.

Pipeline (`src/plugin/publish.rs`). For one plugin resource, which may own several files, in apply only: (0) a managed root that holds a Sinter leftover (`.sinter-stage.*`, `.sinter-vtree.*`) and any placement an include of the live or the candidate configuration could read are refused (`path_refused`) before anything is written, and leftovers are never swept; (1) every file is observed through the trusted-parent walk, `lstat` without following, the extended-attribute inspection and the held-descriptor reader (a file that changes while read, carries an attribute that cannot be preserved, or cannot be inspected is `observe_failed`); (2) equal bytes and metadata end the run with nothing written; (4) each changed file is staged with `fsstage.sh` in its destination directory with owner, group, mode and the full preserved attribute set (`user.*`, `security.selinux`); (5) with a staged-tree plan, the tree is built with `fsvtree.sh` (the main file with its managed include rewritten to the tree, mirrored unmanaged files, the candidates; files 0600, directories 0700) and the attested validator runs against it: a refusal (non-zero exit, signal, a program that cannot run) discards everything (`validation_failed`, change none), a validator that does not finish leaves the tree and the staging directories in place and lists them (`validation_unknown`, change none); (6) each live file is re-checked against its first observation (`observe_failed`, nothing published); (7) the pre-image of every replaced file is kept in controller memory only — there is no operation that writes it to the target; (8) files are published included-first, the including file last (`new` exclusive, `replace` by rename); a refusal after an earlier publication reports change `changed` with what was published, an indeterminate publication `publish_unknown` with change `possible` and no cleanup; (9) bytes and metadata are verified, then the SELinux label: a replaced file must keep the label of the file it replaced, a new file must have the policy default type for its path (`matchpathcon -n`); a mismatch is `publish_failed` (change changed) before any handler, a check that cannot be made (mode unknown, no label to compare, no policy default) is a NOT VERIFIED note, never a success claim. Disabled SELinux has nothing to check; no message suggests disabling SELinux or switching to permissive mode. There is no fallback to an unvalidated publication: a tree plan without a validator, or a validator without a tree plan, is refused before anything runs, and the whole pipeline needs the mutation permit, so plan, audit and MCP cannot reach it.

`fsvtree.sh` (OD-P11). `make <root> <root-id>` creates `.sinter-vtree.XXXXXXXX` (0700) directly in a configuration root whose `device:inode` was observed and that nobody else can rename entries in (owner root or the invoking account, not group- or other-writable unless sticky, not setgid); as root the tree's identity is a random creation group (`setpriv --regid G --clear-groups mktemp -d`). `put <ident…> <relpath> <mode>` writes its standard input to one new file (relpath of 1–4 components `[A-Za-z0-9._-]`, none `.`/`..` or starting with `-`; mode three octal digits) after proving owner, group, `device:inode` and privacy of the tree; intermediate directories are made 0700, an existing name, a symbolic link or a directory that is not its own is refused. `discard` empties the tree through its held descriptor and removes it by name only after proving name, type, owner, group and inode in a root that is still trusted; it answers `CLEANUP:clean`, `CLEANUP:left:<path>` or `CLEANUP:unknown` (exit 5). Exit 3 is a refusal with nothing written. Pinned by `SCRIPT_SHA256` in `src/fsvtree.rs`; the tests run it under `sh`, `dash` and `bash`.

Includes (`src/plugin/include.rs`). A dialect scanner finds include directives (block and line families), resolves relative arguments against the dialect's base and classifies glob, file and directory forms. Placement (§6.8): no staging place may be readable by any include of the live or candidate configuration (a glob component that could match a `.sinter-*` name, a directory form, or a literal that may be a directory refuses it); the managed include must be the single include of the managed directory in an expected context, and the rewrite for the tree changes exactly its argument.

Validator class. A catalog operation of class `validator` runs a product's configuration checker against the staged tree only: its argv names the Core-generated `{staged_root_conf}` (the tree's main file) exactly once, it has no declared slots, maps exit codes to `ok` only, has no `stdout_map` and passes the mutating-token lint. It is enabled only by the trust file's optional `attested_validator` list (a validator listed under `attested_observe` or `allowed_mutate`, or an observe operation listed under `attested_validator`, is refused; install never attests validators and keeps an existing list when it rewrites the trust file). It can never be used as an observe, precheck or handler operation, and it runs through its own channel that requires the mutation permit. The first first-party validator is nginx 0.1.0's `check` (§38.19).

Effect probe (`src/plugin/probe.rs`, OD-P5). A reload handler of a plugin succeeds only when its probe shows the new configuration took effect. `worker_generation` reads the pidfile (from the OS profile and, when the configuration names one, only if both agree), lists the master and its workers with `ps -o pid=,ppid=,etimes=`, runs the handler, then polls once a second until a worker started after the handler exists (a process id not listed before whose `etimes` is not larger than the whole seconds since the handler, read after the listing returned: both values are rounded down, so the P2 strict comparison misread reloads in the same rounded second, a P3 real-host finding) and the old generation drained (`reload` succeeds), or until the deadline plus drain allowance: a changed or missing master is `reload_failed`, an `[emerg]`/`[alert]` line in the new error-log bytes (when those bytes hold the master's `reconfiguring` notice, only the lines after the last one count: a failed reconfiguration still retrying `bind()` writes late `[emerg]` lines before the next one starts, a P3 real-host finding on the OD-P4 restore reload; without the notice such a line keeps the poll pending until the last poll, AUDIT-P3 L-1) or no new generation is `reload_not_effective`, anything not parseable is `reload_unknown`. The new error-log bytes are read from the recorded size to the end (`tail -c +<size+1>`) with the log's size and identity checked before and after the read; a rotated, replaced or truncated log, more than 64 KiB of new text or a failed or short read leaves the log criterion undecided, which makes an otherwise successful poll `reload_unknown` (audit P2 M-3). Probe commands are Core-fixed read-only argv (`/usr/bin/ps`, `/usr/bin/tail -c +<offset>`, `/usr/sbin/matchpathcon -n`, and since P3 `/usr/bin/date -u +%s` for the load check of §38.19), checked again by `TargetFs` before dispatch. No reboot or restart is ever triggered by a probe.

Reason codes. The pipeline and the probe produce `path_refused`, `observe_failed`, `validation_failed`, `validation_unknown`, `publish_failed`, `publish_unknown`, `reload_failed`, `reload_not_effective` and `reload_unknown` (plugin-platform §2.1). `describe` kept reporting only the three P1 codes as emitted in P2; since P3 (§38.19) every code except the SQL codes (P6) is emitted, including the restore codes `restored`, `restore_impossible`, `restore_failed` and `restore_unknown` (OD-P4; the middle two added in P3).

Independent-audit remediation (2026-12-05, audit P2 CONDITIONAL GO, MEDIUM M-1..M-3 and LOW L-1, L-3 fixed): the block-family tokenizer follows the Nginx rules (a backslash escapes the next byte in quoted strings and words; a quoted string must be followed by whitespace, `;` or `{`) and refuses what it cannot classify (a quote or `}` inside a word, `${`, an escaped directive or block name, a trailing backslash), never reading it as "no include" (M-1); for a dialect that reads matched directories recursively (`literal_may_be_directory`, Apache), a pattern that matches the staging directory or an ancestor reaches it (M-2; httpd behaviour from its source, NOT VERIFIED on a real httpd); the effect probe's log criterion as in the paragraph above (M-3); the staged tree mirrors managed-directory entries with the products' dot-file rule (a leading `.` only by a literal `.`), while placement keeps the stricter match (L-1); a tree or staging directory left after success is listed in the result's leftovers (L-3). `run` still takes the includes and tree plan from its caller (L-2, documented precondition for the P3 wiring).

NOT VERIFIED: any real host (fsvtree.sh as root with a real random group, SELinux labels and `matchpathcon`, the validator and probe against a real product); OS-profile substitution under `expand@2` and per-host `path_under` roots (P1 constraints 1 and 4, deferred to P3 with the first renderer that consumes them; `expand@1` and the provided capabilities are unchanged); the `plugin` component of the approval digest; the tunnel and MCP keep refusing every plugin operation.

38.19 Format-2 config types and the Nginx plugin (v1.18.0 P3)

Status: IMPLEMENTED (v1.18.0 P3, 2026-12-05). Design: `docs/design/v1.18.0/plugin-platform.md` §3.2, §6, §7.2, §11 P3; Owner decisions OD-P5 (positive probe), OD-P10 (real-host matrix: only measured combinations are registered), OD-P11, and, approved 2026-12-05 as mandatory for the first-party web-server plugins, OD-P4 (restore) and OD-C9 (published-but-not-loaded detection).

Config types. A format-2 type has exactly one of facets, expansion parts or a `[type.config]` table (capability `publish@1`). The table names a Core renderer (`render`, only `nginx.server` of `render.nginx@1` exists), the file name `sinter-{name}<suffix>`, OS-profile path keys for the managed directory, the configuration root, the main file, extra read-only roots, the pidfile and the error log, the file mode (four octal digits, never world-writable), the validator and handler operations of the plugin's catalog, the probe kind and its deadline (1..60 s) and drain allowance (≤ 300 s). Load-time checks: the renderer's exact field set and kinds; every path key exists in every supported profile; the main file's parent is the configuration root and the managed directory lies below it; the validator op has class `validator` and the handler op role `handler`; a resource of the type must notify a `plugin` handler of the handler op (otherwise `schema_refused`); `{{ }}` stays refused in `with` and in plugin files. The validator must be attested and the handler allowed (C1, before any contact).

Renderer. `nginx.server` (`src/plugin/nginx.rs`) writes one `server {}` block with `listen` (1–4 ports, optional `[::]:` twin), `server_name` (plain DNS names), `root` (`path_under` the profile's `web_root`), `index` and `autoindex on` only when asked; every value is one unquoted token that cannot end a directive, open a block, comment, quote, escape or expand a variable (checked again in the renderer, independent of the field kinds). Errors name the field, never the value.

`expand@2` and per-host roots. An expansion part value `{os.packages.<k>}` or `{os.units.<k>}` (sinks `package.name`, `service.name`; the key must exist in every supported profile) is substituted with the selected profile's entry in `Engine::connect` after the target facts are gathered; until then it holds the first supported profile's entry, and collision checks consider every profile's entry. A `path_under` value must be strictly below the root of some supported profile at load time and below the selected profile's root at run time (`path_refused`).

Plan, apply, audit (`src/plugin/config_run.rs`). Plan and audit observe the live file, the main file and its includes through the held-descriptor reader; every include fact (managed include, include roots, mirrored files, the tree rewrite) is derived from the bytes observed in the run (P2 L-2). A managed file with more than one hard link is refused (`path_refused`) in the view and again in the pipeline (step 1). Apply runs the §38.18 pipeline with managed roots = the managed directory and the configuration root; a changed file notifies the handler, which runs inside `worker_generation` (master from the profile's pidfile, deadline and drain from the table): `effective` is success, `pending`/`unknown` indeterminate, anything else failed. A failed, ineffective or undecided reload after publication reports the divergence (new file on disk, running service on the previous configuration, a restart would load it) and never success.

Load check (cross-run, Caddy review H-1 / F-C1). UNCHANGED LIMIT of §18 (a handler is not recorded across runs) is narrowed for config types: when the live file already has the desired bytes and metadata, plan, apply and audit compare its modification time with the start of the master's oldest current child, both on the target clock (`date -u +%s` minus the largest `etimes`). A child started a whole second or more before the modification means the running service has not loaded the file: plan reports a change (`reload pending`), audit drift on `runtime`, and apply re-validates the live tree through the pipeline without writing (`revalidate`), reports the resource changed and notifies the handler, whose probe decides. A check that cannot decide (pidfile names no process, no worker, unparseable answers) is treated as not loaded; no pidfile means no running master: the load is not checked, and an apply with the file already desired reports no change with verification `not_performed` and the reason (never verified, AUDIT-P3 M-3). Limits: all children respawned after crashes look loaded; a modification time set back by hand hides a pending reload; publication and reload less than about two seconds apart cannot be separated; an old worker still draining at the next run asks for one more reload; a forward step of the target's wall clock after the publication can make an unloaded file look loaded; a stale pidfile whose process id was reused is read as that process (AUDIT-P3 L-2). Audit also reports `runtime` drift when no master runs (the file is not in effect; never compliant, OD-C9).

Restore (OD-P4, plugin-platform §6.3 step 11, §6.9). After `reload_failed`, `reload_not_effective` or `reload_unknown`, the restore plans of every config resource that published in this run and notified the handler are merged into one (different trees or a file in two plans: `restore_impossible`, nothing written). Every file must still have exactly the state the publication verified (a third-party change is never overwritten); the previous configuration is validated as a whole on a staged tree (pre-image bytes, without the files the publication created); the pre-images are staged with their owner, mode and full xattr set (SELinux label) and published in reverse order, created files removed (`rm -f --` after an identity re-check), each re-checked immediately before; bytes, metadata and label are verified. Then the master is read again: when every file is back and verified and the master runs, the handler reloads once more under the effect probe; when it does not run, the result is `restore_failed` (no start operation exists in the catalog, so none is run); after `restore_failed` or `restore_unknown` the master is only read and never reloaded, so an unvalidated mix is never loaded (AUDIT-P3 M-1). When the handler never reloads (a later resource failed, an earlier handler failed, a cancellation skipped the handlers, or the handler stopped before its reload), the waiting publications are restored without a reload under the same rules, unless a handler of the same plugin reloaded the service in this run, or any step ran after the first publication that is not on the allow-list of steps known not to start, restart or reload a service (resources not dispatched, config resources of the same plugin, `file` resources without `validate`, `directory` resources, handlers that did not run, the plugin's own probe handler); any other dispatched or attempted resource or handler, a failed one included, blocks it (fail closed; then nothing is restored and the divergence is reported; RECHECK-P3 R-M1, RECHECK2-P3 R2-M1). Restore plans wait only under the type's own probe handler; the outcome is a note on each contributing resource and the run is `apply_failed` (`indeterminate` for `restore_unknown`) (AUDIT-P3 M-2). The handler result stays failed (indeterminate for `restore_unknown` or an undecided original reload) and its reason gives the original code, then `restored`, `restore_impossible`, `restore_failed` or `restore_unknown`; the text states the files left on disk and the running state only as far as the reload's verdict proves it. A publication that fails partway restores the files published so far at once. Pre-images stay in controller memory (never on the target, in logs, audit records, provenance or `Debug` output); no persistent state is added, and a controller crash is detected by the load check or the file diff, never reported as success. Plan, audit and MCP cannot restore (mutation permit).

Nginx 0.1.0 (`plugins/first-party/`, registered in `FIRST_PARTY_CATALOGS`, `FIRST_PARTY_PLUGINS_V2`, `FIRST_PARTY_DATA` and the bundle). Catalog: `check` (validator, `/usr/sbin/nginx -t -q -c {staged_root_conf}`, exit 0 = ok) and `reload` (mutate, handler, `/usr/bin/systemctl reload -- nginx.service`, exit 0 = ok). Types: `nginx.install` (expansion: package and service via `{os.*}`) and `nginx.site` (config, `conf.d/sinter-<name>.conf`, 0644). Profile `el10`: Rocky Linux 10, aarch64 only; every other target is `os_unsupported`. `sinter plugin install` refuses format-2 plugins (it never writes `attested_validator`); `list` shows format 2 and the type names; `describe` reads the embedded format-2 file.

Nginx 0.1.1 (v1.20.0 NR-13): the catalog operations, types and fields of 0.1.0 unchanged; profile `el10` admits Rocky Linux 10 x86_64 as well (measured 2026-12-19 on Rocky Linux 10.3 x86_64, SELinux enforcing). 0.1.0 keeps its bytes, digests and aarch64-only profile, and both may be pinned in one trust file; a recipe enables one of them.

Not in P3: starting a stopped service after a restore (no start operation is registered), TLS, `location`/proxy directives, other distributions and architectures (OD-P10, not measured), Apache (P4), MCP/Tunnel exposure (refused).

38.20 The Apache plugin (v1.18.0 P4, P4-R1)

Status: IMPLEMENTED (v1.18.0 P4 and P4-R1, 2026-12-05). Design: `docs/design/v1.18.0/plugin-platform.md` §7.3 and §7.3.1 (measured facts and P4 decisions), `docs/design/v1.18.0/apache-p4r1.md` (P4-R1); Owner instruction 2026-12-05 §5 (OD-P4, OD-C9, explicit restore classes, R-L1, R3-L1) and 2026-12-05-3 §2 (OD-A1 to OD-A4; Debian out of scope; RHEL keeps its acceptance exception). The paragraphs below describe P4; "P4-R1" says what 0.2.0 changed.

Apache 0.1.0 (`plugins/first-party/`, registered like nginx 0.1.0). Catalog: `check` (validator, `/usr/sbin/httpd -t -f {staged_root_conf}`, exit 0 = ok) and `reload` (mutate, handler, `/usr/bin/systemctl reload -- httpd.service`, a graceful restart). Types: `apache.install` (expansion: package and service via `{os.*}`) and `apache.vhost` (config type, renderer `apache.vhost` of `render.apache@1`: one `<VirtualHost *:port ...>` with `ServerName`, `ServerAlias`, `DocumentRoot` and one `<Directory>` with `Options Indexes|None`, `AllowOverride None`, `Require all granted`; never `Listen`, `Include`, `LoadModule`, `ServerRoot` or `PidFile`). Profile `el10`: Rocky Linux 10 aarch64 only (OD-P10); Debian and Ubuntu are `os_unsupported` (P4-R1: this profile is now `el10a`, and `el10` is the x86_64 profile; see below).

Includes (RECHECK-P2 R-L1). `[type.config]` may name an OS-profile `server_root` (only with the `apache.vhost` renderer). The Apache dialect resolves relative `Include`/`IncludeOptional` arguments against it, not against the main file's directory (measured with `httpd -t -f`), reads a literal directory recursively, and leaves relative includes in place in the staged tree (`relative_in_tree = false`; the staged main file keeps the product's `ServerRoot`). Every `ServerRoot` of the main file must be literal, absolute, at the server config level and equal to `server_root`, and every `PidFile` must name the profile's pidfile (`path_refused` otherwise). The main file may lie below the configuration root (`conf/httpd.conf`).

Probe `child_generation` (`probe.child_generation@1`, `src/plugin/probe.rs`). The `worker_generation` criteria with: the master checked by name (`ps -o pid=,ppid=,etimes=,comm= -p <pid>`, `process = "httpd"`; a pidfile naming another process is no master), Apache's log format (`:emerg]`/`:alert]`, scoped after the `AH00493` graceful-restart notice), and an `emerg`/`alert` line deciding only after a 3-second settle or at the last poll (the parent exits shortly after the alert, which must read as `reload_failed`, not `reload_not_effective`). The load check also needs the pidfile to be written after the file (httpd rewrites it for each generation), and a pidfile left by an exited parent is "not running" (`LoadState::NotRunning`).

Restore classes. A restore after a reload adds `restore_class=` to the handler provenance and reason: `reload` (restored and confirmed), `needs_start` (files restored, the service is not running: measured after a graceful restart whose new `Listen` could not be bound; result `restore_failed`, Sinter does not start the unit and never reports it as running), `impossible`, `failed`, `unknown`; when the reload never ran, the resource reason names `no_reload` (restored without a reload), `no_reload_blocked` (not restored), or `impossible` / `failed` / `unknown` for the restore codes (AUDIT-P4 M-1: a restore refused before any write is `impossible` on both paths). After a reload, the master is read for every class (no second reload unless every file is back) and the provenance names `service_after_restore=running|stopped|unknown`; a stopped service ends the resource reason with "the service is not running", and the start advice says a start reads the whole live configuration, so the cause must be fixed first (AUDIT-P4 L-1, L-2). Each config resource whose publication a restore handled gets a reason starting with `reverted: `, `reverted on disk: `, `reverted without a reload: ` or `not reverted: ` (RECHECK-P3 R-L1); JSON keys, statuses, reason codes and exit codes are unchanged. The restore without a reload states that a reload or restart by someone else in between is outside what Sinter observes (RECHECK3-P3 R3-L1).

P4-R1 (apache 0.2.0). OD-A2 profiles: `el9`, `el10` (Rocky Linux and AlmaLinux x86_64; RHEL x86_64 maps to them but stays an acceptance exception, never reported as PASS without a run), `el10a` (Rocky Linux 10 aarch64), `ubuntu2404`, `ubuntu2604` (x86_64; `VERSION_ID` exactly 24.04 / 26.04 through the generic optional profile key `version_id`, so the interim 24.10 / 26.10 are `os_unsupported`, AUDIT-P4R1 L-4). Each profile holds the measured paths, unit text digest, `ExecStart`/`ExecReload`, pidfile, `ss` path, SELinux `http_port_t` list (EL), the Ubuntu `envvars` values and `Define` prelude, and an `ops` map from the logical operations (`check`, `reload`, `start`) to catalog variants (`check_apache2`, `reload_apache2`, `start_apache2` on Ubuntu); the map and the names are verified at load, and an unregistered OS, version or architecture is `os_unsupported`. The trust gate requires every validator and reload variant; `start`/`start_apache2` are optional. On Ubuntu the managed directory is `sites-enabled` (a regular file; the package's links are mirrored into the validation tree as the bytes of their targets, `link_source`), the validation main file starts with the profile's `Define` lines, and `/var/run` -> `/run` (24.04) and `apachectl` -> `apache2ctl` are checked with `readlink`. OD-A3: typed `redirect`, `proxy`, `listen` and `enabled` (one token per value; injection characters, non-URL targets, ambiguous redirect/proxy prefixes refused). Plan and apply check, for every new `Listen` port, the profile's `http_port_t` list and `ss -H -l -t -n` (a port already listened on, httpd's own included, is refused), and on Ubuntu the package's `mods-enabled` links for `proxy`; audit skips these publication prechecks (a busy port is drift, not an error). OD-A4: `src/plugin/apache_runtime.rs` reads the unit with a fixed `systemctl show --property=...` (properties that systemd omits when empty read as empty; state properties must be present) and refuses drop-ins, a unit file, `ExecStart`, `ExecReload`, `Environment`, `EnvironmentFile`, `RootDirectory` or `RootImage` other than the profile's, `OPTIONS` or a non-assignment line in `/etc/sysconfig/httpd`, an Ubuntu `envvars` other than the package's lines and values, a running service whose pidfile does not name `MainPID`, and a systemd manager environment (`systemctl show-environment`, fixed argv, a sensitive read whose values are never logged or shown) that sets a variable the unit's commands expand (`OPTIONS` on EL) or any `APACHE_*` variable on a profile with the `apachectl` wrapper (AUDIT-P4R1 M-1); nothing is sourced or evaluated. OD-A1 (`safe_start` in `src/plugin/run.rs`): after a restore whose class would be `needs_start`, Sinter starts the unit once only when the trust file allows the profile's start variant, the unit was running before the apply (the state at the first changing config view of the unit; refused when a resource dispatched earlier in the run acted and is not a `directory`, a `file` without `validate` or a config resource of the same plugin, AUDIT-P4R1 L-1) and unchanged before the reload, the reload's failure signature holds within 120 s (`failed`, `exit-code`, the same invocation, `ExecMainPID` the old master, the same `NRestarts`), the error log has an `emerg`/`alert` line, the whole live configuration validates, and no other operation acted (the condition-5 read also runs every OD-A4 check again, AUDIT-P4R1 M-2); it then confirms within 30 s (new invocation, pidfile = `MainPID`, the restored files loaded, no new `emerg`/`alert`), reports `restore_class=started` with `safe_start=attempted safe_start=confirmed` (plus `safe_start_log_check=unreadable` when the error log could not be read after the start, AUDIT-P4R1 L-3), and never retries. A start that fails or is not confirmed, or any unmet condition (named in the reason), is `needs_start`; a service stopped before the apply is never started. The handler and the run stay failed in every case. On Ubuntu (24.04, 26.04 measured) the safe start is never attempted: the error log lies below `/var/log`, which the `syslog` group can write, so the trusted-parent check refuses the log, the `emerg`/`alert` condition cannot be read and the class stays `needs_start` (the effect probe confirms reloads without the error-log criterion there).

Not in P4-R1: Debian (out of scope, Owner 2026-12-05-3), RHEL hosts (not measured), aarch64 other than Rocky Linux 10, TLS, a `ServerRoot` or `PidFile` set in an included file (a `PidFile` there is detected only while the service runs, through the `MainPID` check), changes made between the runtime read and the reload (TOCTOU; handled by the restore and the one start), SELinux booleans (a proxy backend answers 503 while `httpd_can_network_connect` is off).

39. CLI usability: selector, inventory detection, short options

Status: IMPLEMENTED; released in Sinter v1.10.0 (the release acceptance did not exercise it; live Linux acceptance of the features not yet run). Sinter v1.9.0 does not contain it. The inventory names `inventory.yaml`, `inventory.yml` and `inventory.toml` of §39.3 are released in Sinter v1.11.0 (the release acceptance did not exercise them). It is not a completion condition of the v2.0 Secure MCP Tunnel and does not change that roadmap. Register entries (local work register): FR-072 selector (§39.2), FR-073 inventory detection (§39.3, §39.4), FR-074 short options (§39.5). Owner decisions D-1 to D-5 of 2026-11-04 settled what were open questions U-1 to U-10 of the earlier proposal.

39.1 What does not change

With no selector, every existing command behaves as in v1.9.0: same targets, same output byte for byte, same exit codes. With neither `--host` nor `--inventory` the target is the local host, and a file named `hosts.yaml` next to the recipe has no effect. `--limit` still needs `--inventory`, and still narrows only. `mcp` has no selector and no detection.

39.2 Selector argument (FR-072)

`validate`, `plan`, `apply` and `audit` take an optional second positional argument:

sinter validate nginx.yaml web01
sinter plan nginx.yaml web01
sinter apply nginx.yaml web01
sinter audit nginx.yaml web01
sinter apply nginx.yaml @web
sinter apply nginx.yaml web01,web02
sinter audit nginx.yaml @web,@db

Grammar: one or more arguments, each a comma-separated list; together at most 256 items. `NAME` and `host:NAME` are an inventory host and only a host. `@NAME` and `group:NAME` are an inventory group and only a group. A `NAME` that is both a host and a group of the inventory is refused with the two forms that settle it: what a command means does not depend on how the inventory happens to be named, and a host and a group may still share a name when written with a prefix. Names follow §19.2, so a name has no `:`. A repeated item, and a host reached twice, runs once. There are no patterns, exclusions or implicit "all" (since v1.19.0: no implicit "all"; only the literal `@all`, below); those are refused, and patterns stay with `--limit`.

`@all` (v1.19.0 batch 1, V19-UX-03; implemented on the development line, not released; design `docs/design/v1.19.0/cli-usability-batch1.md` §1). A selector item that is exactly `@all` names every host of the inventory the run uses; nothing else ever means it. `all` and `host:all` name a host called `all` (exit 2 if there is none; the message for `all` says "write @all"); `group:all` names a group called `all`; `@ALL` and `@All` are groups of those names (names compare exactly); `@all*`, `@*` and `*` are refused (no patterns). No selector, an empty selector and `,` still select nothing, as before. `@all` keeps every other rule of a selector: with `targets` it narrows to what `targets` select and never widens; for one plain recipe without `targets` it runs on every inventory host (the one new authority, and it needs the literal `@all` on the command line); a recipe of a bundle without `targets` is still exit 2; with `--host` or `--limit` it is exit 2. Inventory discovery, environment binding, plan and apply binding, approvals and `allow_implicit_apply` are unchanged, and an `apply` with `@all` on its command line names its hosts as any selector does. When the inventory defines a group `all`, `@all` is refused as ambiguous (exit 2); `group:all` still names that group, and loading such an inventory is not refused. `@all` is not accepted by `--limit` or by `discover` (exactly one host). `default_target` may not contain it (§40.4).

Several arguments and the first-argument rule. The first positional argument is always the recipe; every further argument is a selector item list (`sinter plan site.yaml @web @db web01`). Several recipes on one command line are not introduced. A selector item can never be a path (`/` is not a name character); an item that looks like a recipe file (`other.yaml`) and is not an inventory host gets the hint "only the first argument is a recipe, every further argument is a selector (run several recipes as a bundle)". Next-step hints (V19-UX-16, part; text only, no selection, exit code or JSON change): `all` that is not a host suggests `@all`; an unknown host or group close to a defined one gets "did you mean …?" (edit distance 1 for names of up to 4 characters, else 2; at most three suggestions); "recipe X declares no targets" with `--inventory` adds that a single recipe can name its hosts after it (a host, `@group`, or `@all`).

Meaning, by recipe:

A recipe with `targets`, alone or in a bundle: the selector works as `--limit` does in §19.2. It narrows and never widens: a name outside `targets` is exit 2, a host of `@group` outside `targets` does not run, and a recipe of a bundle left with no host is skipped.

One plain recipe without `targets`: the selector names the hosts it runs on, and no others. This gives an explicit name the authority `--host` already has; an inventory still selects nothing by itself.

A recipe of a bundle without `targets`: exit 2, as with any inventory. A one-recipe bundle is a bundle.

Failures, all exit 2 before any `ssh -G`, connection or command: an empty selector or item, a character outside the name rules, a name the inventory does not define as that kind (the message points out a group written without a prefix and a host written with one), a bare name that is both a host and a group, an item that reaches no host any recipe's `targets` select, a selection of no host, a selector with `--host` (`-H`) or with `--limit`, and no inventory (§39.3). A name never falls back to an `~/.ssh/config` alias or to `--host` behaviour. `localhost` has no special meaning: it works only if the inventory defines it.

Implementation: the selector is parsed into the same `ParsedLimit` as `--limit` and evaluated by the same `match_limit`, `Resolution` and `Limited`, so there is one selection path. For a recipe without `targets` its names become the `TargetSelector` passed to the same `resolve`. A selector that was not applied stops the run as a `--limit` that was not applied does (§19.2).

`validate` with a selector reads the inventory, evaluates the selection as `plan` does, checks the variables of the selected hosts with `--vars-file`, and contacts nothing and runs no `ssh -G`. `--vars-file` otherwise works as with `--limit` (§19.5), with the inventory the selector found.

Output, only with a selector. Text: an `inventory: <path> (auto-detected)` or `(--inventory)` line first, a `selector:` line instead of `limit:`, hosts left out marked `excluded by the selector`, and for a recipe without `targets` the line `targets: none declared; running on the hosts the selector names`. JSON: always the aggregate document of §19.4, with `selector` (the items) instead of `limit`, `inventory`, `inventory_source` (`detected` or `explicit`), `targets_declared` on each `resolution` entry and `excluded_by: "selector"`. A `validate` document gains `selector`, `inventory`, `inventory_source`, `selected_executions` and `targeted_executions`. With JSON the `inventory:` line goes to stderr. Exit codes are those of §33.

39.3 Inventory auto-detection (FR-073)

Detection runs only with a selector and without `--inventory`. `--inventory PATH` always wins, keeps every rule it has today (no new check), and a broken or missing named file is an error that never falls through to detection.

The names are `hosts.yaml`, `hosts.yml`, `hosts.toml`, `inventory.yaml`, `inventory.yml` and `inventory.toml` (the last three since SR-2, Owner decision of 2026-11-10), and the places are the current directory and the directory of the recipe or bundle as named on the command line (a symbolic link to a recipe does not move it). A recipe or bundle found by name rather than given as a path adds no place (§40.3). Parent directories and the home directory are not searched, and there is no environment variable or per-user default.

Exactly one file may be found. Two names in one directory (a `hosts.yaml` and an `inventory.yaml` too), or files in both places, are exit 2 listing the candidates and pointing to `--inventory` and the project file's `inventory`: Sinter never picks by priority. A file of another tool under one of these names (an Ansible `inventory.yml`, say) is a candidate like any other: next to a Sinter inventory it makes the detection ambiguous, and alone it is refused as an invalid inventory; name the Sinter inventory with `--inventory` or in the project file. Two hard links of one file are two candidates, since their format can differ. The same directory reached twice counts once.

A candidate that exists and cannot be used is an error, never a miss: nothing falls back to another file, another host or the local host. Refused, with exit 2 before any `ssh -G`:

a symbolic link, also a dangling one, and also when another candidate exists;

a recipe directory reached through a symbolic link, except, for an invoking user other than root, one owned by root anywhere but the last component (the system's own layout, such as `/var` on macOS). A root run gets no exception, because everything it clones or unpacks is root's too;

anything but a regular file, without blocking on a FIFO;

a file not owned by the invoking user or root, or writable by group or others;

a directory holding the file that is not owned by the invoking user or root, or is writable by group or others (a sticky bit does not excuse it);

a file larger than 1 MiB, not valid UTF-8, or invalid under §19.2;

`known_hosts` on any host: it could satisfy strict verification for a host of the file's choosing, so only `--inventory` may set it;

a relative `identity_files` entry on any host, including `~other/...`, whose meaning would depend on the current directory. Absolute and `~/` entries stay allowed (§39.4).

Time of check and time of use: a candidate is opened with `openat` and `O_NOFOLLOW`, every check is made on that descriptor, and the bytes parsed are read from it; a change to its size, times or link count during the read is refused. The file is read once, so replacing it later changes nothing about the run.

The path used is absolute and shown before the hosts are evaluated (§39.2).

Known limits. A cloned repository's `hosts.yaml` is owned by whoever cloned it, so the owner checks do not stop it. It can aim `address` at any host, and the protection left is strict verification against the user's own known_hosts (it reaches only hosts already trusted), `targets`, the path shown, and `plan` first. ACLs the mode bits do not show (macOS extended ACLs) are not inspected. Ancestors of the directory are checked for symbolic links only, not for modes: replacing one can bring in only directories and files this user or root already owns, because the owner checks apply to what is opened, and a stricter rule would refuse ordinary group-writable parents. Automation should name `--inventory`.

v1.19.0 batch 2 (development line, not released; V19-UX-16; design `docs/design/v1.19.0/cli-usability-batch2.md`): `sinter inventory list [SELECTOR...]` shows the inventory's hosts (address, port, user, groups) and groups without contacting any host or running `ssh -G`. It resolves the inventory as `plan` does (`--env`, `--inventory`, the project file, auto-detection; `--config`, `--no-config`) and checks a selector with the §39.2 rules (`@all` only when written); JSON schema `sinter-inventory-list/1`. A recipe argument that names no file keeps its message and exit code and adds one hint: the first argument is the recipe when it looks like a selector, no extension is added ("did you mean site.yaml?"), or a near name in the same directory.

39.4 SSH authentication (no new mechanism)

Host management and key management stay separate; §19.1 is unchanged. The key file list is taken whole from the first source that names any: `--identity` > inventory `identity_files` > OpenSSH `IdentityFile` > standard keys. ssh-agent is a separate path tried first, as §19.1 describes. The usual way to use the operating system's keys is to omit `identity_files`; a host that needs its own key sets it, and `--identity` overrides for one run. Strict known_hosts verification (§19) is unchanged, and `--known-hosts` on the command line still applies.

39.5 Short options (FR-074)

`-H` is `--host`, `-p` is `--port`, `-u` is `--user` and `-i` is `--identity`, on `validate`, `plan`, `apply` and `audit`. Long options all stay, and a short option means exactly its long option, including where `validate` ignores it. `--inventory`, `--limit`, `--sudo` and `--format` have no short form. `secrets decrypt -i` and `secrets encrypt -r`, `-o`, `-f` are separate subcommands and keep their meanings. `-H` with a selector is exit 2, as `--host` is.

39.6 Verification status

Tests: `tests/cli_selector.rs` and the unit tests of `src/inventory.rs`, `src/inventory_detect.rs` and `src/main.rs`, with a scripted `ssh` and counting listeners. Not verified by them: real SSH hosts and Linux controllers, whose acceptance is a separate step; and a file really owned by another user, which needs root while the release gate runs as a non-root user: that refusal is proven on real descriptors judged as a stand-in user, and the same goes for its directory.

39.7 Change history

2026-11-04: section added as a proposal after the v1.9.0 publication (Owner direction). No implementation, test, or earlier section changed.

2026-11-04: implemented under Owner decisions D-1 to D-5 (FR-072 to FR-074), replacing the proposal text and the open questions. §19.2 gained the exception for one plain recipe without `targets`; §19.4 and the value set of `excluded_by` were extended. Nothing released.

2026-11-10 (SR-2, not released): §39.3 gained the names `inventory.yaml`, `inventory.yml` and `inventory.toml` (Owner decision). A directory holding a `hosts.*` and an `inventory.*` file, which used `hosts.*` until then, is now exit 2 as ambiguous; no other rule of the section changed.

2026-11-11: status updated after the v1.11.0 publication; the SR-2 inventory names are released in v1.11.0. No contract changed.

2026-12-15 (v1.19.0 batch 1, not released): §39.2 gained `@all` (V19-UX-03), the first-argument rule and the next-step hints (V19-UX-16 part). Without `@all` on the command line, selection is unchanged.

40. Project configuration, recipe search, layered variables, backup store, partial runs

Status: IMPLEMENTED; released in Sinter v1.10.0 (the release acceptance did not exercise it; live Linux acceptance of the features not yet run). The bundle directories and the search of §40.2 (§40.11) are released in Sinter v1.11.0 (the release acceptance did not exercise them). Without a project file and without the new options, every command behaves as in §39, with one stated exception (§40.5, unknown variables).

40.1 The project file

A project file holds what an operator would otherwise repeat on every command line. It has its own name so that no recipe, inventory or variables file is ever taken for one.

```yaml
version: 1
recipe_paths:              # directories searched for a recipe or bundle name
  - /opt/sinter/recipes
  - ./recipes
inventory: ./hosts.yaml
vars_files:                # lowest precedence first
  - ./vars/common.yaml
  - ./vars/production.yaml
backup:
  directory: /var/backups/sinter    # a path on each target
  # also timestamp (§40.12) and recipients (§40.13)
default_target: "@web"     # optional, see §40.4
allow_implicit_apply: false
strict_vars: false
environments:             # v1.18.0 V1, §19.6 (then no top-level inventory)
  names: [dev, prod]
  bind:
    dev:  { inventory: ./inventories/dev.yaml }
    prod: { inventory: ./inventories/prod.yaml }
approval:                 # v1.24.0, §43.4: how an approval is given
  mode: confirm           # strict | short | confirm | auto
```

Every field but `version` is optional; an unknown field, a wrong type or a duplicate entry in a list is exit 2. A relative path in the file is relative to the directory holding the file, never to the current directory. `~` and environment variables are not expanded: a path means what it says wherever the command is run.

Discovery. `--config PATH` names the file (it must exist; nothing is searched). `--no-config` ignores any project file, and the two exclude each other. Otherwise the current directory only is looked at for `sinter.yaml`, `sinter.yml` and `sinter.toml`. Parent directories, the recipe's directory and the home directory are never searched: a file in a directory above, or next to a shared recipe, says nothing about what the person running the command wants. A project file up to 8 directories above, not past the home directory or a repository's top, is only named in a note on stderr (`exists but is not used`), never opened, so a command run from a subdirectory does not look as if it had its project's settings. A recipe called `sinter.yaml` in the current directory is read as the project file and refused with that explanation: rename it, or use `--no-config`. Applies to `validate`, `plan`, `apply` and `audit`, and since v1.24.0 to a local `approve`, for `approval.mode` only (§43.4); `mcp` and `secrets` never read a project file. No file found means no project: the command is what it was before.

A discovered file arrives without having been named, so it is held to the §39.3 rules: exactly one candidate (Sinter never picks by priority), not a symbolic link, a regular file, at most 1 MiB, file and directory owned by this user or root and not writable by group or others, checked on the open descriptor that is then read. Any failure is exit 2, and nothing falls back to "no project file". A file named with `--config` is what the operator asked for: it must be a regular file of at most 1 MiB, as `--inventory` is taken at its word (where its `approval.mode` is read, `approve` and `apply` hold it to the rules of a discovered file, §43.4).

A file a project file names (a recipe found through `recipe_paths`, `inventory`, `vars_files`, `recipe_vars`) is held to the same ownership and mode rules, whichever way the project file was found, since it was not named on the command line. The rule is checked immediately before the file is read by path; it holds as long as the directories above it are, which the same limit of §39.3 states. The inventory a project file names is also held to the field rules of a detected inventory, whichever way the project file was found: no `known_hosts` and no relative `identity_files` on any host (§39.3). Otherwise a cloned repository's project file could bring the host keys that strict verification checks against; `--known-hosts` or `--inventory` on the command line can still name them. A path named on the command line is taken at its word.

The project file, the recipe, the inventory, the variables files and the project's backup store are shown before anything runs (`config:`, `recipe:`, `inventory:`, `vars:`, `backup store:` in text; `resolved` in JSON). `plan` and `apply` show them in text with `-d` from v1.24.0, and without it only what Sinter chose itself (§72.5a). A run without a project file prints nothing new.

Typed defaults (v1.19.0 batch 1, V19-UX-02; implemented on the development line, not released; design `docs/design/v1.19.0/cli-usability-batch1.md` §3). A project file may have a `defaults` map (TOML: a `[defaults]` table) with a closed set of keys:

```yaml
defaults:
  user: deploy          # SSH login name: [A-Za-z0-9_][A-Za-z0-9._-]{0,63}
  port: 2222            # integer 1..65535
  no_ssh_config: true   # boolean
  format: json          # text | json
  verbose: true         # boolean
  strict_vars: true     # boolean; the same as the top-level strict_vars
```

The keys apply to `validate`, `plan`, `apply`, `audit` and `vars explain` where the option exists; the commands that never read a project file still do not. Refused, each with its own message naming the key and what to do instead: `sudo`, `yes`, `approval`, `approvals`, `approval_request`, `identity`, `identity_files`, `known_hosts`, `host`, `inventory` (use the top-level field), `limit`, `selector` (use `default_target`), `env` / `environment` (there is no default environment), `var`, `vars_file`, `expect_vars_digest`, `config`, `no_config`, `skip_recipe`, `skip_resource`, `plugin_root`, `management_path`, `audit_policy`, and the hyphenated spelling of each. Any other key is "unknown key K; allowed: …"; a key that is not a plain lower-case name is not echoed. A wrong type or value names the key (`defaults.port must be an integer from 1 to 65535`). `strict_vars` both at the top level and in `defaults` is refused ("keep one"). All of these are exit 2 before anything is read or contacted; `--no-config` ignores the file and its defaults. Precedence, strongest first: an option on the command line (`-u`, `-p`, `--no-ssh-config`, `--format` (also `--format text`, detected from clap's value source), `--verbose`, `--strict-vars`); for `user` and `port` only, the inventory host's own `user` / `port`; `defaults`; the OpenSSH client configuration (`ssh -G`, unless `no_ssh_config`); built-in defaults. A boolean default can only switch an option on: there is no negated flag, so a run that needs the built-in value uses `--no-config`. The defaults a run took are shown with the other resolved settings (`defaults: user=deploy, port=2222 (...)` in text, on stderr with JSON; `resolved.defaults` with string values in JSON, only when a default is in effect). `defaults` is part of the project file and held to its trust rules; it adds no file, path, discovery, executable or shell expansion, and cannot select hosts, an environment or a recipe, widen `targets`, grant privilege, approve, or name key or host-key material.

40.2 Which recipe

The first positional argument names a single recipe file, a bundle file, or a bundle directory. A single recipe is always written with its extension (`.yaml`, `.yml`, `.toml`): no extension is ever added to it, so `nginx` never means `nginx.yaml`. A bundle may also be named by its directory: a directory holding exactly one of `bundle.yaml`, `bundle.yml` and `bundle.toml`, whose top level has `recipes` (§19.3). `02_moge.yaml` is never another name for the bundle directory `02_moge`; the bundle file itself can still be given as a path.

A *name* is one component or several separated by `/` (at most 8), each matching `[A-Za-z0-9._-]` and starting with a letter or digit (at most 128 bytes). Anything else is a *path*: absolute, starting with `./` or `../`, with an empty, `.` or `..` component, a trailing `/`, or another character. A name with an extension names a single recipe; a name without one names a bundle directory.

The argument is resolved in two steps. The first is the rule of v1.10.0, unchanged, so every argument that resolved before means the same file:

1. a path, or an argument containing `/` that exists (as anything but a directory) relative to the current directory: used as given, never searched for;
2. a one-component name with a project file's `recipe_paths`: `./<name>` and `<dir>/<name>` for every directory of `recipe_paths` are looked at. A directory there is not counted (it was never a recipe, and may be a bundle directory). Exactly one existing file (the same file reached twice counts once) is the recipe, and two are exit 2, listing both, as before. A file found only in the current directory is taken as given; one found through `recipe_paths` is held to the §40.1 file rules;
3. without a project file or `recipe_paths`: used as given, except a one-component bundle name (step two).

Only when the first step finds nothing does the second step search, and only for a name:

- the current directory is looked at directly, for a one-component bundle name only (`./02_moge`), with or without a project file;
- every directory of `recipe_paths` is searched below, at most 6 levels deep. A single recipe matches a file of that name; a bundle name matches a bundle directory of that name. A name of several components matches the last components of the path (`security/ssh.yaml`, `common/02_moge`);
- a file or directory inside a bundle directory is matched only by a name that includes that bundle directory (`02_moge/packages.yaml`), so a bundle's members and its `bundle.yaml` are never found by their own name alone;
- symbolic links are never followed (a linked directory is not entered, so the search never leaves a `recipe_paths` directory) and names starting with `.` are not looked at; a link, or anything else that is not a directory, under the searched name is a candidate and is refused when it is used, never passed over;
- names compare byte for byte. The first step uses the file system's own lookup, so on a case-insensitive file system (macOS by default) it may match a name that differs only in case; the second step does not.

Exactly one candidate is the recipe. Two or more are exit 2 listing every one: Sinter never picks, and more of the path (`dir/name`) or the path itself settles it. None is exit 2 listing the places searched; a file the argument would have named with another spelling (`nginx.yaml` for `nginx`, a bundle directory for `02_moge.yaml`) is shown and never used. A tree deeper than 6 levels, more than 20,000 directory entries read in one search, or a directory that cannot be read stops the search with exit 2, and nothing it found is used; name the recipe by its path instead.

A bundle directory with more than one bundle file, or whose bundle file has no top-level `recipes`, is exit 2. What the second step finds is held to the §40.1 file rules wherever it was found, the current directory included: the recipe or bundle file, and, before anything is contacted, every member of a bundle (as for a bundle found through `recipe_paths`). These rules are checked on the path immediately before it is read, with the limit §39.3 states; a path given on the command line is taken at its word, as before. A one-component name without a project file that finds no bundle directory is used as given, so its error is the one of v1.10.0.

The file, and how it was found, is shown before anything runs: `recipe: <path> (ssh.yaml found by searching recipe_paths)`, `(bundle directory 02_moge found by searching recipe_paths)` or `(bundle directory 02_moge in the current directory)` in text, also without a project file; in JSON `resolved.recipe` keeps `path` and `via` (`given`, `recipe_paths`, and `current_directory` for a bundle directory found there) and adds `match` (`search` or `bundle_directory`) and `query` (the argument) only when the second step resolved it. An argument resolved by the first step prints and reports exactly what it did before.

A `recipes:` entry of a bundle stays relative to the bundle file (§19.3), and a recipe's `include` to the recipe.

40.3 Which inventory

`--inventory` (never falls back), else the project file's `inventory`, else, for a selector only, detection as in §39.3, except that a recipe found through `recipe_paths`, or a bundle directory found by name in the current directory, adds no place to look: only the current directory is looked at. A shared recipe directory's `hosts.yaml` is not this project's, and a bundle directory's inventory is not either. `--host` turns the project file's `inventory` and `default_target` off for that command.

40.4 Which hosts

From strongest to weakest; the first that applies decides, and nothing below it is consulted:

1. `--host H`: that host alone.
2. A selector: the named inventory hosts, as §39.2.
3. `--inventory`, or the project file's `inventory`, with `--limit` if given: the recipes' `targets`, as §19.2.
4. `default_target` of the project file as if it were the selector. `plan`, `audit` and `validate` use it. Since v1.19.0 (batch 1, development line) `default_target` may not contain `@all` (exit 2, "write @all on the command line, or name the hosts or groups"): every host is selected only by a command line that says so. `group:all` stays valid there. `apply` refuses it unless allowed, as below: an `apply` that names no host must not reach machines because of a file nobody on this command line mentioned. No prompt is added, so unattended runs stay unattended.
5. Local target, as before §39: only when no project file names an inventory or a default target.

An `apply` that names no host on its command line (no `--host`, selector, `--limit` or `--inventory`) and would reach hosts through the project file's `inventory` or `default_target` is refused (exit 2) unless the file also says `allow_implicit_apply: true`. Between 3 and 4: with a project `inventory` and `default_target` both set, the default target applies. A recipe without `targets` in an inventory run is refused as §19.2 says, never run locally. A name that does not resolve, an empty selection or an unreachable host is an error at its own step and never reaches a lower step: in particular no failure ever falls back to the local target. To run locally in a project directory, use `--no-config`.

40.5 Variables files in layers

`--vars-file` may be repeated. The files in effect are the project's `vars_files`, in order, then the command line's, in order; a later file wins. `--no-config` drops the former.

Per-recipe files (`recipe_vars`, released in v1.12.0). A project file may instead give each recipe its own files, so that a recipe gets only what was written for it:

```yaml
version: 1
recipe_paths: [./recipes]
recipe_vars:              # recipe name: its files, lowest precedence first
  05_ssh:
    - vars/ssh_key.yaml
  10_firewall:
    - vars/firewall.yaml
  20_web:
    - vars/common.yaml
    - vars/web.yaml
```

- A key is a recipe's label, the name `--skip-recipe` uses: its file name without the extension (`recipes/05_ssh.yaml` is `05_ssh`), for a recipe given alone or as a member of a bundle. The label is all that is matched, never the recipe's directory: `other/05_ssh.yaml` run alone gets the files of `05_ssh` as well. A recipe cannot be named by its path (Owner decision N-1). A recipe of a nested bundle is named by its full label (`postgresql/03_package`) or, when exactly one recipe of the run has it, by its file stem; a stem several recipes share, a nested bundle's label and two keys naming one recipe are exit 2 (§19.3). A key must be a valid name (`[A-Za-z0-9._-]`, starting alphanumeric, at most 64 characters), or several joined by `/` for a nested label; an empty map, a value that is not a list of paths and a path listed twice for one recipe are exit 2. The same file may be listed for several recipes; each of them then judges the file's names as its own (below), so a name only another of them declares is a warning, and under `--strict-vars` exit 2; a name that is a certain typo of a variable the recipe declares (rule 3 below) is exit 2 without `--strict-vars` too. A file meant for several recipes should hold only names they all declare.
- Paths follow §40.1: relative to the directory holding the project file, no `~` or environment variables.
- Each recipe of the run gets exactly the files listed under its label, merged as above in the order listed (a later file wins variable by variable inside each layer; the layer precedence of §19.5, recipe default, `vars`, `groups`, `hosts`, applies to the merged layers). No file of one recipe reaches another, even one that declares the same name.
- A recipe of the run that is not listed, or is listed with `[]`, gets no file: it runs with its defaults, and a `required` variable of it is exit 2. Each recipe's files are shown before anything runs (`vars: recipe 05_ssh: …`, or `vars: none for recipe 10_firewall (not listed in recipe_vars)`), so a key that names no recipe is visible as a recipe without files. A key that names no recipe of this run is not an error and is not warned about, and its files are not read: a project's recipe_vars serves several runs (Owner decision N-2).
- Only the files of the recipes this run has are checked (§40.1 rules) and read, each once; a key of another run's recipe costs nothing, even if its file is missing or broken. Every file of a recipe of the run is read, also of a recipe `--skip-recipe` leaves out or `--limit` leaves without a host (it is still validated).
- Two recipes of the run with the label a key names are exit 2 (`rename a file to tell them apart`), never matched to one of them. Two recipes of one label that no key names get no file and are no error.
- Not with `vars_files` in the same file (exit 2: list the shared files under each recipe), and not with `--vars-file` (exit 2: which recipe a command-line file is for is not guessed). `--no-config` drops `recipe_vars`, and `--vars-file` then works as before. A project file without `recipe_vars` behaves as before.
- Every check of this section and of §19.5 applies to each recipe against its own files: types, the ban on overriding a sensitive variable, the inventory's groups and hosts, group conflicts, `--limit`. A name in a recipe's files that the recipe does not declare is judged by the rules below, said of that recipe (`is not declared by recipe 10_firewall`), except that rule 2 never excuses it: the file was named for this recipe.
- JSON: `resolved.recipe_vars` lists, in run order, each recipe with the files it got; `resolved.vars_files` is empty, and `validate` lists every file used, once, in `variables.files` (in `variables.file` when exactly one file was used, as for `--vars-file`). Without `recipe_vars` neither document changes.

Merging is by variable name inside each layer: `vars`, `groups.<g>`, `hosts.<h>` of all files are merged separately, then the precedence of §19.5 (recipe default, `vars`, `groups`, `hosts`) applies to the merged layers. A host value of an earlier file therefore beats a common value of a later one. A variable's value is replaced whole: a map or list value is never merged with an earlier one, so what a file says is what the variable holds. A missing file, invalid YAML or TOML, a wrong type of the final value and an attempt to override a sensitive variable are exit 2 before anything is contacted, in any file, shadowed or not for the last one. Every message names variables and files, never a value.

Unknown variables. A file shared between recipes normally holds names a given recipe does not declare, so such a name must not stop the run on a guess (exit 2 in v1.9.0). A name the recipes of this run do not declare is judged in this order:

1. `--strict-vars` or `strict_vars: true`: exit 2, whatever else is true of it. Every name in the files must be used by this run.
2. Another recipe's variable: a top-level `vars` key of a file directly in a directory of the project file's `recipe_paths`: nothing is said. Only the names are read: `include` is not followed, nothing is run and no value is kept, the files are held to the §40.1 rules, and a file that is unreadable, not trusted or not understood adds nothing and never fails the run. Without `recipe_paths` nothing is read.
3. A certain typo: it differs from a variable the recipes declare only in case, or by two neighbouring letters swapped (at least 4 characters, not only digits): exit 2 naming the likely variable. Nothing else plausibly explains such a name, and a silent default is the failure a warning would not stop. A `-` is not valid in a variable name and is refused as such.
4. Otherwise a warning, naming the variable and the file. A name one or two edits from a declared one gets `did you mean`. It stays a warning because `db_port` and `db_host`, `web_port` and `web_host`, `app_url` and `api_url` are that close and are real variables. Mark what must be set `required: true`: a required variable left without a value is exit 2 whatever the file's other names are.

Required variables. A declaration `required: true` (with `value` still giving the type) must be given a value by a variables file for every execution that runs the recipe; otherwise exit 2 naming the variable. A recipe no host runs is not asked (§19.2). `required` with `sensitive` is refused: a variables file cannot set a sensitive variable.

40.6 The backup store

A recipe declares what to keep and may say where. For each path the first that applies decides, and nothing lower ever overrides it:

1. the path's own `directory`: `paths: [{ path: /var/lib/pgsql/data/postgresql.conf, directory: /var/backups/pg }]`;
2. the `backup.directory` of the document that declares the path (an `include` does not inherit it);
3. the project file's `backup.directory`;
4. the store of §4 (§ Store above).

A string in `paths` means the same as before. Declaring a path twice stays an error, whichever store each names. There is no command line option: the pairing of a path and its store is read in the recipe. The store is a path on each target, literal (no `{{`), absolute and normalized (no `.`, `..`, `//`, trailing `/`, control characters), and not `/`; the owner and mode of a store cannot be chosen.

Refused before anything is contacted, in every phase: a declared path that contains or lies inside any declared store (whichever path names it), and a store inside another. Refused at run time, by `plan` (read-only) and by `apply`, for every store in use: the same overlaps with the project file's and the default store; and, as for the default store, every ancestor by the strict §23 walk (no symbolic link, no account's tree, no ACL, nothing others can write), an existing store that is not a directory owned by a trusted principal or that group or others can write, a symbolic link, and a store whose direct parent is a shared directory (§23.4), since anyone can make a name there first.

`apply` checks and makes every store, and its run directory, before the first copy, in the order the paths name them. Only the store itself is created (mode 0700, never `-p`); its parent must exist. A run directory that exists is a collision. Any failure stops the apply before any resource runs, and run directories already made are left and named. `plan` lists each path with its store and makes nothing; `audit` does not touch stores. A copy lies at `<store>/<host>/latest/<original absolute path>` (since v1.24.0; the layouts are in §40.12 and §40.13), and each entry reports its destination; JSON has `store` per entry and `directories`, while `directory` is set only when there is one. Putting a copy back is a command of its own (§40.13).

A recipe that names a store gains nothing it did not have: it can already write any file on the target. What it does decide is where the invocation writes copies, so `plan` shows it: read it before running someone else's recipe. No path list is refused, because what a directory means belongs to the services on the target, and nothing already there is replaced: the only new name directly in a store is the run directory, named by the run id, mode 0700, and a run directory that exists stops the apply. Still, do not point a store at a directory a service reads: a service that includes every entry of a directory (`include sites-enabled/*`) can fail on a directory it finds there, and one that walks a tree recursively can find the copies.

40.7 Backing up a file in another account's tree

A path in another account's directory tree (§23.2), such as `/var/lib/pgsql/data/postgresql.conf` (owner `postgres`, mode 0600, directory mode 0700), is copied without root reading through a tree that account controls. This is one exception to the sentence of §23.2 that refuses such a backup, and it keeps the rule of §23.2: nothing of a path another account controls is read as the invocation.

The read and the write are two identities in one fixed script (`src/fsbackup.sh`, pinned by digest, §20's limited exception as §23.4; every value is an argument):

- Everything about the source runs as the account U through `setpriv` (real, effective and saved ids, supplementary groups, no_new_privs): `lstat`, the read with `dd iflag=nofollow`, the second `lstat`, `getfacl`. U can therefore make it read only what U can read.
- Everything about the destination runs as root in the private run directory: the file is created exclusively, filled from the pipe, then given owner, mode, times and ACL.
- What crosses from U to root is treated as hostile, since U may tamper with a process of its own: the content is bytes written to a file and never interpreted, its length is capped, and the metadata lines must match a strict grammar before use. No archive format is unpacked as root, because a stream U can write would then decide what root creates.

Accepted: exactly a regular file, owned by U, one hard link, no setuid or setgid bit, at most 1 GiB, whose metadata is unchanged between the two `lstat`s (device, inode, mode, owner, group, links, size, mtime, ctime), and whose written size equals its `lstat` size. Owner, group, mode and access and modification times are preserved; an ACL is preserved with `getfacl`/`setfacl`, and a file with an ACL on a target without them fails. Other extended attributes and SELinux labels are not copied here. The metadata of the copy is what the account reports (its group and ACL can name anyone, within what the grammar allows), which the private run directory contains; whoever restores a copy by hand should read it first.

Overlap. A copy of a directory can leave anything its owner put there in the run directory, a symbolic link included, and a second copy into the same place would write through it as the invocation. So declared paths that overlap are refused, in every phase and whichever comes first (exit 2; accepted until v1.9.0). The top of another account's tree (a declared directory with trusted parents and an untrusted owner) is refused for the same reason as a directory inside it; this also changes a declaration that `cp -a` accepted until v1.9.0. A directory a trusted principal owns is still copied with `cp -a`, including what other accounts own below it: links are not followed and the copy stays in the private run directory, but that walk is the invocation's, as it always was.

Refused, each before anything is read: a directory (a tree U controls is not walked as root, and a live PostgreSQL data directory copied file by file would not be a consistent backup anyway: use the database's own tools, and name files here), a symbolic link, any other type, a file owned by another account, a file with more than one link, a tree directly inside a shared directory (§23.2 C-1: no `owner` to compare with), a non-root invocation (§23.2 unchanged), and a target without `setpriv`. The account's processes run in their own session with no terminal on stdin, and what root reads from them into memory is capped. Any failure aborts the apply before any resource runs, as every backup failure does, and removes the partial destination file. Nothing about a path under a store's run directory is readable by U: the run directory is root's, mode 0700, even though the copy keeps U as its owner. A copy of a file is not a database backup, and Sinter does not claim consistency between files.

40.8 Partial runs

`--skip-recipe NAME` and `--skip-resource ID` may be repeated, on `validate`, `plan`, `apply` and `audit`, with one meaning: what is excluded is not observed, changed or reported as passed. `NAME` is a recipe's label (its file stem; in a nested bundle the full label `os/10_sysctl` or a stem one recipe alone has, and a nested bundle's label excludes every recipe below it, §19.3). `ID` is a resource id, the base id of a loop (all its instances) or one instance (`id[2]`), or `recipe/id` to say which recipe (split at the last `/`, so `os/net/10_hosts/h1` names `h1` of `os/net/10_hosts`).

Refused with exit 2 before `ssh -G` or any connection, in all commands:

- a name that matches nothing, in any recipe of the run (never ignored);
- a recipe label two recipes of a bundle share, an id several recipes have without a `recipe/` prefix, and a string that reads both ways;
- a handler id: a handler is not a resource, and skipping one would leave a change without its restart;
- an included resource whose `depends_on` names an excluded one, directly. A `register` reference is always also a `depends_on` (§ recipe rules), so it is covered. Nothing is excluded automatically: the message lists each edge, and the operator decides;
- everything excluded: nothing would run;
- `--audit-policy strict` with an exclusion: a strict audit answers for the whole recipe.

An excluded recipe is still loaded and validated, and its hosts are not resolved unless another recipe needs them. Up to v1.15.0 a declared backup of a recipe that runs was taken in full, also of paths only an excluded resource would change; since the release after v1.15.0 the declared backups follow what runs (§49.6). A handler runs only if an included resource notified it.

Exit codes do not change, so an exclusion must be visible instead: text output always shows `Included`, `Excluded` (`SKIPPED_BY_USER`) and `Blocked dependencies` first and a final `PARTIAL_APPLY`, `PARTIAL_PLAN` or `PARTIAL_AUDIT` line; JSON has `skips` with `partial: true`, the requests and every excluded resource with its reason. There is no `--show-skips`, because `plan` always shows this.

40.9 Parallel execution: not added

Executions run one at a time, recipe-major (§19.3); resources run in dependency order inside one thread; nothing in the engine runs concurrently except I/O helpers of one command. Host-level parallelism would need each execution's output and progress buffered, an answer for apply's stop-at-first-failure, and a review of the per-target `ssh -G` resolution; none of it is local to one module. It is deferred, not refused, as a separate work package with its own acceptance.

40.10 Verification status

Tests: `tests/cli_recipe_resolve.rs` (SR-2: names, bundle directories, the search and its limits, the six inventory names), `tests/cli_recipe_vars.rs` (`recipe_vars`, §40.5), `tests/cli_project.rs`, `tests/cli_skips.rs`, `tests/backup_store_dir.rs`, `tests/backup_tree.rs`, `tests/backup_tree_script.rs` and unit tests. Scripted targets run the production engine. `tests/backup_tree_script.rs` runs the real script text under `/bin/sh` with stand-in tools, so its logic is tested on any Unix, but the stand-ins are not util-linux or coreutils. `tests/backup_tree_real.rs` runs it for real and needs Linux and root. No real target has run any of §40 yet.

40.11 Change history

2026-11-10 (SR-2, not released; Owner decisions of 2026-11-10): §40.2 rewritten around two steps. The rule of v1.10.0 stays the first step, except that a directory found by it is no longer counted. A second step resolves a bundle by its directory and searches below `recipe_paths` for a single recipe by its file name or for a name of several components. No extension is added to a single recipe, and `<name>.yaml` is not an alias of a bundle directory. Behaviour that changed for an argument that was an error before: a `dir/name` that does not exist is searched for when the project has `recipe_paths` (it was used as given and failed to load), and a bundle directory in the current directory is resolved also without a project file. §40.3 and §39.3 were extended to match (the six inventory names, no inventory place for a recipe found by name).

2026-11-11: status updated after the v1.11.0 publication; the bundle directories and the search of §40.2 are released in v1.11.0. No contract changed.

2026-11-12 (not released): §40.5 gained `recipe_vars`, per-recipe variables files of the project file. Without the field nothing changes; with it `vars_files` and `--vars-file` are refused. Tests: `tests/cli_recipe_vars.rs` and unit tests in `src/varsfile.rs` and `src/project.rs`. Owner decisions of 2026-11-12: N-1, a key is matched by the recipe's label (its file name without the extension, the rule of `--skip-recipe`), two recipes of the run with a label a key names are refused, and no recipe is named by its path; N-2, a key that matches no recipe of the run is not warned about and its files are not read, and a recipe recipe_vars does not list runs with its defaults; no warning for unused keys is added.

2026-11-12 (release preparation for v1.12.0, not released): §40.5 states that a certain typo in a file listed for several recipes is exit 2 without `--strict-vars` too, as rule 3 already decides; §40.10 lists `tests/cli_recipe_vars.rs`. No behavior changed.

2026-11-13 (post-release): §40.5 says `recipe_vars` is released in v1.12.0 (2026-11-12). No contract changed.

2026-12-15 (v1.19.0 batch 1, not released): §40.1 gained `defaults` (V19-UX-02); §40.4 refuses `@all` in `default_target`. A project file without `defaults` behaves as before.

v1.23.0: §40.12 added (`backup.timestamp`); §40.1 `backup` takes `timestamp`.

v1.24.0: §40.13 added; `timestamp: false` is the default and writes below `latest/`; §40.1 `backup` takes `recipients`.

40.12 Backup directories per host, one copy per state (v1.23.0)

`backup.timestamp` (a literal boolean; the recipe document's, else the project file's) chooses the layout below a store. Absent (until v1.23.0): `<store>/<run-id>/<path>`; since v1.24.0 the same as `false`. `true`: `<store>/<host>/<run-id>/<path>`. `false`: `<store>/<host>/<path>` (since v1.24.0 `<store>/<host>/latest/<path>`), each state once. The copies stay on the managed host in all three; there is no central store and no pruning.

Host component. The inventory name, else the `--host` value, else `localhost`; used as it is when it is `[A-Za-z0-9_][A-Za-z0-9._-]*` of a bounded length, else `h<cleaned>-<8 hex of its SHA-256>`, so two names never share a directory and a name can never be a path. The directory holds `.sinter-host` (the name and the SHA-256 of `/etc/machine-id`): a directory of another machine, or one with content that is not Sinter's, is refused in plan and apply. Machines cloned with their machine-id cannot be told apart.

The fixed script `src/fsdedup.sh` (§20's limited exception, pinned by digest, every value an argument) has these operations (those v1.24.0 added are in §40.13). `check` is read-only and is what plan runs. `open` makes or checks the directory and its marker. The copy itself is the existing one (§4.12, §40.7), into the private stage `.sinter-stage-<run-id>` below the host directory. `settle` takes one staged copy, under `flock` on `.sinter-lock`:

- Same as the newest copy: the staged one is dropped (UNCHANGED). Compared are, for every entry, type, mode, owner, group, size, link target, the modification time of what is not a directory, the names in a directory, the SHA-256 of content and all extended attributes (ACL included, `security.evm` left out). Access times and directory times are not compared. A comparison that cannot be made, for example without `getfattr`, is never "same": the copy is kept with a note.
- Different: the newest copy gets the name `<name>.<YYYYMMDD-HHMMSSZ>[-n]`, never one that exists, and the staged copy takes the original name (UPDATED). For a file or a link the dated name is made first as a hard link and the new copy is renamed over the old name, so the original name exists at every moment. A directory needs two renames; if the second fails the first is undone, and after a kill between them the dated copy is complete and the next run makes a new newest one.
- A copy taken before the present newest one (two runs at once) is stored under a dated name and does not replace it.

On disk. Before a copy is published it is on disk, or the operation fails: `sync` of the file, of the directory that holds a link, or for a directory copy the file system once and then each of its files (§24.6a). From before the rename until the names are on the disk too, its record says `state unwritten`; if that fails, the operation fails, and a later run does not take such a copy for the last backup but makes a new one. A record has its content on the disk before it gets its name. Up to v1.23.0 it was `sync -f` twice for every path, which waits for everything other programs write to that file system.

`drop` removes the stage. A run that died leaves a stage nobody reads; it is never taken for a copy. `.sinter-paths/` records which names are copies, so a declared path whose copy would take the name of another copy, or lie inside or above one, is refused. A declared path directly named `/.sinter-*` is refused. A failure at any step stops apply before the first resource, and every earlier copy stays. A source that is absent changes nothing in the store.

Existing stores are never converted: changing `timestamp` starts a new layout beside the old one.

v1.24.0: `false` is the default, and its copies are below `<store>/<host>/latest/` (§40.13).

40.13 One copy per state by default, encrypted copies, list and restore (v1.24.0)

Contract: `docs/design/v1.24.0/design.md` section A.

Layouts. `backup.timestamp` absent now means `false`. `false`: `<store>/<host>/latest/<path>`, the rules of §40.12 for what is a new state, the dated names, the marker, the records (now with `latest/` in the recorded name) and the lock. `true`: `<store>/<host>/<run-id>/<path>`, unchanged. The layout of v1.22 and earlier (`<store>/<run-id>/<path>`) is no longer written. What v1.23.0 wrote with `timestamp: false` (`<store>/<host>/<path>`) stays where it is; the first run starts `latest/` with a full copy. Nothing is moved, converted or deleted, and `list` and `restore` read every layout. Since one tree now serves all runs, a directory declared in one run and a file in it declared in another (or by two recipes of a bundle) are refused by the records in the default layout, as they were with `timestamp: false`; give one its own `directory`, or use `timestamp: true`.

Encrypted copies. `backup.recipients` is a list of age public keys (`age1…`), literal, of the document that declares the path, else of the project file. A private key in its place is refused and not repeated. A path entry can say `encrypt: true`. A declared path is encrypted when it is exactly a file that a resource of the run writes as a secret, or a single file that §4.12 calls secret by its name (each of the shadow files and an SSH host key included) or, for a `.pem`, its content, or an entry with `encrypt: true`. Every other path is copied as before. Without recipients all of these are refused as before (`backup_covers_secret`), and the message names `backup.recipients`; there is never a plaintext copy instead, and never a warning instead of the refusal. Refused also with recipients: a directory that is, contains or lies in a known secret (declare the file itself), anything but a regular file, a file in another account's tree (§23.2), a `.pem` or `.pub` that cannot be read, a file above 16 MiB (the limit of a secret), and a plain copy in the area of a secret whose path is not known before the run (§4.12). A secret of another recipe on the same host is refused unless the declaring recipe says `encrypt: true` for exactly that path.

How an encrypted copy is made. The controller reads the file over the connection into zeroized memory (`dd` without following a link), encrypts it to the recipients there, and sends the ciphertext to the fixed script, which writes `<name>.age` in the private stage and puts owner, group, mode, times, ACL, extended attributes and SELinux label of the source on it (`cp --attributes-only`). So `ls -l` in the store shows them, and `age -d` alone gives the content back. The plaintext is never in a file, an argument, a log or a message on either side; no private key is needed, and none is ever sent. The source must have the same device, inode, change time, size and modification time before it is read and after its attributes were copied, else the backup fails. `X` encrypted and `X.age` declared as an ordinary path are refused together; across runs the record of a name says which kind it is, and the two are never mixed. A plaintext copy that an earlier version made of a path that is encrypted now is reported (its path) and never deleted: removing it is the owner's decision.

What tells an unchanged secret. Age encrypts the same content differently each time, so copies cannot be compared, and a digest of the content would let anyone who reads it test guesses. The record therefore holds the identity of the source (device, inode, change time in nanoseconds, size, modification time), the digest of the recipients (public data) and the digest of the ciphertext. Same identity, same recipients, an unaltered copy whose attributes are still those of the source, a change time at least 3 seconds before the target's clock when it was recorded, and a local file system whose change time is the target's own: UNCHANGED, and the file is not even read. Anything else keeps another copy. Known limits: writing the same content again gives another copy; root can forge a change time by setting the clock. For one ordinary regular file the same identity also proves "unchanged" where the comparison itself cannot be made.

`sinter backup list [SELECTOR | --host H | --local] [--path P]` reads the store of one host (that of `--store`, else of the project file, else the default one) and names each copy, its layout, whether it is the newest, its type, whether it is encrypted and when it was made. For an `.age` file in a run directory nothing tells an encrypted copy from an ordinary file of that name, and `list` says so. No content is read.

`sinter backup restore PATH` puts one regular file or symbolic link back: the newest copy below `latest/`, or any copy of any layout with `--from`. A directory is refused with the `cp -a` command to use by hand. The steps, each before the next:

1. The copy: strict §23 walk (no link, no account's tree, nothing others can write), not directly in a shared directory. An encrypted one is decrypted in the controller's memory, with the identity search and prompts of `sinter secrets decrypt`; the option is `--age-identity`, because `--identity` is the SSH key. A wrong key or a damaged file ends here.
2. The destination: the walk of §23 with its rules for an account's tree; the parent must exist; nothing in a shared directory, nothing inside or around the store; a file, a link or nothing may be there now.
3. What will happen is shown: the copy, its attributes, what is replaced, where that is kept, what the SELinux label will be (the present one is kept, a missing file gets the type of the policy, that of the copy is not used; v1.25.0), and that no service is touched. Then the approval mode decides (`--mode`, else the configured one, else `confirm`): `auto` asks nothing; `confirm` asks for a yes, and for the 4-character code when the file can cut the connection or the login (sshd, firewall, network, sudo, PAM and account files). Every mode but `auto` needs a terminal and otherwise ends with exit 2 before the host is contacted. The mode and its source are shown as `approve` and `apply` show them.
4. The new file is prepared in the private directory of §23.5 beside the destination and compared with the copy (content, mode, owner, time, ACL, `user.*`). A sudoers or sshd_config file is checked here (§40.14).
5. The present file is backed up into the same store, encrypted when the copy is encrypted, when the store has an encrypted copy of the path or when §4.12 calls it secret; that needs `--recipient` or the project file's recipients. When the present file has no place below `latest/`, because a directory above it is a copy there (a file restored out of a directory copy), it is kept in a directory of this run, `<store>/<host>/<run-id>/<path>`. When `--from` is outside the store of the request, that other store may hold an encrypted copy of the path nobody looked at: a plain copy of the present file is refused (`--store` or `--recipient`). `--no-backup` leaves the present file unkept, only on request, and no message proposes it.
6. The destination must still be the object seen in step 2. It is replaced with one rename (§24.5) and checked again.

A failure before the rename leaves the destination as it was and removes the prepared file. No service is reloaded or restarted, and the command says so. Restoring is never automatic (§36), and is not offered over MCP or the tunnel.

Tests: `tests/backup_encrypted.rs`, `tests/backup_host_dirs.rs` (scripted target), `tests/backup_dedup.rs` and `tests/backup_restore.rs` (the real script and binary, Linux).

40.14 Important files: sudoers, sshd_config, accounts, PAM (v1.24.0)

Contract: `docs/design/v1.24.0/design.md` section A6. That a file is important is no reason to refuse its backup; only a secret is, when its copy would be plaintext. `/etc/sudoers`, `/etc/sudoers.d/*`, `sshd_config`, `passwd`, `group`, PAM, `fstab`, `crypttab`, nftables and firewalld files are copied plain, with no `sensitive` and no recipients. `/etc/shadow`, `/etc/gshadow`, their `-` copies and SSH host keys are encrypted when exactly that file is declared, and refused without recipients. `/etc/security/opasswd`, the old password hashes, is absent or empty on most hosts, so the host decides: plan and apply look at its size (never its content) before the store is made. A plain copy of it, or of `/etc/security`, is refused when it holds something or cannot be examined, and accepted when it is absent or has size 0. The same holds for `opasswd.old` and `nopasswd` beside it, which the PAM modules write. Their content is never read: operation `bare` of `src/fsdedup.sh` makes the empty files with `cp --attributes-only`, copies the other names of the directory, and looks at the sizes once more, so a hash written meanwhile stops the apply and is in no copy, stage, log or message, also when the run is cut off. With recipients, the declared file is always encrypted; a directory never is. Store, layout, history, attributes and approval are those of §40.12 and §40.13; there is no store or mechanism of their own.

Check before a restore. A fixed table maps a destination to its program; no recipe, copy or option can name one: `/etc/sudoers` and everything in `/etc/sudoers.d` to `visudo -cf`, `/etc/ssh/sshd_config` and everything in `sshd_config.d` to `sshd -t`. The fixed script `src/fsaccess.sh` (§20's limited exception), operation `check`, copies the configuration as it would be, with the candidate in the place of the destination and every include followed and renamed, into a private directory of root in `/run`, checks that, and removes it. A sudoers.d file is first checked alone. The present configuration need not be valid. Refused, with nothing changed: no such program, an include it cannot follow (quotes, escapes, `%h`, a pattern in a directory name, more than 16 levels), any failure of the check, a copy or a present name that is a symbolic link, and for sudoers a copy that is not root's or that others can write. The program's own words are not shown, since they can quote lines of the file: only the exit status and a line number.

Keeping the administrator's access. Operation `swap`, for sudoers only, is one root process, because after a bad replacement a further `sudo` could be refused: it proves the prepared file and the present one by device and inode, checks that the connecting account can use `sudo -k -n -u root` now, puts the new file on disk, keeps the present one as a hard link in the private directory, renames the new one over it, runs `visudo -cf /etc/sudoers`, repeats the check of the account, and renames the previous file back when either fails. It ignores hang-up and termination signals, so a lost connection does not stop it half way. When the disk then does not confirm the new name (§24.6a), the operation fails and says that the new file is in place, that it passed the checks, and what a power cut can bring back; the previous file stays in the private directory. When the connection is root's own, or on the host itself as root, there is no account to check. A power loss or a `KILL` between the rename and the checks leaves the new file in place, which has passed the check of the whole configuration but not the check of the account's access. The previous file is then still there as `previous` in the private directory `.sinter-stage.*` beside the destination, which sudo ignores, and, unless `--no-backup` was given, in the backup store; an administrator puts it back from a root console (CLI reference). There is no automatic recovery at the next start. An sshd_config is replaced by the ordinary rename: it has no effect until sshd is reloaded, which Sinter does not do. The check does not judge whether you can still log in with it.

Every other file has no check, and the preview says so where it can cut the connection or the login. Known limit: sudo can include files from another directory; those are not checked. A path with a part named `sudoers` or `sudoers.d` asks for the code all the same. Account files and PAM are restored one by one; keeping `passwd`, `shadow`, `group` and `gshadow` consistent with each other is up to the administrator.

Apply. A `file`, `template` or `file_merge` that writes a sudoers place without a `validate` of its own is checked with `/usr/sbin/visudo -cf` as §24.6 says, its output never shown. The same holds for the check before a restore, with one addition for both (v1.25.0): the `visudo` of sudo-rs (Ubuntu 26.04) refuses some content of the original sudo, so a constant table in `src/fsaccess.rs` maps its fixed words, and the names of settings only the original sudo knows, to texts of Sinter. What `visudo` said is still never repeated; the table changes the message, never the verdict, and it is used only for what `visudo` said: `sshd` or `sudo` with the same words get no such explanation. So a sudoers file cannot be written while `visudo` is not installed. A declared `validate` is used as it is.

Output. `sinter backup restore -d` names the checks that ran, `-dd` their commands and results; JSON has them in `checks`.

Tests: `tests/access_files.rs` (one of them only as root in a disposable machine, `--ignored`).

41. `sinter serve`: ChatGPT through the OpenAI Secure MCP Tunnel (ADR 0002 Option B)

IMPLEMENTED, released in Sinter v1.14.0 (2026-11-16; Owner decision 2026-11-15). Decision record: `docs/adr/0002-chatgpt-secure-mcp-tunnel.md` (r5). User documentation: `guides/chatgpt-tunnel` (added in the v1.15.0 development, P6: the guide the v1.14.0 unit template points to was not part of the v1.14.x documentation).

41.1 What it is

`sinter serve [--config <path>] [--max-duration <duration>]` is a foreground launcher for one official OpenAI `tunnel-client` process, which runs the unchanged `sinter mcp [--targets-file <path>]` as its stdio child. It opens no listener, has no HTTP client, implements no part of the tunnel protocol, restarts nothing and is not a central server or an agent (GOALS). Starting it grants a connection to the eight read-only MCP tools, nothing else; it is never an approval of any mutating operation. Under systemd the documented unit `contrib/systemd/sinter-tunnel.service` runs the official client directly (Option A) and `serve` is not used. Linux only: on another system `serve` checks its configuration and exits 3.

41.2 Configuration and checks (fail closed, before anything starts, no network)

A TOML file with `[tunnel] id, api_key_file, client` and optional `[mcp] targets_file`; unknown keys are exit 2; every path is absolute; there is no field for a key value. Default path: `$XDG_CONFIG_HOME/sinter/serve.toml` when `XDG_CONFIG_HOME` is absolute, else `$HOME/.config/sinter/serve.toml`. Messages name keys and line numbers, never values. Checks, each exit 2: the tunnel ID starts with `tunnel_` and has only `[a-z0-9_]` (at most 128 characters; the exact form is the client's); the key file is a regular file (not a symbolic link), 1–4096 bytes, owned by the effective user, without group or other permission bits, and openable (its content is never read); the targets file loads with the `sinter mcp` loader; the client is an executable regular file not writable by group or others; the paths placed into `--mcp.command` (the canonical path of this executable and the targets file) contain only `A-Z a-z 0-9 / . _ - + , @ = :`.

41.3 Starting the client

Arguments: `run --control-plane.tunnel-id <id> --control-plane.api-key file:<key file> --mcp.command "<sinter> mcp [--targets-file <path>]" --health.listen-addr 127.0.0.1:0`. Environment: cleared, then only `PATH HOME USER LOGNAME LANG LC_* TMPDIR SSH_AUTH_SOCK HTTPS_PROXY HTTP_PROXY NO_PROXY https_proxy http_proxy no_proxy CONTROL_PLANE_HTTP_PROXY TUNNEL_CLIENT_HTTP_PROXY CA_BUNDLE CONTROL_PLANE_RESIDENCY`; the client gives this environment to `sinter mcp`. stdin is null; stdout and stderr pass through. The client stays in the process group of `serve`. `PR_SET_PDEATHSIG(SIGTERM)` is set in the child before exec, from the main thread, and the child refuses to start if its parent changed in between.

41.4 Stopping and exit codes

SIGINT, SIGTERM or SIGHUP to `serve`, or the end of `--max-duration` (1 s to 720 h), sends SIGTERM to the client; SIGKILL follows after 10 seconds. Exit 0: stopped on request or at the time limit (a client that ends after a stop request counts as a requested stop); exit 2: configuration invalid, nothing started; exit 3: the client could not be started or ended by itself. One line is printed when the client starts and one when `serve` ends; neither contains the key or a tool payload.

UNCHANGED LIMIT: no guarantee that every process ends after an abnormal end (the death signal has no SIGKILL escalation; `sinter mcp` ends on end-of-file after its current request); no lock per tunnel ID; no per-user authorization; the read-only tool list, the named-target model, the mandatory `known_hosts` and the refusal of secret references are unchanged.

41.5 Verification status

Automated tests with a scripted stand-in for `tunnel-client`: configuration and input checks (every platform), and on Linux (Rocky Linux 10.2, aarch64) the arguments and cleared environment, SIGINT/SIGTERM/SIGHUP, the time limit, SIGKILL after 10 s, the death signal after SIGKILL of `serve`, start failures, a client that exits by itself, and the unchanged eight tools through `--mcp.command`. Real host, recorded in CHANGELOG 1.14.0: before that release, once with a development build on one temporary Ubuntu 24.04 x86_64 controller with the official `tunnel-client` v0.0.21 (ChatGPT called six tools, including `sinter_plan_host` and `sinter_audit_host` against one real target; Ctrl+C stopped it with exit 0), and the setup commands once with a real Restricted key. NOT VERIFIED: the release build itself on a real host, other controller distributions, a ChatGPT call with a configuration written by `init`, and the corrected HTTP-status reading of §41.7 against the live service.

41.7 Setup commands (Phase 1A)

IMPLEMENTED, released in Sinter v1.14.0 (2026-11-16): `sinter serve init [--config] [--key-file] [--client] [--targets-file] [--tunnel-id] [--systemd [--service-user]] [--check-online]`, `sinter serve check [--config] [--online]` and `sinter serve rotate-key [--config] [--check-online]`. `init` refuses without a terminal and before asking anything if the configuration or the key file exists; reads the tunnel ID (shown) and the Restricted key (echo off, `TtyPrompter`; printable ASCII without whitespace, 20–1024 bytes); creates a missing parent directory 0700 and refuses a parent that is a symbolic link, owned by another user (root excepted) or writable by group or others; writes the key file and then the configuration (0600) with `securefile::publish_new` (never a replacement) and removes what it created if anything fails; then runs the §41.2 checks, `tunnel-client doctor` with the §41.3 arguments and environment, and with `--check-online` `tunnel-client admin --admin-key file:<key> tunnels get <id>` (only the outcome is shown); on a client failure only the exit status, an HTTP status read only at a status position of the output (after `failed:`, `status`, `HTTP` or `error:`; never a number inside a URL, a tunnel ID or a request ID) and doctor's check names and verdicts are shown, never client text. A missing directory is created only after the key was read. `--systemd` (root) leaves the key root:root 0600 (also under a setgid parent) and prints the shipped unit filled in; it installs nothing. `check` writes nothing. `rotate-key` replaces a key file that passes the §41.2 key check, atomically, keeping no copy. Exit 0 OK, 2 invalid input or configuration, 3 a client check failed. Tunnel creation (needs an admin key; API not published), key creation and the ChatGPT app stay manual. ADR 0002 §18.

41.6 Change history

2026-11-15 (not released): §41 added; `sinter serve` implemented as ADR 0002 r5 describes. The help text of `mcp` says "Run" instead of "Serve".

2026-11-15 (not released): §41.7 added: the setup commands `init`, `check` and `rotate-key` (ADR 0002 r6).

2026-11-16 (released in v1.14.0): §41.7: the HTTP status of a failed client check is read only at a status position. The real-key check of 2026-11-16 (V-4) showed a 401 as "HTTP 490", taken from the tunnel ID in the request URL.

2026-11-20 (v1.15.0 development, P6): status lines corrected: §41 and §41.7 were released in v1.14.0 (2026-11-16), not "not released"; §41.5 records the pre-release real-host check of CHANGELOG 1.14.0; the user guide `guides/chatgpt-tunnel` (en, ja) is added. No behaviour changed.

42. `systemd_timer` resource (v1.15.0)

IMPLEMENTED (v1.15.0 P1, released in v1.15.0; Owner decision D-1 of 2026-11-19): §42.1–§42.6 as written, with the implementation notes of §42.7. The labels of §1.2 apply.

42.1 Purpose and reuse

`systemd_timer` declares one systemd timer unit of the system manager: the unit file and, optionally, whether the timer is enabled and running. It is a built-in type, not a Resource Plugin: a plugin cannot write a file with content (§38.3), and the daemon-reload after a unit-file change belongs to Core (§28, `src/manager.rs`). It reuses, without a second implementation:

- the content write, backup and diff of the `file` resource (§24–§26) for `/etc/systemd/system/<name>.timer`;
- the manager input classification and the automatic daemon-reload (§28; `timer` is already a unit suffix of the manager);
- the service observation (`systemctl show --property=LoadState,ActiveState,UnitFileState,NeedDaemonReload -- <unit>`), the enable/disable/start/stop/reset-failed steps and their verification (§28), applied to the unit `<name>.timer`;
- notification of handlers (§18).

The `--user` manager stays out of scope (UNCHANGED LIMIT, §28).

42.2 Fields

| Field | Type | Meaning |
|---|---|---|
| `name` | required, static | Unit name without `.timer`: 1–200 bytes of `[A-Za-z0-9:_.-]`, not starting with `.` or `-`. `@` (templates) and `\` are refused in v1.15.0 |
| `unit` | optional, static | The unit the timer activates (`Unit=`). Default `<name>.service`, which is then not written. Same character rule plus a unit suffix of §28 other than `timer` |
| `on_calendar` | string or list of strings | One `OnCalendar=` line each. Each: 1–128 bytes of printable ASCII without `\` and `%`, no leading or trailing space, not starting with `-` |
| `on_boot_sec`, `on_unit_active_sec` | time span | `OnBootSec=`, `OnUnitActiveSec=` |
| `persistent` | boolean | `Persistent=`; exit 2 without `on_calendar` |
| `accuracy_sec`, `randomized_delay_sec` | time span | `AccuracySec=`, `RandomizedDelaySec=` |
| `description` | optional string | `[Unit] Description=`, 1–256 bytes of printable ASCII without `\` and `%`, no leading or trailing space (so no specifier and no line continuation can change what is written) |
| `state` | `running`, `stopped` or `absent` | `running`/`stopped` as §28. `absent` is new (a service has no `absent`): stop, disable, remove the unit file, daemon-reload |
| `enabled` | boolean | As §28 |

Rules: at least one of `on_calendar`, `on_boot_sec`, `on_unit_active_sec` unless `state: absent`; `state: absent` with any other field than `name` is exit 2; `state` and `enabled` may both be omitted (the unit file only; activation unmanaged, unlike `service`). A time span is checked by Sinter, ASCII only, at most 64 bytes: a bare non-negative integer (seconds) or one or more `<number><unit>` groups separated by optional spaces, units `us usec ms msec s sec second seconds m min minute minutes h hr hour hours d day days w week weeks M month months y year years`; anything else is exit 2. Sinter does not accept the rest of the systemd time-span grammar.

42.3 Unit file

The content is generated deterministically (fixed key order, `\n`, one trailing newline):

```text
# Managed by Sinter (systemd_timer). Local changes are replaced.
[Unit]
Description=<description, or "Sinter timer <name>">

[Timer]
OnCalendar=<each, in declaration order>
OnBootSec=<value>
OnUnitActiveSec=<value>
Persistent=<true|false, only when set>
AccuracySec=<value>
RandomizedDelaySec=<value>
Unit=<unit, only when not the default>

[Install]
WantedBy=timers.target
```

Owner `root`, group `root`, mode `0644`. The run needs root on the target (as any `/etc` path, §21). Comparison is the SHA-256 comparison of §26. A pre-existing file with other content is replaced and backed up exactly as a `file` resource with content would be.

The path `/etc/systemd/system/<name>.timer` takes part in the ownership-conflict check of §4.11 like a `file` path: a `file`, `template` or `link` resource (or a second `systemd_timer`) on the same path is exit 2 at validation.

Before any change the timer unit is also observed with `systemctl show --property=FragmentPath,DropInPaths -- <name>.timer` (a new fixed read-only shape, §47.1). The resource fails, with nothing changed, when `FragmentPath` is set and is not `/etc/systemd/system/<name>.timer` (a unit of that name exists elsewhere, for example a vendor unit; writing would shadow it and `absent` could never reach `not-found`), and when `DropInPaths` is not empty (drop-ins would change the effective timer without Sinter seeing it; managing drop-ins is an UNCHANGED LIMIT of v1.15.0). Audit reports both as errors, never as no drift.

42.4 Validation on the target

The `OnCalendar` grammar depends on the systemd version, so each expression is checked on the target with a new fixed-argv observation, `/usr/bin/systemd-analyze calendar <expr>` (no mutation permit; it runs with the run's privileges, so through sudo when `--sudo` is given, like every other observation). Exit 0 is valid; any other result is a failure of the resource in plan, apply and audit, never a guess. That this command changes nothing on the host must be confirmed from the systemd source and on every supported target before the type is released (P1 exit condition); until then it is NOT VERIFIED and the type must not be exposed through MCP (§38.13 applies by analogy).

42.5 Decision, order and the three modes

The timer-specific decisions (the checks of §42.3–§42.5 that refuse a timer, and how the unit file and the activation are derived from the fields) are one function set that plan, apply and audit share. The unit file is then decided and written by the `file` code and the activation by the `service` code, and audit uses the matching `file` and `service` audits; no timer-specific copy of those decisions exists. The existing separation of `run_service` and `audit_service` (§28) is kept as it is (§42.7).

- Order for `running`/`stopped`/`enabled`: write the unit file → manager sync (the daemon-reload of §28 runs because a unit path changed) → enable/disable → start/stop. This is the §28 table with the write first. After the steps the timer is re-observed and every managed dimension verified.
- When activation is managed (`state: running` or `enabled: true`), the triggered unit must exist (`LoadState` not `not-found`) after the manager sync; otherwise the resource fails before enable/start. In plan, a triggered unit that an earlier resource of the run creates is unknown (deferred), as for `service` after a package (§29).
- `state: absent`: stop (if active) → disable (if enabled) → remove the unit file (the `file` absent path, with its backup) → daemon-reload → verify `LoadState` is `not-found`.
- A timer whose `UnitFileState` is `masked` fails before any change, whatever is requested (the mask is a symlink to `/dev/null` at the very path Sinter would write; unmasking is out of scope). This check comes before the write.
- Audit drift items: content, enabled, state, missing triggered unit, `NeedDaemonReload=yes`. `NextElapseUSecRealtime` and `LastTriggerUSec` are shown as information only.
- A change of content, enablement or state counts as a change for notifications (§18).

42.6 Unchanged and compatibility

No existing type, field, exit code or JSON key changes. `systemd_timer` is added to the built-in type list (also used to refuse plugin type names). `service` with `name: <x>.timer` keeps working as today (it is not deprecated); a test is added because nothing covers it yet. Until §42.4 is verified, every MCP manifest tool refuses a manifest with a `systemd_timer` resource (§42.7).

42.7 Implementation notes (P1)

- Code: `src/timer.rs` (field rules, unit text, the synthetic `file` and `service` resources, the FragmentPath/DropInPaths answer and the refusal rules), `src/timer_engine.rs` (plan and apply), `audit_systemd_timer` in `src/audit.rs`. Two read-only observations are added to `TargetFs`: `systemctl show --property=FragmentPath,DropInPaths -- <unit>` and `systemd-analyze calendar <expr>`.
- Order in apply: manager sync and the timer unit's observation (masked), FragmentPath/DropInPaths, every calendar check — all before any change; then the unit file (`file` code); then, when activation is managed and needs it, a manager sync that observes the timer and the triggered unit (a missing triggered unit fails the resource before enable/start, with the unit-file change reported); then the `service` code on `<name>.timer`. `state: absent`: stop and disable through the `service` code (only if the unit is loaded), remove the unit file through the `file` code, sync the manager and require `not-found`.
- Plan: when earlier resources leave manager input pending, the timer is deferred/unknown, as a service is. After its own unit-file change, the activation part is deferred until apply's reload. A triggered unit that does not exist yet is reported as unknown in plan; apply refuses it.
- A failure after the unit file changed keeps that change in the result (exit code and `change` as for any partly applied resource).
- `name` and `unit` may come from variables (static identifiers, §4.9) but not from facts or registers. Other fields may be interpolated and are checked again once evaluated.
- Command statistics and progress label the type as `other`, as for `postgresql_role`; no JSON enumeration changes.
- MCP: every manifest tool refuses a manifest with a `systemd_timer` resource until §42.4 is verified, so no MCP tool can make a host run `systemd-analyze`.
- Masked: a `LoadState` of `masked` or a `UnitFileState` starting with `masked` (including `masked-runtime`) is refused as masked.
- Stale definition: in plan and audit, a timer whose `NeedDaemonReload` is `yes` is not judged from that stale state (no FragmentPath/DropInPaths or calendar check runs): plan reports it deferred/unknown, audit reports the stale manager state as drift. Apply synchronizes the manager first.
- A failure after the unit file was written or removed (for example a failed daemon-reload) reports the change as `changed`, never only `possible`.
- Deviation from §42.5: `NextElapseUSecRealtime` and `LastTriggerUSec` are not shown in audit in v1.15.0 P1 (information only; no decision depends on them).
- A timer unit whose `UnitFileState` is `static` (no `[Install]` section, which Sinter never writes) cannot be disabled; `state: absent` on it fails through the `service` code with nothing changed.
- NOT VERIFIED on a real host: that `systemd-analyze calendar` changes nothing; the real FragmentPath/DropInPaths answers; enabling through `timers.target`; daemon-reload of the written unit. Recorded for the P8 Tier F acceptance.
- Real-host status (updated 2026-12-15, V19-DOC-01): the v1.17.0 and v1.18.1 release acceptances (v1.18.1: Rocky Linux 9 and 10, AlmaLinux 9 and 10, Ubuntu 24.04 and 26.04, x86_64 virtual machines, 2026-12-13) passed `timer-create` (unit written, daemon-reload, `LoadState` loaded, which runs the FragmentPath/DropInPaths check on Sinter's own unit), `timer-running` (enabled and active), `timer-idempotent`, `timer-calendar-invalid` (refused by plan and apply, no file written), `service-timer-name` and `timer-absent`. Still NOT VERIFIED there: that `systemd-analyze calendar` changes nothing (not observed separately), FragmentPath/DropInPaths answers for vendor or drop-in units, that the timer fires on schedule, and RHEL.

43. Connection-risk control and approvals (v1.15.0)

IMPLEMENTED (Core, v1.15.0 P2, released in v1.15.0; Owner decisions D-3, D-4 and D-12 of 2026-11-19), with the notes and deviations of §43.7. Connection-risk control is enforced for firewalld 0.3.0 (P3, §44) and `nm_connection` (P4, §45), both released in v1.15.0. firewalld 0.2.0 is not enforced (Owner decision D-13 of 2026-11-21: it behaves as in v1.14.1; connection-risk enforcement is a firewalld 0.3.0 feature, so changes that could cut the management connection should use 0.3.0; this is not a statement that 0.2.0 changes are safe; any later change is a separate design decision); firewalld 0.3.0 was registered for v1.15.0 after its real-host measurement (P7-R1, §44.7).

43.1 Purpose

Some changes can cut the SSH connection Sinter manages the host through (firewalld zones, sources, interfaces, reload; NetworkManager profiles). Sinter cannot guarantee that such a change leaves the host reachable, nor that it can be undone if it does not. This section fixes what Sinter does instead: classify before contact, refuse without an approval, find the management path after contact, refuse what it cannot determine, and use a recovery mechanism where one exists without claiming it always works. It applies to `nm_connection` (§45) and the types of the first-party firewalld catalogs (§43.2) and to nothing else in v1.15.0. A run without such resources is unchanged and needs no approval. Sinter can only see the last hop of the SSH connection it uses itself. Another session (for example an operator's own session over another interface) is not seen, and a change can cut it. When Sinter's connection is carried inside another session that ends on the target (a port forward to the target's loopback), the target shows only a loopback connection; cutting the outer session cuts Sinter's too. Such a connection is therefore unknown unless the administrator declares it a direct local connection (§43.3).

43.2 Static classification (before any contact)

Connection-risk types are `nm_connection` and the types of the first-party firewalld catalogs 0.1.0, 0.2.0 and 0.3.0, identified by the registered catalog digest (§38.4), not by type name alone (every 0.1.0 operation only adds, so all 0.1.0 resources are N). The 0.2.0 types are included although 0.2.0 is already released: their `absent` operations can cut the management connection; this tightens 0.2.0 behaviour (§47.2). An activated catalog that is not in this table but has a mutate operation whose program is `/usr/bin/firewall-cmd`, `/usr/bin/nmcli`, `/usr/sbin/ip` or `/usr/bin/busctl` is refused before contact (exit 2): no catalog can bypass the classification. Every resource of a connection-risk type is classified from its type and values alone:

- R (risky): always needs an approval. `firewalld.zone` with `state: absent`; `firewalld.source` (any state); `firewalld.interface` (any state).
- C (conditional): needs an approval only if the dynamic check (§43.3) finds it on the management path. `firewalld.service`, `firewalld.port`, `firewalld.protocol` with `state: absent`; `firewalld.rich_rule` (if built, §44.5) other than an `accept` rule being added; a notified `firewalld.reload` handler (§44.4); every `nm_connection` change.
- N: everything else (for example adding a service or port).

The classification runs before contact, when only literals and variables (§40) are known. A risk-relevant field that depends on a fact is classified for its worst case (R), as the C1 gate evaluates every possible value; a register-dependent value in such a resource is exit 2 at validation, because its change could not be reviewed in advance. A resource with `when` is classified as if it runs. Plan and apply print the class and the dynamic result; audit prints the static class only. Apply refuses the whole run with exit 2 before contacting any target when an R resource of a selected host has no matching approval (§43.4), checked for every host and unit the run would reach, exactly where the C1 gate already runs (`src/main.rs` before contact, `require_allowed_mutations`). Plan never needs an approval (it is how a request is made); audit never needs one (it runs no mutation).

A local target (no SSH) has no management connection Sinter can see: every C or R resource on a local target is `unknown` (§43.3) and therefore refused at its turn.

43.3 Dynamic management-path check (after contact)

Only runs that contain C or R resources do this; it adds observations, never a mutation.

1. During session setup Sinter runs the fixed command `/usr/bin/printenv SSH_CONNECTION` without `env -i` and without sudo, as it already runs `getent passwd` and `/usr/bin/id -u` there (`src/executor.rs`). Every other command keeps `env -i` (§20), which is why the variable is read only here. The answer must be exactly four space-separated fields (client address, client port, server address, server port) with valid IP addresses and ports; anything else (empty, a forced command, a restricted shell) makes the path unknown. When both addresses are loopback addresses Sinter cannot tell a direct local connection from a port forward that ends on the target (whose outer session it cannot see), so the path is unknown. It is the loopback interface `lo` only when the administrator declares the target a direct local connection: inventory host field `management_path: loopback`, or `--management-path loopback` with `--host` (never a recipe field). With that declaration a change is `affects` only if it concerns `lo` (binds `lo` to a zone, adds or removes a source containing a loopback address, or is an `nm_connection` for `lo`); a non-loopback connection with the declaration is unknown. A loopback server address with a non-loopback client address is unknown. Because the account can set this variable itself (`~/.ssh/environment`, rc files), the four values are cross-checked with `/usr/bin/ss -Htn state established` (no process names, no sudo): exactly one established TCP socket must have the server address and port as local and the client address and port as peer; otherwise the path is unknown.
2. Ingress interface: the interface that holds the server address (`/usr/sbin/ip -o addr show`, parsed strictly). None, or more than one, is unknown. Egress interface: `/usr/sbin/ip -o route get <client address> from <server address>` (so policy routing is taken into account). If they differ (asymmetric routing, several NICs) both are management interfaces. The server address is the post-NAT address the target itself sees, so a NAT in front of the host (for example a cloud external address) does not make the path unknown; a DNAT or port forward on the target itself does (below).
3. firewalld zone of the management connection, in firewalld's own precedence: a zone whose sources contain the client address (computed by Sinter from the zones' source lists); if the sources of more than one zone match, or if any source is an ipset or MAC source, the zone is unknown. Zone priorities (newer firewalld) can reorder source and interface dispatch: the priority of each zone is observed with the query the installed version offers (fixed argv, measured per target in P3); any zone with a non-default priority, or a version that has priorities which cannot be observed, makes the zone unknown. Otherwise the zone of each management interface (`--get-zone-of-interface`), else the default zone. If the zone has forward ports, or non-default policies or direct rules exist, the management port as firewalld sees it may differ from the server port: unknown.
4. Result per C or R resource: `clear` (shown not to touch the management path), `affects`, or `unknown`. The rules per type are in §44.6 and §45.6.
5. The path is determined once, before the first resource of the host runs, and each resource's result is computed at its turn from fresh observations. If an earlier resource of the same run is a connection-risk resource that changed something, the result of every later C or R resource is `deferred` in plan and `unknown` at its turn in apply (refused): changes that build on each other's effect on the path must be applied in separate runs. The notified reload handler is the exception: it is notified only after such changes, and its rule (§44.4) is evaluated at its turn from fresh observations of the permanent configuration alone, so earlier changes do not make it unknown.

Decision, at the resource's turn and before its first mutation:

| Result | Without approval | With matching approval |
|---|---|---|
| clear | proceed (C); R cannot be here without approval (§43.2) | proceed |
| affects | resource fails, no mutation, exit 5 | proceed only with the guarded procedure of §43.6; if it is unavailable (for example no NetworkManager checkpoint, D-12) the resource fails, no mutation |
| unknown | resource fails, no mutation | resource fails, no mutation: an approval never authorizes a change whose effect on the management path is unknown (D-3) |

Earlier resources of the run may already have changed the host when a later one fails; this is the existing fail-fast contract (§17), and plan shows the classes and the dynamic results in advance.

43.4 Approval requests, approvals and the plan digest (D-4)

The plan remains a preview (§12, GOALS §5). An approval binds what the Owner reviewed to what apply may do; apply still re-observes everything and stops if the result differs. Local approvals protect against mistakes, stale reviews and replay; they do not protect against a malicious process running as the same local account, which can read the key and write records (that limit is restated in ADR 0003 §6).

Controller key. `$XDG_STATE_HOME/sinter/approval.key` (else `~/.local/state/sinter/approval.key`; directory 0700, file 0600, 32 random bytes, created on first use, never printed or copied into a request or approval). It keys the digests of sensitive content.

Canonical form. JSON with sorted keys, UTF-8, no insignificant whitespace, integers only.

Change digest of a resource. SHA-256 of the canonical object `{id, type, class, desired, observed, steps}`:
- `desired`: the normalized declared fields;
- `observed`: only the managed dimensions the decision used (for example content digest, owner, group, mode; installed or not; active and enabled; each facet's state; each declared profile setting), or the literal `"unknown"` where plan has no value (future-created state, §29);
- `steps`: the planned steps;
- excluded: times, process ids, the SSH connection's addresses and ports, versions or other values that are not managed, and any message text.
For a sensitive resource (§31) HMAC-SHA256 with the controller key replaces SHA-256; no unkeyed digest of secret material exists anywhere.

Content digest of a host. SHA-256 of the canonical object `{sinter_version, host, target: {ssh_user, sudo, host_key_sha256}, model_digest, vars_digest, resources: [{id, change_digest, dynamic}]}`, where `dynamic` is the §43.3 result (`clear`, `affects`, `unknown`, `deferred`, or `none` for other resources) and `vars_digest` is keyed. Everything in it is recomputed from a fresh plan; nothing comes from the request file.

Request. `sinter plan … --approval-request <dir>` writes `<dir>/<host>.request.json` (0600, created exclusively): schema `sinter-approval-request/2` (v1.18.0 LOW-3 stage 1; `/1` is refused), the content digest and every input listed above (without the key), a non-sensitive summary per resource, the creation time and a 128-bit random nonce. Request digest: SHA-256 of the canonical request.

Approval (the mode `strict`; the others are below). `sinter approve <request>` requires a terminal on stdin and stdout, shows every resource of the host with a change and the full planned steps of every C and R resource, and asks for the first 16 hex digits of the content digest. Since v1.19.0 (batch 1, V19-UX-05 part; development line, not released) the full content digest is followed by its own labelled line `confirmation value: <first 16 hex digits> (the first 16 hex digits of the content digest shown in full above)`, and the prompt says `type the confirmation value (the first 16 hex digits of the content digest) to approve:`. Only the display changed: the comparison (exactly the first 16 hex digits, surrounding whitespace ignored), the terminal requirement, the record, JSON and every stored byte are unchanged; showing the value confirms nothing, and a digest shorter than 16 characters fails the comparison. The same line follows the rendering of `sinter approve --sign`, `--cosign` and `--show` (ADR 0005 §4.2). A terminal shows interactive use, not that a person typed the answer. It creates, exclusively, `approvals/by-request/<request digest>` (a second approval of the same request is refused) and the approval record `approvals/<approval id>.json` (0600): approval id (128-bit random), request digest, content digest, nonce, host, the covered resource ids, approval time, expiry (default 30 minutes, `--expires` up to 24 hours), the local account that approved and the variables binding below; its schema is `sinter-approval/2` (v1.18.0 LOW-3 stage 1).

Use. `sinter apply … --approval <id>` (repeatable; allowed for any run, where it only adds checks):
1. Before contact, for every selected host: each record exists, is unexpired, its request digest has no `used/<request digest>` marker, it names a selected host, at most one approval per host, and together they cover every R resource; otherwise exit 2 and nothing is marked.
2. Still before contact, every approval of the run is marked used by exclusive creation of `used/<request digest>` and a ledger line. If any marker already exists (a concurrent run), the run stops with exit 2; markers created a moment earlier stay (those approvals are spent: fail closed).
3. After connecting to a host and before any mutation, apply computes a plan of that host on the same connection with a separate plan-mode, read-only `TargetFs` (no mutation permit), and its content digest. A different digest stops that host's run before any mutation: every resource is reported skipped with reason `approval mismatch`, exit 5.
4. Each C or R resource, at its turn, recomputes its change digest from its fresh observation; a difference fails it before any mutation (exit 5). Ordinary resources follow the unchanged apply contract.

Variables (v1.18.0 V1, §19.6; every approval since v1.18.0 LOW-3 stage 1). Whatever options plan runs with, the content object of each host holds `vars`, the variables binding (schema `sinter-approval-vars/2`): the environment name (or null), the number of variables (Absent optional ones included), a keyed digest of the whole set (environment, host, every variable of the execution, used or not, with its type, layer, file SHA-256 and value in the typed canonical form of `src/canonical.rs`, and for a typed variable (v1.18.0 V2, §4.4.1) its schema; an Absent optional variable is an explicit entry marked absent, with its type and schema and no value or layer (never omitted, and different from every value), and the ordered SHA-256 list of every variables and environment file consulted), a keyed digest per non-sensitive variable by name (Absent ones included), one keyed digest of all sensitive variables together and a keyed digest of the files. An execution without variables binds the empty set; the binding is never omitted. Every digest is HMAC-SHA256 with the controller key, so no value and no unkeyed digest of one is in a request, a record or a message. The approval record copies the binding; a request or record without a valid binding, or of the older `/1` schemas, is refused with its own message (no compatibility path). `sinter approve` shows the environment and the number of variables with the keyed digest. `apply --approval` recomputes the binding from its own recipe defaults, bundle `vars`, environment and variables files (project `vars_files`, `recipe_vars`, `--vars-file`) and `--var` before step 1 marks anything used and before any contact: any difference (a value, a type, a schema, a layer, a file's bytes, the environment, a variable added or removed, an optional variable given or left Absent; also one no diff shows) is exit 2 `approval_vars_mismatch`, and the approval stays unused. The message names the environments and the non-sensitive variables that differ, says only that some sensitive variable differs, and otherwise reports the whole set (never a value or a digest). An edit of a variables file that changes no value (a comment) also refuses, because the file's SHA-256 is bound (OD-L3-4). The re-observed content digest of step 3 covers the binding as well. This binds the inputs (the variables); what is evaluated from them is bound per resource by the applied content below (AB1). Since SR1 the apply uses exactly the facts, controller files and secrets of the re-plan that was compared with the approval, on the same host and boot (§11). Facts (v1.18.0 F1 + F4, §11): the content object also holds `inputs_schema` (`sinter-resource-inputs/1`) and, per resource, `fact_refs` (the referenced fact names) and `inputs_digest` (the keyed digest of what the resource read); the record copies the schema and each change's `inputs_digest`. A request without the schema, with a fact an approval path does not accept yet or with a malformed digest is not written or approved, and a record without it is refused (no compatibility path); the schema strings stay `sinter-approval-request/2` and `sinter-approval/2` (v1.18.0 is unreleased). The apply compares the digest before each resource (AB1, below).

Applied content (v1.18.0 LOW-3 stage 2 AB1; design `low3-approval-binding.md` §3, S2-1..S2-3; code `src/approved_plan.rs`; corrected after AUDIT-AB1-STAGE2 AB1-L3). The content object and the record also hold `plan_schema` (`sinter-approved-plan/1`), `plan` (per resource: id, disposition, execution, change, unknown, `applied_digest`, `inputs_digest`) and `handlers_pending`; each content resource also holds its disposition, execution and applied digest, and `model_digest` covers every frozen identifier with its type (path, names, units, the `with` as written, `when`, dependencies, notifications, sensitivity, loop items). The applied digest of a resource is the keyed HMAC-SHA256 (controller key; the tunnel uses unkeyed SHA-256 because it refuses sensitive and controller input) of one typed canonical body (`src/canonical.rs`, `Engine::applied_body`): the id and type, the evaluated `with` (each value with its type), the frozen identifiers (`frozen_part`: path, package, service and account names, program, creates, removes, `controller_source`, `secret` reference), the `with` as written, the `when` text, the dependencies and notifications, sensitivity, loop position and value, register name, plugin origin, the referenced fact names, the template text and rendered bytes, the `source` bytes and the secret bytes (each as a SHA-256 inside the body). Bound by other parts of the approval, not by this body: the host and target (the content's `host` and `target` and SR1's boot id), the environment and the variables (`sinter-approval-vars/2` locally, `resolved_vars_digest` through the tunnel), the facts (`inputs_digest`, compared separately by `check_dispatch`) and the result of the condition (the resource reached dispatch, so its `when` was true, and its disposition is compared). A request or record without the plan, with a malformed entry or a resource the plan does not list is not written, approved or loaded (old records are refused as old). `apply --approval` keeps the host-wide content-digest comparison of step 3 as an early stop and adds, at each resource's turn right before its change, a comparison with the record's entry; any difference stops that resource before anything is changed for it, and the run: `approved_plan_mismatch: <id>: <category>: <why>; nothing was changed for this resource, <next step>` (exit 5; the next step, one rule `approved_plan::next_step` used by the per-resource message and the run summary (v1.18.0 R0, Owner OD-10), tells a new approval from a recipe change: the categories that mean the target or the recipe changed since the approval say `the target or the recipe changed since it was approved: re-plan and approve again (a new plan and approval are needed)`; `unknown_at_approval` says approving it again will not help and the recipe has to change; `undeterminable` (reached only by a resource whose applied content was determined when approved) says first to fix what became unreadable on the host since the approval and then re-plan and approve again, and that the recipe has to change only when it reads a value an approval path cannot bind; `plan_failed` says approving the same plan again will not help: fix why its plan failed first; `approval_unusable` likewise names the recipe change, or fixing the failed plan; no value, path of a sensitive resource or digest in the message). Categories: `not_in_plan`, `disposition_differs`, `unknown_at_approval` (a resource unknown or undetermined when approved never runs), `plan_failed`, `undeterminable` (what it would apply cannot be judged now: refused), `content_differs`, `inputs_changed_since_plan`, `no_change_approved` (the apply would change a resource approved without a change; the mutation permit refuses it), `handler_not_approved` (a handler runs only when the approval listed it or a notifier was approved with a possible change). On a mismatch in the middle of a run the summary `approved_plan_mismatch` keeps apart the resources already `changed`, those `unchanged`, those `not_run` (never reported as successful) and the `handlers_pending`: locally in the ledger's `mismatch` entry and on standard error (the plan/apply JSON on standard output carries no summary; its per-resource results show the refused resource `failed` and the later ones `blocked_by_fail_fast` or not run), through the tunnel in the host report of the result. Resources no approval can let run (AUDIT-AB1-STAGE2 AB1-M1, one rule `approved_plan::unusable`): a resource the plan dispatches whose result is unknown, whose plan failed or whose applied content cannot be determined is refused as `approval_unusable: <id>: <category>: ...; approving it again will not help` before a local request is written (`plan --approval-request`, after contact, nothing written), by `sinter approve`, when a local record is loaded (before anything is marked used) and by the tunnel approver (before it signs). Compatibility: plan never runs a `command`, so a `command` that would run is unknown in every plan, and a recipe with one cannot be applied through local approvals at all (before AB1 the local apply ran it unbound; the tunnel already refused `command` resources and unknown plans before AB1, so nothing changes there); a `command` whose `creates` or `removes` guard already holds when the request is made (it does nothing, `guard_satisfied`) or whose `when` is false is accepted; a resource that reads `registers.*` in `when` or `with` is unknown in the plan and refused likewise. Approvals are needed only for connection-risk resources (R, and C resources on the management path), so such a command has to run in a separate recipe applied without an approval. Whether a `command` could be approved by binding its argv (for example as a `possible` change) is an Owner decision and not implemented. A `--var` equal to the recipe default is a different source and stays `approval_vars_mismatch`; the message says a new plan and approval are needed (Owner §5).

Ledger. `$XDG_STATE_HOME/sinter/approval-ledger.jsonl`, append-only, one JSON line per event (`requested`, `approved`, `used`, `mismatch`, `applied`, `failed`, `indeterminate`) with time, approval id, request digest, host and the SHA-256 of the previous line; writers take a lock. The chain detects edits to individual lines; someone who can write the file can rewrite it entirely (tamper-evident, not tamper-proof). A `used` without a final event is shown by `sinter approvals list` as interrupted, state unknown; it needs a new plan and a new approval.

No request, approval or ledger file contains a secret value, a decrypted secret or an unkeyed digest of one.

Approval modes (v1.23.0; project file, default `confirm` and unattended `auto` since v1.24.0, B1). How a local approval is given: `strict` (above; the default until v1.23.0), `short` (a random 4-character code of 24 unambiguous characters, shown alone, compared without case), `confirm` (the default: `y` or `yes`, but the code of `short` for a request that has a resource of class R or C, that accepts a risk (listed in the request's summary as `allowances`), or whose class cannot be read) or `auto` (no question and no code, for any request). The code only shows that the screen was read; it is not a secret and no substitute for the digest, which every approval holds and `apply` checks as before. `strict`, `short` and `confirm` need a terminal; without one the command stops at once with exit 2 and never waits. `auto` needs none.

Which mode (`approval_mode::effective`). The first that names one: `--mode`; `approval.mode` of the project file (§40.1); `[approval] mode` of the user's `$XDG_CONFIG_HOME/sinter/config.toml` (else `~/.config`), a default only; `confirm`. The project file is the one of the current directory or `--config PATH`; `--no-config` ignores it. Wherever its mode is read, a file named with `--config` is held to the rules of a found one, and a failed check, an unknown key or an unknown value is exit 2, also when `--mode` decides; it never means another mode. The user's file must be a regular file owned by the user, without group or other write, in such a directory, at most 64 KiB, with known keys only; it is read only when it decides. The line `approval: auto (./sinter.yaml)` comes before the operation: always from `approve`; from `apply` once per run, before any contact, for `auto` and for a mode named by `--mode` or the project file (JSON has the object `approval` with `mode`, `source`, `file` and the `approvals` used instead). The record and the ledger keep mode and source (`approval_mode`, `approval_setting`). `sinter approve --show-mode` prints the line without a request or a terminal and approves nothing.

`apply` in `auto`. A run that needs an approval and was given none gets it itself, per execution: the plan of `plan --approval-request` writes the request into the store, `Store::approve_by` approves it (30 minutes), `Store::use_for_run` spends it, and the run goes on exactly as with `--approval` (re-plan, comparison, approved apply, ledger); the request file is then removed, the record stays. An approval is made only for an enforced R resource or a change that affects the management path; without one the run is the same as in the other modes. In those a missing approval is refused as before. Everything else is refused in `auto` as with an approval given by a person: privilege and trust checks, validation, target limits, backups, integrity and digests, a plan that changed, `--accept-risk` that was not given, an unknown management path, a missing recovery, a resource no approval can run, locks.

What cannot set the mode: a recipe, a bundle, an included or variables file, an inventory, a target, a plugin, an MCP client or the request; no environment variable names a mode. `--sign`, `--cosign`, `--show`, the runner, run cancellation and plugin installation never read it.

Limit: a project that came from somebody else. After a clone or an unpacked archive the files belong to the user, so the checks do not show who wrote `approval.mode: auto`. Whoever runs `apply` or `approve` there has no approval step at all, also for a change that can cut the connection, and the user's own file does not prevent it. What is left: nothing happens before a person runs the command, the line that names the file, `--accept-risk` and all refusals. What avoids it: reading the project file first, `--mode confirm`, `--no-config`, `approve --show-mode`.

43.5 Exit codes and JSON

No new exit code: missing or invalid approvals are 2 (before contact), a refused or failed risky resource is 5, a recovery whose outcome is unknown is 6 (§33). JSON gains, per resource of a connection-risk type, `risk: {class, dynamic, approval}`; existing keys are unchanged.

43.6 Guarded procedures and their limits

firewalld (`affects`, approved): if the resource has a runtime facet to change, apply the runtime facet first; then open a new SSH session (full host-key verification, `/usr/bin/true`, 30 s); on success apply the permanent facet. On failure, if the original session still answers, restore the previous runtime state and verify it, and the resource fails; if it does not answer, the result is indeterminate (exit 6) and an out-of-band console is needed. A permanent-only change takes effect at the next reload or boot: Sinter cannot test it now and says so in plan and apply. A reload whose result is `affects` (§44.4) is refused even with an approval: after a reload Sinter has no runtime state to restore, so no guarded procedure exists for it; the permanent configuration must first allow the management connection.

NetworkManager (`affects`, approved): requires a checkpoint (§45.7). Without one the resource fails before any mutation (D-12).

Neither procedure guarantees recovery. A daemon restart, a reboot, routes or filters outside the managed tool, and the network outside the host are not covered. Documentation and plan output must state this; no text may describe the recovery as guaranteed.

43.7 Implementation notes (P2)

- Code: `src/risk/mod.rs` (classification table bound to catalog digests, the static gate), `src/risk/path.rs` (management path and zone), `src/risk/rules.rs` (clear/affects/unknown rules of §44.4, §44.6, §45.6 and the §43.3 decision table), `src/risk/approval.rs` (store, key, HMAC, requests, approvals, use markers, ledger), `src/risk/engine.rs` (engine glue, content object). CLI: `plan --approval-request <dir>`, `apply --approval <id>` (repeatable), `--management-path loopback` (with `--host`), inventory `management_path: loopback`, `sinter approve <request> [--expires <minutes>]`, `sinter approvals list`.
- Classification table: firewalld 0.1.0 (all N, enforced) and 0.2.0 (service, port and protocol `absent` C, `port_range` N; **not enforced**: firewalld 0.2.0 is not enforced in v1.15.0 (Owner decision D-13 of 2026-11-21: it behaves as in v1.14.1; connection-risk enforcement is a firewalld 0.3.0 feature, so changes that could cut the management connection should use 0.3.0; this is not a statement that 0.2.0 changes are safe; any later change is a separate design decision); 0.2.0 recipes run exactly as in v1.14.1 and plan/apply only note the class). An activated catalog with a mutate operation whose verified program's final component is `firewall-cmd`, `nmcli`, `ip` or `busctl`, and that is not in the table with its exact digest, is refused before contact. Unit tests install other tables for their own thread only (compiled into tests alone). A resource type of a classified catalog that the table does not list (another plugin built on the same catalog) is classified by the catalog operations it can run: only operations the table classifies N make it N; any other operation, or one missing from the table, refuses it before contact.
- Before contact: the CLI checks every execution of the run (static gate) and, for apply with approvals, loads and authenticates every record, then marks all used, before the first host is contacted. `Engine::run` repeats the static gate for other callers (it runs after the engine's connection, so the CLI check is the before-contact one).
- Class of a plugin resource: the larger of its type rule's class and the class of every operation it can run (its facets' ensure operations for every state it may want, counting every value of a field that is not a literal). So a pinned plugin definition cannot make a C or R operation look N; an operation that the table does not classify, or a class above N with no rule to judge it, refuses the resource before contact.
- Register and fact references are judged only where the control is in force and the resource's class is above N (an N resource's worst case is already N): a register reference (`registers.<name>`) is refused, a fact reference makes the resource R. Not-enforced catalogs (firewalld 0.2.0) and N resources keep their v1.14 behaviour.
- Requests are authenticated: the whole request (content, summary, nonce, times) carries an HMAC with the controller key, and `sinter approve` refuses a request that fails it, is not owned by the user, or is readable by others; the request directory is created 0700, and an existing one must already be private (owned by the user, no group or other permission bits) or the request is refused. A user plugin on a classified catalog that wires a type without a rule to C or R operations is refused before contact even where the catalog is not enforced (firewalld 0.2.0): no first-party plugin does this, and v1.14 recipes with the first-party plugins are unaffected. The prompt shows, for every connection-risk resource, its desired values (withheld for a sensitive resource) and its planned operations, and the content digest binds both (the planned operations are part of the change digest; the shown values are part of the content).
- The model digest covers every resource's id, type, values, condition, dependencies, notifications, sensitivity and loop position, and every handler's id, kind, unit, action and command.
- Limits recorded (not defects of P2): one request file per host, so a bundle that runs several recipes on one host cannot be approved in one request (the second request would collide; plan and apply refuse rather than mix them); an account can point `SSH_CONNECTION` at another of its own established sockets, which the `ss` check cannot tell apart (§43.1 already limits protection to what the connection shows); only connection-risk resources count as earlier changes for the deferred rule, a `command` or `service` resource that changes routing is outside §43; the session probe is not listed in the command record (its result is in the risk log).
- P3 conditions (rules that become enforced with firewalld 0.3.0): `FwServiceAbsent` must also judge a service's `includes`, `protocols` and helper entries (today only `ports:` is read, and an unreadable or different definition must be unknown); `AllowZoneDrifting` must be observed (firewalld 0.8/0.9) and make source-decided zones unknown when it is on; the permanent facet must be judged against the permanent source and interface bindings; the priority query and the 1.x behaviour must be measured.
- Content digest (deviation from §43.4 in form, not in effect): the content object holds the Sinter version, host, target identity (SSH user, sudo, SHA-256 of the verified host key), a keyed digest of the frozen model's resources (since AB1 every frozen identifier with its type: `path`, names, units, the `with` as written before evaluation, `when`, dependencies, notifications, sensitivity and loop items; the evaluated values are bound per resource by the applied digest of §43.4, the variables by the `vars` binding), and for every resource its id, type, change label, unknown flag and a keyed digest of its diff, plus, for connection-risk resources, the class, the dynamic result and the change digest (keyed: id, type, class, desired values, observed and wanted facets, planned operations). Raw observations of other resources are represented by their plan outcome.
- Apply preflight (deviation): the read-only re-plan runs as a separate plan-mode engine, so on its own SSH connection, right before the apply engine; the per-resource change digest check at each connection-risk resource's turn closes the gap between them.
- Guarded procedures are not implemented in P2 (firewalld runtime-first comes with P3, the NetworkManager checkpoint with P4): every `affects` result is refused, even with an approval.
- JSON: the per-resource `risk` key of §43.5 is not added in P2 (no enforced type exists yet); the class, dynamic result and approval are in the resource notes, the request summary and the approval prompt. It is added with the first enforced type (P3).
- Observations used for the zone that are assumptions until measured on real hosts (P3, §44.3): `firewall-cmd --zone=<z> --get-priority` (a firewalld whose major version is 2 or more must answer it, older ones may reject it), `--get-zone-of-interface` answering `no zone` with exit 2 for an unbound interface, `allow-host-ipv6` being the only default active policy, and the program paths `/usr/bin/ss`, `/usr/sbin/ip`, `/usr/bin/firewall-cmd`. Any other answer makes the path or zone unknown (refused), never assumed. (Superseded for the priority, `ss` and loopback by the P7-R2 bullet of §44.7.)
- `loopback_reload_measured` is false: a reload on a declared loopback path stays unknown until measured (§44.4).
- AB1 (v1.18.0 LOW-3 stage 2): `src/approved_plan.rs` holds the binding (`Binding::Keyed` locally, `Binding::Unkeyed` for the tunnel), the applied body (`Engine::applied_body`), the per-resource gate (`ApprovedPlan::check_dispatch`, `allows_handler`) and the mismatch summary; `TargetFs::mutation_permit` refuses a resource approved without a change. Recorded limits: an inventory YAML file has no size limit of its own (recipes are limited to 16 MiB, variables files to 1 MiB, nesting to 128 levels for every YAML and variables value, typed or not: D7); the Apache safe start of OD-A1 runs inside the recovery of an approved reload handler and is gated by that handler's approval, not by the file permit.

44. Resource Plugin Core extensions and firewalld 0.3.0 (v1.15.0)

IMPLEMENTED in the Core (v1.15.0 P3, released in v1.15.0; D-10 of 2026-11-19), with the notes of §44.7. firewalld 0.3.0 is registered for v1.15.0 (measured on real hosts in P7-R1, the candidate's bytes unchanged). §38 is unchanged except where this section adds to it.

44.1 Operand classes

Added to `ident` and `port_spec` (§38.9), each checked by Core before any command runs and passed as one argv token:

- `ifname`: 1–15 bytes, `[A-Za-z0-9][A-Za-z0-9_.-]*` (the Linux name limit; `:` alias names and `/` refused).
- `cidr`: an IPv4 or IPv6 network with an explicit prefix (`192.0.2.0/24`, `2001:db8::/32`), host bits zero, written by Sinter in canonical form (IPv6 lower-case and compressed, RFC 5952). Anything else is exit 2.
- `ifaddr` (used by §45, not by catalogs in v1.15.0): an address with prefix whose host bits may be set (`192.0.2.10/24`).

Catalog format 1 gains the class names; a v1.14 Sinter refuses a catalog that uses them (unknown class), which is the intended fail-closed result.

44.2 Plugin handler operations

A catalog may declare an op with `role = "handler"`: a mutate op without slots, no observe op and no facet. A recipe uses it with a new handler type `plugin` (`type: plugin`, `op: <catalog op name>` of an activated plugin). It runs on the mutate channel with the permit, is allowed only under `allowed_mutate`, and records plugin provenance like any plugin op. The before-contact C1 gate (`require_allowed_mutations`, which today looks at resources only) is extended to every declared `plugin` handler, so an unallowed handler op refuses the run before contact. The handler-type set of §18 grows by this one value; recipes valid today keep their meaning.

44.3 firewalld 0.3.0 catalog

A new catalog and plugin file pair; 0.1.0 and 0.2.0 stay registered and byte-identical (their pinned bytes, including the stale header comment of 0.2.0, are not edited). 0.3.0 contains every 0.2.0 op and type unchanged, plus:

| Type | Fields | Facets and ops (all `/usr/bin/firewall-cmd`) |
|---|---|---|
| `firewalld.interface` | `zone` (ident, ≤17), `interface` (ifname), `state` present/absent | runtime and permanent: `--zone={zone} --query-interface={interface}` (exit 0 yes, 1 no); present: `--zone={zone} --change-interface={interface}`; absent: `--zone={zone} --remove-interface={interface}`; permanent variants with `--permanent` |
| `firewalld.source` | `zone`, `source` (cidr), `state` present/absent | runtime and permanent: `--zone={zone} --query-source={source}`; `--add-source`, `--remove-source` |
| `firewalld.zone` | `zone`, `state` present/absent | permanent only: observe `--permanent --info-zone={zone}` (exit 0 present; the exit status for an unknown zone is measured, never assumed); `--permanent --new-zone={zone}`, `--permanent --delete-zone={zone}`. A new zone exists at runtime only after a reload |
| handler op `reload` | — | `--reload` (never `--complete-reload`) |

Deny rules: everything of 0.2.0, plus `firewalld.zone` absent for the predefined zones (`block dmz drop external home internal public trusted work`), plus nothing else; deny is still not the safety argument (§38.6) — §43 is.

Must be measured on every supported target with firewalld before registration (§38.4): every exit status used above, `--change-interface` on an unbound and on a bound interface, and the behaviour of `--permanent --change-interface` for an interface managed by NetworkManager (on such hosts the permanent zone of an interface may be stored in the NetworkManager profile, `connection.zone`). If the permanent interface facet cannot be made truthful there, the type refuses the permanent facet for NetworkManager-managed interfaces (exit 2 at its turn, no mutation) and the docs say why.

Reload and runtime state: a reload discards runtime-only changes. `validate` warns when a recipe has a runtime-only resource and can notify the reload handler.

44.4 Reload classification

A notified reload handler is C (§43.2); an `affects` reload is refused even with an approval (§43.6). A reload makes the runtime configuration equal to the permanent one, so the rule looks only at the permanent configuration, observed fresh at the handler's turn: the zone the management connection would be in after the reload is determined as in §43.3 step 3 from the permanent sources, interface bindings and default zone (for an interface managed by NetworkManager the permanent binding may be the profile's `connection.zone`; which source is authoritative is a P3 measurement, and an interface whose binding cannot be determined makes the result unknown); the reload is `clear` if that zone's permanent configuration allows the management port (service, port or protocol), `affects` if it does not, and `unknown` if any part cannot be observed or the zone is unknown. With a declared loopback path (§43.3) the reload is `clear` only if it has been measured on the target's firewalld version that loopback traffic is accepted whatever the zones (P3 measurement); until then it is unknown.

44.5 Rich rules (design review, D-10)

Free-text rich rules are never accepted. A `firewalld.rich_rule` type is built in v1.15.0 only if all of the following are shown during P3; otherwise it is out of scope for v1.15.0 and the docs say so:

1. Structured fields only: `family` (ipv4/ipv6), optional `source` (cidr), exactly one of `service` (ident) or `port` (port_single with protocol tcp/udp), `action` (accept/reject/drop), `state` present/absent. No log, audit, mark, forward or masquerade parts.
2. Core composes one canonical rule string from these fields; the catalog slot class `rich_rule` accepts only Core-composed values, never recipe text, and the composer cannot produce a quote or a space inside a value.
3. On every supported firewalld version, `--query-rich-rule=<composed>` answers by exit status and matches the rule after firewalld's own normalization, measured for every field combination.
4. Observe is exit-status only.

44.6 Management-path rules for firewalld types

With the management zone Z, port P (server port, tcp) and client address A of §43.3:
- service X absent in zone Y: affects if Y = Z and the definition of X (runtime `--info-service=X`, permanent for the permanent facet) includes P/tcp; unknown if the definition cannot be read.
- port absent: affects if Y = Z and the port or range includes P/tcp. protocol absent: affects if Y = Z and the protocol is tcp.
- interface (present or absent): affects if the interface is a management interface and Z was chosen by interface; clear if Z was chosen by a source match and the interface is not a management interface.
- source present: affects if the network contains A (it would take the connection to another zone, or keep it in Y ≠ Z). Source absent: affects if the network contains A.
- zone absent: affects if it is Z or holds a management interface or a source containing A.
- rich rule (if built): reject/drop added in Z (or with a source containing A) matching P/tcp: affects; accept removed under the same condition: affects.

44.7 Implementation notes (P3)

- Operand classes `ifname`, `cidr` and `ifaddr` and the matching field kinds are in the Core (`src/plugin/verify.rs`). `cidr` and `ifaddr` accept only canonical text (IPv4 without leading zeros, IPv6 per RFC 5952, a decimal prefix without leading zeros; `cidr` also needs zero host bits), so only canonical text reaches a command; anything else is refused before anything runs.
- Catalog limits (deviation from §38.6): a catalog may have up to 48 operations (it was 32; firewalld 0.3.0 needs 37) and a type up to 16 deny entries (it was 8; `firewalld.zone` denies the nine predefined zones `block dmz drop external home internal public trusted work`). Both are size bounds; no rule of what an operation may do changes.
- Handler operations: a catalog operation with `role = "handler"` must be a mutate operation without slots and cannot be an ensure operation of a type. A recipe uses it with `type: plugin`, `plugin: <id>` and `op: <operation>` (the plugin field is added to the design of §44.2 so that two plugins never make an operation ambiguous). Loading refuses an unknown plugin or a non-handler operation; the before-contact C1 gate refuses a handler operation the trust file does not allow; the operation runs on the mutate channel with the mutation permit and reports the plugin provenance (plugin and catalog id, version and SHA-256, operation) in the handler result's own `provenance` field (JSON key `provenance`, only for `plugin` handlers; other handler types keep their keys). The model digest of approvals includes each handler's plugin and operation; an R handler runs only when the approval names `handler:<id>`.
- firewalld 0.3.0 is the candidate in `plugins/first-party/candidates/` (catalog `1ef3c8a18d99ef7f1bf8899f18d243095a03ab52868a43d45aa8e1d1d874989d`, plugin `df3a558edef094e7d4ca8200cc6f7d1b03d392e81b06bde12a1324f8c74ff215`). It is in the connection-risk classification table, bound to that digest and enforced, but **not** in `FIRST_PARTY_CATALOGS`. Registering it needs the measurements below and a reviewed change. (Superseded by R-1 of the P7-R2 bullet below: 0.3.0 is registered with these bytes.)
- Classification of 0.3.0: service, port, protocol `absent` C; `port_range` N; `interface` R; `source` R; `zone` `absent` R, `present` N; the `reload` handler C (§44.4). Each operation is classified too (adds N, removals C, interface and source changes R, zone deletion R), so a plugin definition cannot make a C or R operation look N.
- Runtime and permanent: every pending facet is judged against its own configuration (runtime: the zone the connection is in now; permanent: the zone the permanent sources, bindings and default give it). A NetworkManager-managed interface (from `nmcli -t -f DEVICE,STATE device`; only a missing program, exit 127 with env's `No such file`, means none; any other answer is unknown) makes its permanent binding unknown, because NetworkManager may hold it (`connection.zone`).
- Service definitions: the removed service's definition (runtime or permanent, by facet) is read with `--info-service`; it affects the connection when a port includes the management port, when its protocols include tcp, or when an included service (recursively, at most four levels) does. A definition with helpers or modules, an unknown key, or one that cannot be read is unknown.
- `AllowZoneDrifting`: only an explicit `AllowZoneDrifting=no` in `/etc/firewalld/firewalld.conf` counts as off. A zone decided by a source is unknown otherwise (also on versions that dropped the option, until measured).
- Priority: each zone's priority must be answered by `--get-priority` as an integer; a version or a zone that does not answer is unknown (the version heuristic of P2 is removed). A non-zero priority is unknown. (Superseded by the P7-R2 bullet below: `--get-priority` is a usage error at runtime on every measured version; the priority is read from `--list-all`.)
- An earlier change of the same run counts for the deferred rule (§43.3) only when its class is C or R; an N change (an addition) cannot move the management path.
- Policies: the runtime view uses `--get-active-policies`, the permanent view `--permanent --get-policies` (there is no permanent active query); only policy names (the first words of lines that are not indented) are compared with `allow-host-ipv6`; anything else, or an unreadable answer, is unknown.
- Interface rule: moving or unbinding a management interface affects the connection whatever decided its zone (§44.6 calls only a non-management interface clear). Zone deletion affects when the zone is the management zone or a zone a management interface is bound to (runtime or permanent view).
- Guarded procedure (§43.6): an `affects` change with a matching approval runs runtime first only when the rule has an exact inverse (service, port and protocol removal; source changes), the runtime facet is pending and itself affects the path (so the probe tests the effect), and the permanent facet is not unknown. A change that is clear at runtime but affects the permanent configuration, or a permanent-only change on the path, is refused even with an approval, because nothing can test it now; plan and apply mark a permanent-only change (`permanent-only: takes effect at the next reload or boot`). After the runtime facet, a new SSH connection (full host-key verification, `/usr/bin/true`, no sudo; bounded by the SSH setup budget of 60 seconds, not the 30 seconds of §43.6) is opened. Success: the permanent facet follows. Failure: the facet's own ensure operation for the previous state restores the runtime facet and it is observed again: verified → the resource fails, nothing permanent changed; anything else → indeterminate. Interface moves, zone deletion, permanent-only changes and reloads have no guarded procedure and are refused when they affect the path, even with an approval. Recovery is never guaranteed.
- Reload (§44.4): at the handler's turn the permanent zone of the management connection is determined again from fresh observations; the zone's permanent configuration must allow the management port (target ACCEPT, a port, tcp, or a service whose definition allows it). Rich rules, or anything unreadable, are unknown. Only `clear` runs. `validate` warns when a plugin resource without a permanent facet notifies a plugin handler (a reload would discard its change).
- Rich rules (D-10): **not implemented in v1.15.0.** The structured representation of §44.5 cannot be shown to be safe without measuring, on every supported firewalld version, that `--query-rich-rule` matches a Core-composed rule after firewalld's normalization and answers by exit status. That is a design condition not met, not a failure; it stays a future candidate.
- NOT VERIFIED, needed before 0.3.0 can be registered and enforced on real hosts: every exit status of the new operations; `--change-interface` on an unbound and a bound interface; the permanent zone of a NetworkManager-managed interface; runtime and permanent sources; zone creation and deletion; the `--get-priority` query per version; `AllowZoneDrifting` per version; `--info-service` output keys per version; `--get-active-policies` (and its missing permanent form) and direct rules; the reload behaviour; `--get-zone-of-interface` for an unbound interface; and, from §43.7, `SSH_CONNECTION`, `ss` and `ip` output and the management-path decision. Until then everything that depends on them is refused (unknown), never assumed. (Measured in P7-R1, P7-R2 and P7-R3, see the bullets below; anything those measurements did not cover stays refused as unknown.)
- P7-R1 measurement and P7-R2 changes (2026-11-20, Owner decision: R-1, R-2, R-4 and R-5 in v1.15.0). Measured on Rocky Linux 9.8 (firewalld 1.3.4), Ubuntu 24.04 (2.1.1), Ubuntu 26.04 (2.3.1) and Rocky Linux 10.2 (2.4.3):
  - R-1: every exit status of the 0.3.0 catalog matched; 0.3.0 is registered with the candidate's bytes (`FIRST_PARTY_CATALOGS`, the embedded bundle; the classification table already bound to that digest).
  - R-4: `ss` is `/usr/sbin/ss` on the RHEL family and `/usr/bin/ss` on Ubuntu. The management-path check uses the first of these two fixed paths that exists (never a PATH search); it must be a regular file owned by root, executable and not writable by group or others (`stat` without following a final link). A link, another type, another owner, a writable file or an ambiguous observation leaves the path unknown; there is no fallback past an existing but untrusted file.
  - R-5: `--zone=<z> --get-priority` is a usage error at runtime on all four versions, and with `--permanent` on 1.3.4. The zone priority is read from the zone's `--list-all` of the same view (runtime or `--permanent`): on 2.1.1, 2.3.1 and 2.4.3 exactly one `  ingress-priority: N` and one `  egress-priority: N` line (strict integers; any non-zero value makes the zone unknown, as before); on 1.3.4 no priority line at all (the version has no zone priorities). The heading must name the zone. Any other version (`firewall-cmd --version` read strictly as one `MAJOR.MINOR.PATCH` line), a missing, repeated or malformed line, or both the old and the new form is unknown. Measured fixture: the 2.4.3 runtime answer; the 1.3.4, 2.1.1 and 2.3.1 `--list-all` forms and every permanent form were re-measured in P7-R2 and are fixtures (see the P7-R2 re-measurement bullet).
  - R-2: on a declared loopback path a reload is `clear` only when `firewall-cmd --version` is one of the four measured versions and the permanent configuration the reload installs is the measured one (no `--permanent --direct --get-all-rules` line, no `--permanent --direct --get-all-passthroughs` line, and the permanent policies as the P7-R3 rule below states; P7-R2 required exactly the permanent policy `allow-host-ipv6`), each read when the path is determined and again at the reload's turn (any other or unreadable answer then is unknown; independent audit B-1). P7-R3 (2026-11-21): the policy check reads every permanent policy's definition (`--permanent --info-policy=<p>`): `allow-host-ipv6` must equal the definition measured for the version byte for byte (the heading may carry ` (active)`), and any further policy is accepted only when its definition has exactly one `disable` line, `  disable: yes`, on 2.4.3, the version on which disabled policies were measured not to be applied (`--get-active-policies` listed only `allow-host-ipv6` while the Rocky Linux 10.2 image's five `gateway-*` policies were disabled) and on which loopback sessions survived reloads with them present (P7-R1). An enabled, unreadable or malformed policy, a disabled policy on another version, or a changed `allow-host-ipv6` stays unknown; names are never a reason. The P7-R3 re-measurement (bullet below) showed that the disabled policies are absent from the nftables ruleset. A declared loopback connection must also be an established socket: exactly one `ss` socket with the server address and port as local and the client as peer, as for any other path (audit B-3). Measured: established loopback sessions survived five reloads and new loopback connections succeeded once the reload returned on all four; new loopback connections made during a reload failed on 1.3.4, 2.3.1 and 2.4.3. The reload runs synchronously as one mutate operation on the run's existing session: the handler path opens no new connection and never reconnects (the runtime-first probe and the NetworkManager reconnect belong to resources, which run before the handler phase), hosts run one after another, a timeout is indeterminate and not retried. A non-loopback path keeps the permanent-configuration rule of §44.4.
  - Known limit of v1.15.0 (Owner decision of 2026-11-21): on a real (non-loopback) management path whose interface NetworkManager manages (the measured Rocky Linux images), the permanent zone of that interface may be held by NetworkManager (`connection.zone`), so every firewalld change with a permanent facet on that path, and a reload judged on the permanent configuration, is refused as unknown. Sinter does not read `connection.zone` in v1.15.0.
  - P7-R2 re-measurement (2026-11-20, four disposable VMs, deleted): the `--list-all` answers of every zone and view on the four versions are fixtures of the R-5 parser (`src/risk/fixtures/`); every one is read as measured (2.x: both priorities 0; 1.3.4: no priority line). F-7: an interface bound to no zone answers `--get-zone-of-interface` with exit 2, nothing on stdout and exactly `no zone` on stderr (runtime and permanent, measured on 2.3.1; P7-R1 recorded exit 2 and `no zone` with the streams combined on all four); the P3 assumption expected it on stdout, so the management zone of every Ubuntu image (ens4 unbound, the default zone applies) was unknown. Only the measured form is accepted now; any other answer stays unknown. Measured through the real IAP path with these changes: on Ubuntu 26.04 a change to a documentation network is `clear` and applies with an approval and moving the management interface is `affects` and refused (on Ubuntu 24.04 these two steps ran before the F-7 fix and were refused as unknown); on Ubuntu 24.04 and 26.04 the guarded runtime-first procedure restores the runtime state and changes nothing permanent when the new connection fails, and applies the permanent facet when it succeeds (on 24.04 these steps ran with the F-7 fix, which was rebuilt during that run; the P7-R2 measurement report maps every step to its binary); on Rocky Linux the path is now known (R-4) but NetworkManager manages eth0 (permanent zone unknown) and the Rocky 10 image has further permanent policies, so those changes stay refused as unknown.
  - P7-R3 re-measurement (2026-11-21, four disposable VMs, deleted; measurement build of the P7-R3 code; P7-R3 measurement report and independent final audit GO, 0 BLOCKER): the four versions were again 1.3.4 (Rocky Linux 9.8), 2.4.3 (Rocky Linux 10.2), 2.1.1 (Ubuntu 24.04.5) and 2.3.1 (Ubuntu 26.04.1), all with the nftables backend. On every host the permanent definition of each policy read twice was the same, and equal byte for byte to the fixture of its version (`allow-host-ipv6` on all four, the five `gateway-*` policies on 2.4.3; 18 comparisons). The whole nftables ruleset saved before and after one reload was byte-identical on each host; it held the `allow-host-ipv6` chains (positive control, 18 chains on each host) and, on Rocky Linux 10.2, no chain or other mention of a `gateway-*` policy, so on the measured 2.4.3 image a disabled policy is not in the running ruleset. The release harness with that build passed 76 of 76 checks on Rocky Linux 9.8 and 10.2 and 75 with one NOT APPLICABLE (`nm-profile-crud`, `NM_NOT_INSTALLED`, §47.3) on both Ubuntu images; `fw03-reload` passed on all four, Rocky Linux 10.2 included. The rule is not widened by these results: disabled further policies are accepted only on 2.4.3 and only as stated in R-2; any other version, policy definition or configuration that was not measured (for example other EL10 distributions or images with other policies) stays unknown and refused. The NetworkManager known limit above is unchanged.

45. `nm_connection` resource (v1.15.0)

IMPLEMENTED (v1.15.0 P4, released in v1.15.0; Owner decisions D-2, D-11 and D-12 of 2026-11-19), with the notes and deviations of §45.10. The `nmcli` and D-Bus forms are not measured on real hosts yet: everything that depends on them fails closed, and dangerous changes on real hosts stay unverified until the P8 measurements. Release acceptance with a measurement build (P7-R1 to P7-R3, 2026-11-20/21) ran `nm-profile-crud` on Rocky Linux 9.8 and 10.2 (an inactive Ethernet profile for a non-existent interface created, changed, verified and deleted; NOT APPLICABLE on Ubuntu, where nmcli is absent); activation, deactivation, the checkpoint and its rollback, and the other items of §45.10's NOT VERIFIED list were not run on a real host.

45.1 Purpose

`nm_connection` declares one NetworkManager connection profile. It is a built-in type because it needs value comparison of lists and addresses and the guarded procedure of §43, both Core (future feature register FR-024/026/027 recorded them as prerequisites of a plugin; D-2 builds them in Core instead).

45.2 Fields (v1.15.0)

| Field | Type | Profile setting |
|---|---|---|
| `name` | required, static, 1–64 bytes printable, not starting with `-`, no `\` (P8-R3: a backslash is not measured in the settings output) | `connection.id` (exactly one profile may have it; two are a failure) |
| `type` | `ethernet` (only value in v1.15.0) | `connection.type` |
| `ifname` | ifname | `connection.interface-name` |
| `autoconnect` | boolean | `connection.autoconnect` |
| `ipv4.method` | `auto`, `manual`, `disabled` | `ipv4.method` |
| `ipv4.addresses` | list of ifaddr (IPv4) | `ipv4.addresses` (order kept) |
| `ipv4.gateway` | IPv4 address | `ipv4.gateway` |
| `ipv4.dns` | list of IPv4 addresses | `ipv4.dns` (order is significant) |
| `ipv4.dns_search` | list of DNS names (RFC 1123 labels, ≤253 bytes) | `ipv4.dns-search` |
| `ipv6.method` | `auto`, `manual`, `ignore`, `disabled`, `link-local` | `ipv6.method` |
| `ipv6.addresses`, `ipv6.gateway`, `ipv6.dns` | as IPv4, IPv6 forms | `ipv6.*` |
| `state` | `present` (default), `absent` | profile exists or not |
| `active` | optional boolean | profile active or not |

Only declared fields are compared and changed; others stay as they are. Consistency rules (exit 2): `manual` needs at least one address; addresses or a gateway with `auto` are allowed only as NetworkManager allows them (measured, then fixed in the docs); `absent` allows only `name`. No secrets are in scope; 802.1X, Wi-Fi and every setting with a secret are refused as unknown fields.

45.3 Observation

Precheck: NetworkManager is running (the §28 service observation of `NetworkManager.service`, active) and `/usr/bin/nmcli` exists; otherwise the resource fails with a message naming the missing component. Sinter never installs or starts NetworkManager.

`/usr/bin/nmcli -t -e yes -f <fixed field list> connection show id <name>`: terse output, parsed strictly (every requested field exactly once, unknown values a failure, never drift; the measured form is in §45.10). Active state: `/usr/bin/nmcli -t -e yes -f NAME,DEVICE,STATE connection show --active`. Values are normalized before comparison (addresses canonical with prefix, empty and unset distinguished as the measured NetworkManager output shows). Whether `nmcli` on every supported target accepts these exact forms is measured in P4.

45.4 Apply

Fixed argv, values only from checked types, never through a shell:
- create: `nmcli connection add type ethernet con-name <name> [ifname <ifname>] <setting> <value> …`;
- change: `nmcli connection modify id <name> <setting> <value> …` with the declared settings only;
- `active: true` and the profile changed or inactive: `nmcli connection up id <name>`; `active: false`: `nmcli connection down id <name>`;
- `absent`: `nmcli connection delete id <name>`.
Then the profile is observed again and every declared field verified. Without `active`, a changed profile that is active is not re-activated: the device keeps its running settings until NetworkManager activates the profile again (for example at boot). Plan and apply say so, and §45.6 still treats the change as affecting a management interface, because it takes effect later.

45.5 Audit

Drift per declared field, presence and active state; observation failures are errors, never drift.

45.6 Management-path rules

Every change is C (§43.2). With the management interfaces and client address A of §43.3, a change is `affects` if: the profile's `ifname` is a management interface; the profile is currently active on a management interface; it would be created or changed with `autoconnect` and no `ifname` (it may take any Ethernet device); `active: false` or `absent` concerns a profile active on a management interface; or it can change routing for A on any interface — `ipv4.method`/`ipv6.method` `auto` (DHCP or router advertisements may install a default route), a `gateway` (a default route), or an address whose prefix contains A (a connected route would take the return traffic). Only a change that is none of these is `clear` (for example DNS settings, or a manual address without a gateway on a non-management interface whose prefix does not contain A). `unknown` if the active-profile list or the routing check cannot be read.

45.7 Checkpoint (D-12)

An approved `affects` change runs only inside a NetworkManager checkpoint:
1. Availability: NetworkManager's D-Bus API offers `CheckpointCreate` (queried with fixed `busctl` argv; version and introspection measured on every target in P4). Unavailable, or creation refused (for example by polkit) → the resource fails before any mutation.
2. Create a checkpoint for the management devices and the profile's device with rollback timeout T (default 90 s, field `checkpoint_timeout`, 30–600 s) and the flag `DELETE_NEW_CONNECTIONS` only (§45.10), so a profile created while it exists is removed by its rollback. NetworkManager is expected to apply this to every profile created on the host in that time, not only to the listed devices (a profile another agent creates meanwhile, such as the GCE guest agent's, could be removed too); the exact scope is NOT VERIFIED (M-CP CP4 measures a profile on the listed device only). The flag was also part of the earlier flags 6, so the scope is not wider than before. The device list is never empty (an empty list would cover every device).
3. Apply §45.4.
4. Open a new SSH session (as §43.6). Success: destroy the checkpoint (keeps the change), verify. Failure: if the original session answers, roll back explicitly and verify; otherwise wait T + 15 s, reconnect and verify. Verified rollback: the resource fails (exit 5). Cannot verify: indeterminate (exit 6).
If Sinter itself is interrupted after creating a checkpoint, NetworkManager rolls back at T even a change that worked; this is the intended fail-closed effect, and the ledger shows the run as interrupted. The checkpoint can restore NetworkManager's configuration if NetworkManager keeps running; it does not cover a NetworkManager restart, a reboot, or anything outside NetworkManager. Sinter never states that recovery is guaranteed.

45.8 Platforms

Hosts without NetworkManager (expected on some server images; to be confirmed per supported image in P4) fail the precheck. Release acceptance records these targets as NOT APPLICABLE for the `nm_connection` checks only when the target's observation proves the reason (§47.3).

45.9 VLAN, bond and bridge (D-11)

`type` is an enum so that `vlan` (fields `vlan.parent` ifname, `vlan.id` 1–4094) can be added after the base type is complete; its test plan uses a non-management parent and checks the profile and the device, not tagged traffic. bond and bridge are not part of v1.15.0's completion conditions.

45.10 Implementation notes (P4)

- Code: `src/nm.rs` (fields, the strict parsers of terse escaped `nmcli` output and of `busctl` replies, the comparison and the argv), `src/nm_engine.rs` (precheck, observation, plan/apply, checkpoint), `Engine::risk_check_nm` in `src/risk/engine.rs` (the §45.6 rule `rules::nm` and the §43.3 table `rules::decide`, the same functions every connection-risk type uses), `TargetFs::nm_read` (read-only shapes only, no permit) and `TargetFs::nm_change` (mutation permit; only `nmcli connection add|modify|up|down|delete` and the three checkpoint calls).
- Fields: `ipv4` and `ipv6` are mappings (`with.ipv4.method`, …). `ipv4.gateway: ""` means no gateway. Lists have at most 32 entries and no repeated entry. DNS search names must be lower case. Addresses or a gateway are accepted only with `method: manual`, at validation when the method is declared and at the resource's turn against the method that results; other combinations are not measured and are refused. Two `nm_connection` resources with the same name are a validation error. MCP manifests may not use the type (like `systemd_timer`).
- Observation (deviation in form): the profile list `-t -e yes -f NAME,UUID,TYPE connection show` finds the one profile with the name (two are an error); its settings are read with `-f <fixed list> connection show uuid <uuid>`, and the active list is `-f NAME,UUID,DEVICE,STATE connection show --active` (UUID added so a name cannot be confused). The read profile must have the listed UUID and the name. An empty terse value is unset; `--`, in the tabular lists any other escape than `\:` and `\\`, a missing, repeated or unknown field, an unknown method or autoconnect value, an unreadable address and a profile in `activating`/`deactivating` are errors. Existing profiles of another type are never changed or removed (error, also for `state: absent`). `connection.master` is read too. A settings line is split at its first colon into the field name (exact match with the fixed list) and the value, as is: measured in P8-R2 on Rocky Linux 9.8 (NetworkManager 1.54.3) and 10.2 (1.56.0), this output does not escape the colons of a value (`ipv6.addresses:2001:db8::30/64`, `ipv6.addresses:::1/128`), unlike the tabular lists (P8-R2 finding F-2: the earlier parser assumed `-e yes` escapes them and failed on every IPv6 value; fixed in P8-R3). A value with a backslash or a control character is refused: how a backslash would be escaped is not measured. Lists are read as comma-separated entries, each one address (or DNS name); any other separator fails, and the separator NetworkManager prints for two or more entries is NOT VERIFIED (P8-R3 revision 4 R0 collects it). Observed DNS search entries must be DNS-name characters.
- Changes (deviation in form): `modify`, `up`, `down` and `delete` use `uuid <observed uuid>` instead of `id <name>`, so a profile renamed or replaced after observation is never the one changed; a created profile's UUID is read back from the list (exactly one profile with the name). After the steps the profile is observed again, must keep its UUID, and every declared field (and `active` when declared) must match.
- Rule inputs (§45.6): the interface before and after the change both count; a created profile is judged with NetworkManager's defaults assumed at their worst (autoconnect on, automatic addressing); automatic addressing, a gateway and addresses count when this change sets them or when the profile is created or activated (a changed, inactive profile that autoconnects counts as activated: NetworkManager may activate it by itself); the addresses of a deactivated or deleted profile count. A local target (no `SSH_CONNECTION`) is unknown, so every change there is refused at apply. Additions to §45.6 (independent audit of P4): activating a profile without an interface affects (NetworkManager chooses the device, possibly the management NIC), like autoconnect without one; a port profile (non-empty `connection.master`: bridge, bond or team port) is unknown; and every change is unknown when a management interface is not a plain Ethernet device by `nmcli -t -e yes -f DEVICE,TYPE device` (a bridge, bond, team or VLAN has lower devices the rule cannot judge; the declared loopback `lo` is accepted as `loopback`), when that list cannot be read, or when a management interface is missing from it.
- Checkpoint availability: an approved `affects` change runs inside a checkpoint only when it takes effect now (the profile is activated, or an active profile is deactivated or deleted), the profile neither autoconnects nor is activated without an interface, and the devices are known. Plan already shows `checkpoint=unavailable (…)` for an `affects` change apply would refuse even with an approval. Otherwise it is refused even with an approval, as a permanent-only firewalld change is (§43.6, P3 B-1): a checkpoint cannot test a change that takes effect at a later activation or boot.
- Checkpoint procedure: `busctl` must exist; `busctl --system introspect org.freedesktop.NetworkManager /org/freedesktop/NetworkManager org.freedesktop.NetworkManager` must list `CheckpointCreate` (`aouu` → `o`), `CheckpointDestroy` (`o`) and `CheckpointRollback` (`o` → `a{su}`); `GetPermissions` must answer `yes` for `org.freedesktop.NetworkManager.checkpoint-rollback`; every device must resolve with `GetDeviceByIpIface`. The checkpoint covers the management interfaces and the profile's interfaces (before, after, active device), flag `DELETE_NEW_CONNECTIONS` (2) only; never `DESTROY_ALL`, `ALLOW_OVERLAPPING` or `DISCONNECT_NEW_DEVICES`, and never an empty device list. P8-R2 finding F-1: the earlier flags 6 (`DELETE_NEW_CONNECTIONS | DISCONNECT_NEW_DEVICES`) were refused by NetworkManager 1.54.3 and 1.56.0 ("the DISCONNECT_NEW_DEVICES flag can only be used with an empty device list"), so every checkpointed change was refused before any mutation (fail-closed); fixed in P8-R3. `FakeNm` refuses the same combination. `DISCONNECT_NEW_DEVICES` is not needed: an Ethernet profile creates no new device. That NetworkManager accepts flag 2 with a device list and rolls back as expected is NOT VERIFIED until the revision 4 measurement. Ledger events: `checkpoint-intent` (before creation; a ledger failure refuses), `checkpoint-created` (a ledger failure destroys the checkpoint and refuses), `checkpoint-refused`, `checkpoint-unconfirmed`, `checkpoint-destroyed`, `checkpoint-destroy-failed`, `checkpoint-rolled-back`, `checkpoint-rollback-failed`, `checkpoint-waiting`, `rollback-verified`, `rollback-unverified`. A run interrupted after `checkpoint-created` has no closing event (and the CLI's `used` has no final event), so it is never recorded as a success.
- After the change: the new connection is the §43.6 probe (bounded by the 60-second SSH setup budget). Success within the timeout minus 5 seconds destroys the checkpoint and verifies. A failed change, a failed probe or a late success: if the original connection answers (`/usr/bin/true`, 10 seconds), `CheckpointRollback` must report result 0 for exactly the checkpoint's devices and the profile and its active state must equal the observation before the change (read up to three times, two seconds apart) → the resource fails (exit 5); otherwise indeterminate (exit 6). A failed explicit rollback, a failed destroy, or an original connection that does not answer: wait the timeout plus 15 seconds (NetworkManager's own rollback), reconnect (same verified host key) and verify → fails (exit 5), or indeterminate (exit 6).
- Measured in P8-R2 (2026-11-21, Rocky Linux 9.8 / NetworkManager 1.54.3 and 10.2 / 1.56.0, RC2 controller, disposable hosts deleted): the profile list, active list and settings-by-UUID forms (empty value = empty, the profile type text `802-3-ethernet`, IPv6 values unescaped: F-2), `add` with `ifname` and activation by NetworkManager (journal), the `busctl` introspection table, the `GetDeviceByIpIface` reply, `GetPermissions` (`yes` as root, `auth` as an unprivileged user), `CheckpointCreate` with flags 6 and a device list refused (F-1, refused before any mutation), and an activation without an interface refused even with an approval. Not reached because of F-1/F-2, so still NOT VERIFIED: a successful `up`/`down`/`delete` read back by Sinter, any checkpoint with flag 2, rollback, timeout, destroy and the C1/C4/C3 management-interface procedures. P8-R3 fixed F-1 and F-2 together; the fixed code is not measured on a real host yet.
- NOT VERIFIED (real-host measurements still needed before the type is released and before a dangerous change is run on a real host): every `nmcli` exit status and the forms not listed as measured above (add without `ifname`, modify, up, down, delete as read back by Sinter), the list separator for two or more values and the escaping of a backslash in a settings value (refused until measured), NetworkManager's defaults for a created profile, the `activating`/`deactivating` states, version differences beyond the two measured versions, `GetPermissions` through sudo, `CheckpointCreate` with flag 2 and the device set, the rollback timeout, `CheckpointRollback` results and the profile and routes after a rollback, whether the original SSH session answers within 10 seconds after a cut, `reconnect` after the wait, which supported images lack NetworkManager (§45.8), which device NetworkManager picks when a profile without an interface is activated, `connection.master` and the `DEVICE,TYPE` device list, and how long an `nmcli` command over SSH waits when the path is cut. The scripted NetworkManager of the tests (`FakeNm`) implements only the documented behaviour and fails every command it does not model.

46. `sinter discover` (v1.15.0)

Encrypted collection and restore (§46.8, Owner instruction 2026-12-06 #5): Released in v1.18.0. Its measured-environment gate (`COLLECT_MEASURED`, `FENCE_MEASURED_OS`) admitted only Rocky Linux 10 aarch64 up to v1.19.0, so the released linux-x86_64 binaries refuse encrypted collection and the `password_locked` / `password_aging` expiry fence on every supported OS; v1.20.0 adds Rocky Linux 9 / 10, AlmaLinux 9 / 10 and Ubuntu 24.04 / 26.04 on x86_64, each measured on a real host. Design: docs/design/v1.18.0/migration-collect-restore.md (MIG-E0 R2, independent design audit GO); it supersedes, for that scope, the older docs/design/v1.18.0/discover-enroll-and-secrets.md §11.

IMPLEMENTED (v1.15.0 P5, released in v1.15.0; Owner decision D-6 of 2026-11-19), with the notes and deviations of §46.7; the real-host forms are not measured yet, except what release acceptance with a measurement build ran (P7-R1 to P7-R3: `discover-readonly` and `discover-roundtrip` on Rocky Linux 9.8 and 10.2 and Ubuntu 24.04 and 26.04; see §46.7). It takes up FR-025 (Collector) and FR-067 (recipe candidates) of §1.4 within the limits below; the observe and mutate contract of §38 and the audit contract are unchanged, and audit gains no free command.

46.1 Command

`sinter discover (--host H | <selector naming one host>) --output <file.yaml> [--include-path <abs path>]… [--profile packages,units,accounts,files] [--sudo] [connection options as plan]`

v1.18.0 (§46.8, released in v1.18.0; refused on the released x86_64 binary, see §46.8) adds `--secrets exclude|preview|encrypt` (default `exclude`: behaviour unchanged), `--include-secret`, `--exclude-secret`, `--include-password-hash`, `--allow-private-keys`, `--allow-host-keys`, `--secret-purpose restore|deploy`, `--recipient`, `--recipients-file`, `--secrets-output`, `--snapshot` and `--procedure`; `--output` becomes optional when `--secrets-output` is given or with `--secrets preview`.

v1.19.0 batch 1 (development line, not released; §46.9) adds the opt-in profile names `unit-config` and `package-config` (not part of the default) and `--inventory-candidate FILE`; the offline commands `sinter snapshot verify|explain|render` read a snapshot without contacting a host (§46.10).

Exactly one host; more is exit 2. The output path and `<file>.discover.json` must not exist (exit 2; no overwrite option in v1.15.0); both are written with mode 0600 through `securefile::publish_new`. discover never runs plan or apply, never builds an apply-mode engine, and is not an MCP tool.

46.2 Collector (read-only)

The collector uses `TargetFs` with `allow_mutation = false`, so every mutation path is unreachable at run time (§23, `MutationPermit`). New observations are fixed-argv helpers in `targetfs.rs`; no argv comes from the command line or a recipe. Profiles:

- packages: Debian family `apt-mark showmanual`; Red Hat family a user-installed query that does not refresh metadata (cache-only form of the installed `dnf`, measured per target). If no such query works, the profile reports `unsupported` with the reason; it never falls back to listing every installed package.
- units: `systemctl list-unit-files --type=service --type=timer --state=enabled --no-legend --plain --no-pager`; units whose state equals the vendor preset are left out when the preset column exists, otherwise all enabled units are listed with a warning.
- accounts: `getent -s files passwd` and `group`, limited to `UID_MIN`–`UID_MAX` / `GID_MIN`–`GID_MAX` of `/etc/login.defs`; `/etc/shadow` is never read as a file; the selected users' hash fields are read only in encrypted collection (§46.3, §46.8), and the GECOS (comment) field is never emitted (it often holds personal data).
- files: only the paths given with `--include-path`. Regular files up to 64 KiB of UTF-8 text, symbolic links and directories (metadata). Nothing is walked recursively.

46.3 Secrets (fail closed)

Plaintext discover (`--output`, `--include-path`) never emits secret content: a file's content is emitted only if it is positively classified as not secret. The classifier is a heuristic: it can be wrong, so every uncertain case excludes, the output says that a reviewer must check the candidate before use, and the classifier's patterns are tested with synthetic canaries only. The file is read once and its metadata observed again afterwards; a change between the two (size, mode, owner, inode) excludes it. Always excluded: shadow and gshadow files, SSH host and user keys, `*.key`, `*.pem` and `*.pub` unless their content is only public key material (v1.21.1 G2-PEM), `*.p12`, files without the read bit for others (readable only by their owner or group, which is how most credential files are protected), and any content containing a private-key header, a credential assignment (`password`, `passwd`, `secret`, `token`, `api_key` and similar keys followed by a value), a long high-entropy token, or bytes the classifier cannot decode (control characters, invalid UTF-8, mixed encodings). Excluded files appear in the unsupported list with path and reason class only: no value, fragment or digest of the content is written anywhere (output, provenance, logs, errors).

Encrypted collection (v1.18.0 MIG-E, design `migration-collect-restore.md`; superseded text: until Owner instruction 2026-12-06 #5, SSH private keys were never collected) is a separate, explicit mode (`--secrets encrypt`): only the files, directories and local accounts the operator names are read, encrypted on the controller with age to explicit recipients into one artifact, after a terminal confirmation. SSH private keys are collected only with `--allow-private-keys`; SSH host private keys additionally need `--allow-host-keys` and the purpose `restore`, and are never restored for another host or for purpose `deploy`. Collection and restore permissions are separate. `/etc/shadow`, `/etc/gshadow`, their backups and `/etc/security/opasswd` are never read as files (also not through a parent directory, symbolic link, hard link or bind mount); a password hash is read only for a named user with `--include-password-hash`, one `getent` record at a time. No plaintext is written to any file, log or output; secret collection is not reachable through MCP, `sinter serve`, the tunnel or tunnel apply.

46.4 Normalization and generation

Observations become an intermediate representation (sorted, OS-specific names kept as observed; no cross-OS mapping). The YAML writer is new and dependency-free: `version: 1`, `resources:`, every string double-quoted and escaped, generated ids (`pkg-<name>`, `svc-<unit>`, `user-<name>`, `group-<name>`, `file-<path slug>`) made unique deterministically. A header comment names the host label (inventory name, never an address), the time, and that the recipe is a candidate that has not been applied. The text is parsed back with the recipe loader (`document`/`model`) and must yield the same intermediate representation; otherwise nothing is written (exit 4).

46.5 Traceability

`<file>.discover.json` (schema `sinter-discover-provenance/1`): Sinter version, host label, collection time, each collector (id, fixed argv, exit status, SHA-256 of its output when the output contains no file content), each generated resource (id, collector id, source key, SHA-256 of the observed value when it is not file content), the unsupported list (kind, key, reason) and warnings. Unsupported items and warnings are also printed on stderr.

46.6 After discover

The operator reviews the recipe and runs `validate`, `plan` and `audit`. Expected property, tested: for the items taken in, `audit` of the generated recipe against the same unchanged host reports no drift. firewalld and NetworkManager profiles are added as profiles once their types exist (§44, §45), through the same collector interface.

46.7 Implementation notes (P5)

- Code: `src/discover.rs` (collectors, classifier, intermediate representation, YAML writer, round trip, provenance, publication), `TargetFs::discover_observe` (the only new observations, fixed argv: `apt-mark showmanual`, the `systemctl list-unit-files` form of §46.2, `getent -s files passwd|group`, and `dd if=<path> iflag=nofollow,nonblock bs=65537 count=1 status=none` for a checked absolute path; `nofollow` applies to the last path component, symbolic links in earlier components are followed, and the before/after `stat` comparison and the others-read rule bound that), `sinter discover` in `src/main.rs`. Existing read-only observations are reused: `stat` (lstat semantics), `readlink`, and `cat /etc/login.defs`.
- Engine: a plan-mode engine with an empty model (`Mode::Plan`, so `TargetFs` has `allow_mutation = false`); `Engine::discover` and `discover::run` refuse anything else. discover never calls `run` or `run_audit`.
- Host: exactly one; `--host` excludes a selector and `--inventory`; a selector is resolved as for a recipe without `targets` (`resolve_with_selector`), and must select exactly one host. The host label is the inventory name, or the fixed `cli-host` with `--host`; an inventory name that is an IP address or equals the host's address becomes `inventory-host` (never an address). discover takes the connection options of plan but no project file, variables file, `--limit` or approvals.
- Output checks (before contact and again before publication): neither the output nor `<output>.discover.json` exists (a symbolic link counts); the file name is printable ASCII without a leading dot; the directory is a real directory owned by the user and not writable by group or others. The recipe is published first, then the provenance, each with `securefile::publish_new` (0600, never a replacement); if the provenance fails after the recipe, the error (exit 5) names both and the recipe stays.
- packages: Debian family only. Red Hat family: unsupported (the cache-only user-installed `dnf` query is not measured); no `dnf` or `rpm` command runs. Architecture-qualified names (`name:arch`) and names the `package` resource refuses are unsupported. Resources: `package` with `name` and `state: present`.
- units: rows must all have two columns (no preset: every enabled unit, with a warning) or all three; anything else makes the profile unsupported. Names must end in `.service` or `.timer` without `@` (templates) or other characters; a state other than `enabled` is unsupported. Resources: `service` with `name` and `enabled: true` (a `.timer` unit too, §42.6), never `systemd_timer` (which would manage the unit file).
- accounts: `UID_MIN`, `UID_MAX`, `GID_MIN`, `GID_MAX` must each appear once, decimal, min ≤ max. Users: `user` with `name`, `uid`, `group` (the primary group's name, found exactly once in the whole local group database), `home`, `shell`; groups: `group` with `name`, `gid`; groups come first. Records that cannot be read, repeated names and paths the `user` resource refuses are unsupported. The passwd and group outputs get no digest (they hold GECOS); no field other than those listed is used.
- files: `stat` before and after the read must agree on kind, mode, owner, group, size, device, inode, mtime and ctime, and the bytes read must equal the size. Names always excluded: `shadow`, `gshadow` (and `-` backups), `authorized_keys`, `known_hosts`, `/etc/ssh/ssh_host_*`, `id_*`, anything under `/.ssh/`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore` (not read at all), except that a `*.pem` name and a `*.pub` name among them (an SSH public key under `/.ssh/`, `id_*.pub`, `ssh_host_*.pub`) are read and taken in only when the whole content is public key material (v1.21.1 G2-PEM, `discover::content_decides_name`/`secret_by_name`; the snapshot reader applies the same rule). Public key material (`collect_class::public_key_material`, one classifier for discover, the snapshot reader and the backup check; the name is never consulted): only PEM blocks labelled `CERTIFICATE`, `TRUSTED CERTIFICATE`, `X509 CRL`, `PUBLIC KEY` or `RSA PUBLIC KEY` with a strict base64 body (no RFC 1421 headers, no blank line) that decodes to DER with that label's outer shape and is not a private key or PKCS#12 by the collection content rules; OpenSSH public key and certificate lines (`type base64 [comment]`, a listed type, a blob naming the same type); blank lines; `#` comment lines outside blocks; LF or CRLF; printable ASCII only; at least one block or key line; and nothing the private key content rules match anywhere. `CERTIFICATE REQUEST` is not public (a CSR may carry a `challengePassword`), nor `PKCS7`/`CMS`, parameters or unknown labels; any other text outside blocks excludes. Discover screens the free text (comments, SSH key comments) with the rules below and then takes the content in; the `-----BEGIN`/`PRIVATE KEY` rule applies to everything else. Content classifier: UTF-8 without BOM or replacement character; no control character other than newline and tab (CR excluded); no `-----BEGIN` or `PRIVATE KEY`; no credential key (`password`, `passwd`, `passphrase`, `pwd`, `secret`, `token`, `api_key`, `apikey`, `access_key`, `private_key`, `credential`, `auth_key`, …) followed on the same line by `=` or `:` and a value; `community` and `bearer` also followed by whitespace and a value; no crypt(3) hash (`$1$`, `$2[abxy]$`, `$5$`, `$6$`, `$7$`, `$y$`, `$gy$`, `$apr1$`, `$argon2`); no URL with a password in its user information; no run of at least 24 characters of `[A-Za-z0-9+=_-]` with Shannon entropy of at least 3.5 bits per character, nor of at least 40 characters of `[A-Za-z0-9+/=_-]` with lower case, upper case and a digit; no Unicode format characters (U+00AD, U+061C, U+180E, U+200B–U+200F, U+202A–U+202E, U+2060–U+206F, U+FEFF anywhere, U+FFF9–U+FFFB, tag characters U+E0000–U+E007F); and no template syntax (`{{`, which plan, apply and audit would evaluate). Known gaps of the heuristic (for example `.pgpass` lines) are why every candidate must be reviewed. Owner and group are written as numeric ids, mode as four octal digits.
- IR and YAML: resources in collector order (packages, units, groups, users, files in `--include-path` order), ids made unique by `-2`, `-3`, …; only strings, booleans and integers; strings double-quoted with `\"`, `\\`, `\n`, `\t`, `\xNN` for other control characters and `\uNNNN` for C1, U+2028, U+2029 and U+FEFF. The round trip loads the text from a private temporary directory beside the output with `model::load_model` and compares every resource's id, type and `with` values (and that no condition, dependency, handler or variable appeared).
- Provenance keys: `schema`, `sinter_version`, `host`, `collected_at`, `applied` (false), `review`, `collectors` (`id`, `argv`, `exit_status`, `output_sha256`), `resources` (`id`, `type`, `collector`, `source_key`, `value_sha256`), `unsupported` (`kind`, `key`, `reason`), `warnings`. Keys of unreadable records are placeholders (`(line N)`), never the raw text.
- Template syntax (independent audit of P5): no generated string may contain `{{` (also `\\{{`), because plan, apply and audit evaluate it: file content with it is excluded (`template syntax`), and so are a path, link target, home or shell with it; the round trip refuses any generated value that still holds it.
- NOT VERIFIED (P8, real hosts): the output of `apt-mark showmanual` (including `name:arch`), a cache-only user-installed `dnf` query on each supported Red Hat target (until then the profile is unsupported), the `systemctl list-unit-files` columns per systemd version, `getent -s files` enumeration, `/etc/login.defs` on each image, `/usr/bin/dd` with `iflag=nofollow` and `/usr/bin/apt-mark` paths, the `stat` metadata comparison on real filesystems, and `audit` without drift of a generated recipe on a Linux host.

46.8 Encrypted collection and safe restore (v1.18.0 MIG-E)

Status: released in v1.18.0; the released artifacts up to v1.19.0 (linux-x86_64 only) refuse encrypted collection and the expiry fence on every supported OS, because their measured list has no x86_64 entry. Real-host measurement (native virtualization): Rocky Linux 10.2 aarch64 (2026-12-06) and, for v1.20.0 NR-12 (2026-12-19), Rocky Linux 9 / 10, AlmaLinux 9 / 10 and Ubuntu 24.04 / 26.04 on x86_64. On x86_64 RHEL is not measured. Ubuntu entries hold the full version (`24.04`): its releases of one year are different systems; an entry without a dot is a major version. Encrypted collection and the expiry fence refuse before any command on an OS id, major version or architecture that is not in the measured list (`COLLECT_MEASURED`, `FENCE_MEASURED_OS`) or cannot be determined (MIG-R1). Design and normative detail: docs/design/v1.18.0/migration-collect-restore.md (MIG-E0 R2; independent design audit and two rechecks, final GO). Summary of the contract:

- Scope: generic files, directories (recursive walk, depth ≤ 16) and named local users' password hashes; no product-specific collector. Not a backup, not a database-consistent backup, not a point-in-time snapshot, not a disk image.
- Local CLI only: `sinter discover --secrets …`, `sinter secrets inspect`, `sinter secrets restore-recipe`; none is an MCP or WebMCP tool, none is reachable through `sinter serve`, the tunnel or tunnel apply, and MCP and the tunnel refuse restore recipes (secret references). No MCP or tunnel privilege is extended.
- Encryption on the controller (age crate, X25519 recipients, 1–16 explicit recipients, no custom cryptography); the managed host needs no age and never receives an identity; no plaintext temporary file and no plaintext fallback; one entry (≤ 16 MiB) is held in a zeroized buffer at a time. Every encrypted collection asks for a `/dev/tty` confirmation (no `--yes`); the root-owned recipient allow-list `/etc/sinter/discover-recipients` is mandatory for every encrypted collection and for `restore-recipe` re-encryption, checked before anything is read or decrypted (MIG-R1, Owner D-7). Recording on the target (sudo I/O logging, I/O plugins, tlog, SSSD session recording) detected or undeterminable refuses before any secret read (exit 3).
- Artifact: one standard age file whose plaintext is the strict container `sinter-collect/1`, published without replacing anything, plus a plaintext sidecar (artifact id, recipients, ciphertext SHA-256; no host, path, user name or plaintext digest). Printed and recorded digests are ciphertext digests. age gives no sender authenticity: `restore-recipe` requires `--expect-sha256` (defence against forgery when recorded elsewhere) or `--expect-artifact-id` (mix-up check only). Signing is deferred.
- Permissions: default exclude; `--allow-private-keys` (root or `--sudo`: the `sshd -T` HostKey set is read and joins the host-identity set; unreadable refuses); `--allow-host-keys` with purpose `restore`, a specific inventory label and, at restore, `--confirm-source-host-key`. Same-host restore (default) requires the recorded host key and a `match` machine id in plan (a different key, `mismatch` or `unavailable` refuses; collection refuses an unreadable `/etc/machine-id`); a rebuilt machine uses the separate `--rebuilt-host-recovery SHA256:…` path (`source_host.recovery.target_ssh_host_key_sha256`, machine id null and not compared, WARNING in plan, not cryptographic proof of the same server). Classification (one classifier, `collect_class.rs`, for collection and restore) takes the strictest of the recorded class, the source path, the mapped target path and the content; any key under `/etc/ssh`, any `sshd -T` HostKey and a key whose public half is the source host key are host identities, and a mapped target that is a host-identity path is refused like a remapped host key. Unknown key formats are not detected (documented boundary; the allow-list is the compensating layer). Host keys are for same-server migration or recovery only and never restored for clones, additional servers or purpose `deploy` (shared host keys make two servers indistinguishable to clients). Collection and restore permissions are separate and restore cannot widen collection.
- Recording check (before the first secret read; design §5.5 and §21 R3 F-1): `tlog` login shells and SSSD session recording on every connection; with `--sudo` only, sudo-rs refuses as not measured, `/etc/sudo.conf` may load only `sudoers_policy`, `sudoers_audit` and `sudoers_io`, and the invoker's read-only `sudo -n -l` refuses on any `log_input`, `log_output` or `log_subcmds` Default or `LOG_INPUT:`/`LOG_OUTPUT:` tag, or when its output is not understood. Without sudo, `/etc/sudo.conf` is not read. Detected or undeterminable recording is exit 3 with nothing read. Known limitation: with `--sudo` and `log_output`, the sudo-wrapped fact observations before the check (no secret content) are recorded.
- Host keys on SELinux hosts (design §21 R3 F-6 and R3b): the parent walk trusts `security.sehash` like `security.selinux` by exact name (§24.4). Measured on Rocky Linux 10.2 aarch64: collection and same-host recovery of an unchanged host key to its original path (plan, apply, audit, reapply). NOT VERIFIED: publishing a host key with different content into `/etc/ssh` (rebuilt-host recovery with a different host key is a formal acceptance condition), other OSes. The machine-id mismatch refusal was shown on that host (E2E 05b, synthetic machine id). The RPM package list stays NOT VERIFIED and is not collected.
- Password hashes: one `getent -s files shadow NAME` per named user; `$y$` and `$6$` carried byte for byte, a locked hash carried without its `!` with the lock as a separate field; other formats, empty and no-password fields are not carried. Restore through the `user` resource with `password_locked` and `password_aging` under an expiry fence (`chage -E 1`, `chpasswd -e`, `usermod -L`, `chage -d -m -M -W -I`, `chage -E <recorded>`); Sinter never unlocks; plan refuses the fence, without override, for the connection account, the `--sudo` invoker, uid 0 and an undeterminable connection account, so their passwords cannot be restored by Sinter (known limitation); the fence is applied only on measured platforms (`FENCE_MEASURED_OS`); `/etc/shadow` is never written directly.
- Restore: `restore-recipe` is offline, validates the whole artifact in a stream, re-encrypts every carried secret to explicit recipients and writes a candidate recipe (`file`, `directory`, `link`, `group`, `user`; `on_conflict: refuse` unless `--allow-overwrite`; setuid/setgid refused unless `--allow-setid`; capabilities never; path, owner and group mapping; privileged paths listed first) and `restore-report.json` into a new private directory. Owner, group, mode, kind and link targets are restored; mtime, hard links, ACLs, xattrs, SELinux labels and capabilities are collected and reported as not preserved. Each file is published atomically; there is no multi-file transaction, a partial apply is never reported as complete, and re-applying converges.
- Limits (no option raises them): 16 MiB per file, 256 MiB per artifact, 10 000 entries, depth 16, 128 roots, 128 exclusions, 64 users, 120 s per read, 4 h per run, free space checked before reading.

46.9 Configuration associations and the inventory candidate (v1.19.0 batch 1)

Status: IMPLEMENTED on the v1.19.0 development line, not released, not independently audited, tested against the scripted target only; the real-host forms below are NOT VERIFIED. Design: `docs/design/v1.19.0/discover-batch1.md`. The default `sinter discover` run is unchanged (same commands, recipe, provenance and snapshot bytes); everything here runs only when named.

- `--profile unit-config` (V19-MIG-04; needs `units`, else exit 2 before contact): for each service or timer the `units` profile emitted, one read-only `systemctl show --property=FragmentPath,DropInPaths -- <unit>`. A fragment under `/etc/systemd/system/` and a drop-in directly in `/etc/systemd/system/<unit>.d/*.conf` are `confirmed` and become `file` candidates through the ordinary file collection (every exclusion applies); vendor (`/usr/lib/systemd/system`, `/lib/systemd/system`), runtime (`/run/systemd/`) and other places are recorded, not taken in. A handler is never generated: `handler_candidate` ("systemctl daemon-reload, then restart the unit") is report-only. `EnvironmentFile=` is a known gap (one `unconfirmed` record and a warning per unit; unit text is not parsed).
- `--profile package-config` (V19-MIG-03; needs `packages` or `files`): Debian family only. `dpkg-query -W -f=${Conffiles}\n -- <package>` per manual package (at most 1024) and `dpkg-query -S -- <path>` per `--include-path` (paths with glob characters are never sent). The MD5 of a conffile is computed by Sinter in memory from the bytes the existing bounded read returns and compared with the recorded one; only a conffile that differs (`package_modified`) becomes a candidate. Anything that cannot be decided is `unconfirmed`, never "unchanged". Secret-like names and files not readable by others are not read at all. On the RPM family the profile is `unsupported` and runs no `rpm`, `dpkg-query` or `debsums` command.
- RPM side (V19-MIG-03, batch 2, PARTIAL): the read-only forms `rpm -qf --qf '%{NAME}\n' -- <path>`, `rpm -qc -- <pkg>` and `rpm -V --nodeps --noscripts --nomtime -- <pkg>` are implemented with fixed argv and strict parsing (`unconfirmed` when undeterminable), but they run only on an (os, major, arch) listed in `RPM_FORM_MEASURED`, which is empty: on every Red Hat family host `package-config` reports the association as not enabled (not measured), runs no `rpm` or `dnf` command, suggests `--include-path PATH`, and warns that an empty association does not mean nothing changed. RPM manual packages (V19-MIG-02) stay NOT ENABLED; the measurement plan awaits an Owner decision (OD-B1A2-1). Design: `docs/design/v1.19.0/discover-batch2.md`.
- Exclusion report (V19-MIG-23, batch 2): a plain discover that excluded files adds warnings (in the output, the provenance and the snapshot `warnings`): one line of counts by reason and one line per kind (ordinary, private key, host identity, shadow family, never collected) naming the encrypted-collection options that would carry them over (`--secrets preview`, `--include-secret PATH`, `--allow-private-keys`, `--allow-host-keys`, `--include-password-hash`, then `--secrets encrypt`) or saying they are never collected. No secret value is shown; a secret-like path is `<withheld path>`, a path over 256 bytes `<long path>`, at most 8 paths per line.
- Output additions only when an association profile ran: one top-level `associations` key in the provenance and the snapshot (kind, owner, path, role, state, candidate, source_key, reason, handler_candidate; no digest or content of any file), additional `file` / `link` candidates, and `unsupported` entries of the new kinds. The schema identifiers are not bumped (additive key, checked by the snapshot reader of §46.10 with strict rules).
- `--inventory-candidate FILE` (V19-MIG-18): a new inventory YAML (mode 0600, never over an existing file, checked before contact) with exactly one host: the host label (for the generic labels the first label of the host name the target reported, if valid and not an address, else `discovered-host`), and only what the operator stated (`--host` / inventory address, `--port`, `--user`); nothing from the OpenSSH configuration, no `identity_files`, `known_hosts` or secret; OS facts as comments. It is loaded back with the inventory parser before publication (exit 4 otherwise), written last, refused with `--secrets preview`, and never read by any command automatically.
- NOT VERIFIED on real hosts: `dpkg-query -S` and `${Conffiles}` answers on Debian 12/13 and Ubuntu 24.04/26.04, `systemctl show` answers for admin, vendor, linked and masked units, and the time cost of one `dpkg-query` per package over SSH.

46.10 Offline snapshot commands: `sinter snapshot verify|explain|render` (v1.19.0 batch 1)

Status: IMPLEMENTED on the v1.19.0 development line, not released, not independently audited (V19-MIG-06, V19-MIG-07). Design: `docs/design/v1.19.0/snapshot-batch1.md`. The snapshot format `sinter-discover-snapshot/1` (one JSON file written by `discover --snapshot`) and its writer are unchanged. The three commands never contact a host, never decrypt an artifact and never apply anything; they are not MCP tools and not reachable through `sinter serve` or the tunnel. A discover snapshot is unrelated to the Skills snapshots of `sinter skills`.

- Read-time checks (all three): the file is opened without following a final symbolic link and must be a regular file owned by the user, not writable by group or others, with one link, at most 64 MiB; strict JSON (no duplicate keys, no floating point, no trailing data); `schema` checked first (any other value refuses with the advice to use the Sinter version that wrote it); closed key sets; `applied` false; every resource re-checked as direct discover checks it (the untrusted-input rule: names, paths, modes, link targets, `{{`, secret-like names, the content classifier on file content); id and source-key consistency; at most 64 linked artifacts with well-formed ids and digests. Parent path components are followed (only the final component is `O_NOFOLLOW`).
- `snapshot verify FILE`: the checks above, then for each linked artifact found beside the snapshot its file checks, the age header (no decryption), the ciphertext SHA-256 and the sidecar's id, digest and size. A mismatch is exit 2; an artifact not beside the snapshot is `NOT CHECKED` with the `--expect-sha256` value and does not fail. Exit 0 valid, 2 invalid or refused, 5 read failure; nothing is written.
- `snapshot explain FILE [--format text|json]`: the checks (without the artifact checks), then a summary: schema, writer version, SHA-256, host label (never an address), collection time, "nothing was applied", OS facts, packages, units, groups, users (no GECOS), files with mode, owner and content size only (never content), directories, links, items not taken in with reasons and counts, warnings, linked artifacts by id and digest, and the next step. Free text is terminal-sanitized and withheld when the content classifier would not take it in. JSON schema `sinter-discover-snapshot-explain/1`. `--lang` is not implemented (English only).
- `snapshot render FILE --output PATH`: output checks before reading (printable ASCII name, not a dot file, does not exist, a real directory owned by the user and not writable by group or others), the checks, then the recipe from the same writer as `discover --output` plus comment lines (rendered offline, the snapshot SHA-256, the count of items not taken in, one line per linked artifact with how to restore it with `sinter secrets restore-recipe --expect-sha256`), loaded back with the recipe loader (exit 4 otherwise, nothing written), published with mode 0600, never over an existing file. No provenance, vars or inventory file is written and `.age` files are not copied. Exit 0 written, 2 invalid snapshot or refused output, 4 did not load back, 5 write failure.
- `snapshot diff OLD NEW [--format text|json] [-q] [--cross-host]` (V19-MIG-08, batch 2; design `docs/design/v1.19.0/snapshot-batch2.md`): both files pass the read-time checks; packages and units by presence, groups (gid), users (uid, group, home, shell), files (kind, mode, owner, group, whether the content differs; never the content), directories and link targets. The collections that are not resources are matched entry by entry, never by count alone: encrypted artifacts by id and ciphertext SHA-256 (never decrypted), items not taken in by kind, key and reason, warnings by text, associations by their full stored record (including reason, handler candidate and source key); an entry not matched could not be compared (identical entries on both sides do not; collector records are provenance and not compared). Package versions, unit preset and runtime state, and file §5.2 state are never stored; they are listed every time as not in scope and do not decide the result. Result (B2-A-M01, OD-DSC-3 settled): `same` (exit 0) no compared difference and every such entry matched; `different` (exit 7) a compared field differs; `not_determined` (exit 7) nothing compared differs but an entry could not be compared. Text, JSON (`result`, `determined`, `exit_code`, `not_comparable[]`, `not_in_scope`) and `-q` give the same exit. Values follow the `explain` rules (secret-like values `<withheld>`), ordering is deterministic, JSON schema `sinter-discover-diff/1`. Snapshots of another host name, OS version or architecture are compared only with `--cross-host` (else exit 2). Exit 2 invalid, 5 read failure.
- Not implemented: several snapshots, `--output-dir`, `--against`, `explain --lang`, `diff --identity`. Integrity only: a snapshot is not signed; its digest detects damage or substitution only when the operator keeps the digest elsewhere.

46.11 Migration safety items of v1.19.0 batch 1 (MIG F-09..F-13, keyscan check)

Status: IMPLEMENTED on the v1.19.0 development line, not released. Design: `docs/design/v1.19.0/mig-batch1.md`. The measured lists (`COLLECT_MEASURED`, `FENCE_MEASURED_OS`, `RPM_FORM_MEASURED`) and every other gate of §46.8 are unchanged, so encrypted collection and the expiry fence are still refused on the released x86_64 binary on every supported OS.

- F-12: `restore-recipe` no longer emits an account with uid 0 whose name is not `root` as an ordinary `user`; it is flagged in the recipe header (`# ACCOUNTS NOT RESTORED (...)`), on stderr and in the report (`refused = "uid0_alias_not_restored"`), and its hash is not re-encrypted.
- F-13: plan and apply print a typed public warning for every changing `file`, `directory` or `link` below a privileged location of the v1.18.0 design §8.4 (`PrivilegedPath`, naming only the fixed root label such as `/etc/sudoers.d`, never the path) and for every changing `user` whose literal `group` / `groups` name a privileged group (`PrivilegedAccount`), or whose literal `groups_absent` names one (`PrivilegedMembershipRemoved`, v1.19.0 C). It applies to every recipe.
- F-10: a stop request is checked before and after the preflight and after the terminal confirmation; a stop at any of these points reads no secret and writes nothing.
- F-11: when no `password_aging` is declared, the failure note of the expiry fence says to declare `password_aging` with the intended `expire_date` and run apply again (behaviour unchanged).
- F-09: write-error injection now also covers the final flush, the fsync and the no-replace rename of the artifact (exit 5, nothing published, no temporary file, no plaintext in the message).
- Keyscan check (V19-MIG-14, RR-MIG-01): with `--allow-private-keys`, after the `sshd -T` HostKey set, Sinter derives each configured host key's public half on the target (`/usr/bin/ssh-keygen -y -P "" -f <path>`, the private key never leaves the host; a listed path that does not exist is skipped, as sshd skips it) and asks the running daemon for its keys (`/usr/bin/ssh-keyscan -T 10 -p <port> <address>` on the first IPv4 `listenaddress`, `0.0.0.0` as 127.0.0.1, else the first IPv6 one). The two key sets must be equal; a key configured but not offered, or offered but not configured, refuses the collection at preflight ("reload sshd"; nothing is read or written), and any unusable answer refuses ("could not be confirmed"). Single retry (Owner decision 2026-12-15, for OpenSSH PerSourcePenalties): only when the keyscan gives no answer at all (a normal exit with complete UTF-8 output and no key line), Sinter waits 30 s (`KEYSCAN_RETRY_WAIT_SECS`, one-second steps that honour a stop), takes the `sshd -T` output, the listener, every HostKey file's `stat` record and the derived public keys again and refuses unless they are unchanged and each file is still the one classified as a host key, then asks once more. Malformed, truncated, non-UTF-8 or differing output is never retried, and there is never a third keyscan. Limits: only the TCP listener named by `sshd -T` is asked (other instances and socket-activated listeners are not covered); two keys of one type are refused rather than checked. Real-host state: the check (before the retry existed) was run in a measure-only build on Rocky Linux 10 x86_64 (2026-12-14), which found the missing-file case (K-0, fixed) and the PerSourcePenalties refusal; the retry itself is NOT VERIFIED on a real host.
- Entry check under two identities (F-B2-1, batch 3, audit B2-A-M02): the `stat` of an entry before and after its read names only the entry and runs under the entry's reading identity; the forbidden set (shadow family, `/var/backups` copies, SSH host keys and the `sshd -T` HostKey paths) is stat'ed again right after it under the connection identity, as at preflight (v1.18.0 design §5.1 table). Before, one `stat` named both under the reading identity, so a HostKey in a root-only directory made every file of an ordinary account `unreadable`. Replaced forbidden objects are still followed by inode, host key inodes are still never forbidden, and the after-read comparison is unchanged; a re-check that fails or is incomplete ends the run (exit 5, nothing published). Details and the order analysis: `docs/design/v1.19.0/mig-batch1.md` §2.3. NOT VERIFIED on a real host.
- Refusal wording of the fence is derived from the measured list (`measured_env_text`); with the current list the text is byte-identical.

47. v1.15.0 design change record

PLANNED (v1.15.0 P0, 2026-11-19).

47.1 Changes to existing text, and why

- §1.4: advanced systemd management (timers) and NetworkManager were listed as possible Resource Plugin candidates. D-1 and D-2 make `systemd_timer` and `nm_connection` built-in types (§42, §45) because both need Core work a data-only plugin cannot express (file content, value comparison, the guarded procedure of §43). Sockets, drop-ins and masking stay plugin candidates. §1.4 now points here.
- GOALS §5 and §12: the plan stays a non-authoritative preview and is never replayed. D-4 adds an approval bound to a plan digest that apply checks after re-observing (§43.4); it can only stop a run, never make one do more.
- §18: one handler type (`plugin`, §44.2) is added.
- §38.9: three operand classes are added (§44.1).
- §1.4 (FR-025/067): a collector and recipe candidates are now designed (§46) within the limits §1.4 set.
- §28 read-only command shapes (the allow-list of observation commands): new fixed shapes are added, each read-only — `systemctl show --property=FragmentPath,DropInPaths -- <unit>`, `systemd-analyze calendar <expr>` (§42.4, read-only status to be verified), and for connection-risk runs `printenv SSH_CONNECTION` (session setup), `ss -Htn state established`, `ip -o addr show`, `ip -o route get <a> from <b>`, the firewalld zone/source/priority queries and the `nmcli … show` forms of §45.3; the read-only `busctl` query of NetworkManager's checkpoint support (§45.7); discover's collectors (§46.2) are used only by discover. Audit uses the timer shapes, the `nmcli … show` forms and the plugin observe operations; it never runs the management-path shapes (`printenv`, `ss`, `ip`, the zone-priority queries) or `busctl`, because audit makes no change and shows only the static class.
- §43.2 classifies the already released firewalld 0.2.0 types, but the control is not enforced for them: firewalld 0.2.0 is not enforced in v1.15.0 (Owner decision D-13 of 2026-11-21: it behaves as in v1.14.1; connection-risk enforcement is a firewalld 0.3.0 feature, so changes that could cut the management connection should use 0.3.0; this is not a statement that 0.2.0 changes are safe; any later change is a separate design decision).
- §48 records the P6.5 feasibility study of DNF repository and module management: deferred, nothing added.

47.2 Compatibility

No existing recipe, field, JSON key or exit code changes meaning. New subcommands: `discover`, `approve`, `approvals list`; new options: `plan --approval-request`, `apply --approval`, `--management-path loopback` (plan and apply); new inventory host field `management_path` (only value `loopback`; an older Sinter refuses it as an unknown field). New built-in type names cannot collide with plugin types (plugin types contain a dot). Recipes that use firewalld 0.1.0 or 0.2.0 run as in v1.14.1: 0.1.0 is all N, and firewalld 0.2.0 is not enforced in v1.15.0 (Owner decision D-13 of 2026-11-21: it behaves as in v1.14.1; connection-risk enforcement is a firewalld 0.3.0 feature, so changes that could cut the management connection should use 0.3.0; this is not a statement that 0.2.0 changes are safe; any later change is a separate design decision); plan and apply only print the 0.2.0 class as a note. (The P0 design proposed that 0.2.0 go through §43; the Owner did not adopt it.) A recipe using a new type or handler type is rejected by older Sinter versions (unknown type), and a catalog using a new operand class or handler op is refused by older versions. The MCP tool list stays at eight tools; discover, approve and approval files are not reachable from MCP.

47.3 Acceptance applicability

Release acceptance may record a check as NOT APPLICABLE only for an `nm_connection` check on a target whose recorded observation shows `nmcli` is not installed (D-8: an OS where nmcli is not available), and only where the reviewed applicability table of the release lists that target. An installed but stopped NetworkManager is not a reason: the check runs and fails. NOT APPLICABLE is never counted as PASS; `skipped` stays a failure condition. The release documents define the manifest fields and checker rules.

48. DNF repository and module management (v1.15.0 P6.5 feasibility)

DEFERRED to a later release (P6.5, 2026-11-20); nothing is implemented, registered or released. This records why, and what a later release needs. Superseded in part after v1.15.0: `dnf_repository` (§51) and `dnf_module` (§52) are implemented as built-in types with Core parsers of DNF's own files, not released and not yet measured on real hosts; the plugin-form decisions below stand as the record of why a data-only plugin could not express them, and module profiles stay rejected.

48.1 Scope looked at

`dnf_repository`: observe whether an existing repository is enabled, enable or disable it, idempotent re-runs, audit drift, and (only if it could be expressed safely) creating, removing or reconfiguring repositories. `dnf_module`: list, enable, disable, reset, stream choice, profiles, observation, idempotence, audit drift. Supported targets: the Red Hat family of the supported-platforms list (README, `compatibility/platforms`: Rocky Linux, RHEL and AlmaLinux 9 and 10; 8 as SSH target only), whose `package` backend is DNF 4 (the exact DNF version per target was not observed in P6.5). DNF 5 (a `/usr/bin/dnf` that is dnf5, as on Fedora) is not a supported package backend (`reference/cli` "Package progress").

48.2 Fit with the Resource Plugin mechanism (§38)

- Observation. An observe operation maps an exit code, or the whole trimmed standard output compared exactly with a template, to a closed state (§38.6, §38.10). The DNF 4 forms that report a repository's state (`dnf -C repolist --enabled|--disabled [<id>]`, `dnf -C repolist -v`, `dnf -C repoinfo <id>`, `dnf config-manager --dump <id>`) print tables or key/value blocks that contain free text (the repository name, other keys, column padding), which an exact whole-output template cannot match because only operand values fill slots; their exit status when the repository is enabled or disabled is NOT VERIFIED and is not known to separate the two. In addition, the observe-token lint (§38.6, `MUTATING_OPTION_PREFIXES` in `src/plugin/verify.rs`) refuses `--enabled` and `--disabled` in an observe operation, and `--repo=`/`--repoid=` would change which repositories are enabled for the query. Modules: the repository's own example (`examples/recipes/postgresql-os.yaml`) records that `dnf -q -C module list --enabled <name>:<stream>` exits 0 when the stream is enabled and 1 when it is not, but that form is still not expressible: `--enabled` is refused by the same lint, no operand class accepts `name:stream`, and exit 1 is also DNF's general error (for example no cached metadata under `-C`), so mapping it to "disabled" would turn an error into a state, contrary to §38.10, and make apply run `module enable` (with a metadata download) or audit report false drift. Neither repositories nor modules fit the closed maps without a new observation form.
- Operands. Repository ids fit the `ident` class (`[A-Za-z0-9_.-]`, starting alphanumeric) in the common cases; ids with other characters would be refused, never passed. Module specs need `name:stream` (and `/profile`); no operand class accepts that form (`cidr`, `ifaddr` and `port_spec` contain `:` or `/` but only in their own syntax), so a new class would be needed.
- Mutation. `dnf config-manager --set-enabled|--set-disabled <id>` (DNF 4, from dnf-plugins-core) fits a mutate operation's fixed argv; it rewrites the repository's `.repo` file, and whether it keeps the rest of that file byte for byte is not measured. `dnf module enable|disable|reset` fit as fixed argv apart from the operand class, but they resolve against repository metadata (which may need a network refresh) and change what later package transactions select.
- Re-observation and idempotence follow from the mechanism once observation is possible. The management connection is not involved (no network configuration changes; §43 does not apply). The trust file and the C1 gate (§38.4, §38.14) would apply unchanged.

48.3 Decision per function

- `dnf_repository` enable/disable of an existing repository, with observation and audit: DEFER. Technically possible, but it needs either a Core-defined observation of DNF's own repository report (a strict parser of `dnf -C repolist -v` blocks; Sinter already runs that form for the `package` resource's metadata check, `src/platform.rs`) as a built-in type or a new plugin observation form, and real-host measurement on every supported Red Hat target (output, exit codes, the effect of `config-manager` on the `.repo` file, DNF 4 versions). Enabling a repository also widens what `package` resources may install: a later design must decide whether enabling requires the repository to have `gpgcheck=1` observed first.
- `dnf_repository` creation, removal or configuration changes (arbitrary `.repo` content, `baseurl` with credentials, `gpgcheck=0`): REJECT as a plugin. A plugin cannot write file content (§38.3); a repository file is a `file` resource with the operator's own content, and Sinter does not add a path that weakens package signature checking.
- `dnf_module` list, enable, disable, reset and stream choice: DEFER. Needs a new operand class for `name:stream`, a closed parser of `module list` (Core), and real-host measurement; the EL 10 distributions are documented as shipping no module streams in their repositories (not observed in P6.5), so module checks there would be NOT APPLICABLE only once a target's observation shows it.
- `dnf_module` profiles (`module install`/`remove`): REJECT as a plugin. Package transactions belong to the `package` resource, with its metadata snapshot, removal preview and verification (§27); a plugin would bypass them.
- DNF 5: NOT APPLICABLE for v1.15.0 (no supported target uses it); a later release that supports DNF 5 measures its `repo` and `module` commands separately and would need its own catalog.

48.4 What a later release needs

A design decision on the form (built-in type with a Core parser, as for `nm_connection` (§45), versus a new plugin observation form, with its own review of how strict a closed line or block parser must be); the `gpgcheck` rule for enabling; an operand class for module specs; measurement on Rocky Linux, RHEL and AlmaLinux 9 and 10 (DNF 4) of the observation and change commands, their exit codes and their effect on files; and acceptance checks for P8 or the release after. The P8 measurement plan may include the read-only observations (`dnf -C repolist -v`, `dnf -C module list`) as an optional item; changes need their own approval.

49. Planning and auditing what is not applied yet (released in v1.16.0)

Implemented after v1.15.0 and released in v1.16.0. When §49 to §53 were written, Linux real-host acceptance had not been run for anything in them; the v1.16.0 release acceptance is recorded with that release.

49.1 A bundle is planned as one sequence per host

The problem. A bundle is an ordered list of recipes (§19.3; a nested bundle is expanded into that list when it is loaded, so everything below applies across sub-bundle boundaries as within one bundle, and a recipe is named in notes by its full label). Apply runs them in order, so a later recipe finds what an earlier one created. Plan used to judge every recipe against the host as it is now, with nothing carried between recipes: on a host where nothing is applied yet, a later recipe was refused for a parent directory, an account or a unit that an earlier recipe of the same bundle creates, and the only way to get a plan of the whole bundle was to apply part of it first. Inside one recipe this was already handled (§14, §23, §29: a refusal that an earlier planned change can invalidate is deferred to apply). The cause was only that the record of planned changes was reset for every recipe and that `depends_on` cannot cross recipes.

The rule. In plan, what the recipes of a bundle planned so far for one host is carried to the plan of the next recipe for that same host (`PlanCarry`). Recipe order is the dependency: it replaces the `depends_on` a single recipe would use. The carry holds exactly what the single-recipe rules already use, and each piece has the same condition as there:

- Paths. Every `file`, `directory`, `link`, `template` (and partial-edit type) an earlier recipe plans to change or cannot decide, with its path; and the first earlier resource of another kind (package, command, service, user) that is planned to change or is unknown, after which plan cannot know which paths change. A parent path refusal (§23), a non-empty-directory or replacement refusal, a guard that may flip and an unobservable PostgreSQL role are deferred under the same conditions as inside one recipe. The note names the resource and its recipe.
- Accounts. A `user` or `group` resource an earlier recipe plans to create, and an account a package planned to be installed declares in `creates_accounts` (§49.2). An `owner`, `group` or supplementary group that names it is deferred only when the lookup confirms that the account is absent; any other lookup result stays the error it is.
- Units. A `service` whose unit is not found is deferred when an earlier recipe plans to install at least one package on this host. This is the cross-recipe form of the §29 exception; inside one recipe that exception is unchanged and still needs the direct `depends_on`.
- systemd input. A `service` is deferred when an earlier recipe plans to change managed systemd input (§28) on this host, as it is for an earlier resource of its own recipe.

What it is not. A resource merely existing in an earlier recipe defers nothing: the earlier resource must be planned to change (or be undecidable), and an account or unit must be confirmed missing. An already installed package, an unchanged file or a `state: absent` producer carries nothing. Nothing is carried between hosts: the carry is keyed by host, and a host is planned only against its own earlier recipes. Nothing is carried into a recipe planned on its own, into apply, or into audit. Apply is unchanged: every recipe re-observes the host and runs every check, so a deferral that turns out wrong is an apply failure of that resource, never a skipped check. A recipe whose plan did not complete for a host has unknown changes: later recipes on that host are planned as after an unknown change, and the run still ends with that recipe's plan error (exit 4). `--skip-recipe` and `--limit` are respected: a recipe that is not planned for a host carries nothing for it. Variables (`recipe_vars`, variables files, inventory layers) are frozen per (recipe, host) before any connection as before (§19.5); the carry holds no variable and no value of any field, only resource ids, recipe labels, paths and account names.

What a carried deferral looks like (clarified for v1.16.0 RC 3; the behaviour is unchanged). The plan result keeps the four cases apart, the same way inside one recipe and across recipes:

- Decided change: plan observed the resource and knows what apply will do (for example a file that is absent, with declared content): `change` is the planned change, `unknown: false`.
- Decided change whose pre-check waits: as above, but a read-only check apply repeats before the mutation (the parent path check of §23, an emptiness or replacement check) would refuse now, and an earlier planned change may alter what it saw (for example the parent directory an earlier recipe creates). The change stands with `unknown: false` and the note "parent path check deferred to apply: … (<resource> (recipe <label>))"; apply runs the check.
- Undecided: plan could not observe or decide the resource (an observation refused for a reason an earlier change may remove, an account or unit still to be created, a tool an earlier change may install, an earlier opaque change): `unknown: true`, with the reason, and apply decides.
- The carry note alone (which earlier resource and recipe) is not a state: it is attached to the result of either of the two deferring cases.

So a file below a directory an earlier recipe plans to create is a decided change with a note, while a resource whose owner account an earlier recipe creates is `unknown` (§14). RC 2's acceptance check `v116-bundle-nested` expected `unknown: true` for the first case; the harness expectation was wrong and is corrected (the product and its unit tests were already consistent with §29).

Limits. An approval requested from the plan of a bundle (§43.4) is compared with a re-plan made at apply after the earlier recipes ran; a resource the bundle plan deferred may then be decided, and the digests differ. That is the existing behaviour for anything that changes between plan and apply; approvals for a bundle are best requested per recipe once the earlier recipes are applied. The carry is not available over MCP (MCP plans one recipe).

49.2 `creates_accounts` on `package`

`package` accepts `creates_accounts: { users: [...], groups: [...] }`: literal account names that installing this package creates. It is the declaration §14 asks for, in the place where the operator knows it; Sinter still never infers an account from a package name. In plan, an `owner`, `group` or supplementary group that names a declared account is deferred to apply when (a) the package runs earlier (in the execution order of the recipe, or in an earlier recipe of the bundle on the same host), (b) the package is planned to be installed: plan observed it as absent, its `state` is literally `present` and its result is a planned change (a package whose `when` or dependency plan cannot decide was not observed, may be installed already, and declares nothing plan can count on; the same holds for the unit rule of §49.1), and (c) the lookup confirms that the account is absent. An installed package provides nothing: apply would not create the account, so plan does not pretend it will. `creates_accounts` has no effect on apply or audit, adds no dependency and changes no order. It accepts no expression, no other key and no service name (a unit is covered by §29 and §49.1). The plan error for an account that does not exist now names both supported ways: `creates_accounts`, or a `user`/`group` resource declared before the package.

49.3 `directory` with `parents: true`

`parents` is a literal boolean, default false. With `parents: true` and `state: present`, a directory that does not exist is created together with every missing directory above it. Each missing parent is created by one `mkdir -m 0700` (never `mkdir -p`), top down, only after the parent path check (§23) accepted everything above it; it then gets mode 0755 and the owner and group of the account the operation runs as (root with `--sudo`; inside another account's tree, that account), and is re-observed before the next one is created. The declared `owner`, `group` and `mode` apply to the declared directory only. A parent that exists is never changed: not its mode, not its owner. A component that exists but is not a directory (a file, a symbolic link), a parent that grants group or other write access, and a parent that cannot be observed are refused as before, and nothing is created below them. Plan creates nothing; it names the directories apply will create and their mode. With missing parents, plan makes apply's checks for the first directory apply creates; the declared directory then lies in a parent that does not exist yet, so its own owner checks are made by apply. When the parent exists, `parents: true` changes nothing about how the path is checked. The created parents count as planned changes for later resources, also of a later recipe of the bundle (§49.1). A failure after a parent was created is a failed resource whose result says which directories were created (`change: changed`), never success and never "no change". `parents` does not affect `state: absent` (only the declared directory is removed, and only when empty) and is not accepted by `file`, `template`, `link` or the partial-edit types: they never create a directory, and their refusal names this option. Audit is unchanged: a missing directory is drift.

49.4 Audit of a host nothing is applied to

Audit of a recipe or a bundle on a host where nothing is applied is drift (exit 7), not "could not audit": a missing file, directory, parent directory, account, unit or package is observed as absent and compared with the desired state (`state: absent` is compliant when it is absent). Every resource is observed on its own; one missing object does not stop the others. Added in this release: an existing object whose declared `owner` or `group` names an account that the lookup confirms does not exist is drift on that dimension (the object is certainly not owned by it) and its other dimensions are still compared; before, the resource was an audit error (exit 6). Unchanged: a lookup that fails or is incomplete, a permission problem, a refused parent, an SSH failure or a truncated observation is an error, never absence and never drift; a value that is unknown without running a command is not auditable; strict audit, the status vocabulary, the exit codes and the JSON shape are the same.

49.5 Undefined variables in a template body

A template body may only name what the recipe declares: `vars.<name>` must be a variable of the recipe, `template.<name>` a key of the resource's `vars` map. An undeclared name is a load-time error (exit 2), found by `validate` and before any host is contacted; before, it surfaced only when the body was rendered in plan or apply. The message names the variable unless the resource is sensitive. Change of behaviour: a body that names an undeclared variable only in a part that evaluation never reached (the right side of a short-circuit) used to render and is now refused; and because the check is made when the recipe is loaded, it also applies to a template that the run would not render (`state: absent`, a `when` that is false, a resource excluded with `--skip-resource`).

49.6 Declared backups in a partial run

Up to v1.15.0, `--skip-resource` removed resources from the model but left `backup.paths` untouched (§40.8), so the backup of a path only an excluded resource changes was still taken, and its failure (a missing or unsafe parent, no permission, an object that cannot be copied) stopped the resources that did run. A recipe excluded with `--skip-recipe`, and a recipe whose resources are all excluded one by one, are not executed at all and never took a backup; that is unchanged.

The rule. A recipe that runs without an exclusion takes every declared backup, exactly as before. For a recipe with excluded resources the same function that removes the resources (`SkipPlan::filter`) decides, per declared path, whether what still runs can need it:

- A path declared for resources (`backup.paths` entry `{ path, resources: [id, ...] }`, new; an id names a resource of the recipe or a loop) is needed exactly when one of them runs. This is the explicit association; it has no effect on a run without exclusions.
- Any other path is needed unless every resource that runs provably cannot touch it: each is of a type whose whole effect is its own path (`file`, `template`, `directory`, `link`, `file_merge`), notifies no handler, runs no `validate` program, and its path is neither the backup path, nor below it (a directory backup), nor above it. A package, command, service, user, timer, plugin type, a resource with `validate` (it runs a program on the target), or any resource that notifies a handler (a handler runs a program or restarts a service) may change any path; with one of them running, every such backup stays. The relation is by path containment in both directions, never by string equality alone, and a backup whose need cannot be decided is never left out.

A path that is left out moves from `backups` to `backups_skipped` of the model that runs. Plan and apply receive the same model, so they choose the same backups. For a skipped path nothing is observed, no store or run directory is created and no store check runs; when every backup is skipped the backup stage does not run at all. The report lists skipped paths with status `skipped` (text `[skipped]`, JSON `status: "skipped"` and `reason: "SKIPPED_BY_USER"`; the `reason` key exists only on such an entry). A backup that is still needed and fails stops the apply before any resource runs, as before. Audit takes no backup in any case. Each (recipe, host) execution of a bundle or an inventory run gets its own filtered model, so the choice is per recipe and identical for every host of that recipe.

Not changed: the backup guarantee of a full apply; the overlap and store checks of the declaration (they are checks of the recipe text and run on the whole declaration at load); what `--skip-recipe` validates. A recipe of a nested bundle (§19.3) is one recipe of the flat list: the rule applies to it unchanged, and its run directory carries its position and sanitised label.

50. `file_merge` resource (released in v1.16.0)

IMPLEMENTED (released in v1.16.0): §50.1–§50.9 as written. The labels of §1.2 apply.

50.1 Purpose and reuse

`file` and `template` manage a whole file; their meaning does not change. `file_merge` manages one declared part of an existing text file and keeps every other byte: one exact line (`merge: line`), the lines between two marker lines (`merge: block`), or the one line that sets a key (`merge: key_value`). The motivating uses are one public key in `~/.ssh/authorized_keys`, a managed block in `/etc/hosts`, and one setting of a flat configuration file.

It is a built-in type. It adds no command to the target: it reuses, without a second implementation,

- the gated observation of the `file` resource (`Engine::partial_observe`: `lstat` through the parent walk of §23, then `/bin/cat -- <path>`; a symlink or another object type is refused, a file over 256 KiB is refused before it is read, a read whose length differs from the `lstat` size is refused, and a regular file with more than one hard link is refused (`stat -c %h`: the replacement would leave the other name with the old content, silently));
- the publication of the `file` resource (`Engine::partial_publish` → `file_present`): parent checks, the FS-2 staging script, atomic replacement, the content comparison and the identity re-check of §50.7, the metadata rules of §24, the tree identity of FS-3, the diff and the post-change verification (§24–§26);
- handler notification (§18) and `PlannedEffects` (a planned `file_merge` change touches exactly its own path, like `file`).

The edit itself is a pure function (`src/filemerge.rs`, `apply_edit(current, spec) -> new content | unchanged | refusal`) that reads and writes nothing.

50.2 Fields

| Field | Type | Meaning |
|---|---|---|
| `path` | required, static | Absolute path, the rules of `file.path`; DNF configuration is refused (§50.6) |
| `merge` | required, static | `line`, `block` or `key_value` |
| `state` | `present` (default) or `absent` | State of the managed part, not of the file |
| `create` | boolean, default `false` | Whether an absent file may be created (`present` only) |
| `owner`, `group`, `mode` | optional | As `file`: unset keeps an existing file's values; used for a newly created file |
| `line` | `line`: required | Exactly one line: no `\n`, `\r`, NUL; not empty, not only whitespace; not the words of a marker line |
| `marker` | `block`: required, static | `[A-Za-z0-9_.-]{1,64}` |
| `content` | `block`: required when present | Lines of the block; no `\r`, no NUL; no line that carries the words of a marker line |
| `comment_prefix` | `block`: optional, static | `#` (default), `;`, `//`, `--` |
| `key` | `key_value`: required, static | `[A-Za-z0-9_.-]{1,128}`, case-sensitive |
| `value` | `key_value`: required when present | One line (no `\r`, `\n`, NUL), may be empty; no leading or trailing space or tab; with the space separator not starting with `=` or `:` |
| `separator` | `key_value`: optional, static | `=` (default), ` = `, `:`, `: `, one space |
| `validate` | every merge: optional (v1.21.0) | The validate block of §24.6, run against the whole staged result; its output is never shown |

Static fields may use `vars.*` and `item` but not facts, registers or sensitive values (§4.9). `line`, `content` and `value` may use any expression; they are checked when the recipe is loaded if literal and again once evaluated. A field of another merge is exit 2. Unknown fields, wrong types and bad literal values are exit 2 at load. No diagnostic of these checks echoes a value.

50.3 Text rules

For every merge the existing file must be valid UTF-8 without NUL and without `\r` (a CRLF file is refused, not converted) and at most 256 KiB (`PARTIAL_EDIT_MAX_BYTES`, equal to the diff limit); the result must fit the same limit. A line is the text between line feeds; the last line may lack its line feed, and that is preserved. Only when a part is appended to a non-empty file that does not end with `\n` is one `\n` added first. When the managed part is already as declared, no content is published at all (the file keeps its inode); declared metadata is still enforced through the metadata-only path of `file`.

50.4 The three edits

`line`. Identity is the whole line, byte-exact, compared with each existing line without its line feed. present: no equal line → append `line\n`; one or more equal lines → no change (a duplicate is never added). absent: remove every equal line with its terminator; nothing else. No regex, prefix or fuzzy matching. A `line` that contains `BEGIN SINTER MANAGED BLOCK` or `END SINTER MANAGED BLOCK` is refused when the recipe is loaded and again once evaluated: it would damage or imitate a block. `line` matches every equal line of the file, also one inside a managed block (present counts it, absent removes it); the load-time identity comparison is between resources of the same merge only, so the documentation tells the operator not to manage the same text with a `line` and inside a `block`.

`block`. The marker lines are exactly `<prefix> BEGIN SINTER MANAGED BLOCK <marker>` and `<prefix> END SINTER MANAGED BLOCK <marker>`. present: no block → append BEGIN, the content lines, END; block with other content → replace only the lines between the markers; same content → no change. absent: remove the block including both marker lines. One trailing `\n` of `content` ends its last line; empty `content` is a block with no line. Blocks of other marker names are unmanaged content. Refused (nothing changed): a second BEGIN or a second END of the marker; a BEGIN without END; an END without or before its BEGIN; a well-formed marker line of another block between this block's BEGIN and END (overlap); a marker line of this marker with another comment prefix than declared; any line that contains `BEGIN SINTER MANAGED BLOCK` or `END SINTER MANAGED BLOCK` without being a well-formed marker line (a damaged marker is not guessed at). The same words are refused in `content`, so a written block can always be read back.

`key_value`. A non-comment line (first non-blank character not `#` or `;`) sets `key` when it starts with the key in the first column and the key is followed by optional blanks and `=` (equals style), by optional blanks and `:` (colon style), or by a blank or the end of the line (space style). The current value is the text after the separator without surrounding blanks. Lines of the declared separator's style are the matches. present: no match → append `key<separator>value`; one match → replace that whole line with `key<separator>value` only when the current value differs from `value` (other spacing with the same value is not rewritten); two or more → refused ("the key appears N times; Sinter does not guess which one is in effect"). absent: one match → remove it; none → no change; two or more → refused. Also refused: a file with a line that is only `[...]` (a section header; INI-aware editing is a later feature), a line that sets the key in another style than the declared one (Sinter does not guess which syntax the file uses, and never writes a second syntax beside the first), a line that sets the key after leading blanks (fail closed: indentation usually means a structure this type does not understand, such as a nested YAML mapping or an `sshd_config` `Match` block, and a replacement would drop the indentation), and a line whose key equals the declared key only when letter case is ignored (whether the file's reader treats the two as one setting is not known). A replaced line is rewritten as exactly `key<separator>value`: the type knows no comment or quoting syntax, so an inline comment or quotes on the old line are part of its value and are replaced with it.

50.5 Absent file and parent

File absent, `state: absent` → nothing to do (compliant, unchanged), whatever `create` says. File absent, `state: present`, `create: false` → plan error (exit 4) and apply failure naming `create: true`; when an earlier planned change of the run may create the path (`PlannedEffects::affecting`), plan reports the resource unknown (deferred to apply) instead. File absent, `state: present`, `create: true` → the file is created with the managed part only, with the `file` defaults (the applying identity, or the tree's account under FS-3; mode `0644`, or `0600` when sensitive) unless `owner`/`group`/`mode` are declared. An absent or refused parent directory is decided by the `file` code unchanged.

50.6 Conflicts inside one recipe (exit 2)

`file_merge` is not an exclusive path owner. Checked while the model is frozen:

- (until v1.22.0) a `path` that was `/etc/yum.conf` or lay in `/etc/yum.repos.d`, `/etc/distro.repos.d`, `/etc/dnf`, `/etc/yum`, `/etc/rpm` or `/etc/pki/rpm-gpg` was refused, whatever the merge ("file_merge does not edit DNF configuration …"). v1.22.0 removed that path rule (safe-system-config-edit §1, GS-01): DNF, YUM, RPM and APT configuration is an ordinary partial edit, and the content rule `package-trust` (docs/design/v1.22.0/safe-system-config-edit.md §3) decides, at plan and again at apply on the published content and for every writer (`file`, `template`, `file_merge`, `ini_file`, `dnf_repository`), whether the change adds a finding that switches package trust off; such a change needs the allowance `package-trust` (§1.6);
- a `dnf_repository` and a `file_merge` on the same file, in either order (the ownership check is symmetric);
- a `file`, `template`, `directory`, `link` or `systemd_timer` on the same path as a `file_merge`, in either order;
- two `file_merge` of one path with the same identity: (`line`, exact line), (`block`, marker), (`key_value`, key). A `line` that is not statically known (a register, a fact, a sensitive value) is not compared. The message never echoes a line;
- two `file_merge` of one path that both declare `owner`, `group` or `mode` with different statically known text (`root` against `0` counts as different).

Under a structure-only check (§19.2) a conflict or a static value that a variable decides is left unjudged; with a variables file the failing check is attributed to the field that references the variable, so its value is withheld (§19.5).

50.7 Plan, apply, audit

Plan and apply evaluate `with`, check the spec, observe (`partial_observe`), compute the edit and hand the result to `partial_publish`. Plan shows the `file` diff (redacted when sensitive) and never mutates. Apply publishes only when the edit produced new content; a file that changed between the read and the publication is not overwritten. Two checks do this. First, a comparison of content: `partial_publish` is given the bytes `partial_observe` returned, and the SHA-256 the target reports for the file (the `sha256sum` observation `file_present` makes anyway, so no extra command) must equal the SHA-256 of those bytes; otherwise "changed since it was read" and nothing is written, in plan and in apply. This also catches a same-size in-place write that leaves inode and timestamps as they were (a coarse clock). Second, the identity re-check of `file` (kind, device, inode, mode, owner, size, timestamps) before staging and right before the rename. What remains undetected is a write between that last check and the rename; no lock is taken. When `line` with `state: absent` removes several equal lines, the plan diff lists exactly those lines and none of the unmanaged lines between them. Every refusal of §50.3–§50.5 is a plan error and an apply failure with `change: none`.

Audit (`audit_file_merge`, read-only through `audit::audit_partial_read`): Compliant when the managed part is as declared and declared metadata matches; unmanaged content is never drift. Drift dimensions: `line`, `block`, `value`, `owner`, `group`, `mode`, and `state` (`absent -> present`) when the file is absent and the part should be present, regardless of `create`. File absent with `state: absent` is Compliant. Damaged markers, duplicate keys, an indented or differently cased key line, sections, CRLF, non-UTF-8, NUL, oversize, a file with more than one hard link, a symlink or other object, a refused parent and a failed or truncated read are Error, never drift and never absence. An unknown value (a register) is NotAuditable.

50.8 Sensitivity

The resource is sensitive when `sensitive: true` is set, when a field references a sensitive variable, or when an evaluated field carries a sensitive value. Then the plan diff is redacted, audit details are `[redacted]`, audit reasons are withheld, and a new file defaults to mode `0600`. Independently of sensitivity, no refusal built by the edit names file content or a declared `line`, `content` or `value`; refusals name line numbers, counts and the static identifiers `marker` and `key`.

50.9 Unchanged, limits, not verified

- No existing type, field, exit code or JSON key changes. `file_merge` is added to the built-in type list. Command statistics and progress label it `other`. `sinter discover` is not extended. It is not a connection-risk type (§43): removing the key the connection itself uses is not detected.
- MCP: every manifest tool refuses a manifest with a `file_merge` resource; the MCP boundary does not widen in this release.
- Limits: no regex or pattern matching; no sections; no structured merge of YAML, JSON or TOML; LF and UTF-8 only; 256 KiB; new parts go to the end of the file (no positioned insertion); comments are never edited or uncommented; no `validate` command up to v1.20.0 (§24.6 since v1.21.0); the file is not removed when its last managed part is removed. `key_value` is not safe for order-sensitive files, for files that include other files, or for formats with legitimately repeated keys (for example `sshd_config` with `Match` blocks: an indented setting is refused, a `Match` block written without indentation is not recognised), or for formats with case-insensitive keys (a differently cased key line is refused, not treated as the same setting); the documentation says so.
- Code: `src/filemerge.rs` (fields, pure edit), `src/filemerge_engine.rs` (plan, apply, audit), `src/model/file_merge.rs` (load-time checks and conflicts). No new `TargetFs` method; the fake target gained one test event (an in-place rewrite that keeps the inode).
- NOT VERIFIED on a real host: nothing of `file_merge` has run against a real target. It issues only the commands of the `file` resource (`stat`, `cat`, `sha256sum`, the staging script, `chown`/`chmod`, and `setpriv` under FS-3), which were accepted for `file`; a real-host run editing a real `authorized_keys` (as root in a user's home, and as the user), `/etc/hosts` and a flat configuration file on each supported OS is the open acceptance item.

51. `dnf_repository`: one section of a DNF repository file (released in v1.16.0)

(§48 stays as the record of the plugin feasibility study; this section supersedes its `dnf_repository` decisions and is followed by `dnf_module` in §52.)

IMPLEMENTED as a built-in resource type, released in v1.16.0; when implemented, tested against the scripted target only (§51.10).

51.1 Scope and how the §48 reasons are resolved

`dnf_repository` manages the declared keys of one `[id]` section of a `.repo` file under `/etc/yum.repos.d/`: enabling or disabling an existing repository, defining a repository, changing declared keys, and removing the section. It keeps every other section, key, comment and blank line of the file byte for byte.

§48 deferred or rejected this as a data-driven plugin for four reasons; the built-in type answers each:

- Observation (§48.2): DNF's own reports are free-text tables that the plugin mechanism's closed maps cannot read, and their exit codes do not separate enabled from disabled. The built-in type does not run DNF at all. It observes the repository file with a strict, closed parser in Core (`src/inifile.rs`). No exit code is mapped to a state, and no error becomes a state: a file that cannot be read with certainty is a refusal.
- Mutation (§48.2): whether `dnf config-manager --set-enabled` keeps the rest of a `.repo` file was not measured. The built-in type does not run `config-manager`; it computes the new file itself and proves in unit tests that every untouched line is reproduced byte for byte.
- File content (§48.3): a plugin cannot write file content. A built-in type can, through the `file` resource's own publication path (`Engine::partial_publish`).
- Signature checking (§48.3, §48.4: "whether enabling requires the repository to have `gpgcheck=1` observed first"; "Sinter does not add a path that weakens package signature checking"): decided in §51.6. Enabling requires an explicit `gpgcheck=1` in the section after the edit; `gpgcheck=0` cannot be written; credentials in URLs are refused.

The safety property of §48.3 is kept unchanged: Sinter does not add a path that weakens package signature checking.

51.2 Fields

`name` (required, static): the repository id, `[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}`; `main` is refused (DNF's configuration section). `state`: `present` (default) or `absent`. `file` (static): a plain file name directly inside `/etc/yum.repos.d/` ending in `.repo` (`[A-Za-z0-9][A-Za-z0-9_.:+-]*`, at most 255 bytes; no subdirectory, no `..`, no hidden file); default `/etc/yum.repos.d/<name>.repo`. `description` (one line, 1–256 bytes, no control character, no Unicode line or paragraph separator (U+0085, U+2028, U+2029), no bidirectional control (U+202A–U+202E, U+2066–U+2069), no leading or trailing space) is the section's `name` key; it is the only free-text value, the URL fields being printable ASCII. `baseurl` (string or list), `mirrorlist`, `metalink`, `enabled` (boolean → `1`/`0`), `gpgcheck` and `repo_gpgcheck` (boolean, only `true`), `gpgkey` (string or list).

`state: present` needs at least one field from `description` to `gpgkey`; `state: absent` allows only `name` and `file`. Only declared keys are managed; an undeclared key of the section is neither changed nor drift. `baseurl`, `mirrorlist` and `metalink` are alternatives a section may hold together; declaring one does not remove another.

Value rules, checked at load for literals and again once evaluated, failing closed:

- URL fields: `https://`, `http://` or `file:///`; printable ASCII only (so no whitespace, control character, CR or LF), at most 2048 bytes, no backslash, a non-empty host for `http(s)`. `$releasever`, `$basearch` and other `$var` tokens pass. A userinfo part (`@` in the authority) is refused with "credentials in repository URLs are not supported".
- `gpgkey`: `file:///` or `https://` only. `http://` is refused: the trust root must not come over an unauthenticated channel.
- List entries (`baseurl`, `gpgkey`) may not contain a comma, because DNF splits list values at commas and the written value would not be the value read; at most 32 entries.
- No refusal quotes the refused value (it may hold a credential).
- A value from a sensitive variable makes the result sensitive (diff and audit details redacted), as for every type.

51.3 Observation

The repository file is read with `Engine::partial_observe` (the `file` resource's parent gate, `lstat` then `cat`, no symlink followed, at most `PARTIAL_EDIT_MAX_BYTES` = 256 KiB, a read whose length differs from the `lstat` size is refused, a file with more than one hard link is refused). Text rules: valid UTF-8, no NUL, no CR.

Only the target section is parsed, strictly (`src/inifile.rs`):

- line kinds in the section: blank (spaces and tabs only); comment (`#` or `;` in column one); `key=value` or `key = value` starting in column one, key `[A-Za-z0-9_.-]+`; continuation (starts with space or tab, directly after a key line or another continuation);
- refused: two headers for the id; a header that equals the id only after removing spaces; a key twice in the section; a line without `=`; an indented line starting with `#` or `;` (a comment for some readers, part of a value for others); a continuation after a blank or comment line; a control character other than tab; a key that differs from a managed key only in letter case;
- anywhere in the file, a line starting with `[` that is not `[id]` followed only by spaces or tabs is refused, because where a section ends would otherwise be a guess. Other lines outside the target section are not validated and are kept verbatim.

Observed booleans: `1`, `true`, `yes` are true and `0`, `false`, `no` are false, in any letter case; anything else (including `on`/`off`, which DNF may accept) is "no usable state". This is stricter than DNF on purpose: an unrecognized `gpgcheck` value never counts as on, and an unrecognized `enabled` value never counts as already enabled.

Limit, stated in the user documentation: the observation is the file, not DNF's effective configuration. Command-line overrides (`--enablerepo`, `--disablerepo`, `--setopt`), a second definition of the same id in another file, and DNF 5 override directories are not observed. In particular, creating or removing a repository does not look at other files: after `state: absent` removed a signature-checked definition, a definition of the same id in another file (possibly with `gpgcheck=0`) is what DNF uses. That is the one remaining order of events in which a Sinter edit is followed by an enabled repository without signature checking; it is documented as a limit, with the `grep` that finds a second definition, and not detected.

Platform: the target's package backend must be DNF (`PackageBackend::Dnf`); otherwise "dnf_repository is not supported on this host". The DNF generation is told read-only from `/usr/bin/dnf`: it must be a symbolic link (`lstat`) whose target's base name (`readlink`) starts with `dnf-` or `dnf4` (DNF 4, the same rule the `package` resource uses for removal). A target of `dnf5` is refused as unsupported in this release; anything else (a regular file, another target, absent) is refused because the generation cannot be told. Nothing about DNF 5 override semantics is guessed.

51.4 Change

A key is compared by meaning: booleans by value, lists (`baseurl`, `gpgkey`) as sequences of whitespace-separated entries over the key line and its continuation lines, everything else as text. Formatting alone is never a change.

- Existing key with a different value: its line and continuation lines are replaced in place by `key=value` (lists: one entry per line, later entries indented by eight spaces). A replaced last line without a line feed stays without one.
- Missing key: added after the section's last key or continuation line (so before blank or comment lines that precede the next header), in the fixed order `name`, `baseurl`, `mirrorlist`, `metalink`, `enabled`, `gpgcheck`, `repo_gpgcheck`, `gpgkey`.
- Missing section: needs `baseurl`, `mirrorlist` or `metalink`; otherwise the resource fails and says to set `file` to the file that defines the repository. The new section is appended at the end of the file after one blank line (none is added when the file already ends with a blank line); an absent or empty file becomes exactly the section. It always holds `gpgcheck=1`, and `enabled=1` unless `enabled` is declared.
- `state: absent`: the header and every line up to the section's last key line are removed. Comment lines above the header stay, and so do the blank and comment lines after the last key (they may belong to the next section; this is the same boundary as for an added key). The file is never deleted, also when no section is left. A missing section or file is nothing to do.

The new content is published with `Engine::partial_publish`: the `file` resource's parent checks, staging, atomic replacement, the content comparison (the target's SHA-256 of the file must be that of the bytes that were read) and the identity re-check of §50.7 (a file changed in between is not overwritten), metadata rules and verification. The plan diff is not the whole-file line diff of `file`: it is built from the decision's drift, one `field: value` line per declared key that differs (the value in the file under removed, the declared value under added), `state: absent`/`state: present` for a section that is created (followed by the declared keys) and `state: present`/`state: absent` for one that is removed. No line of the file that the resource does not manage (another section, an undeclared key, a comment) is displayed in plan, apply or audit. The value a declared key has in the file is displayed; it is a managed key. A diff that is redacted (§51.7) stays redacted. A new file is `root:root` `0644`; an existing file keeps owner, group and mode. The planned change is recorded in `PlannedEffects` as a path change, like `file`.

Sinter does not refresh repository metadata after a change, and runs no DNF command for this type. A later `package` resource builds its own metadata snapshot (§27).

In plan, a refusal that depends on the file's content (missing section, signature rule, unreadable section) becomes Unknown ("deferred to apply") when an earlier planned change can alter the file (`PlannedEffects::affecting`), for example a package that installs the repository file.

51.5 Audit

Read-only (`audit::audit_partial_read`, then the same parser and comparison). Compliant: the section exists and every declared key has the declared value, or the section is absent for `state: absent`. Drift: one detail per differing field (`description`, `baseurl`, `mirrorlist`, `metalink`, `enabled`, `gpgcheck`, `repo_gpgcheck`, `gpgkey`), or `state` for a missing or unwanted section; a missing file with `state: present` is drift. Details name declared keys only; the observed value of a key is shown only when that key is declared. Error, never drift: a parse refusal, a symlink or other object, a file with more than one hard link, an oversized or unreadable file, a refused parent, and an unsupported platform (the `package` resource's audit also reports an unsupported platform as Error). The rules of §51.6 that refuse an edit do not apply to audit (it decides no change); the note of §51.6 is appended to the result's reason.

51.6 Rules that keep signature checking from being weakened

1. `gpgcheck: false` and `repo_gpgcheck: false` need the allowance `package-trust` (§1.6; v1.22.0, GS-17; before, they were load-time errors and Sinter never wrote `gpgcheck=0`). A literal `false` without the declaration `accept_risk: [package-trust]` is a load-time error naming the rule; with it, plan and apply need `--accept-risk package-trust` as well, and the content rule `package-trust` decides on the generated file like for any writer.
2. A section Sinter creates contains `gpgcheck=1` unless `gpgcheck` is declared.
3. An edit that enables a repository (`enabled: true` while the section's `enabled` is not an observed true value), or that writes `baseurl`, `mirrorlist` or `metalink` into an existing section, requires that the section contains an explicit true `gpgcheck` after the edit (observed, or declared `gpgcheck: true` in the same resource). Otherwise plan and apply refuse: "declare gpgcheck: true; Sinter does not enable a repository whose packages are not signature-checked (rule package-trust)", unless the allowance `package-trust` is in effect for the resource (v1.22.0), which the run then lists. The source-key part goes beyond the enabling rule on purpose: without it, a pre-existing stub section with `gpgcheck=0` would let Sinter define an unsigned repository's source.
4. A repository that is not explicitly disabled and has no explicit true `gpgcheck`, and that the resource neither enables nor re-points, is not Sinter's decision: no error, and a note in plan, apply and audit that signature checking is not on for it.
5. URLs with credentials are refused; `gpgkey` over `http://` is refused (§51.2).
6. Sinter writes the `gpgkey=` setting only. It never downloads, imports (`rpm --import`) or trusts a key; a key file is a `file` resource, and DNF imports the configured key when a package of the repository is first installed.
7. `[main]` cannot be managed, so no global DNF option is reachable through this type.

51.7 Secrets

If the existing file contains, in any section and also in a comment, a `password`, `username`, `proxy_password`, `proxy_username` or `sslclientkey` key, or a URL with a userinfo part, the result is sensitive: the plan diff is redacted and audit details are placeholders, so unrelated credentials in the same file never appear in output. Since only declared keys are displayed (§51.4), this redaction matters for the observed value of a declared key. A token in the path or query string of a URL is not recognised as a credential (distribution `mirrorlist` URLs carry query strings, so a query string cannot be the signal); the documentation tells the operator to set `sensitive: true` when a declared key's current value may hold one. Parser and decision refusals name rules, line numbers, the repository id and the file path only, never file content or declared values; for a resource declared `sensitive: true` they are withheld altogether.

51.8 Conflicts and wiring

Load time: two `dnf_repository` with the same `name` are refused; a `dnf_repository` whose file is also the path of a `file`, `template`, `link` or `directory` (in either order) is refused; a `file_merge` on the same file is refused in either order, and `file_merge` refuses every path of DNF configuration on its own (§50.6), so no partial edit can bypass §51.6; several `dnf_repository` in one file are allowed. `name` and `file` are static (variables, not facts or registers) and are resolved and checked at load.

Root: changing a repository file needs root. Plan carries the `file` path's "needs root" note (or the type's own when the path gives none); apply without root fails at the operating system, as for a `file` under `/etc`.

MCP: the type is refused over MCP, like `systemd_timer` and `nm_connection`; the MCP boundary is not widened. `sinter discover` is not extended.

Code: `src/inifile.rs` (pure reader and editor), `src/dnf_repository.rs` (fields, value rules, the decision), `src/dnf_repository_engine.rs` (platform check, plan/apply, audit observation); arms in `src/model.rs`, `src/engine.rs`, `src/audit.rs`, `src/mcp.rs`, `src/plugin/verify.rs`. Tests: unit tests in the two pure modules, `tests/dnf_repository.rs`, and the MCP refusal tests.

51.9 Limits

- DNF 4 only (Rocky Linux, RHEL and AlmaLinux 9 and 10). Not APT hosts, not DNF 5.
- The file, not DNF's effective configuration, is observed (§51.3).
- Keys other than the eight managed ones cannot be declared (`sslverify`, `priority`, `module_hotfixes`, `exclude`, …); they stay as they are. (v1.19.0 batch 1, development line: `priority`, `module_hotfixes`, `excludepkgs` and the other options of §51.11 can be declared; `sslverify` and `exclude` still cannot.) Credentials in URLs and credential keys cannot be written.
- A declared key cannot be removed from a section (only the whole section).
- A `.repo` file with CR line endings, an encoding other than UTF-8, or more than 256 KiB is refused.
- Metadata is not refreshed, keys are not imported, and no repository is probed for reachability.
- `dnf_module` stays deferred (§48).

51.10 NOT VERIFIED (real-host measurement needed before release)

- That `/usr/bin/dnf` is a symbolic link whose target base name is `dnf-3` on Rocky Linux, RHEL and AlmaLinux 9 and 10, and `dnf5` on DNF 5 hosts (the `package` resource's removal path relies on the same reading through `readlink -f`).
- How DNF 4 (libdnf's configuration parser) reads the constructs the strict reader accepts and writes: `key = value` spacing, multi-line list values written as indented continuation lines, a section appended after a blank line, a last line without a line feed, and the true/false words. In particular that an indented continuation is read as part of the list value, and that an edited file loads without warnings (`dnf repolist`, `dnf config-manager --dump <id>`).
- That the distribution files (`rocky.repo`, `almalinux-*.repo`, `redhat.repo`) parse under the strict rules (no duplicate keys, no indented comments in the managed section); a file that does not is refused, not misread.
- That a `package` resource installs from a repository defined or enabled by a preceding `dnf_repository` in the same run (the scripted DNF does not read `.repo` files; the test proves order and non-interference only), including the first-use key import under Sinter's non-interactive `dnf -y` invocation.
- Apply as a non-root user without `--sudo` (the scripted filesystem does not refuse the write).
- SELinux context and other security metadata of a newly created file under `/etc/yum.repos.d/` (the `file` resource's rules apply; not measured for this directory).

51.11 Additional options (v1.19.0 batch 1, V19-UX-09b)

IMPLEMENTED on the v1.19.0 development line, not released; tested against the scripted target only. Design: `docs/design/v1.19.0/ini-dnf-batch1.md` §4. Each field is managed only when declared, so a recipe without them behaves exactly as before; §51.9's "eight managed keys" becomes the v1.16.0 keys plus these.

- `excludepkgs`, `includepkgs`: a string or a list (at most 256) of `[A-Za-z0-9_.+*?:~^@[]-]{1,256}`; an empty list writes `key=`; compared as entries split at spaces and commas, written on one line.
- `priority` (1–99), `cost` (0–1000000), `timeout` (1–86400), `retries` (0–1000): integers, compared by value.
- `module_hotfixes`, `skip_if_unavailable`, `countme`: booleans, compared by meaning.
- `metadata_expire`: an integer from -1 to 2^31-1, `<n>[smhd]` or `never`; compared as seconds.
- `proxy`: `_none_` or an http, https, socks4, socks4a, socks5 or socks5h URL with a host and no userinfo; writing it counts as a package-source change, so it requires an explicit true `gpgcheck` after the edit (§51.6 rule 3).
- Refused with their own message, never echoed: `username`, `password`, `proxy_username`, `proxy_password`, `sslclientkey`, `sslclientcert`, a proxy URL with userinfo, and `exclude` (use `excludepkgs`); a declared `excludepkgs` is refused when the section uses DNF's alias `exclude`.
- Not added: `sslverify`, `sslcacert` and client certificates, `ip_resolve`, bandwidth options, YUM-only options, and removal or list edits of repository keys (Owner decision OD-B2-4 pending).
- NOT VERIFIED on a real host: how DNF 4 on Rocky Linux, RHEL and AlmaLinux 9 and 10 reads the new options (`excludepkgs` with spaces, `metadata_expire` suffixes, `proxy=_none_`, `countme`, `module_hotfixes`).

52. `dnf_module` resource (DNF module state)

IMPLEMENTED (released in v1.16.0); NOT VERIFIED ON A REAL HOST when implemented. A built-in type. It resolves the reasons §48.3 gave for deferring `dnf_module` as a data-driven plugin: no `name:stream` plugin operand class is needed (the built-in type validates `name` and `stream` itself and joins them into one argv word), observation is DNF's own state file read by a closed Core parser instead of a `dnf module list` table or an exit code, and an exit code alone never decides success (§52.4). §48's decisions on `dnf_repository`, on module profiles and on DNF 5 are unchanged.

52.1 Scope

One DNF module on a DNF 4 target: enabled with exactly one stream, disabled, or reset to the distribution default. Out of scope: module profiles (`dnf module install|remove` are package transactions and belong to `package`, §27; §48.3), switching an enabled stream, repositories, DNF 5, listing modules, `sinter discover`.

52.2 Fields (`with`)

- `name` (required, static): `[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}`.
- `stream` (static string, same grammar): required when `state` is `enabled`, refused otherwise. A YAML number is refused with the advice to quote it.
- `state` (required, static): `enabled`, `disabled` or `reset`.
- `env` (optional map of strings): environment of the `dnf module` command only, with the recipe-wide `env` as its base exactly as for `package` (§27.1). It is not an audit dimension.

Static means: variables may be used, facts, registers and sensitive values may not; the values are resolved and checked at load (schema error, exit 2). Unknown fields are refused. The grammar excludes a leading `-`, `:`, `/`, whitespace and glob characters, so neither value can become an option, a second operand or a path component. Two `dnf_module` resources with the same resolved `name` in one recipe are a load-time ownership conflict.

52.3 Observation (read-only)

DNF 4 (libdnf) persists what `dnf module enable|disable|reset` decided in `/etc/dnf/modules.d/<name>.module`:

    [nodejs]
    name=nodejs
    stream=20
    profiles=
    state=enabled

Sinter reads this file through the shared partial-read helpers (`Engine::partial_observe` in plan and apply, `audit::audit_partial_read` in audit): the parent path walk of §23, `lstat`, no symlink followed, a size limit, and a read whose length must equal the `lstat` size. `dnf` is not run to observe.

Closed parser (`src/dnfmod.rs`, pure, unit-tested). Accepted: UTF-8 without NUL and without CR; empty lines; exactly one section `[<name>]`; the keys `name`, `stream`, `profiles`, `state`, each at most once, as `key=value` with blanks around key and value dropped. Refused, each with a reason: a comment, a second section or a section for another module, a key outside the four, a repeated key, a line starting with a blank, a line without `=`, a `name` value other than the module, a `stream` or profile that is not a plain token, a `state` other than `enabled`, `disabled` or empty, and `state=enabled` without a stream. No file, or no `/etc/dnf/modules.d` at all, is the default state; a missing or empty `state` key is the default state. Everything refused is an observation error in plan, apply and audit; it is never read as "default" and never as drift.

Mapping. Desired `enabled` with stream S holds iff state is `enabled` and stream is S. Desired `disabled` holds iff state is `disabled`. Desired `reset` holds iff there is no file or the state is default (a leftover `stream=` text does not matter).

Platform. The check is shared with `dnf_repository` (`Engine::require_dnf4`, `src/dnfgen.rs`), with identical wording apart from the type name. The package backend comes from the detected OS identity as for `package` (§8 phase F): anything but DNF is "<type> is not supported on this host (its package manager is not DNF)". For a DNF backend, `/usr/bin/dnf` must be a symbolic link (`lstat`) whose target (`readlink`, last path component) is a DNF 4 program name (`dnf-3`, another `dnf-<n>`, `dnf4...`); `dnf5` is "it uses DNF 5, which this type does not support in this release"; anything else, including a regular `/usr/bin/dnf` and a missing one, is "the DNF generation cannot be told" and stops the resource. No `dnf` command is run for this, and no new read-only command shape is needed (`stat` and `readlink -n --` exist).

52.4 Change (apply)

Refusals come first and run nothing (plan fails with the same reason):

- Stream switch: the module is enabled with a different stream and the recipe wants it enabled. Sinter does not switch an enabled stream; the operator reviews the installed packages and resets the module explicitly in an earlier run. There is no override option.
- Installed profiles: `profiles=` is not empty and the recipe wants `disabled` or `reset`. What happens to those packages is a package decision.
- Not root at apply: the resource fails before dnf is run (plan adds the "needs root" note, FS-0d).
- Changed meanwhile (apply): right before the command the state file is observed once more; if it differs from the observation the decision rests on, nothing is run and the resource fails.

The change is one command through the mutation channel (mutation permit, no shell), program `/usr/bin/dnf`, argv fixed:

- `-y module enable <name>:<stream>`
- `-y module disable <name>`
- `-y module reset <name>`

Environment: the baseline environment plus `env`; timeout 300 s as for a package mutation; the request is recorded redacted when the resource is sensitive. No progress parser is attached.

Outcome:

- Completion cannot be established (timeout, lost connection): Indeterminate, change Possible, verification Unknown. Nothing else is sent to the target for this resource (the remote dnf may still run), as for a package mutation (R2-02).
- Terminated by a signal: Failed, change Possible, verification Unknown.
- Non-zero exit: Failed, change Possible, verification Unknown. dnf's output is withheld (it can carry repository URLs with credentials, R-8); the reason gives the exit code, the byte count and the advice to run `dnf module list <name>` on the target.
- Exit zero: the state file is observed again by the same parser and must satisfy the mapping. Then Changed and Verified. If it does not: Failed with "dnf reported success but the module state is ..." (verification Failed; change Changed when the observation differs from the one before, Possible when it is the same). If the file cannot be read again: Failed (or Indeterminate), change Possible.

Plan cannot know whether `<name>:<stream>` exists in the enabled repositories: that needs repository metadata, which plan does not refresh or read. Plan reports the intended change and a note that dnf checks availability at apply. `dnf module` may refresh metadata over the network at apply.

`PlannedEffects`: the type is an opaque change (it changes what later `package` resources resolve). Order in one recipe is the recipe's order with `depends_on`: `dnf_module` (enable), then `package`, then `service`; the existing deferral rules let plan pass on a host where none of the three exists yet.

52.5 Audit

Compliant iff the mapping holds. Otherwise Drift with the dimensions `state` and, for a desired `enabled`, `stream` (observed, desired). A refused or unreadable state file, a symlink, a refused parent and an unsupported platform are Error (the convention of `package` for an unsupported platform). Audit runs the platform check (`stat`, `readlink` of `/usr/bin/dnf`) and the file observation only.

52.6 Safety rules

- Plan and audit send read-only commands only; the change needs the mutation permit and exists only in apply.
- Fixed absolute program, fixed argv, validated operands, no shell.
- An exit code never decides success; the state file does.
- An observation that is not fully understood is an error.
- No stream switch, no profile handling, no override option.
- A sensitive resource (`sensitive: true`, or a sensitive `env` value) hides the module, the stream, the diff and failure details in results; the change command is recorded redacted.
- `-y` and `env` are those of `package`: `-y` answers every question of dnf with yes, including the import of the signing key of a `repo_gpgcheck=1` repository when its metadata is first read, and `env` extends the baseline environment of this one command and can replace a baseline variable (the names are not restricted). Neither is a new weakening relative to `package`; the documentation states both.
- MCP refuses the type (the MCP boundary does not widen in this release).

52.7 Limits

- Sinter does not lock DNF. The second observation right before the command narrows the window in which another administrator can change the module, but does not close it; in what remains dnf decides on the state it finds (it refuses a stream switch itself), and the re-observation must still show the declared state.
- A `.module` file with comments or keys other than the four is refused, although DNF may read it.
- EL 10 distributions ship no module streams. The OS version is not special-cased: enabling a stream there fails at apply when dnf finds no such module and is not claimed as supported.
- EL 8 targets are outside the supported package platforms (SSH target only) and are not addressed.
- DNF 5 is refused.
- Enabling a module can make dnf enable modules it depends on, in the same command. Sinter does not report that: only the declared module's state file is observed again and the result names that module only. The documentation says so and points at `dnf module list --enabled`.
- The state file is read with the partial-edit observation, so a state file with more than one hard link is refused (plan, apply, audit).

52.8 Not verified on a real host

Everything above is tested against the scripted target only. To measure on Rocky Linux, RHEL and AlmaLinux 9 (and EL 10 for the failure):

- the exact bytes of `/etc/dnf/modules.d/<name>.module` after `dnf -y module enable <name>:<stream>`, `disable <name>` and `reset <name>`; whether `reset` leaves `state=` empty or removes the file; whether any supported DNF 4 version writes keys other than `name`, `stream`, `profiles`, `state`, or uses blanks around `=`;
- that `/usr/bin/dnf` is a symbolic link whose target ends in `dnf-3` on every supported release;
- exit codes and messages of `dnf module enable` for a missing module or stream, for a second stream (switch), and on EL 10;
- that `dnf -y module enable|disable|reset` needs no further confirmation and whether it refreshes metadata;
- the one-run order: enable a stream, then install a package from it through the `package` resource's private metadata snapshot (§27).

53. `crypto_policy` resource (system-wide cryptographic policy)

IMPLEMENTED (released in v1.16.0); NOT VERIFIED ON A REAL HOST when implemented. A built-in type for RHEL-family hosts, on top of the vendor tool `update-crypto-policies`.

53.1 Scope

The system-wide cryptographic policy of one host: a base policy and optional subpolicies, as `update-crypto-policies --set` takes them. Out of scope: FIPS mode (either direction), writing policy or subpolicy definition files (a `file` resource does that), per-application policies and opt-outs, restarting services, rebooting, `sinter discover`.

53.2 Fields (`with`)

- `policy` (required, static): `BASE[:SUBPOLICY...]`; each part `[A-Z0-9][A-Z0-9_-]{0,31}`; at most 8 subpolicies; no subpolicy twice. Variables may be used; facts, registers and sensitive values may not. Resolved and checked at load.
- `allow_weaker` (until v1.22.0; optional, default false): a literal boolean only. v1.22.0 replaced it by the allowance `crypto-policy-weaker` (§1.6): the resource declares `accept_risk: [crypto-policy-weaker]` and the run passes `--accept-risk crypto-policy-weaker`; the old field is a load-time error with the migration text "allow_weaker was replaced in v1.22.0: declare accept_risk: [crypto-policy-weaker] on this resource and run with --accept-risk crypto-policy-weaker". Below, "`allow_weaker: true`" and "the flag" read as "the allowance `crypto-policy-weaker` in effect" (at load, the declaration; in plan and apply, declaration and run flag).

Unknown fields are refused. A recipe may hold one `crypto_policy` resource; a second one is a load-time ownership conflict (whatever its `when`). The grammar excludes a leading `-`, lower case, `/`, whitespace and glob characters, so the value cannot become an option or a path component.

53.3 Rules against silently weakening cryptography

At load (static, schema error, exit 2):

- Base `FIPS` is refused with or without `allow_weaker`: switching FIPS mode needs `fips-mode-setup` and a reboot.
- Base `LEGACY` is refused unless `allow_weaker: true`.
- Subpolicies: the allow-list `NO-SHA1`, `NO-CAMELLIA` (vendor modules that only remove algorithms) is accepted without the flag. Any other subpolicy (`SHA1`, `AD-SUPPORT`, `AD-SUPPORT-LEGACY`, `NO-ENFORCE-EMS`, `OSPP`, a site-defined module) is refused unless `allow_weaker: true`, with the message that Sinter cannot tell whether it weakens the policy. `NO-ENFORCE-EMS` is not hardening and is not on the list. `OSPP` is a vendor module that restricts the policy, but that it only removes algorithms is not verified (it may assign whole algorithm lists, which could re-admit something a stronger base removed), so it is not on the list either.

In plan and apply, against the observed current policy, when it differs from the declared one:

- If the current base is `FIPS`, the change is refused with or without the flag.
- Base order `LEGACY < DEFAULT < FUTURE`: a current base stronger than the declared one is refused unless `allow_weaker: true`.
- A base outside that order (custom, `EMPTY`) is not ordered: changing from or to it is refused unless `allow_weaker: true`.
- A hardening subpolicy of the allow-list (`NO-SHA1`, `NO-CAMELLIA`) that is applied on the host and missing from the declared policy is refused unless `allow_weaker: true`: removing it weakens the policy. The same holds for an applied `OSPP` that the declared policy drops: it may be a restriction that is lost, so both directions of `OSPP` need the flag. Removing an applied subpolicy that is not on the allow-list (for example `DEFAULT:SHA1` to `DEFAULT`) needs no flag: the declared policy passed the static rules on its own, so the result is a known base with at most hardening modules. The base rules above still apply to such a change.
- Local definitions. The rules above rank `LEGACY`, `DEFAULT`, `FUTURE` and the allow-listed modules by name, which holds for the vendor's definitions only. When a change is needed and the flag is not set, these paths must be absent (`lstat`; a file, a symlink or anything else counts as present): `/etc/crypto-policies/policies/<BASE>.pol` for the declared base and for the current base when either is one of the three ranked names, and `/etc/crypto-policies/policies/modules/<SUB>.pmod` for each declared subpolicy of the allow-list. Otherwise the change is refused: "… is also defined locally (<path>); Sinter knows only the vendor's definition of that name and cannot tell whether the change weakens the policy, so it must be explicit (allow_weaker: true)". In plan, a `file`, `template`, `directory` or `link` planned earlier in the run on exactly that path counts as present. Which of two definitions of one name the tool uses is not verified (§53.9); the rule does not depend on it.

53.4 Observation (read-only)

- Tool presence: `/usr/bin/test -x /usr/bin/update-crypto-policies` (the existing `executable_present`). Absent: plan and apply fail with "crypto_policy is not supported on this host (update-crypto-policies was not found)"; audit reports Error (the convention of `package` on an unsupported platform). In plan only, when an earlier planned change of the same run may bring the tool (an opaque change such as a `package`), the resource is deferred/unknown instead, and apply decides.
- Current policy: a new fixed-argv read-only target method runs `/usr/bin/update-crypto-policies --show`. Accepted only: exit 0, no truncation of either stream, standard output exactly one line in the policy grammar (a final newline allowed). Any other exit, a signal, a timeout, extra lines, blanks, empty output or lower case is an observation error, never a state. Standard error is not interpreted and never shown: a warning there beside the one policy line on standard output (as a host in FIPS mode may print) leaves the answer usable; standard error alone, with empty standard output, is an error like any empty answer. This adds one shape to the read-only command shapes of §28.
- Definitions (only when a change is needed): the base must exist as a regular file `<BASE>.pol`, each subpolicy as `modules/<SUB>.pmod`, under `/usr/share/crypto-policies/policies` or `/etc/crypto-policies/policies`, observed by `lstat` through the parent walk of §23. A missing definition is a plan error naming the policy or module, so an invalid policy is refused before anything runs. A path that exists as something other than a regular file is refused. In plan, a definition that an earlier planned change may still create is a note instead; apply checks again before it runs the tool.

Comparison is the exact policy text, subpolicy order included.

53.5 Change (apply)

Root is required (the resource fails before the tool is run; plan adds the "needs root" note). Right before the change the policy is observed once more: if it is not the policy the rules of §53.3 were judged against, nothing is run and the resource fails (another administrator changed it meanwhile; the window is narrowed, not closed, since the tool offers no compare-and-set). One command through the mutation channel (mutation permit, no shell): `/usr/bin/update-crypto-policies --set <POLICY>`, baseline environment, timeout 300 s.

- Completion cannot be established (timeout, lost connection): Indeterminate, change Possible, verification Unknown; the reason says the policy may or may not have been applied; nothing else is sent for this resource.
- Terminated by a signal: Failed, change Possible, verification Unknown, same wording.
- Non-zero exit: Failed, change Possible (the tool rewrites several back-end files), verification Unknown; the first line of standard error is quoted, sanitized and capped.
- Exit zero: the policy is observed again and must equal the declared text exactly; then Changed and Verified. Otherwise Failed: "update-crypto-policies reported success but the applied policy is ...". An observation that fails then is Failed (or Indeterminate) with change Possible.

Sinter never restarts a service and never reboots here. Every plan and apply result that changes the policy carries a note: running services (including sshd) keep the previous policy until they are restarted; a stricter policy can make new SSH connections fail (old key types or algorithms), so a second connection should be verified before the current one is closed; the vendor recommends a reboot. `notify` works as for every resource (for example a `service` handler that restarts an application); restarting sshd that way is the operator's explicit choice. §43 (connection-risk control) is not extended to this type in this release: the note is the only safeguard for the management connection, and the current SSH session itself is not affected by the change.

`PlannedEffects`: an opaque change.

53.6 Audit

Compliant iff the observed policy equals the declared one. Otherwise Drift with the dimension `policy` (observed, desired). An observation error and a missing tool are Error. The audit text says it compares the configured system-wide policy only: it claims nothing about running services, which may still use the policy that was in force when they started.

53.7 Safety rules

- Plan and audit send read-only commands only (`test -x`, `--show`, `stat`).
- Fixed absolute program, fixed argv, validated operand, no shell.
- An exit code never decides success; the re-observed policy does.
- Weakening is never implicit (§53.3); FIPS is never touched.
- No service restart, no reboot.
- A `sensitive: true` resource hides the policy, the diff and failure details; the change command is recorded redacted.
- MCP refuses the type (the MCP boundary does not widen in this release).

53.8 Limits

- A site-defined module that carries an allow-listed name (for example a local `NO-CAMELLIA.pmod` on a release that ships none) needs `allow_weaker: true` like any site-defined module.
- The allow-list of hardening modules is fixed in Core; a release that ships another pure-hardening module needs a code change or `allow_weaker: true`.
- The base order knows three names. `FUTURE` to `DEFAULT:NO-SHA1` is a lowering and needs the flag.
- `allow_weaker: true` relaxes all weakening rules of the resource at once, not one of them.
- Policies are compared as text; `DEFAULT:A:B` and `DEFAULT:B:A` differ.
- Sinter cannot tell whether a new SSH connection will still work under the new policy.
- Whether `--show` reports the configured policy or the last applied one when the two differ (an edited `/etc/crypto-policies/config` without `--set`) is not measured; the type reports what the tool prints.

53.9 Not verified on a real host

Everything above is tested against the scripted target only. To measure on RHEL, Rocky Linux and AlmaLinux 9 and 10:

- `update-crypto-policies --show`: that it changes nothing, its exact output (one line, upper case, subpolicies as set), exit code, and behaviour for a non-root user;
- `update-crypto-policies --set <POLICY>`: exit codes and messages for success, an unknown policy, an unknown module and a non-root caller; its run time; that it needs no confirmation;
- the definition file locations (`/usr/share/crypto-policies/policies/<BASE>.pol`, `.../modules/<SUB>.pmod`, the `/etc/crypto-policies/policies` tree) and which modules each release ships (`NO-SHA1`, `NO-CAMELLIA`, `OSPP`, `SHA1`, `AD-SUPPORT`, `NO-ENFORCE-EMS`);
- the content of the vendor's `OSPP.pmod` (removals only, or assignments of whole lists), and which definition the tool uses when a policy or module of one name exists in both trees;
- which package ships `/usr/bin/update-crypto-policies` on a minimal installation (`crypto-policies-scripts`);
- the effect on new SSH connections after `FUTURE` and after `DEFAULT:NO-SHA1`, with and without an sshd restart;
- a `notify` to a `service` handler after a policy change on a real systemd.

54. `sysctl` resource (one kernel parameter)

IMPLEMENTED (released in v1.16.0); NOT VERIFIED ON A REAL HOST when implemented. A built-in type for every supported OS, on top of `/usr/sbin/sysctl` (procps) and one file of Sinter's own in `/etc/sysctl.d`.

54.1 Scope

One kernel parameter of one host, in two independent parts: the value the running kernel uses now, and a persistent setting read at boot. Out of scope: editing `/etc/sysctl.conf` or any file Sinter does not own, re-applying other settings (running `sysctl --system`), declaring patterns (`*`) or the `/` separator, evaluating TuneD profile contents, loading kernel modules, resetting a running value, `sinter discover`. Which file wins at boot is observed read-only (54.4a) and reported; Sinter never edits another file to make its value win.

54.2 Fields (`with`)

- `name` (required, static): `[a-z0-9_]+(\.[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*)+`, at most 128 bytes. Variables may be used; facts, registers and sensitive values may not. Resolved and checked at load. The grammar excludes `*`, `=`, whitespace, an empty segment and a leading `-`, so the name cannot become an option, an assignment, a pattern or a path component other than the one file name. v1.22.0 (GS-38) accepts a `/` inside a segment after the first, never at its start or end and never doubled: the dotted spelling of a `.` in an interface name (`net.ipv4.conf.eth0/100.rp_filter` is `/proc/sys/net/ipv4/conf/eth0.100/rp_filter`; `sysctl` and systemd-sysctl swap `.` and `/` when the first separator is `.`). In the name of Sinter's file (`90-sinter-<name>.conf`) a `/` is written as `@` (no name contains `@`), so the file name stays one component and two names never share a file; the tunnel judges such a name also with every `/` read as `.` against the refused kernel parameters.
- `value` (required with `present`): a string or an integer. One line of printable ASCII (tabs accepted), not empty, at most 1024 bytes after normalization, without `{{` (the value is passed through the synthetic `file` resource, whose `content` is an expression). Normalization: trimmed, every run of spaces and tabs collapsed to one space. Comparison, the file content and the argv of the change all use the normalized form, so `4096 87380 6291456` equals the kernel's tab-separated form. A boolean or a float is refused (write a string).
- `state` (optional): the literal `present` (default) or `absent`. Not from a variable: what the resource does, and which path it owns, is known at load.
- `runtime` (optional, default true), `persist` (optional, default true): literal booleans. At least one is true.
- With `state: absent`, `value`, `runtime` and `persist` are refused at load.

Unknown fields are refused. Two `sysctl` resources with the same `name` in one recipe are a load-time ownership conflict. When the resource manages the file (always, except `persist: false`), the file path takes part in the path-owner conflict of `file`, `template`, `directory`, `link`, `systemd_timer` and in the whole-path side of the `file_merge` conflict.

54.3 The persistent setting

Sinter owns one whole file per parameter: `/etc/sysctl.d/90-sinter-<name>.conf`, content exactly `# Managed by Sinter (sysctl). Local changes are replaced.\n<name> = <value>\n`, `root:root`, mode 0644. It is planned, written, removed and audited through a synthetic `file` resource (the construction of `systemd_timer`, §42): the parent walk of §23, the atomic staged publication with its compare-and-swap, the refusal of a symlink at the path, the diff and the redaction of a sensitive resource are those of `file`, unchanged. Sinter never edits `/etc/sysctl.conf` or another file. A file applied later at boot (one that sorts after Sinter's in the sysctl.d directories; on Rocky Linux 10.2 `/etc/sysctl.d/99-sysctl.conf` is a symlink to `/etc/sysctl.conf` and sorts after `90-sinter-*`) can set another value; 54.4a observes that order and reports it. The state after a reboot itself is NOT VERIFIED by the resource.

54.4 Observation of the running value (read-only)

- Tool presence: `/usr/bin/test -x /usr/sbin/sysctl` (`executable_present`). Absent: plan and apply fail with "sysctl cannot manage the running value on this host (/usr/sbin/sysctl was not found)"; audit reports Error. In plan only, when an earlier planned change may bring the tool, the resource is deferred/unknown and apply decides. No OS family is checked: like `file`, the type needs no platform backend.
- Value: a new fixed-argv read-only target method runs `/usr/sbin/sysctl -n -- <name>` (it re-checks the name grammar itself). Accepted only: exit 0, no truncation of either stream, empty standard error, standard output exactly one line ending in a newline (an empty line is an empty value). The line is normalized as in 54.2. A non-zero exit is the error "unknown kernel parameter <name>" (the kernel does not have it, or the account cannot read it): never "absent", never drift. A signal, a timeout, no output, a second line, a control character or invalid UTF-8 is an observation error. This adds one shape to the read-only command shapes of §28.
- With `runtime: false` and with `state: absent` the tool is not run and need not exist; the parameter is not checked against the running kernel.

54.4a Observation of the boot-time order (read-only)

With `persist: true` (and with `state: absent`), plan, apply (after the change) and audit read the boot-time configuration:

- Tool presence: `test -x /usr/bin/systemd-analyze`. Then a new fixed-argv read-only target method runs `/usr/bin/systemd-analyze cat-config sysctl.d` (no recipe value in the argv, as the invocation itself, never as a tree account). Measured on Rocky Linux 10.2: exit 0, every file of `/usr/lib/sysctl.d`, `/run/sysctl.d` and `/etc/sysctl.d` in the order systemd-sysctl applies them, each after a line `# <path>` (191 lines there, including `# /usr/lib/sysctl.d/50-default.conf` and `# /etc/sysctl.d/99-sysctl.conf`).
- Accepted only: exit 0, no truncation of either stream, empty standard error, valid UTF-8, nothing but blank lines before the first header. A header is exactly `# ` and an absolute path ending in `.conf` directly inside `/usr/lib/sysctl.d`, `/run/sysctl.d`, `/etc/sysctl.d` or `/usr/local/lib/sysctl.d`, with no space or comma and nothing else on the line; any other line starting with `# /` (measured: `# /usr/lib/sysctl.d/, /run/sysctl.d/, and /etc/sysctl.d/.`) is a comment of the current file. A comment inside a file can have exactly the form of a header; systemd-sysctl applies each file name once (a file of the same name in a later directory is masked) in the order of the file name across the directories, so the headers are strictly increasing by file name. Output in which a header names a file again or breaks that order, or which has a line of the header form (`# ` and a path with no space, comma or control character directly inside one of the four directories) whose file name does not end in `.conf`, is not in the expected form (the order is then "not examined", below). Residual: a header-shaped comment that happens to keep the order is still taken as a header; it cannot be told apart without reading each file.
- Inside a file: blank lines and comments (`#`, `;`) are skipped; a setting is `key = value` or `key=value` (key and value trimmed, the value normalized as in 54.2), with an optional leading `-` on the key; a key whose first separator is `/` has `/` and `.` swapped (sysctl.d(5)); a key with `*`, `?` or `[` is a pattern setting (`*` and `?` are matched against the declared name, `[` is taken as matching). Any other line is skipped for other keys; if it contains the declared name (dotted or `/` form) the precedence cannot be decided (see below).
- Sinter's file is placed where the output lists it or, when it is not listed yet (plan before the first apply), where its file name sorts; a file of the same name in another directory is masked by it. "Later" means after that place. Earlier files do not matter while Sinter's file exists (it wins over them).
- The effective persistent value is the last plain setting of the declared key in the whole order (so a duplicate inside one file takes the last one), with the path of the file that sets it.
- A missing tool, a failed, killed or interrupted run, standard error, truncation, invalid UTF-8, text before the first header, or headers out of order, repeated or not naming a `.conf` file: the order is "not examined". Nothing is guessed: the resource works as without the observation, with a note that other files were not examined; audit says so in the reason, never as drift or error.
- `sysctl --system` (or `-p`) is never run; no other setting is re-applied.

Notes (plan and apply, `present` with `persist`): for the last later file that sets the key, "<path> also sets <name> and is applied after Sinter's file: at boot its value wins", with "it is the declared value" or "so after a reboot the value will be <v>, not the declared <d>; remove that setting or declare the value there" (the value withheld for a sensitive resource); each later pattern setting that matches is named with its pattern ("Sinter does not decide whether the pattern or an explicit setting wins at boot"); a later unreadable line that names the key says the boot value cannot be decided. A result that changes the file and finds nothing later says no later file sets the key. None of these fails the resource: the operator may own the other file. `absent`: a note names the file that still sets the key at boot once Sinter's file is removed (or says none does).

TuneD: when `/etc/tuned/active_profile` exists and is non-empty (read with the partial-read helpers, no symlink followed; any read problem is simply no note), plan, apply and audit carry the note "a TuneD profile is selected on this host; TuneD may set kernel parameters after boot-time sysctl files (its reapply_sysctl option decides); Sinter does not evaluate profile contents". It never causes drift or an error.

54.5 Change (apply)

Order, for `state: present`:

1. Observe the running value (when `runtime`). An unknown parameter or a failed observation stops the resource before anything is written. A failure here is never "indeterminate": nothing was sent that changes the host.
2. If the running value differs and the connection is not root (and `--sudo` was not given), fail with "needs root"; nothing was changed.
3. The file part (when `persist`), through the `file` code. If it fails or is indeterminate, the resource ends there with that result and the running value is not touched.
4. If the running value differs: `/usr/sbin/sysctl -w -- <name>=<value>` through `exec` with a mutation permit; fixed absolute program, fixed argv, no shell, baseline environment, 60 s timeout. Then:
   - timeout / lost connection, or a signal: execution indeterminate, change possible, verification unknown; nothing else is sent for the resource;
   - non-zero exit: failed, change possible, with the first line of standard error (withheld for a sensitive resource);
   - exit 0: the value is observed again. Equal to the declared value: changed, verified. Different: failed, verification failed (change `possible` when it still is the old value, `changed` otherwise). Observation failed: failed (or indeterminate), change possible.

The parts are merged as for `systemd_timer` (the more severe execution and verification, any change). So a failure of step 4 after step 3 changed the file is a failed resource that reports the change; it is never success and never "no change". An error raised after the file changed carries the mutation state `changed`.

No re-observation is done between step 1 and step 4: the declared value is absolute, no decision depends on the previous value, and the result is verified afterwards. A concurrent change of the file is refused by the `file` publication.

`state: absent`: the file part with `state: absent` only. The running value is NOT reset (there is no previous value to restore); a note says so on every result that removes the file. The tool is not run.

A resource whose result changes notifies handlers as usual. Nothing is restarted. `PlannedEffects` treats a planned `sysctl` change as opaque (the conservative default).

54.6 Plan and audit

Plan runs the observation and the read-only part of `file`, nothing else. It reports the file diff and, as a note, the running value (`"60" -> "10"`); with only the running value managed the diff is the summary current/desired. When the target user is not root, the usual "needs root" note is added.

Audit: dimension `persistent` for every difference the `file` audit reports for Sinter's file (observed and desired are prefixed with the file dimension: `content`, `owner`, `group`, `mode`, `state`/`type`), dimension `runtime` (observed -> desired) for the running value, and dimension `boot` (observed `<value> (from <file>)`, or `not set by any boot-time configuration file`; desired the declared value) when the effective persistent value of 54.4a differs from the declared one: the host would not have the declared value after a reboot, so it is not reported compliant. Each only when the resource manages it (`persist` / `runtime`; `absent` audits the file's absence only, with the note of 54.4a). An equal value from a later file is compliant with a note. When the order was not examined, or a later unreadable line names the key, or a later matching pattern gives another value, the reason says `boot: not examined` and no `boot` dimension is reported (neither drift nor compliant-by-default for that dimension). A non-compliant, non-drift outcome of the file audit (error, not auditable) is the resource's outcome. An unknown parameter, a missing `sysctl` and every failed observation of the running value or of Sinter's file are Error, never drift. The compliant reason says whether the boot-time files were examined.

54.7 Safety rules

- Plan and audit dispatch only `test -x`, `sysctl -n -- <name>`, `systemd-analyze cat-config sysctl.d`, the read-only commands of `file` and the partial read of `/etc/tuned/active_profile`. `sysctl --system` is never dispatched in plan, apply or audit (tested).
- No shell, no option injection (`--` before the operand; the name grammar excludes `=` so the read operand cannot be an assignment).
- The exit code of `sysctl -w` never decides success.
- A sensitive resource (`sensitive: true`, or a value derived from a sensitive source) shows no value: the diff is redacted, the running-value note is omitted, the `-w` command is recorded redacted, failure reasons name no value. The parameter name and the file path are shown.
- MCP refuses the type (the observation is not measured on real hosts); the MCP boundary is unchanged.

54.8 Limits

- The value must be declared as the kernel reports it; a parameter the kernel rounds, clamps or keeps read-only fails after `sysctl -w` on every run.
- Parameters that print several lines, empty values, names with `/` or `*`, and interface names containing a dot are not supported.
- A parameter that exists only after a module is loaded is "unknown" until then (use `runtime: false`).
- With `persist: false`, a file Sinter wrote earlier stays (use `absent`), and the boot-time order is not observed.
- A plan does not see files that earlier resources of the same plan would create; the order is the one on the host now.
- Whether a pattern or an explicit setting wins is not decided; how TuneD's profile interacts with the files is not evaluated.

54.9 Not verified on a real host

Everything above was exercised against the scripted target only. Assumed and to be measured on Ubuntu 24.04/26.04 and Rocky Linux / RHEL / AlmaLinux 9/10:

- `/usr/sbin/sysctl` exists (procps / procps-ng) and `test -x` finds it.
- `sysctl -n -- vm.swappiness` prints `60\n`, exits 0, writes nothing to standard error; a multi-value parameter prints its fields tab-separated on one line.
- A parameter the kernel does not have exits non-zero (`sysctl: cannot stat /proc/sys/...: No such file or directory`, exit 255 or 1).
- `sysctl -w -- vm.swappiness=10` accepts `--`, prints `vm.swappiness = 10`, exits 0; a read-only or refused parameter exits non-zero.
- `sysctl -n` as a non-root user reads the parameters a plan needs.
- `systemd-sysctl` reads `/etc/sysctl.d/90-sinter-<name>.conf` at boot and the lexical order relative to distribution files (`99-sysctl.conf` -> `/etc/sysctl.conf` on some systems sorts later).
- The form of `systemd-analyze cat-config sysctl.d` on EL 9 and on Ubuntu 24.04/26.04 (measured only on Rocky Linux 10.2): exit code, header lines, the blank line between files, standard error, and how a masked file (`-> /dev/null`) or an unreadable file is shown.
- Whether `/etc/sysctl.conf` is part of the boot-time order on every supported OS (on Rocky Linux 10.2 through the `99-sysctl.conf` symlink; elsewhere it may be absent or read differently).
- How systemd-sysctl combines pattern settings with explicit settings, and TuneD's `reapply_sysctl` behaviour.
- The real value after a reboot: only a reboot test on each OS can show it; the `boot` dimension is what the configuration files say, not an observation of a booted host.

55. `hostname` resource (the static host name)

IMPLEMENTED (released in v1.16.0); NOT VERIFIED ON A REAL HOST when implemented. A built-in type for every supported OS, on top of `/usr/bin/hostnamectl` (systemd-hostnamed).

55.1 Scope

The static host name of one host (the name kept in `/etc/hostname`). Out of scope: the transient name (reported only), the pretty name and every other `hostnamectl` property, `/etc/hosts` (a `file_merge` resource does that), restarting services, `sinter discover`.

55.2 Fields (`with`)

- `name` (required, static): RFC 1123 labels `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?` separated by single dots, 1 to 64 bytes in total (Linux `HOST_NAME_MAX`), lower case only. A name with an upper-case letter is a load error that tells the user to write it in lower case; Sinter does not fold the case. Variables may be used; facts, registers and sensitive values may not. Resolved and checked at load.

Unknown fields are refused. A recipe may hold one `hostname` resource; a second one is a load-time ownership conflict (whatever its `when`). The grammar excludes a leading `-`, whitespace, `/` and every shell or glob character, so the value cannot become an option; this is why the change needs no `--`.

55.3 Observation (read-only)

- Tool presence: `/usr/bin/test -x /usr/bin/hostnamectl` (`executable_present`). Absent: plan and apply fail with "hostname is not supported on this host (hostnamectl was not found)"; audit reports Error. In plan only, when an earlier planned change may bring the tool, the resource is deferred/unknown and apply decides. No OS family is checked.
- Names: a new fixed-argv read-only target method runs `/usr/bin/hostnamectl --static` and `/usr/bin/hostnamectl --transient` (no recipe value in the argv). Accepted only: exit 0, no truncation of either stream, standard output at most one line (a final newline allowed), no control character, at most 255 bytes. No output, or one empty line, is "not set" (meaningful for the static name). Any other exit, a signal, a timeout or a second line is an observation error, never a state. Standard error is not interpreted. This adds one shape to the read-only command shapes of §28.
- Both names are observed before anything is decided; a failure of either is an error (fail closed), also when the static name already equals the declared one.

Comparison is the exact text: a static name `Web01` differs from a declared `web01` and is changed.

55.4 Change (apply)

- Needs root (the connection is root, or `--sudo`): otherwise the resource fails with "needs root" before anything is sent. Nothing is done when the static name already equals `name`.
- `/usr/bin/hostnamectl set-hostname <name>` through `exec` with a mutation permit; fixed absolute program, fixed argv, no shell, baseline environment, 60 s timeout.
- The exit code never decides success:
  - timeout / lost connection, or a signal: execution indeterminate, change possible, verification unknown; nothing else is sent for the resource;
  - non-zero exit: failed, change possible, with the first line of standard error (withheld for a sensitive resource);
  - exit 0: the static name is observed again. Equal to `name`: changed, verified. Different: failed, verification failed (change `possible` when it still is the old name, `changed` otherwise). Observation failed: failed (or indeterminate), change possible.
- The transient name is reported, not managed. After a verified change it is observed once more; when it is not `name`, a NOTE says that another source such as DHCP sets the running name. That is not drift and not a failure. When that last observation fails, a note says the transient name was not verified; the verified change of the static name stands. The same note is added to an unchanged result whose transient name differs.
- No re-observation is done right before the change: the declared name is absolute and no decision depends on the previous one.
- Sinter does not touch `/etc/hosts` and restarts nothing. Every plan and apply result that changes the name carries the note: programs that read the host name when they start keep the previous name until they are restarted; `/etc/hosts` is not changed; `facts.hostname` of this run stays the name observed at connect.

A resource whose result changes notifies handlers as usual. `PlannedEffects` treats a planned `hostname` change as opaque (the conservative default).

55.5 Connection risk

None is classified. The SSH connection Sinter uses is addressed by the inventory (address, port, host key), not by the target's own host name, so changing the static name cannot cut the connection. The connection-risk control of §43 is therefore not involved, and no checkpoint or rollback exists for this type.

55.6 Plan and audit

Plan runs the tool check and the two observations, nothing else, and reports the summary current/desired (`(not set)` for an empty static name). When the target user is not root, the usual "needs root" note is added.

Audit: dimension `static` (observed -> desired). A transient name that is not the declared one is appended to the reason as a note and never changes the status. A missing tool and every failed observation are Error, never drift.

55.7 Safety rules

- Plan and audit dispatch only `test -x`, `hostnamectl --static` and `hostnamectl --transient`.
- No shell; the only recipe value in an argv is the checked name.
- The exit code of `set-hostname` never decides success.
- A sensitive resource names neither the declared nor an observed name: the diff is redacted, the transient note is omitted, the change command is recorded redacted, error and failure texts are withheld.
- MCP refuses the type (the observation is not measured on real hosts); the MCP boundary is unchanged.

55.8 Limits

- Lower case only; no underscore, no trailing dot, at most 64 bytes.
- Hosts where `systemd-hostnamed` cannot be reached (some containers): `hostnamectl` fails and the resource reports an observation error.
- The transient name is not set on its own; when another source owns it, it stays different and is only reported.

55.9 Not verified on a real host

Everything above was exercised against the scripted target only. Assumed and to be measured on Ubuntu 24.04/26.04 and Rocky Linux / RHEL / AlmaLinux 9/10:

- `/usr/bin/hostnamectl` exists and `test -x` finds it.
- `hostnamectl --static` and `hostnamectl --transient` (no verb) print exactly the name and a newline, exit 0, for root and for a non-root user; an unset static name prints an empty line or nothing.
- `hostnamectl set-hostname <name>` as root sets the static name (and normally the transient name), prints nothing and exits 0; a failure exits non-zero.
- Neither observation changes anything on the host (starting `systemd-hostnamed` by bus activation is the only side effect assumed).
- What the transient name is after `set-hostname` when DHCP or cloud-init owns it.

56. Selection for the release after v1.15.0, and what was not taken

Status: record of a development decision (2026-11-26). Nothing here is released.

56.1 Taken

Bundle planning and the audit of a host nothing is applied to (§49.1, §49.4), `creates_accounts` (§49.2), `parents: true` (§49.3), undefined variables in a template body (§49.5), declared backups in a partial run (§49.6), `file_merge` (§50), `dnf_repository` (§51), `dnf_module` (§52), `crypto_policy` (§53), `sysctl` (§54), `hostname` (§55), `tuned` (§57), and the permanent fix of the release verifier's end-line parsing. All are built-in types or Core changes: a data-only Resource Plugin cannot write file content, cannot compare a free-form observed value with a wanted one, and has no operand class for `name:stream` (§38.6, §38.10, §48). Each new type keeps its logic in its own modules and reuses the `file` resource's publication path (parent checks, staging, atomic replacement, identity and content re-check, metadata rules) or a fixed-argv command with re-observation; the plugin boundary, the trust file and the MCP boundary are unchanged (every new type is refused over MCP).

56.2 Not taken, with the condition for resuming

- `package`: several names in one resource, version pinning, `latest`/update. Not taken: the install path is built per name around a metadata snapshot, a strict parser of the transaction and exact removal (§27); several names or a version constraint change what that parser must prove. A loop covers several packages today. Resume with a design of the transaction check for a set of names and for `name-version`, and real-host measurement on apt and dnf.
- `kernel_module`: not taken. Loading and persistence are expressible today (`file` in `/etc/modules-load.d` plus a `command`), but unloading needs a use check and a dependency rule. Resume with a design for unload protection.
- `mount`: not taken. `/etc/fstab` is order-sensitive and a wrong unmount is destructive; needs its own design (fstab entry identity, UUID, never unmounting what is in use) and disposable hosts.
- `cron`: not taken. `systemd_timer` (§42) is the scheduling type; a file in `/etc/cron.d` is a `file`, and a line in a crontab-like file is a `file_merge`. A per-user crontab type needs a design for `crontab -u` and is separate from scheduling audits (FR-005 stays superseded).
- `git`: not taken. It brings a network boundary that needs its own design and review. `download` was taken in v1.25.0 as `url` of `file`, with a mandatory SHA-256 and a size limit, and `archive` as `archive` of `directory`, unpacked by a second fixed script (`src/fsunpack.sh`, under the exception of §20) into a new directory only (`docs/design/v1.25.0/r1-features-fetch-unpack.md`).
- Structured merges (YAML, JSON, TOML) and INI sections in `file_merge`: not taken; `dnf_repository` has the only INI editor, for its own closed grammar.
- FR-061 (secrets in templates and variables), FR-038 (persisted handler notifications), FR-039 (parallel, continue-on-error, resume), FR-001 to FR-008 (Command Audit), FR-025/FR-067 beyond `sinter discover`, FR-075 to FR-078: not taken; each changes a safety boundary, the execution engine or the audit contract and keeps its recorded status. FR-062 (colours, recap, host names) keeps its DEFERRED status; every status is already printed as a word and never as a colour alone (§ output rules), and `NO_COLOR`, non-TTY and JSON behaviour are unchanged.
- firewalld rich rules (FR-022) and the remaining NetworkManager types (FR-024): unchanged.

56.2a Owner-listed candidates checked on 2026-11-26 (status at the end of this development round)

| Item | Status | Where |
|---|---|---|
| Planning across the recipes of a bundle, parent directories, audit of an unapplied host | implemented | §49.1, §49.3, §49.4 |
| Nested bundles | implemented (the old rule "bundles do not nest" is withdrawn by the Owner) | §19.3 |
| Parents other accounts can write to (`allow_writable_parents`), audit of such paths | implemented for the safe subset described there | §63 |
| Partial runs and declared backups | implemented, also for nested bundles | §49.6 |
| `dnf_repository`, `dnf_module`, `crypto_policy`, `file_merge` | implemented | §50 to §53 |
| `tuned`, `timezone`, `locale`, `sysctl`, `hostname`, `kernel_module` | implemented | §54, §55, §57, §60 to §62 |
| `kernel_args`, `grub` | design only: a wrong change can make a host unbootable, and the verification needs disposable hosts and reboots this round may not use | §58 |
| `package` with several names, versions, `latest`; `mount`; `cron`; `git` | not taken | §56.2 |
| Undefined variables in templates | implemented | §49.5 |
| Status colours, recap, host names in progress output (FR-062) | not taken: every status is already a word (colour is never the only signal), and `NO_COLOR`, non-TTY and JSON output are unchanged; a redesign of the recap and of host names in progress lines changes every output contract and its tests, and was not needed by any change of this round | §56.2 |
| Handler notifications that survive a failed run (FR-038) | not taken: needs persisted state on the target or the controller and a recovery contract | §56.2 |
| firewalld rich rules (FR-022) | not taken: §44.5 conditions unchanged | §44.5 |
| Release verifier end line | implemented (permanent fix, tests) | `release/verify_approval_set.py` |
| Dependabot alerts (astro, docs site only) | not taken: every fixed astro release requires Node.js >= 22.23.4; the local toolchain is 22.23.3, so the docs build could not be verified with the update, and installing another Node.js needs its own approval. The site is built statically without the affected adapter. Resume: update the lockfile where Node >= 22.23.4 is available and run the docs build and checks | docs-site |
| Internal decision ids in user docs | removed (`cli.md`) | docs-site |

56.3 Real-host acceptance needed before a release

Measured so far: read-only observations on one Rocky Linux 10.2 host (the DNF 4 link, `update-crypto-policies --show` and the policy files, `hostnamectl`, `sysctl -n`, and the distribution's repository files through the section parser). Not measured: every change command and every other supported OS. A release needs, on disposable hosts of the supported list: the PostgreSQL bundle of `examples/bundles/postgresql-pgdg17` planned, audited (drift), applied, re-applied (no change) and audited (compliant) on EL 9 and EL 10; `dnf_repository` files read back by DNF and a package installed from a new repository; `dnf_module` enable, disable and reset with the state file DNF writes (EL 9; EL 10 has no streams); `crypto_policy` set and re-observed on EL 9 and EL 10; `file_merge` on `authorized_keys` as root in a user's tree and as the user; `sysctl` and `hostname` on Ubuntu and the RHEL family; `tuned` on a host with TuneD installed and running (none of its `tuned-adm` forms or state files is measured: profile selection, `off`, `recommend`, `verify`, EL 9, EL 10 and Ubuntu); `parents: true` and the partial-run backups on one host of each family. These join the existing acceptance run of the release; they are not run per feature.

57. `tuned` resource (the selected TuneD profile)

IMPLEMENTED (released in v1.16.0); NOT VERIFIED ON A REAL HOST when implemented. A built-in type on top of `/usr/sbin/tuned-adm`. TuneD was not installed on the only Linux host available for measurement, so no `tuned-adm` output form is measured: the type observes TuneD's own state file with a closed parser wherever a file exists, uses a command answer only where there is no file, accepts each answer in one exact form only, and lists every assumption in 57.9.

Why a native type: a data-only Resource Plugin cannot compare a free-form observed value with a wanted one (§38.10). Its observation is matched against fixed forms the plugin author wrote; "the profile name in the state file equals the declared name", for a name the recipe chooses, is not expressible. The same holds for `recommended: true`, where the wanted value is itself observed.

57.1 Scope

Which TuneD profile is selected on one host, or that none is. Out of scope: installing the `tuned` package (a `package` resource), starting, restarting, enabling or stopping `tuned.service` (a `service` resource), writing profile definitions (a `file` or `template` resource), `/etc/tuned/tuned-main.conf`, TuneD's automatic profile mode, several profiles selected at once (merged profiles), resolving conflicts between a profile and `sysctl` settings, `sinter discover`.

"Selected" and "applied" are two facts and are reported separately everywhere. The selection is what TuneD records in `/etc/tuned/active_profile`. The profile's settings are applied only while `tuned.service` runs. The selection is the managed state; the service state is observed and reported; whether the settings are in effect is checked only on request (`verify`).

57.2 Fields (`with`)

- `profile` (static string): `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`. Variables may be used; facts, registers and sensitive values may not. Resolved and checked at load.
- `recommended` (literal boolean, default false): `true` means the desired profile is the one TuneD recommends for this host.
- `state` (literal `active` or `off`, default `active`): `off` means no profile is selected.
- `verify` (literal boolean, default false): also check that the selected profile is applied (57.5).

Exactly one of the three intents `profile`, `recommended: true`, `state: off` must be written; none or more than one is a load error. `verify: true` with `state: off` is a load error (nothing to verify). Unknown fields are refused. A recipe may hold one `tuned` resource; a second one is a load-time ownership conflict (whatever its `when`). The profile grammar excludes a leading `-`, whitespace, `/` and every shell or glob character, so the name cannot become an option or a path; this is why the change needs no `--`.

57.3 Observation (read-only)

- Tool: `/usr/bin/test -x /usr/sbin/tuned-adm` (`executable_present`). Absent means TuneD is not installed: plan and apply fail with "tuned is not supported on this host (tuned-adm was not found); install it with a package resource"; audit reports Error (the convention `package` uses on an unsupported host). In plan only, when an earlier planned change may provide the tool (`PlannedEffects::affecting`, which includes the effects carried from an earlier recipe of a bundle), the resource is deferred/unknown and apply decides. No OS family is checked.
- Selected profile: `/etc/tuned/active_profile` through the partial-read helpers (`Engine::partial_observe`, `audit::audit_partial_read`: parent path check, `lstat`, no symlink followed, size cap, read length equal to the `lstat` size). Absent, empty or only blanks and newlines: no profile is selected. Exactly one line (a final newline allowed) matching the profile grammar: that profile. Anything else — several names on one line, a second line, a leading or trailing blank, `\r`, a comment, invalid UTF-8, a symlink, a directory, an oversized file — is an observation error, never a state.
- Service: `tuned.service` through the observation the `service` resource uses (`systemctl show --property=LoadState,ActiveState,UnitFileState,NeedDaemonReload -- tuned.service`, parsed by the existing closed parser). `LoadState=not-found`: the unit was not found. `ActiveState=active`: active. Every other `ActiveState`: not active, with the state named. A failed observation is an error, never "not active". No new systemctl form is added.
- Profile existence (only when a change is needed): a profile `<name>` exists when `<dir>/<name>/tuned.conf` is a regular file (`lstat` through the parent path check) in one of `/etc/tuned/profiles`, `/etc/tuned`, `/usr/lib/tuned/profiles`, `/usr/lib/tuned` (local and vendor tree, newer and older layout). An entry of another type is an error. Missing: plan and apply fail, naming the profile and the four directories. In plan only, when an earlier planned change may create it (a `file` or `template` at one of the four candidate paths, or an opaque change such as a package), a note says it is checked again at apply.
- `recommended: true`: a new fixed-argv read-only target method runs `/usr/sbin/tuned-adm recommend` (no recipe value in the argv). Accepted only: exit 0, no truncation of either stream, standard output exactly one line matching the profile grammar. Anything else is an observation error. The recommended name then goes through the same existence check. This adds one shape to the read-only command shapes of §28.
- An observation that does not complete is a failure, not "indeterminate": nothing was sent that could change the host.

The three "cannot" states of the daemon are distinguishable in every message: not installed (no tool), unit not found, unit not active. A missing profile is a fourth, separate message.

57.4 Change (apply)

- Already as desired (the selected profile equals the desired one, or nothing is selected for `state: off`): no command at all, whatever the service does. When a profile is desired and `tuned.service` is not active, the unchanged result carries a NOTE: the profile is selected but not applied while the service is stopped.
- Otherwise nothing is changed unless `tuned.service` is observed active: "TuneD is installed but its service is not running (tuned.service is <state>); start it with a service resource (Sinter does not start it)", or the unit-not-found message. In plan only, when an earlier planned change is opaque (a `service` resource that starts TuneD, a package), this is a note instead and apply checks again. Sinter never installs the package and never starts, restarts or enables the service.
- Needs root (the connection is root, or `--sudo`): otherwise the resource fails with "needs root" before anything is sent.
- The selection is read again immediately before the command; if it differs from the first observation, the resource fails and nothing is sent.
- `/usr/sbin/tuned-adm profile <name>` or `/usr/sbin/tuned-adm off` through `exec` with a mutation permit; fixed absolute program, fixed argv, no shell, baseline environment, 300 s timeout.
- The exit code never decides success:
  - timeout / lost connection, or a signal: execution indeterminate, change possible, verification unknown; nothing else is sent for the resource;
  - non-zero exit: failed, change possible, with the first line of standard error (withheld for a sensitive resource);
  - exit 0: `/etc/tuned/active_profile` is read again. Equal to the desired selection: changed, verified. Different: failed, verification failed (change `possible` when it still is the old selection, `changed` otherwise). Unreadable: failed, change possible.
- Every plan and apply result that selects a profile carries the NOTE: a profile sets kernel parameters and other tunables; a value that a `sysctl` resource or a file in `/etc/sysctl.d` sets can be overridden by the profile and the other way round (TuneD's `reapply_sysctl` decides the order); Sinter does not resolve that; declare each setting in one place.

A resource whose result changes notifies handlers as usual. `PlannedEffects` treats a planned `tuned` change as opaque (the conservative default). The plan "needs root" note applies.

57.5 `verify`

A new fixed-argv target method runs `/usr/sbin/tuned-adm verify` (no recipe value in the argv). Exit 0: applied. Exit 1: not applied (the system differs from the selected profile). Any other exit, a signal, a timeout or a truncated capture is an observation error, never "applied" and never "not applied".

It is run ONLY in audit and after a successful, verified change of the selection in apply. It is never run in plan and not for an unchanged selection in apply: whether `tuned-adm verify` is free of side effects is not measured, and plan must not mutate. That is also why the field is opt-in. A plan result with `verify: true` says so in a note.

In apply: applied adds a note; not applied makes the resource FAILED while it reports the change (execution failed, change changed, verification failed: the selection changed, the tuning did not verify); no answer makes it failed with change changed and verification unknown.

57.6 Audit

Dimensions, each reported on its own:

- `profile`: the observed selection against the desired one. For `recommended: true` the desired value is the recommendation observed during the audit.
- `service`: a profile is desired and `tuned.service` is not active (or the unit was not found): "the selected profile is not applied". This is a difference from the desired state "profile X is active", not an error. Not reported for `state: off`.
- `applied` (only with `verify: true`): `tuned-adm verify` exited 1. Asked only when `profile` and `service` show no difference: verify judges the profile TuneD has selected and needs the running service, so with either difference present the answer would not be about the declared profile.

Tool absent, an unreadable or malformed state file, a failed service observation, a failed `recommend` or a `verify` without an answer are Error, never drift. Audit sends no change command.

57.7 Safety rules

- Plan and audit never mutate: file reads, `lstat`, `test -x`, the existing `systemctl show` form and `tuned-adm recommend`; plan never runs `tuned-adm verify`.
- Fail closed: every observation outside its one accepted form is an error; nothing is guessed, and a failed observation is never "absent", "off" or drift.
- No symlink is followed for the state file or a profile definition.
- No shell; fixed absolute program; the only recipe value in an argv is the profile name, which passed the grammar.
- The change is never reported as success on the exit code alone.
- A sensitive resource names neither the declared nor the observed profile in plan, apply, audit, errors or the command record.
- MCP refuses the type (the MCP boundary does not widen).

57.8 Limits

- A host whose state file names several profiles (TuneD's merged profiles) cannot be observed by this type: plan, apply and audit report an observation error.
- `tuned-adm profile` is assumed to switch TuneD to its manual profile mode; the type neither reads nor manages `/etc/tuned/profile_mode`. With `recommended: true` the recommendation is selected as a named profile; TuneD's own automatic mode is not used.
- `state: off` only clears the selection; whether TuneD reverts settings it had applied is TuneD's behaviour and is not checked.
- `verify` is not run when the selection is already as declared in apply; only audit checks an unchanged selection.
- In plan, a stopped service is accepted as "an earlier change may start it" whenever any earlier planned change is opaque, not only a `service` resource for `tuned.service`; apply decides.
- Supported: RHEL, Rocky Linux, AlmaLinux 9 and 10, and Ubuntu 24.04/26.04 when the `tuned` package is installed. The type decides by the tool's presence, not by the OS name.
- The full order in a recipe is package -> service -> (directory, file) -> tuned; across a bundle, the recipe that installs and starts TuneD comes before the one that holds the `tuned` resource.

57.9 NOT VERIFIED (no host with TuneD was available; tested against the scripted target only)

- That TuneD records the selection in `/etc/tuned/active_profile` as one line holding one profile name, and that the file is empty (or absent) after `tuned-adm off`.
- The path `/usr/sbin/tuned-adm` on every supported OS (Ubuntu in particular).
- The four profile directories and the file name `tuned.conf` for each TuneD release; that no vendor profile directory or `tuned.conf` is a symlink (a symlink is refused).
- `tuned-adm recommend`: that its standard output is exactly the profile name on one line with exit 0, and that it answers while the service is stopped.
- `tuned-adm verify`: exit 0 for "applied" and exit 1 for "differs"; that exit 1 is not also used for "cannot talk to the daemon"; what it writes or changes on the host; how long it takes (the default command timeout applies).
- `tuned-adm profile <name>` and `tuned-adm off`: exit codes, behaviour without the daemon, duration (300 s allowed), and that the state file is updated before the command returns.
- That `tuned-adm profile` sets the manual profile mode.
- The unit name `tuned.service` on Ubuntu, and that `ActiveState=active` is the right test for "TuneD applies the profile".
- Real-host behaviour of the deferral in plan (a package that brings `tuned-adm`, a `service` that starts TuneD) followed by apply in the same run.

57.10 Measured in the v1.16.0 RC 2 acceptance (Ubuntu 24.04, GCE, 2026-11-27) and the RC 3 acceptance check

- The product behaved as 57.5/57.6 say: after selecting `balanced` with `verify: true`, `tuned-adm verify` reported "differs"; apply failed with the change reported (exit 5) and audit reported drift (exit 7). Whether a profile verifies depends on TuneD, the profile and the virtual machine; it is not a property Sinter can promise, and RC 2's acceptance check wrongly assumed that it always verifies.
- From RC 3 the acceptance check `v116-tuned-verify` asks `tuned-adm verify` itself, right after the apply and again after the audit, and accepts exactly two outcomes: both answers 0 and the product reports applied (apply exit 0 with the verify note, audit compliant with the verify reason), or both answers 1 and the product reports not applied (apply exit 5 with execution failed, change changed, verification failed and the "differs" reason; audit exit 7 with exactly the `applied` dimension as drift). Different answers, any other exit code (no answer, timeout) or a product report that does not match the independent answer fail the check. Which outcome a host gives is recorded in the evidence. The outcome a real host does not give stays covered by the scripted tests only (`tests/tuned.rs`: verify after a change, not applied, no answer, audit's `applied` dimension).

58. Boot configuration: `kernel_args` and `grub` (DESIGN ONLY; NOT IMPLEMENTED)

Status: PROPOSED design, recorded 2026-11-26 on the Owner's request for dedicated OS base-setting resources. Nothing of this section is implemented. It is not implemented in this development round because a wrong change can leave a host unable to boot, and the verification it needs (a change, a regeneration of the boot configuration and a reboot, on disposable hosts of every supported OS, BIOS and UEFI) is outside what this round may do (no cloud hosts, no reboot of a real host). The only measurement so far is read-only, on one Rocky Linux 10.2 UEFI host: `/proc/cmdline`; `grubby --default-kernel` and `grubby --info=DEFAULT` (root needed; an `args="…"` line and a separate `root="…"` line); `/etc/default/grub` with `GRUB_ENABLE_BLSCFG=true`, `GRUB_TIMEOUT=1` and the arguments in `GRUB_CMDLINE_LINUX_DEFAULT`; no `/etc/kernel/cmdline`; `/boot/loader/entries` readable by root only.

58.1 Two types, not one

`kernel_args` manages individual kernel command-line arguments. `grub` manages a small closed set of boot-loader settings (`timeout`, `timeout_style`). They are separate because their sources of truth and their risks differ, and because on BLS systems the arguments are not in the generated GRUB configuration at all. Neither type reinstalls a boot loader, touches the EFI system partition, changes the default boot entry or OS, or edits a generated file (`grub.cfg`) directly.

58.2 `kernel_args`

Fields (proposed): `present: [arg, ...]` and `absent: [name, ...]`. An argument is `name` or `name=value`; names `[A-Za-z0-9_.-]+`, values without whitespace or quotes in the first version (a quoted value with spaces is refused, not guessed). `present` with `name=value` sets that value for a single-valued name; a name that occurs several times on the command line (`console`, `rd.lvm.lv`, `rd.luks.uuid`, `ip`) is managed per exact `name=value` occurrence, never by replacing all of them. The whole command line is never replaced, and order of unmanaged arguments is kept.

Protected names: `root`, `ro`/`rw`, `resume`, `rd.lvm.lv`, `rd.luks.uuid`, `rd.md.uuid`, `rootflags`, `init`, `BOOT_IMAGE`, `initrd` cannot be listed in `absent`, and their value cannot be changed, unless a literal `allow_boot_critical: true` is set; `console` can be added but removing the last `console=` needs the same flag.

Scope: the persistent arguments of ALL installed kernel entries and the template for future kernels, always together (one meaning, no per-kernel option in the first version). Sources of truth per OS family, to be measured before implementation:
- RHEL family 9 and 10 (BLS): `grubby --update-kernel=ALL --args=… / --remove-args=…` changes the entries under `/boot/loader/entries`; the template for future kernels is `/etc/kernel/cmdline` where it exists and `GRUB_CMDLINE_LINUX` in `/etc/default/grub` otherwise (measured: Rocky Linux 10.2 has no `/etc/kernel/cmdline` and keeps arguments in `GRUB_CMDLINE_LINUX_DEFAULT`). Whether grubby also updates the template, on each release, is NOT VERIFIED and decides whether Sinter must edit `/etc/default/grub` too.
- Debian/Ubuntu: `GRUB_CMDLINE_LINUX` in `/etc/default/grub` (or a drop-in under `/etc/default/grub.d`) followed by `update-grub`; cloud images set arguments in `/etc/default/grub.d/50-cloudimg-settings.cfg`, which overrides the main file. Which file wins is NOT VERIFIED.
Observation: running arguments from `/proc/cmdline` (read-only, any user); persistent arguments from `grubby --info=ALL` (root) on BLS systems, from the settings files elsewhere, each with a closed parser; an entry whose arguments differ from the others is reported, not normalised silently.

Result model: three states per declared argument: persistent on every entry, in the template for future kernels, and running. A change is complete for apply when the first two are re-observed as declared. The running command line changes only after a reboot, which Sinter never performs: the result carries a `reboot_required` note and, in JSON, a field of that name on the resource result (an addition, not a new status or exit code). Audit reports a declared argument that is persistent but not running as its own dimension `running` with status drift: the host does not run with the declared arguments, so it is not compliant; the reason says "reboot pending". Exit codes and the status vocabulary are unchanged.

Safety: before a change, every source file Sinter will touch is copied to the backup store (the mechanism of §40.6) regardless of `backup.paths`; settings files are written through the `file` publication path; the regeneration command's exit status is checked AND the entries are re-observed; a partial failure (files changed, regeneration failed) is a failed resource that names what changed and how to restore it (the backup copy and the regeneration command); an unsupported OS, an unknown boot-loader layout (no grubby and no `update-grub`), systemd-boot, or UKI-based booting is refused. Connection risk (§43) does not apply; boot risk gets its own class: a plan that changes boot configuration needs an explicit approval of the same kind as §43.4 (to be designed with this type).

58.3 `grub`

Fields (proposed): `timeout` (integer seconds, 0 to 300, or -1 only with an explicit flag because it waits for a key forever on a headless host) and `timeout_style` (`menu`, `countdown`, `hidden`). Source of truth: `GRUB_TIMEOUT` and `GRUB_TIMEOUT_STYLE` in `/etc/default/grub`, edited as single `KEY=value` lines by a closed shell-assignment parser that refuses a duplicate key, command substitution or a multi-line value; then the OS's own generator: `grub2-mkconfig -o <the path the OS uses>` on the RHEL family (the output path differs between BIOS and UEFI and between releases and must be taken from the OS, not guessed) or `update-grub` on Debian/Ubuntu. On Ubuntu cloud images a drop-in overrides the main file; the effective value has to be observed after generation. Whether a regeneration rewrites kernel arguments of BLS entries on each release is NOT VERIFIED and is the main reason `grub` waits for the same measurement as `kernel_args`. Result model, backups, partial-failure reporting and refusals are those of §58.2; a change of `timeout` needs no reboot to be "configured" but is effective only at the next boot (`reboot_required` is not set; the note says so).

58.4 What resuming needs

An approved budget for disposable hosts of every supported OS in BIOS and UEFI variants where the provider offers both; measurement of every command and file above, including what a kernel package update does to the arguments afterwards; a reboot test per OS (boot succeeds, arguments present, a deliberately broken change is caught before reboot or is recoverable from the backup); the approval class for boot risk; then implementation, independent audit and acceptance checks that include the reboot.

59. How the OS base-setting types relate to each other

Types added in v1.16.0: `sysctl` (§54), `hostname` (§55), `tuned` (§57), `crypto_policy` (§53); `timezone` (§60), `locale` (§61), `kernel_module` (§62); designed only: `kernel_args`, `grub` (§58). One instance per host is checked within one recipe only: two recipes of a bundle that declare different values of a host-wide setting (`hostname`, `tuned`, `timezone`, `locale`, `crypto_policy`, the same `sysctl` key) are not detected and would switch it on every apply.

- One owner per setting. Each type owns either a whole file of its own (`sysctl`: `/etc/sysctl.d/90-sinter-<name>.conf`; `kernel_module`: its files in `/etc/modules-load.d` and `/etc/modprobe.d`) or one named setting behind the OS's own tool (`hostname`, `timezone`, `locale`, `crypto_policy`, `tuned`). A `file`, `template` or `file_merge` on a path a type owns in the same recipe is a load-time error. Sinter never edits files it does not own to make its value win.
- `sysctl` and other sysctl files: Sinter observes the boot-time order (`systemd-analyze cat-config sysctl.d`, §54.4a) and reports when another file sets the key after its own; audit reports the value the files give at boot as the dimension `boot`; it never re-applies unrelated settings (`sysctl --system` is not run).
- `tuned` and `sysctl`: a TuneD profile can set kernel parameters after boot-time sysctl files. Both types say so in a note when a profile is selected; Sinter does not read profile contents. Declare a parameter in one place.
- `tuned` and `kernel_args`: profiles with a `[bootloader]` section change kernel arguments themselves. Until `kernel_args` exists Sinter neither observes nor manages that; §58 must treat TuneD-managed arguments as unmanaged and refuse to remove them.
- `kernel_module` and `kernel_args`: `modprobe.blacklist=` and `module.parameter=` on the command line are outside `kernel_module`, which manages only its own files and loading now.
- `grub` and `kernel_args`: separate types; on BLS systems a GRUB regeneration must not be assumed to carry argument changes, and the other way round (§58).
- Packages and services first: a type whose tool or data a package provides (`tuned`, `locale`, `timezone`, `crypto_policy`) defers in plan only under the existing rule (an earlier planned change may provide it), inside a recipe and across the recipes of a bundle (§49.1). No type installs a package, starts a service or reboots.
- Partial runs: every one of these types is "not path-only" for §49.6, so with one of them running every declared backup is kept, unless the backup is declared for other resources.
- Persistent versus running: `sysctl` (`runtime`, `persist`, and the boot-time value), `kernel_module` (file and loaded), `tuned` (selected and applied), `locale` and `timezone` (the default for new sessions and programs) report the two separately; none reports a state it could not observe as compliant.

60. `timezone` resource (the system time zone)

IMPLEMENTED (released in v1.16.0); NOT VERIFIED ON A REAL HOST when implemented (one read-only look at Rocky Linux 10.2 only). A built-in type for every supported OS, on top of the link `/etc/localtime` and `/usr/bin/timedatectl` (systemd-timedated).

Why a native type: a data-only Resource Plugin cannot compare a free-form observed value with a wanted one (§38.10). "The zone the target of `/etc/localtime` names equals the declared zone", for a zone the recipe chooses, is not expressible with fixed observation forms, and a plugin cannot read a link target at all.

60.1 Scope

The system time zone of one host: the zone the symbolic link `/etc/localtime` names below `/usr/share/zoneinfo`. Out of scope: the clock, NTP synchronization (`timedatectl set-ntp`), the RTC mode (`set-local-rtc`), installing time zone data, `/etc/timezone` (Debian) as a file of its own, restarting services, the `TZ` variable of programs, `sinter discover`.

60.2 Fields (`with`)

- `name` (required, static): an IANA zone name. Grammar `[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}`, at most 64 bytes, no component starting with `-` (so the operand cannot become an option, and the change needs no `--`). The grammar has no `.`, so a `.` or `..` component and a leading `/` are impossible. The trees `posix/...` and `right/...` (first component `posix` or `right`) and the names `posixrules` and `localtime` are refused with a reason: they are not zones of their own. Variables may be used; facts, registers and sensitive values may not. Resolved and checked at load.

Unknown fields are refused. A recipe may hold one `timezone` resource; a second one is a load-time ownership conflict (whatever its `when`). The type owns the path `/etc/localtime` (§59): a `file`, `template`, `directory`, `link`, `systemd_timer`, `sysctl` or `file_merge` on it in the same recipe is a load-time conflict, in either order (`src/model/owned.rs`).

60.3 Observation (read-only)

- `lstat` of `/etc/localtime` through the parent gate of §23 (`observe_stat`), never followed. Only a symbolic link is a state. A regular file (a copied zone file) is the error "… is a regular file (a copied zone file), not a symbolic link into /usr/share/zoneinfo; Sinter does not guess a zone from a copied file"; a missing `/etc/localtime` and any other object type are errors too. Never "absent", never drift.
- The link text (`readlink -n`, the existing strict observation). Accepted forms: the absolute prefix `/usr/share/zoneinfo/`, or one or more leading `../` followed by `usr/share/zoneinfo/`; the remainder must match the zone grammar of 60.2 (observed names are judged by the grammar only, so `posix/UTC` is a state that differs from `UTC`). Any other target is an error ("is not understood"); Sinter does not resolve further links.
- Measured (Rocky Linux 10.2, read-only): `/etc/localtime` is a symbolic link with the target `/usr/share/zoneinfo/Asia/Tokyo`; `timedatectl show` reports `Timezone=Asia/Tokyo` (not used by Sinter).

60.4 Validity (plan and apply, read-only)

Only when the zone differs: `/usr/share/zoneinfo/<name>` must exist as a regular file (`observe_stat`, parent gate). Missing: error "time zone <name> is not installed on this host (… does not exist); install the time zone data (tzdata) first — Sinter does not do that". In plan only, when an earlier planned change may provide the path (`PlannedEffects::affecting`, e.g. a `tzdata` package), a note instead, and apply checks again. Another object type (a directory, a symlink) is an error.

Then the tool: `/usr/bin/test -x /usr/bin/timedatectl` (`executable_present`). Absent: "timezone is not supported on this host (/usr/bin/timedatectl was not found)", deferred in plan under the same rule. A host already in the declared zone needs neither the zone file check nor the tool, in plan, apply and audit.

60.5 Change (apply)

1. Observe (60.3). A failure here is never "indeterminate": nothing was sent.
2. Equal: unchanged, nothing else is run.
3. Zone file and tool (60.4).
4. Not root (and no `--sudo`): "timezone needs root"; nothing was changed.
5. `/usr/bin/timedatectl set-timezone <name>` through `exec` with a mutation permit; fixed absolute program, fixed argv, no shell, baseline environment, 60 s timeout; recorded redacted for a sensitive resource. Then:
   - timeout / lost connection, or a signal: indeterminate, change possible, verification unknown; nothing else is sent;
   - non-zero exit: failed, change possible, with the first line of standard error (withheld when sensitive);
   - exit 0: `/etc/localtime` is observed again (60.3). Names the declared zone: changed, verified. Another zone: failed, verification failed (change `possible` if it still is the old zone, `changed` otherwise). Observation failed: failed (indeterminate if the observation was), change possible.

Sinter never writes `/etc/localtime` itself. Every plan and apply result that changes the zone carries the note: programs already running keep the zone they started with until restarted, Sinter restarts nothing, the clock, NTP and the RTC mode are not changed. `PlannedEffects` treats a planned `timezone` change as opaque (the conservative default).

60.6 Plan and audit

Plan runs 60.3 and, when the zone differs, 60.4; the diff is the summary current/desired. When the target user is not root, the usual "needs root" note is added.

Audit: dimension `timezone` (observed -> desired). Every observation failure (copied file, missing link, unknown target, failed `lstat`/`readlink`, refused parent) is Error, never drift. Audit runs neither the zone file check nor the tool check.

60.7 Safety rules

- Plan and audit dispatch only `stat`, `readlink`, `test -x` and the parent-walk commands of §23.
- No shell; the operand grammar excludes a leading `-`, whitespace, `.`, `/` at the start and every shell or glob character.
- The exit code of `set-timezone` never decides success.
- A sensitive resource (`sensitive: true`) shows no zone in the diff, notes, reasons or audit details; the change is recorded redacted. The record of the read-only `stat` of the zone file names its path, as the record of a sensitive `file` names its path.
- MCP refuses the type; the MCP boundary is unchanged.

60.8 Limits

- `/etc/localtime` as a copied file, or a link that does not point into `/usr/share/zoneinfo`, must be replaced by the administrator first.
- A zone whose file is a symbolic link on some systems (backward-compatible names) is refused by 60.4.
- Programs already running, and services, keep their zone until they are restarted.

60.9 Not verified on a real host

Exercised against the scripted target only, plus the read-only measurement of 60.3 on Rocky Linux 10.2. Assumed and to be measured on Ubuntu 24.04/26.04 and Rocky Linux / RHEL / AlmaLinux 9/10:

- `/etc/localtime` is a symbolic link into `/usr/share/zoneinfo` on every supported OS (only Rocky 10.2 measured), in the absolute or `../` form.
- `timedatectl set-timezone Asia/Tokyo` exits 0 and replaces the link (the form it writes on each OS is not measured; Sinter accepts both forms); an unknown zone exits non-zero; as a non-root user it exits non-zero.
- On Ubuntu, `timedatectl set-timezone` also updates `/etc/timezone` (not observed by Sinter).
- Every zone a recipe names is a regular file below `/usr/share/zoneinfo` on each OS.
- Behaviour in containers without `systemd-timedated`.

61. `locale` resource (the system default locale)

IMPLEMENTED (released in v1.16.0); NOT VERIFIED ON A REAL HOST when implemented (one read-only look at Rocky Linux 10.2 only). A built-in type for the Red Hat and Debian families, on top of the OS's locale file, `/usr/bin/locale -a` and `/usr/bin/localectl` (systemd-localed).

Why a native type: a data-only Resource Plugin cannot compare a free-form observed value with a wanted one and cannot parse a file (§38.10). "Every declared key of the locale file has the declared value, other keys are left alone" and "the declared locale is in the list `locale -a` prints" are not expressible with fixed observation forms.

61.1 Scope

The system default locale: `LANG` and the single `LC_*` categories, as the OS keeps them for new logins and services. Out of scope: installing or generating locales (no package, no `locale-gen`, no `localedef`), `LC_ALL`, `LANGUAGE`, the console keymap and X11 layout (`localectl set-keymap`, `set-x11-keymap`), per-user locales, restarting sessions or services, `sinter discover`.

61.2 Fields (`with`)

- `lang` (optional, static): the value of `LANG`. Variables may be used; facts, registers and sensitive values may not. Resolved and checked at load.
- `lc` (optional): a map from `LC_*` keys to values. Keys only from the fixed list `LC_CTYPE`, `LC_NUMERIC`, `LC_TIME`, `LC_COLLATE`, `LC_MONETARY`, `LC_MESSAGES`, `LC_PAPER`, `LC_NAME`, `LC_ADDRESS`, `LC_TELEPHONE`, `LC_MEASUREMENT`, `LC_IDENTIFICATION`. `LC_ALL` (it overrides every other setting and is not a system default), `LANGUAGE` (a list of languages, not a locale) and `LANG` (declare it as `lang`) are refused with a reason. Values are literal strings: an interpolation under `lc` is refused at load (the structure-only checks of a recipe judge single static fields, not map members).
- At least one setting. Value grammar: `C` or `POSIX` (optionally `.codeset`), or `ll[_CC][.codeset][@modifier]` with `ll` 2–3 lower-case letters, `CC` 2 upper-case letters or 3 digits, codeset `[A-Za-z0-9-]+`, modifier `[A-Za-z0-9]+`; characters only from `[A-Za-z0-9_.@-]`, at most 64 bytes, so no operand can start with `-`, contain `=` or whitespace.

Unknown fields are refused. A recipe may hold one `locale` resource (load-time ownership conflict otherwise). The type owns both `/etc/locale.conf` and `/etc/default/locale` whatever the OS (§59): a `file`, `template`, `directory`, `link`, `systemd_timer`, `sysctl` or `file_merge` on either in the same recipe is a load-time conflict, in either order (`src/model/owned.rs`).

61.3 Where the default lives

By `Facts::os_family` (the family Sinter already derives from `/etc/os-release`): `redhat` -> `/etc/locale.conf` (measured on Rocky Linux 10.2: `LANG=en_US.UTF-8\n`; `/etc/default/locale` absent); `debian` -> `/etc/default/locale`. Measured on Ubuntu 24.04 (GCE image, v1.16.0 RC 2 acceptance, 2026-11-27): `/etc/default/locale` is the link `../locale.conf` and the values live in `/etc/locale.conf` (61.4a). Any other family: plan, apply and audit refuse with "locale is not supported on this host: Sinter knows where the default locale is kept only on the Red Hat family … and the Debian family …".

61.4 Observation (read-only)

- The file through `Engine::partial_observe` (plan, apply) or `audit::audit_partial_read` (audit): parent gate of §23, `lstat` never followed (a symlink is refused, except the one link of 61.4a), at most 256 KiB, length and hard-link re-checks. Absent: no key is set.

61.4a The Debian family's link (v1.16.0 RC 3)

RC 2's acceptance on Ubuntu 24.04 failed because `/etc/default/locale` is a symbolic link there and 61.4 refused every link. The general refusal stays; exactly one OS layout is accepted:

- Only on the Debian family, only for `/etc/default/locale`, and only when `lstat` shows a symbolic link owned by root whose text is exactly `../locale.conf` or `/etc/locale.conf` (`locale::DEBIAN_LINKS`; both name `/etc/locale.conf` from `/etc/default`). The text is compared as a string: no resolution, no canonicalisation, so `locale.conf`, `/etc/./locale.conf`, `../../etc/locale.conf` or any other text is refused ("… is a symlink to another target; Sinter follows it only when it is the OS's own link …"), and so is the known text owned by another account. The parent gate of §23 applies to `/etc/default` as to every observation.
- Then `/etc/locale.conf` is observed exactly as in 61.4: a regular file with one name, or absent (a dangling link: no key is set). A link there is refused, so there is never a chain; another object type is refused.
- The link is observed again (`lstat`, `readlink`) after the read; a link replaced, retargeted or re-owned meanwhile is an error ("… changed while it was read"), never a value.
- The same rules hold in plan, apply and audit (audit through `audit::audit_link_observe`). Ownership (§59) is unchanged: the type owns both paths on every OS, so no `file`, `link` or partial-edit resource can manage either beside it; `file` and the partial-edit types still refuse every symbolic link.
- Apply: after `localectl`, the layout is observed again. When it is not the one observed before (the link was replaced by a file, removed, retargeted, or a link appeared), the default may now be kept in two places: the resource fails (execution failed, change changed, verification failed: "localectl changed how /etc/default/locale is kept: before …, now …; Sinter does not restore it"). Sinter never writes either file. With the layout unchanged, the values are checked in the file that was read (`/etc/locale.conf` through the link).
- A sensitive resource names neither the link text nor a value (the existing withholding).
- A closed parser: lines `KEY=value` or `KEY="value"` (`KEY` `[A-Z_][A-Z0-9_]*`; the value printable ASCII without `"`, `'`, `\`, `$`, backtick, `#`, `;`, `&`, `|`, and without spaces unless quoted), blank lines, lines whose first non-blank character is `#`. A duplicate key, single quotes, `export`, a trailing comment, a carriage return, invalid UTF-8 or anything else is an observation error ("… is not understood"): never "not set", never drift. Keys outside the declared ones are read (to keep the parse closed) but never compared.
- Values are compared exactly (`en_US.utf8` in the file differs from a declared `en_US.UTF-8`, and the change writes the declared spelling).

61.5 Availability (plan and apply, read-only)

Only when a declared key differs. Every declared value other than `C`/`POSIX` must be listed by a new fixed-argv read-only target method, `/usr/bin/locale -a` (tool presence by `test -x`; missing: an error, nothing is assumed). Accepted only: exit 0, no truncation; one name per line, printable ASCII, no empty line, at most 20 000 lines. Both sides are compared after normalising the codeset (lower case, `-` removed; `en_US.UTF-8` == `en_US.utf8`; measured list entries include `C`, `C.utf8`, `en_US`, `en_US.iso885915`, `en_US.utf8`). Not listed: "locale X is not installed on this host; install or generate it first (a language-pack / glibc-langpack package, or locale-gen) — Sinter does not do that". In plan only, when an earlier planned change may affect `/usr/lib/locale` or is opaque (a package), a note instead, and apply checks again. A failed, signalled, truncated or empty answer is an error.

Then the tool: `/usr/bin/test -x /usr/bin/localectl`; absent: "locale is not supported on this host (/usr/bin/localectl was not found)", deferred in plan under the same rule as §54.

61.6 Change (apply)

1. Observe (61.4); never "indeterminate" before anything was sent.
2. Every declared key as declared: unchanged; neither `locale -a` nor `localectl` is run.
3. Availability and tool (61.5).
4. Not root (and no `--sudo`): "locale needs root"; nothing was changed.
5. `/usr/bin/localectl set-locale KEY=value ...` with EVERY declared key (each `KEY=value` one operand, `LANG` first then the `LC_*` keys in name order), through `exec` with a mutation permit; fixed absolute program, no shell, baseline environment, 60 s timeout; recorded redacted for a sensitive resource. Declared keys that already match are passed too: if the tool replaces the whole set with what it is given (NOT VERIFIED either way), they are kept. Then:
   - timeout / lost connection, or a signal: indeterminate, change possible; nothing else is sent;
   - non-zero exit: failed, change possible, first line of standard error (withheld when sensitive);
   - exit 0: the file is read again (61.4). Every declared key at its value: changed, verified. Otherwise: failed, verification failed, naming the keys. Observation failed: failed (or indeterminate), change possible.
   Unmanaged keys are not checked; when one that was there before is gone or changed, a note names it ("declare them to keep them").

Sinter never writes the locale file itself. Every plan and apply result that changes the default carries the note: the default applies to new logins and services started afterwards; existing sessions and running services keep their locale; Sinter restarts nothing. `PlannedEffects` treats a planned `locale` change as opaque.

61.7 Plan and audit

Plan runs 61.4 and, when a key differs, 61.5; the diff summary lists the declared keys only (`LANG=en_US.UTF-8 LC_TIME=(not set)` -> `LANG=ja_JP.UTF-8 LC_TIME=en_GB.UTF-8`). "needs root" is noted as for the other types.

Audit: one dimension per declared key that differs (`LANG`, `LC_TIME`, …; observed `(not set)` when absent). Audit runs neither `locale -a` nor `localectl`. Unknown family and every observation failure are Error, never drift.

61.8 Safety rules

- Plan and audit dispatch only the read commands of the partial-edit observation, `test -x` and `locale -a`.
- No shell; every operand of the change begins with `L` and matches `KEY=[A-Za-z0-9_.@-]+`.
- The exit code of `set-locale` never decides success.
- A sensitive resource shows no value in diff, notes, reasons or audit details; the change is recorded redacted.
- MCP refuses the type; the MCP boundary is unchanged.

61.9 Limits

- Only the two families above; only files in the closed grammar.
- Exact value comparison: a file that spells the codeset differently from the recipe is changed to the recipe's spelling.
- Whether unmanaged keys and comments survive `localectl set-locale` depends on the tool (see 61.10); the result reports a key that was lost.

61.10 Not verified on a real host

Exercised against the scripted target only, plus the read-only measurement of 61.3/61.5 on Rocky Linux 10.2. Assumed and to be measured on Ubuntu 24.04/26.04 and Rocky Linux / RHEL / AlmaLinux 9/10:

- Ubuntu 24.04/26.04: that `localectl set-locale` writes `/etc/locale.conf` and keeps the link `/etc/default/locale -> ../locale.conf` (61.4a; if it replaces the link, the resource fails as described there), in a form inside the closed grammar. Ubuntu 26.04 and Debian are assumed to use either the same link or a regular `/etc/default/locale`; both are handled, nothing else is.
- `localectl set-locale LANG=… LC_TIME=…` exits 0 and writes exactly the given keys; whether it keeps keys it is not given, and comments, on each OS; its exit code and message for an unknown locale and as a non-root user.
- `locale -a` exits 0 with one name per line on every OS; codesets are printed as `utf8` (measured on Rocky 10.2 only).
- Behaviour in containers without `systemd-localed`.

62. `kernel_module` resource (a kernel module loaded now and at boot, or blacklisted)

IMPLEMENTED (released in v1.16.0); NOT VERIFIED ON A REAL HOST when implemented (one read-only look at Rocky Linux 10.2 only). A built-in type for every supported OS, on top of `/sys/module`, `/usr/sbin/modprobe` (kmod) and two files of Sinter's own.

Why a native type: a data-only Resource Plugin cannot write file content and cannot compare a free-form observed value with a wanted one (§38.10). Sinter's own whole files must go through the `file` publication path, and "the directory named after the declared module exists in `/sys/module`" for a name the recipe chooses is not expressible with fixed observation forms.

62.1 Scope

One kernel module of one host, in two independent parts: whether the running kernel has it loaded, and whether it is loaded at boot (Sinter's file in `/etc/modules-load.d`) or kept out of alias-based autoloading (Sinter's blacklist file in `/etc/modprobe.d`). Out of scope: unloading (`modprobe -r` is not run by any state: unloading a module in use and dependency handling need their own design), module parameters, `install`/`options`/`softdep` lines, evaluating other files in `/etc/modules-load.d`, `/usr/lib/modules-load.d`, `/run/modules-load.d` or `/etc/modprobe.d`, the kernel command line (`modprobe.blacklist=`, `module.param=`: a later `kernel_args` type, §58), installing module packages, rebuilding the initramfs, `sinter discover`.

62.2 Fields (`with`)

- `name` (required, static): `[A-Za-z0-9_-]{1,64}`. `-` and `_` are the same module to the kernel: the name is normalised to `_` and the normalised form is used for `/sys/module`, both file names and contents, the argv of both `modprobe` calls and every comparison. Variables may be used; facts, registers and sensitive values may not. Resolved and checked at load. The grammar excludes `/`, `.`, `=`, whitespace and every shell or glob character; a leading `-` is possible, which is why both `modprobe` calls put the name after `--`.
- `state` (optional): the literal `present` (default), `absent` or `blacklisted`. Not from a variable.
- `runtime` (optional, default true), `persist` (optional, default true): literal booleans, accepted only with `present`; at least one is true (the shape of `sysctl`, §54).

Unknown fields are refused. Two `kernel_module` resources with the same normalised name in one recipe are a load-time ownership conflict. Both of a module's files (62.3) are owned whatever the state (§59): a `file`, `template`, `directory`, `link`, `systemd_timer`, `sysctl` or `file_merge` on either path in the same recipe is a load-time conflict, in either order (`src/model/owned.rs`). Files of other names in the two directories are not claimed.

62.3 The files Sinter owns

- `/etc/modules-load.d/sinter-<name>.conf`: `# Managed by Sinter (kernel_module). Local changes are replaced.\n<name>\n`.
- `/etc/modprobe.d/sinter-blacklist-<name>.conf`: the same comment line and `blacklist <name>\n`.

`root:root`, mode 0644, planned, written, removed and audited through a synthetic `file` resource each (the construction of `sysctl`, §54.3): parent walk of §23, atomic staged publication with its compare-and-swap, refusal of a symlink at the path, diff, redaction. Which file is managed:

| state | boot-time file | blacklist file | loaded |
|---|---|---|---|
| `present` | present (only with `persist`; with `persist: false` not managed) | absent | loaded (only with `runtime`) |
| `absent` | absent | not managed | not managed (never unloaded) |
| `blacklisted` | absent | present | not managed (never unloaded) |

A `blacklist` or `install` line in another file, and the order in which modprobe reads its configuration, are not evaluated; every result that changes a file says so, and the state after a reboot is NOT VERIFIED by the resource.

62.4 Loaded state (read-only)

`lstat` of `/sys/module` (must be a directory: otherwise "sysfs is not available", an error) and of `/sys/module/<name>` through `observe_stat`: a directory is loaded, absent is not loaded, anything else is an error. A built-in module that appears there counts as loaded. Measured (Rocky Linux 10.2): `/sys/module/loop` exists; `/sys/module/ext4` and `/sys/module/nosuch` do not ("No such file").

62.5 Availability (plan and apply, read-only, only when a load is needed)

A new fixed-argv read-only target method runs `/usr/sbin/modprobe -n -v -- <name>` (it re-checks the name grammar itself). `-n` is modprobe's documented dry run ("do everything but actually insert or remove the modules"); that it changes nothing on every supported OS is NOT PROVEN, which is one reason MCP refuses the type. Tool presence first (`test -x`; absent: "kernel_module is not supported on this host (/usr/sbin/modprobe was not found)", deferred in plan when an earlier planned change may bring it). Then: exit 0 and no truncation -> available (measured: an `insmod /lib/modules/<kernel>/…/dummy.ko.xz numdummies=0` line); exit 1 -> "module X is not available for the running kernel (…FATAL: Module … not found…); nothing was changed" (measured: exit 1 with `modprobe: FATAL: Module nosuchmod not found in directory /lib/modules/<kernel>`), deferred in plan to a note when an earlier planned change may affect `/lib/modules` or `/usr/lib/modules` or is opaque (a package); any other exit, a signal, a timeout or truncation -> observation error. A loaded module is never asked about; `absent` and `blacklisted` never run `modprobe`.

62.6 Change (apply)

Order for `present`:

1. With `runtime`: observe the loaded state (62.4); not loaded -> availability (62.5). An unknown module or a failed observation stops the resource before anything is written; never "indeterminate".
2. A load is needed and the connection is not root (no `--sudo`): "kernel_module needs root to load a module"; nothing was changed.
3. The file parts, through the `file` code: the blacklist file (absent) first, then the boot-time file (with `persist`). If one fails or is indeterminate, the resource ends there and nothing is loaded.
4. A load is needed: `/usr/sbin/modprobe -- <name>` through `exec` with a mutation permit; fixed absolute program, fixed argv, no shell, baseline environment, 120 s timeout; recorded redacted for a sensitive resource. Then:
   - timeout / lost connection, or a signal: indeterminate, change possible, verification unknown; nothing else is sent;
   - non-zero exit: failed, change possible, first line of standard error;
   - exit 0: `/sys/module/<name>` is observed again. Present: changed, verified. Missing: failed, verification failed ("a built-in module without parameters does not appear there"). Observation failed: failed (or indeterminate), change possible.

The parts are merged as for `sysctl` (the more severe execution and verification, any change): a failed load after a changed file is a failed resource that reports the change, never success and never "no change"; an error raised after a file changed carries the mutation state `changed`.

`absent`: the boot-time file part with `state: absent` only; `blacklisted`: the blacklist file present, then the boot-time file absent. Neither unloads the module; a note on every result that changes a file says so (for `blacklisted` also: after a reboot the module can still be loaded explicitly or as a dependency; `blacklist` only stops alias-based autoloading).

A concurrent change of a file is refused by the `file` publication. `PlannedEffects` treats a planned `kernel_module` change as opaque.

62.7 Plan and audit

Plan runs 62.4, 62.5 when a load is needed, and the read-only part of `file`. It reports the file diffs and, for a load, the summary `not loaded` -> `loaded` with the note `module <name>: not loaded -> loaded`. "needs root" is noted as for the other types.

Audit: dimension `persistent` for every difference the `file` audit reports for the boot-time file, `blacklist` for the blacklist file (observed and desired are prefixed with the file dimension, as `sysctl` does), each only when the state manages that file; `loaded` (`not loaded` -> `loaded`) with `present` and `runtime`. A non-compliant, non-drift outcome of a file audit is the resource's outcome. Every failed observation is Error, never drift. Audit never runs `modprobe`, not even the dry run.

62.8 Safety rules

- Plan dispatches only `stat`, `test -x`, `modprobe -n -v -- <name>` and the read-only commands of `file`; audit the same without `modprobe`.
- No shell; `--` before the name in both `modprobe` calls.
- The exit code of `modprobe` never decides success.
- No state runs `modprobe -r` or `rmmod`.
- The module name is not a secret: it is shown in notes, file paths and the record of read-only commands even for a sensitive resource (as a `sysctl` name, §54.7); file diffs follow `file`'s redaction and the load is recorded redacted.
- MCP refuses the type (the dry run is not proven read-only on real hosts); the MCP boundary is unchanged.

62.9 Limits

- No unload: `absent` and `blacklisted` leave a loaded module loaded until a reboot.
- A built-in module that does not appear in `/sys/module` cannot be declared with `runtime` (the load "succeeds" but is not observed); use `runtime: false`.
- Only Sinter's own files are evaluated; another file's `blacklist`/`install` line or the kernel command line can still decide the state at boot.

62.10 Not verified on a real host

Exercised against the scripted target only, plus the read-only measurement of 62.4/62.5 on Rocky Linux 10.2 (`/usr/sbin/modprobe` is a symbolic link to `../bin/kmod`; `/etc/modules-load.d` exists and is empty). Assumed and to be measured on Ubuntu 24.04/26.04 and Rocky Linux / RHEL / AlmaLinux 9/10:

- `modprobe -n -v -- <name>` changes nothing (no module loaded, no file written) and exits 0/1 as on Rocky 10.2.
- `modprobe -- <name>` as root loads the module and exits 0; exits non-zero for an unknown module and as a non-root user.
- `/sys/module/<name>` appears after a load; how built-in modules appear there on each kernel.
- systemd-modules-load reads `/etc/modules-load.d/sinter-<name>.conf` at boot, and modprobe honours `/etc/modprobe.d/sinter-blacklist-<name>.conf`; the parent walk of §23 over `/sys` and `/sys/module` (sysfs) behaves like other root-owned directories.

Update 2026-12-15 (V19-DOC-01): the v1.18.1 release acceptance (2026-12-13; Rocky Linux 9 and 10, AlmaLinux 9 and 10, Ubuntu 24.04 and 26.04, x86_64 virtual machines) measured the `dummy` module with `present`, `runtime` and `persist`: `modprobe -n -v` exited 0, plan reported a change, apply wrote Sinter's boot-time file with the exact content, a second apply and audit reported nothing to do, and `absent` removed the file and left the module loaded. The module was already loaded before the run on every host, so the load itself was not exercised. Still not verified: loading a module that is not loaded and its exit codes, `blacklisted`, built-in modules in `/sys/module` per kernel, the boot-time reading of Sinter's files (no reboot), RHEL.

63. Parents other accounts can write to: `allow_writable_parents` and read-only audit (released in v1.16.0)

Update v1.22.0: the top-level list `allow_writable_parents` was replaced by the per-resource allowance `writable-parent` (§1.6): a resource declares `accept_risk: [writable-parent]` and the run passes `--accept-risk writable-parent`; the allowance then applies to the direct parent of that resource's path, under every other condition of §63.2, and it is bound into approvals (the list was not). The old key is a load-time error naming the listed paths and the new form. A backup never has the allowance. Below, "listed in `allow_writable_parents`" reads as "the allowance `writable-parent` in effect for the resource", and the note text is "allowed by accept_risk writable-parent".

63.1 The rule it relaxes, and why only a little

The parent path check (§23) refuses a path whose ancestor is group- or other-writable and not a sticky directory owned by a trusted principal: another account could rename or replace an entry in such a directory between Sinter's check and its change, and root would then write, change the owner or mode of, read, or remove something elsewhere. Most of Sinter's file operations are path-based (`chown`, `chmod`, `mkdir` followed by metadata, `cp -a` for backups, `cat` and `sha256sum` for reads), so a general switch would turn every such directory into a way to make root act outside it. Only one operation is built to survive a directory others can write to: the staging script (§23.5) pins the directory as an open descriptor, stages the new file with its final mode, owner and attributes inside a private directory identified by a random group, and publishes it relative to the pinned directory (`ln -T` for a new name, `mv -T -f` for an existing one). The exception is limited to what that script does, plus the removal of a regular file (an unlink never follows a link).

63.2 `allow_writable_parents`

Syntax. A top-level field of a recipe, YAML or TOML: `allow_writable_parents: [/opt/myapp, ...]`. A non-empty list of at most 32 distinct static strings (no `{{ }}`), each an absolute, canonical path by the rule of §4.10 (no `.` or `..`, no repeated or trailing `/`, no control character), never `/`. Anything else is a schema error at load (exit 2). The field belongs to the recipe that is run: like `targets`, `env` and `plugins` it is refused in an included file, a bundle file has no such field, and a recipe of a bundle (nested or flat) never gets another recipe's list (each recipe's model carries its own list into its own engine). MCP manifests may not use it (refused before anything is loaded, by every manifest tool); the MCP boundary does not widen.

Warning. Loading a recipe that declares the field adds one warning per listed directory to the load warnings, which `validate` shows like every other load warning (plan and apply show the note below on each result instead): "allow_writable_parents lists D: Sinter publishes and removes whole files in it although other accounts can write to it; those accounts can still replace or remove what Sinter wrote there".

Conditions. A listed directory D that is group- or other-writable without being a shared directory (§23.4) is accepted by the parent walk, in the sequential and in the batched walk alike (both apply the same per-ancestor predicate), only when all of these hold:

- D is the direct parent of the managed path. A writable directory higher up is refused even when listed: an entry below it (a subdirectory) could be replaced by a symbolic link while Sinter works below it.
- D itself is a directory (not a symbolic link, not another type) reached through ancestors that pass §23 unchanged.
- D is owned by a trusted principal (§23: root; without `--sudo` also the connecting account).
- D is not inside another account's tree (§23.2).
- The run is as root (a root login or `--sudo`). As an unprivileged account the staging script cannot prove that a staging directory in such a directory is its own.
- The resource is a `file`, `template` or `file_merge` (the types that publish or remove a whole regular file through `publish_file`).
- D's access metadata is inspected and carries no ACL or other access-affecting attribute, exactly as for any ancestor (`check_parent_xattrs` is unchanged).

D is then treated as the direct parent of an entry gate (§23.4): the entry must be absent, or owned by a trusted principal; a regular file must have one hard link; and, in addition to the gate of a shared directory, a symbolic link, device, socket or FIFO there is refused. An `owner` that is not a trusted principal is refused in plan and in apply (as in a shared directory). When a condition does not hold, the refusal is the one §23 gives without the field (the same message), followed by one sentence that names the condition: "allow_writable_parents lists D, but the exception does not apply: …" (for a symbolic link or another type: "allow_writable_parents lists it, but the exception applies only to a real directory"). A directory that is not listed is refused exactly as before, with no added sentence.

What is allowed in D. Creating or replacing a regular file's content (with its owner, group and mode) through the staging script, and removing a regular file (`state: absent`). Plan and apply decide from the same walk, so a plan reports the refusal apply would give.

What stays refused in D, even when listed, in plan and in apply, with "<path> is in D, a directory other accounts can write to (allowed by allow_writable_parents only for publishing a whole file or removing one): <operation> is not supported there":

- a change of owner, group or mode alone (path-based `chown`/`chmod` would follow a link swapped in after the check; the same content with a new mode in one publication is allowed);
- a `validate` command (it reads the staged file by its path inside D, and another account can rename the staging directory and put its own in its place there; publication itself is unaffected because the script proves the staging directory by its group and inode);
- a `directory` (created with `mkdir`, then changed by path), including the directories `parents: true` would create in D; a `link`; any other resource type, including the types that write through their own command (`dnf_repository`, `sysctl`, …) — the dispatcher names the operation "a directory", "a link" or "a resource of this type";
- a declared backup of a path in D ("a backup is not supported there"): the backup walk never uses the exception, and a backup store below a listed D is refused the same way.

Reads in D. Everything Sinter reads of an entry of a directory a walk accepted under this section is read without following a link and bracketed by two `lstat`s that must agree (device, inode, size, mtime, ctime, mode, owner, group): the content and its digest by the read of 63.3 (the digest is computed on the controller, never by `sha256sum`), the extended attributes and ACLs by `getfattr`/`getfacl` between the two `lstat`s (an unequal pair makes the inspection incomplete, which refuses the replacement). Both `lstat`s carry the hard link count in the same `stat` call (`%F|%a|%u|%g|%s|%d|%i|%y|%z|%h`): the entry must be owned by a trusted principal and a regular file must have exactly one link on both. The first must also equal the `lstat` the entry gate passed for this path while handling this resource (the gate records it; the record is dropped at the first mutation and at the start and end of every resource, and a read without a record runs the gate first): an entry renamed or hard-linked in after the gate is refused with "<path> changed after it was checked (in a directory other accounts can write to); nothing is read", before anything is read.

Content in D is never shown. The entry gate cannot tell a file Sinter wrote from a trusted principal's file that another account renamed into the managed name (from D itself, or from any other directory on the same file system it can write to without the sticky bit): both are a root file with one link. So, for every path directly in D (listed, and for audit any accepted writable direct parent), whatever the resource's sensitivity: plan shows a content change as a summary only (current "<n> bytes, content differs (not shown)", desired "<m> bytes") with the note "content diff not shown: the file is in a directory other accounts can write to, where the existing file may be one another account put there", and the existing bytes are never read for a diff; apply results never carried content; the audit of `file_merge` does not show the current value of a key ("[not shown: …]"), and audit shows no content otherwise. In plan, the digest of a `file_merge` in D is the digest of the one read the edit was computed from (no second read); apply reads again, which is its check that the file still holds those bytes.

`file_merge` in D keeps the existing content, which may be such a planted file. When the file exists, a publication that would let more principals read the result than can read the existing file is refused, in plan and in apply with the same message ("… file_merge keeps its content and does not make it readable by more accounts than the existing file: …"): a declared `mode` with a read bit (owner, group or other) the existing mode lacks, or a declared `owner` or `group` other than the existing one. Unset fields keep the existing values, so a recipe without metadata, with the existing values or with a narrower mode is allowed. When the file does not exist, the managed part is the whole content and the declared metadata applies. Consequently an existing file in D larger than 256 KiB (`PARTIAL_EDIT_MAX_BYTES`) cannot be compared and is refused in plan and apply. A walk that accepted D records it for the rest of the run; a listed directory that nobody else can write to is not affected.

Recording. Every result that used the exception carries the note "parent D is writable by other accounts; allowed by allow_writable_parents" in plan and apply, text and JSON, also for a sensitive resource (D is a static recipe value; the refusal messages of a sensitive resource withhold the path of the entry as before). Publication in D removes its own empty staging directory: the run is as root, so the staging directory carries the group G, and the script removes the one entry with its name, owner, group G and inode (§23.5 "Cleanup", with the reasons it is safe there). A staging directory another account renamed away, filled or replaced is left, and the result carries the existing note "the empty staging directory … was left in place" (the publication stands). Nothing that is not the script's own staging directory is removed, except, in the race of §23.5 (c), an empty directory directly in D that another account put at that name between `find`'s checks and the removal.

Residual risk, accepted by listing D: any account that can write to D can replace, rename or remove the file after Sinter wrote it, can take a name first (the exclusive publication then fails), and can read what the file's mode lets it read. It can also rename into D, under a managed name, any trusted principal's file with one link that it can reach on the same file system without the sticky bit (D's own entries included): Sinter then reads that file for the digest and, for `file`/`template`, replaces it; it never shows its content, and `file_merge` republishes it only to the readers it already had. What plan and audit report about such a file (changed or unchanged, and for `file_merge` the line number or the count of a key that makes a refusal) still tells whether it contains the line, block or value the recipe declares; the recipe's own declaration is not secret, but whoever reads Sinter's output learns that one fact about the planted file. Sinter's guarantee is only that root does not write, change, follow a link to or remove anything outside D because of D, never shows (or makes more widely readable) the content of an entry found in D, and that what it published was the declared content when it was published. The detection of a swapped entry relies on rename, link and unlink updating the ctime of the inode (Linux does on ext4, XFS, Btrfs and tmpfs; not verified on a real host by this implementation).

63.3 Audit of a path whose parent others can write to

Audit used to report such a path as an error. When the only reason the walk refuses is a group- or other-writable direct parent (listed or not: every other condition of 63.2 except "the run is as root" and the resource type holds), audit observes it without following anything:

- the entry's `lstat` is the entry gate's (§23.4, with the additions of 63.2); a symbolic link, another type, an untrusted owner or a regular file with several hard links is an error;
- the content of a regular file of at most 256 KiB is read with the fixed argv `/usr/bin/dd if=<path> iflag=nofollow,nonblock bs=262145 count=1 status=none`, between two `lstat`s that must agree and carry one link and a trusted owner, the first equal to the entry gate's (63.2 "Reads in D"); the number of bytes read must equal the size; the digest is compared on the controller and the content is never shown (audit never shows content; for `file_merge` the observed value of a key is "[not shown: …]");
- the same read serves `template` and `file_merge` (`audit_partial_read`); `directory` uses the `lstat` only.

The result is compliant or drift exactly as for any path, with the note "parent D is writable by other accounts: observed without following links; Sinter refuses to change this path unless allow_writable_parents lists D" (for a listed D: "…; allowed by allow_writable_parents for publishing"). Everything else stays an error: a writable ancestor higher up, a symbolic link or other file type in the parents, an untrusted owner of D, D inside another account's tree, an entry that is a link or has several hard links, a failed or truncated read, a change between the two `lstat`s, a size over the limit. A missing direct parent below trusted ancestors is still absence (drift for `state: present`). Plan is not relaxed by this section: a change in an unlisted writable directory is refused exactly as before. Audit dispatches no mutation.

63.4 Not verified on a real host

Exercised against the scripted target only. Assumed and to be measured on Ubuntu 24.04/26.04 and Rocky Linux 9/10:

- the staging script as root in a directory of mode 0777 without the sticky bit (stage, `publish new`, `publish replace`, the removal of its staging directory and a renamed one left); in particular GNU find's `-mindepth 1 -name -type d -user 0 -gid G -inum N -empty -delete` on each supported findutils (and uutils on Ubuntu 26.04, if `find` is uutils there), that `-delete` removes the name with unlinkat(AT_REMOVEDIR) and nothing else, and that `stat -L -c %h /proc/self/fd/5` reports 0 for a removed directory held open, on ext4, XFS, Btrfs and tmpfs (`tests/fs2_script_real.rs` covers these when it runs as root on Linux; the stand-in harness `tests/fs2_stage_cleanup_script.rs` covers the script's own decisions only);
- `[[:cntrl:]]` in a `case` pattern of dash and bash, which keeps a renamed name with a control character out of the cleanup line (covered by the stand-in harness under the shell `/bin/sh` of the machine that runs it);
- `dd iflag=nofollow,nonblock` fails on a symbolic link (ELOOP), does not block on a FIFO, and reads a regular file of up to 256 KiB in one `read` of `bs=262145`;
- rename(2), link(2) and unlink(2) update the ctime that `stat %z` reports on each supported file system;
- the ten-field record of `stat -c '%F|%a|%u|%g|%s|%d|%i|%y|%z|%h'` (the bracket of 63.2 "Reads in D") on each supported coreutils (and uutils on Ubuntu 26.04).

64. Future tunnel extensions (recorded 2026-11-26; NOT DESIGNED FOR IMPLEMENTATION)

Changes proposed through the tunnel and the execution of approved changes are ADR 0003 (W1, W2); its §8 lists the requirements a later design must answer and what changed since (the approval primitive of §43.4 is released in v1.15.0). The MCP Skills extension is recorded in ADR 0002 §19: what the specification says, what is unknown about ChatGPT and the tunnel, and the points a design must settle. Neither is implemented, versioned or ordered; the read-only MCP boundary (§41, §38.12) is unchanged.

65. `sinter secrets keygen` (age identity generation; released in v1.16.0)

65.1 Purpose. Prepare keys, encrypt and decrypt with Sinter alone: the identity `encrypt -r`/`recipients.txt` and `decrypt -i` use no longer needs the external `age-keygen`. No cryptography of its own: the key is `age::x25519::Identity::generate()` through `secrets::generate_identity`, protection is `secrets::protect_identity` (an ordinary age scrypt file, the protected identity `decrypt` already reads), and `-y` parses with the same `Keys::add_identity_file` as `decrypt`.

65.2 Syntax. `sinter secrets keygen -o OUT [--passphrase]` and `sinter secrets keygen -y IDENTITY` (`-` = stdin). `-y` excludes `-o` and `--passphrase` (exit 2). No `--force`, no long form of `-y`.

65.3 Generation. The file is age-keygen's format: `# created: <RFC 3339 UTC>`, `# public key: age1...`, `AGE-SECRET-KEY-1...`, each line ending in `\n`; with `--passphrase` that text is the plaintext of an age passphrase file (work factor and 12-character minimum of `encrypt --passphrase`; typed twice on `/dev/tty`, never argv, environment or stdin; no terminal is exit 2 before anything is generated). stderr gets `Public key: age1...` (as age-keygen with `-o`) and a `sinter:` note; stdout gets nothing.

65.4 Output rules (all exit 2 before any prompt or key generation, and nothing is created):
- `-o` is required, and `-o -` is refused. Unlike age-keygen, a private key is never written to stdout, not even to a pipe: a shell redirection creates the file with the umask's mode (usually 0644) and can truncate an existing key, which defeats the two guarantees below. `decrypt` streams plaintext to stdout because it is transient; an identity is a long-lived credential and belongs in a file Sinter creates.
- The file is created 0600 from the start (exclusive temporary file next to it, synced, then hard-linked to the final name, which fails if the name exists: `write_atomic` of the other subcommands, without replacement). An existing entry of any kind is refused, and a final symbolic link (dangling or not) is refused, both before prompting and again atomically at publication.
- No `--force`: `encrypt --force` replaces an age file whose content is reproducible from its plaintext; a replaced identity loses every secret encrypted to it. Remove an unused key yourself first.
- The output's directory (symbolic links resolved) must exist, be owned by the user or root and not be writable by group or others (the rule of `sinter serve init`); in such a directory another account could rename or replace the key after its creation. Nothing is created in a missing directory.
- Warnings only (stderr): a plaintext key whose name ends in `.age`, and a plaintext key inside a git work tree (it must never be committed; `decrypt` never uses one found there automatically).

65.5 `-y`. Each identity of the file, in order, gives one recipient line on stdout; `#` comments, blank lines and CRLF are skipped as in `decrypt`. A file is read as `decrypt -i` reads it: a final symbolic link is followed but the target must be a regular file of at most 1 MiB; a plaintext identity must be mode `0600` or stricter and owned by the user; an age file must be a passphrase file, unlocked with a terminal passphrase (`Passphrase for ...:`), and a recipient-encrypted file is refused. `-` reads stdin (not a terminal; at most 1 MiB; no mode check applies). Any malformed line, a recipient (`age1...`) line, a plugin identity, no identity at all, invalid UTF-8 refuses the whole input (exit 2) with the fixed message `no valid age identity was found`, and more than 64 identities with `too many identities were given`: no line is echoed. A path that looks like key material is refused unread.

65.6 Secrecy. The private key and the passphrase appear in no output, error, note or `Debug` form; buffers holding them are `Zeroizing`, pre-sized; the process is hardened (`harden_process`) before a key exists. Only recipients (public) are printed.

65.7 MCP. Not an MCP tool, not reachable through `sinter serve` or the tunnel; the read-only MCP boundary (§41) is unchanged (tested: no tool name mentions a key or secret).

65.8 Verification. Library and binary tests (`tests/secrets_keygen.rs`) with synthetic keys only: format, mode, `-y` = printed key, encrypt/decrypt round trip (also through a `recipients.txt` made from `-y`), the passphrase variant on a real pseudo-terminal, every refusal above. Format interop is checked with the age crate's own parser (`age::x25519::Identity::from_str`); a cross-check against the `age`/`age-keygen` binaries was NOT performed (not installed on the development machine).

66. Future: strengthening the Resource Plugin platform (recorded 2026-11-27, Owner direction; NOT DESIGNED FOR IMPLEMENTATION)

A direction, not a design: nothing here is scheduled, specified or implemented, no version number is fixed, and no recipe, CLI, output, plugin or MCP contract changes. It sits beside the other recorded futures (§1.4 Resource Plugin candidates and FR-025/FR-067, §58 `kernel_args`/`grub`, §64 tunnel W1/W2 and MCP Skills in ADR 0002 §19), which stay as recorded.

66.1 Division of work. Basic OS configuration stays with built-in (native) resources. Middleware-specific configuration is to be served by Resource Plugins first, so that Core does not accumulate product-specific code.

66.2 Proving products. Four products are to drive a general plugin platform: Samba, Apache HTTP Server, Nginx and MariaDB. Through them the following common capabilities are to be examined (each one a question for a later design, not a promise):

- INI-style configuration (sections, keys, repeated keys); hierarchical configuration blocks (Apache `<Directory>`/`<VirtualHost>`, Nginx `server`/`location`);
- keeping unmanaged settings, partial update of a declared part, syntax validation by the product's own checker before publication, atomic update;
- observing state and turning it into structured data; comparing state; typed change operations;
- state management through SQL or similar interfaces only in a safe, typed form (MariaDB users, grants, databases);
- handler integration (reload/restart after a validated change), backup and recovery, secret protection, absorbing OS differences (paths, unit names, package names);
- tools to develop and verify a plugin.

66.3 Generality target. A fifth product (for example Squid) is to be added as a plugin without changing Sinter's Rust code; that is the measure of whether the platform is general.

66.4 Constraints that any later design must keep. The safety of the existing plugin platform (§38: data-only plugins, fixed observation and mutation forms, the trust file) and the read-only MCP boundary (§41) are not weakened. The platform must not become a general execution mechanism: no arbitrary shell, no arbitrary SQL, no privilege escalation, no unrestricted file access. Product-specific logic is not to be embedded in Core in bulk. Any design needs its own Owner approval, independent audit and real-host acceptance.

66.5 Status (2026-12-06, Owner instruction 2026-12-06 #4 §2). v1.18.0 implements part of this direction for first-party plugins: plugin file format 2, the managed publication pipeline and the Nginx and Apache plugins (§38.17–§38.20, ADR 0008). The Samba and MariaDB plugins, `config.directive`, the Squid plugin and the Caddy plugin are not implemented and not part of v1.18.0; their designs (`docs/design/v1.18.0/samba-plugin.md`, `squid-config-directive.md`, `caddy-plugin.md`) are kept for a later minor release. The generality target of §66.3 is not reached.

67. Next development line (v1.17.0 working name): design pointer (recorded 2026-11-30; DESIGN ONLY, NOT IMPLEMENTED)

67.1 The overall design, roadmap, scope split and Owner decisions are in `docs/design/v1.17.0/README.md`. Decisions are recorded in ADR 0004 (MCP 2026-07-28 dual-era, MCP Skills, external Skills registry), ADR 0005 (tunnel apply: proposals and approved execution; refines ADR 0003 §5.2 and answers its §8.2 open items) and ADR 0006 (API providers; AWS provider with an emulator-only boundary). The Resource Plugin foundation (§66) is designed in `docs/design/v1.17.0/resource-plugin-foundation.md`.

67.2 (State before v1.17.0; superseded where §68, §69 and the v1.18.0 sections say otherwise.) Until those phases are approved and implemented, §38, §41, §43 and §64 describe the product as it is: `sinter mcp` answers `2025-03-26` with eight read-only tools, no apply is reachable through MCP or the tunnel, plugins are limited to compiled-in catalogs, and Sinter contains no cloud provider.

68. Tunnel apply W1 + W2 (v1.17.0 Phase 2; IMPLEMENTED, released in v1.17.0)

68.1 ADR 0005 is implemented on the v1.17.0 development line: `sinter mcp --profile operate` (request-only tools, default off, only as the `sinter-mcp` account), the approver CLI (`sinter approve --show/--sign/--cosign/--list`, `ssh-keygen -Y sign`, namespace `sinter-approval@1`), `sinter runner` (Linux with systemd; claim before contact, all-or-nothing read-only re-plan, exact-set apply), `sinter runs` (list, show, signed cancel, ledger head) and `sinter runner init`. Approvals are SSH signatures only; digest v2 is unkeyed SHA-256; the HMAC primitive of §43.4 and its store are unchanged and not accepted by the runner. Implementation notes and interpretations: ADR 0005 §12; operations: `docs/design/v1.17.0/tunnel-apply-operations.md`.

68.2 What did not change: `sinter mcp` without `--profile operate` serves exactly the eight read-only tools on both protocol eras; `sinter serve` passes the profile only with `[operate] enabled = true`, otherwise its MCP command is byte-identical; `sinter apply`, `plan --approval-request`, `sinter approve <request>` and `apply --approval` behave as before. The engine gains two hooks used only by the runner (§68.3).

68.3 Engine hooks. `Engine::with_stop(StopControl)`: in apply, a raised stop is checked before each resource and again right after it is announced; the resource is then reported blocked and never runs; handlers of applied changes and the manager synchronization still run unless `skip_handlers` is set. `RiskContext::expect_host_key`: a host key other than the approved one stops the run before anything else happens on the target. Both are `None` for every other caller.

68.4 Since v1.17.0 this section describes the released product; §64 and §67.2 record the state before v1.17.0.

69. SSH observation batching for plan and audit (v1.17.0 performance S1; IMPLEMENTED, released in v1.17.0)

69.1 Read-only runs over SSH (`sinter plan`, `sinter audit`, the MCP host plan/audit tools) run the first fixed read-only query of package, service, user, group and sysctl resources, the `lstat` of path resources (after the walk of their directory opened it as the invocation's own identity) and `test -x` once per program, as framed batches inside one remote `/bin/sh` call. Each item is the unchanged command of the resource, its output is rebuilt exactly and consumed once by the identical request; the existing interpretation decides. Any anomaly of a batch falls back to the ordinary per-resource command. Design, safety properties, tests and measurements: `docs/design/v1.17.0/ssh-observation-batching.md`.

69.2 Never batched: apply (all of it, including pre-mutation checks, TOCTOU re-checks, backup and restore), local targets, sensitive or conditional resources, the runner's re-plan of an approved Tunnel apply and the re-observation of `apply --approval`. `SINTER_OBSERVATION_BATCH=0` turns batching off.

70. `ini_file` resource: chosen keys of an INI-style file (v1.19.0 batch 1)

IMPLEMENTED on the v1.19.0 development line, not released, not independently audited; tested against the scripted target only (V19-UX-09a). Design: `docs/design/v1.19.0/ini-dnf-batch1.md` §1–§3; user reference `reference/resources/ini_file`. Owner decisions OD-B2-1 to OD-B2-5 (type name and syntax, MCP and tunnel, the credential-name heuristic, deferred INI features) are open.

70.1 Fields. `path` (static, absolute), `create` (default false: a missing file is refused), `create_sections` (default false: a missing section of an existing file is refused when a present key needs it), `owner` / `group` / `mode` (as `file_merge`: unset keeps the existing value), and `settings`: 1–256 entries in declared order, each `{section, key, value}` (state `present`, the default) or `{section, key, state: absent}` (removes the key and its continuation lines). `section`, `key`, `state`, `create` and `create_sections` are literal; `value` may use variables and is checked again once evaluated: a one-line string, may be empty, no leading or trailing space, no control character (tab included), no U+0085, U+2028, U+2029 or bidirectional control, at most 4096 bytes. Section `[A-Za-z0-9_.:@+ -]{1,64}` without leading or trailing space; key `[A-Za-z0-9_.-]{1,128}`. A duplicate `(section, key)` is refused.

70.2 Decision. Every managed section is read with the strict reader of `dnf_repository` (`src/inifile.rs`, unchanged parsing rules, plus a letter-case twin of a managed key is refused); drift is computed per managed key; the edit is made section by section, keeping ` = ` or `=` as the section writes it; the new text is read back strictly and must hold every managed key in its declared state before anything is written. Unmanaged sections, comments, other keys and their order are kept byte for byte and are not validated. Publication, metadata and audit reuse the partial-edit path of `file_merge` and `dnf_repository` (no symbolic link, one hard link, size bound, content re-check by SHA-256, atomic replacement). Plan, apply and audit report the same drift keys.

70.3 Ownership and refusals. `ini_file` owns its whole path: a second `ini_file`, `file`, `template`, `directory`, `link`, `systemd_timer`, `sysctl`, `file_merge` or a native type's own file on the same path is a load-time error in either order. Until v1.22.0, DNF/RPM configuration (the trees `file_merge` protected) and NetworkManager (`/etc/NetworkManager`, `/usr/lib/NetworkManager`) were refused; v1.22.0 removed both path rules (GS-02, GS-03): they are ordinary partial edits, and in DNF files the content rule `package-trust` decides at plan and apply, with the same `src/inifile.rs` reader as the edit (§50.6, §1.6). `dnf_repository` and `nm_connection` stay the recommended types. A directory other accounts can write to is refused, also with the allowance `writable-parent` (whole files only). MCP refuses the type (audit would disclose current values) and the tunnel always refuses it in v1.19.0.

70.4 Display and secrets. Only managed keys are shown (`[section] key: observed` / `desired`). The whole display is redacted when the resource is sensitive, when the file before or after holds credentials, or when a managed key name looks like a credential (`pass`, `secret`, `token`, `credential`, `apikey`, `api_key`, `private`, `auth`, `user`, `username`). Refusals name rules, line numbers, path, section and key, never content.

70.5 Limits. Not supported: keys outside a section, repeated sections selected by key values (WireGuard `[Peer]`), repeated keys (systemd units), list edits, section removal, indented keys (Samba), valueless options and `!include` (MariaDB), per-format quoting rules.

70.6 NOT VERIFIED on a real host: that the SELinux label is kept on replacement (the scripted stage ignores extended attributes; the shared publication path preserves `security.selinux`), and how MariaDB, Samba and applications parse an edited file.

71. `selinux_boolean` resource and `nm_connection` `mtu` / `zone` (v1.22.0 Phase 2-B, track R2)

IMPLEMENTED on the v1.22.0 development line, not released, not independently audited; tested against the scripted target only. Origin: Phase 2-A gap candidates V1220-P2A-14 / -16 and competitive register C-014 / C-015. User reference: `reference/resources/selinux_boolean`, `reference/resources/nm_connection`.

71.1 Core type, not a Resource Plugin. The SELinux candidate in §1.4 was weighed against §38. A data-only plugin can express the running value (`getsebool -- NAME`, a stdout map) but not the persistent value: `semanage boolean -l` prints the whole table with no per-name selection and is not always installed, and a plugin cannot read the policy store file. A plugin also has no literal-boolean field kind, would run two mutations (and two policy rebuilds) for the runtime and permanent facets where one `setsebool -P` sets both, and cannot give the dedicated refusals for a host without SELinux, SELinux disabled and an unknown boolean. The type therefore follows the built-in pattern of `sysctl` / `kernel_module` (runtime plus persistent), like `tuned` and `crypto_policy` before it. `semanage port` and `semanage fcontext` (`selinux_port`, `selinux_fcontext`) are not part of this change (policy-store cost, labelling side effects); v1.25.0 adds them (§76).

71.2 `selinux_boolean`. Fields `name` (static, `[A-Za-z][A-Za-z0-9_]*`, at most 128 bytes, one resource per name), `value` and `persist` (literal booleans; `persist` defaults to true). Precheck: `getenforce` present and Enforcing or Permissive; otherwise an error naming the reason. Running value: `getsebool -a`, strict lines `NAME --> on|off [pending: on|off]`; an absent name is an error (old aliases are refused). Persistent value (only with `persist`): `SELINUXTYPE` from `/etc/selinux/config`, a non-default `store-root` in `/etc/selinux/semanage.conf` refused, then `NAME=0|1` from `/var/lib/selinux/<type>/active/booleans.local`. Only the local customization is compared; the policy default is not read, so a boolean without one is different once. Change: `setsebool [-P] NAME on|off` (300 s with `-P`, 60 s without), as root; both values are observed again and decide the result. Refused through MCP manifests and the tunnel (`MCP_REFUSED_TYPES`, `ALWAYS_REFUSED`, class high) until it has its own review.

71.3 `nm_connection` `mtu` (`802-3-ethernet.mtu`, 68–65535) and `zone` (`connection.zone`, a firewalld zone name or `""`). They are added to the profile read only when declared, so the measured read form (`PROFILE_FIELDS`), the observed summary and the change digest of every recipe without them are unchanged. §45's rule already makes every change of a management-interface profile `Affects`, so a change of either there needs an approval and `active: true` and runs inside the checkpoint; no new risk rule was needed. `zone` overlaps with the firewalld plugin's `firewalld.interface`; declaring both for one interface is the operator's responsibility (not detected).

71.4 NOT VERIFIED on a real host: the output and exit codes of `getenforce`, `getsebool -a` and `setsebool` on EL 9 / 10; the format, path and permissions of `booleans.local`; whether `setsebool -P` writes a local customization when the value equals the policy default; how long `setsebool -P` takes; the refusal on Ubuntu; how `nmcli` prints an automatic MTU (assumed `auto`) and an empty zone, and whether asking `802-3-ethernet.mtu` of a non-Ethernet profile fails; a checkpoint rollback of an MTU or zone change on a real management interface.

72. Running-state checks of audit and detail levels (v1.23.0 Phase 2)

IMPLEMENTED on the v1.23.0 development line, not released, not independently audited. Owner decisions 2026-12-24: exit 7 for an abnormal running state, told apart from drift; two detail levels.

72.1 Declaration. `checks:` is a top-level map (name to check) of the entry recipe only, at most 64. The types are closed: `port`, `process`, `mount`, `interface`, `dns`, `tcp`, `http`; none runs a command. Values are static (variables, no facts or registers) and never sensitive, because an audit shows them. plan and apply parse and resolve the declaration and do nothing else with it; it is not part of what an approval binds, since it changes nothing. An MCP or Tunnel recipe with `checks` is refused: no profile says where a caller may look or connect.

72.2 Observation. Every check uses fixed argument lists through one read-only channel of the target (`check_observe`), which refuses any other program or form: `ss -H -l -n -p -t|-u`; `systemctl show --property=<fixed> -- <unit>`; `cat -- /proc/<pid>/cgroup`; `readlink -e`; `find /proc` for the program of each process (never arguments or environments); `ip -j addr show`; `head` of `/proc/self/mountinfo`; and under `timeout`: `getent ahosts`, one fixed bash text that opens a TCP connection and sends nothing, and one curl GET (`-q`, no proxy, no redirect, certificates verified, body to `/dev/null`). One attempt each; `timeout_seconds` 1 to 60; no check starts after 180 seconds.

72.3 Results. `PASS`, `UNHEALTHY` (established to be otherwise), `NOT_CONFIRMED` (could not be established) and `ERROR` (the observation could not be made at all, like a lost connection; it counts as an observation error, exit 6). `UNHEALTHY` needs an observation that worked and says so: that something is missing is concluded only from a whole answer without it. So `interface` reads one list of every interface, and a result other than `PASS` is confirmed by a second look; `port` does not trust an empty list with an error message; `process` needs every process readable (ended ones and kernel threads aside); `mount` reads the options of the mount and of its file system; a program that was killed is no timeout. They are not resources: the resource summary keeps its meaning, a `checks:` line and the JSON keys `checks` and `check_summary` are added only when there is a result, and `status` gains `unhealthy` for a report without drift or error. Exit: 6 over 7 (drift or unhealthy) over 8 (strict: not auditable or not confirmed) over 0. A timeout or refusal of a declared destination is `UNHEALTHY`; a missing program, missing permission or unreadable answer is `NOT_CONFIRMED`. A listener held by systemd for a unit started on demand is `NOT_CONFIRMED`. A service owns a listener when each holding process is in the unit's control group.

72.4 A file newer than its service (FR-038). For each `service` handler notified by a `file`, `template`, `file_merge` or `ini_file` that this audit observed, the file's modification time is compared with `ActiveEnterTimestamp` (restart) or `StateChangeTimestamp` (reload, which systemd records) of the active unit. A newer file is `NOT_CONFIRMED <service> [loaded_config]`. It is never `UNHEALTHY`, because a process may have been told without systemd, and its absence is no proof, because of included files outside the recipe, changes within one second and reloads that the program refused. Only `nginx.site` and `apache.vhost` establish the loaded state. It never makes apply run a handler; what does is the record of §74 (v1.25.0), which audit reports as `NOT_CONFIRMED <handler> [owed_handler]` with exit 8 (§74.5a).

72.4a The SELinux type (v1.25.0). On a host with labels the type of every managed path that exists is compared with the policy (`stat -c %C`, `matchpathcon -n`, one command each for all paths). A difference is `NOT_CONFIRMED <path> [selinux_type]` with `declared: false`, exit 0, 8 under strict. It is a finding and no drift, because a type can be set on purpose and the recipe declares none, and no mere note, because a page that nobody can read must not look fine. With `selinux_relabel: true` the resource declares the type of the policy and a difference stays its drift. A comparison that failed is a finding too. PASS of a resource, this finding and a declared `http` check answer three different questions; none stands for another.

72.5 Detail levels (Owner decision 2026-12-24; permanent). No option: the previous text for resources; a check that passed is only counted, and drift, `UNHEALTHY`, `NOT_CONFIRMED` and `ERROR` show expected, observed and the reason. `--detail` (`-d`): one line per result. `--full-detail` (`-dd`): a block with expected, observed and evidence. The fuller one wins when several are given; `--detail --detail` is `-dd`. The report is made once and rendered: the levels cannot differ in what is checked, in the verdict or in the exit code. `--verbose` keeps its meaning in `audit`. Sensitive resources show their id only; JSON has no levels.

72.5a The same levels for `plan` and `apply` (v1.24.0, Owner decision 2026-12-25; permanent). `-d`/`--detail` and `-dd`/`--full-detail` as in §72.5; for these two commands `--verbose` (and `verbose: true` in the project file) means `-dd`, and an option on the command line wins over the project file. The level is applied when the finished report is printed: it never reaches the engine, so observations, decisions, operations and their order, exit codes, JSON and stderr are the same at each level. It is never chosen from whether stdout is a terminal.

- No option: which host, which resource, what happened or will happen, and everything a reader must not miss. One header per execution with the host; `STATUS  id [type]` per resource, with the reason unless the state is `ok`, `skip` or `guard` (a resource blocked by the failure above does not repeat that failure's reason); `needs root`; files left on the target; public warnings; used allowances; a package install that removes packages or changes the version of others, that differs from its prediction, or whose effect is not known after an apply; a missing target program; `--install-weak-deps` where it does not apply; handlers that ran, and handlers an apply left out; a manager reload that did not succeed; the partial-run block (§40.8) and the `vars:` digest line; choices Sinter made itself (an inventory, recipe or target it found); a recipe that runs on no host; executions that failed or did not run; the closing summary. Backups are one line of counts, shown when something is planned, copied or updated, and the whole `BACKUP SUMMARY` when an entry failed or was not reached.
- `-d` adds: the reason of every resource, the difference (before and after), target facts, install options, all package effects, pending handlers of a plan, all manager reloads, backup source and destination except of unchanged, absent and skipped entries, the settings in effect (`config:`, `recipe:`, `inventory:`, `vars:`, `defaults:`, `backup store:`), the target resolution table and the full execution table.
- `-dd` adds: known/unknown and the disposition, every note, every backup entry and the `BACKUP SUMMARY`, and the `summary:` and `status:` lines of each execution. It holds every line of the text output of v1.23.0.

When the normal output left something out, the run ends with one line, `details: -d, -dd`. Redaction happens before the level is applied and is the same at each. The levels of `audit` are unchanged.

72.6 JUnit XML (Owner instruction 2026-12-25). `sinter audit --format junit` writes the run as JUnit XML for CI systems; `plan`, `apply`, `validate` and a project file's `defaults.format` refuse it. It is written from the JSON documents of the run and from nothing else (`src/junit.rs`), so it cannot judge, observe or disclose anything JSON does not. A suite is one recipe on one host, a case one resource or check: compliant and `PASS` succeed; `DRIFT` and `UNHEALTHY` are `failure`; `ERROR`, a host that was not audited and any status the writer does not know are `error`; `NOT_AUDITABLE` and `NOT_CONFIRMED` are `skipped`, under `--audit-policy strict` `failure`; `NOT_APPLICABLE` is `skipped`. The exit code is that of the other formats. A run that ends with an error before any host still writes one `error` case, so that no failure looks like an empty, green result (option errors of the command line parser excepted). No time is written, because none is measured per result. Control characters appear escaped. Elements and attributes are those of `junit-10.xsd`, the schema of Jenkins' xunit plugin (which has no `skipped` on the root). Scheduling, notification and CI plugins stay outside Sinter.

73. The lock of an apply on its target (v1.25.0)

Design, limits and what is not solved: `docs/design/v1.24.0/apply-lock.md`. This section holds the contract.

73.1 `sinter apply` and the operate runner (also for requests over MCP and the tunnel) take one lock on the target before they read its facts (with an approval: right after the host was found to be that of the re-plan) and hold it until the last command of the run, handlers included. Each recipe of a bundle takes and releases it for itself. `sinter backup restore` takes it after the answer and before its first change, chooses the newest copy again under it, and releases it at its end. Plan, audit and `backup list` take none. Applies to different hosts are independent.

73.2 A fixed script (§20) holds `flock` on a file: for root `/run/sinter-apply/apply.lock`, for an ordinary account a file in `~/.sinter-apply`. An ordinary account's apply is refused as a rule while root's is active or its end is unknown; root's is never held up by an ordinary account's (Owner ruling: an ordinary account must not be able to hinder root's configuration management).

73.2a The lock is not complete mutual exclusion. Root and root exclude each other, and so does the same ordinary account itself. A root run that starts while an ordinary account's is active is not excluded; different ordinary accounts do not exclude each other; Sinter up to v1.24.0 is not detected in either direction; other tools and manual work are not excluded. `sinter apply --help`, the CLI reference and the Skill say this in the same words (`applylock::LIMITS`, `tests/host_lock_statement.rs`), and no text may promise more.

73.3 A free lock is not proof that the run before has ended: a command can outlive its connection. The controller announces each command that may change something before it starts and tells its end; one that only reads is not announced, since it can outlive the run without harm. A run that is cut off during a command, or that does not know how a command ended, leaves a record. The next apply goes on only with proof that nothing of that run is left (restart of the host or container, end of its login session, no process left in its local process groups). Elapsed time is never a proof.

73.4 Refusals, before anything is changed, exit 3, with `error.code` in JSON: `host_lock_busy`, `host_lock_unfinished`, `host_lock_unavailable`, `host_lock_unsafe`. `--host-lock-wait SECONDS` waits for a busy lock only. `--allow-no-host-lock` (terminal only) lets one run go on where the target cannot give a lock, and only then; the run says so. An approval that meets a refusal is spent.

73.5 A run whose lock is lost, or whose release is not confirmed, changes nothing more and ends indeterminate (exit 6, `host_lock_lost`). The lock is not taken again.

73.6 Not covered: what 73.2a names; work a command handed to another service. Handlers lost by an earlier run: §74.

74. Handlers that are owed (v1.25.0, FR-038)

74.1 Before an apply under the lock of §73 first changes a resource that notifies a `service`, `ca_trust` or `command` handler, it writes one entry per such handler on the target (`intent`). After the verified change the entry becomes `owed`, with the service's `InvocationID`. It is removed when the handler succeeded, or when nothing was changed. If `intent` cannot be written, or the disk reports that it did not take it (§24.6a), the resource is not changed and fails.

74.1a A handler that several resources of the recipe notify has one entry for all of them (v1.25.0 R2; for each 1,000 of them one). It names all their digests. It is written, and durable, before the first change of any of them, and stays `intent` as long as another of them can still be changed in the run: an `InvocationID` noted earlier could cancel the handler of a later change. It becomes `owed` after the last of them. Nothing of the order "entry durable, then change" is given up; what is saved is writing again what is on the host already.

74.2 The entries are files in `/var/lib/sinter/owed/` (root) or `~/.sinter-owed/host-<machine digest>/`, written by the fixed script `src/owed.sh` (§20's limited exception, pinned by digest). An entry holds the run id, the boot id, digests of the resource's and the handler's identity and of the handler's definition, its type and action, the state and the `InvocationID`; no path, unit, argument or content. Of a sensitive handler only type and action enter the digest. The entry never says what to run. An entry of an earlier definition of a handler is never overwritten: a later change writes its own beside it.

74.3 The next apply queues the handler of the present recipe when an entry exists, the resource (of an entry of several: one of those it names) is verified as declared or was changed by this run, the recipe still notifies that handler and its definition is the same. It is queued once, in declaration order, with the verification of §18. File times never cause this.

74.4 Only evidence that a running service has started since cancels a `service` handler: another boot id, or, for state `owed`, another `InvocationID`. What cannot be observed cancels nothing.

74.5 Entries this recipe cannot make up for are kept and reported. A record that cannot be read is reported as unknown; an apply that notifies such a handler then stops before any change (exit 3, `handlers_owed_unknown`). Where an ordinary account's host has no machine id, `--allow-no-host-lock` lets one run go on without a record; the run says so.

74.5a An owed handler never looks like a normal state. An apply that leaves one its recipe notifies owed since an earlier run (another definition, a skipped resource, a runner's approval, whose re-plan does not read the record) ends `apply_failed` (exit 5), although nothing else failed; an entry whose handler ran and only could not be removed is reported and does not count, nor does one that only another recipe can make up for, since it would keep that recipe of a bundle from running. An audit with an `owed_handler` finding, unreadable records included, exits 8 with every policy (below 6 and 7) and is a JUnit failure; only `no-machine-id`, where no record can exist, keeps exit 0. A plan names it and exits 0 as for any change. A terminal apply with an approval older than the entry is refused before any change, because its re-plan lists the handler. No value of a closed JSON set was added.

74.6 A plan reads the entries and lists an owed handler in `handlers_pending`, which an approval binds. An owed handler that was not approved does not run and stays owed.

74.7 MCP, `sinter serve` and the operate runner's re-plan do not read the entries: their observations run no shell (`src/mcp_boundary_tests.rs`), and that boundary is unchanged. The runner's apply writes and removes entries like any other, and leaves an owed handler that its approval does not list.

74.8 No handler is promised to run exactly once. One can run again when a run is cut off, or its connection lost, while the handler runs or before its entry is removed: `reload`, `ca_trust` and `command`. A run with `--allow-no-host-lock` neither reads nor writes entries and says so.

75. `expires` of `user`: the expiry date of the account (v1.25.0, R1 track E)

75.1 `expires: YYYY-MM-DD | never | expired` declares field 8 of the shadow record (day number in UTC, as PAM compares it). It is the expiry of the account, not of the password. Read with `getent -s files shadow NAME` as root, the password field dropped; an unreadable record is an error, never "no change". Set with `chage -E <day|-1> -- NAME` as the last change of the account, then read again. Local accounts and the platforms of `password_locked` only. With `state: absent` or with `password_aging.expire_date` it is a load error. Under the expiry fence of `password_hash` the fence ends with this date.

75.2 A date is refused, in plan and apply, before any change and with no override: for uid 0, the executing account, the SSH login account and the caller of `sudo` in a local run; for the last usable administrator (checked in a local root run without `sudo`, the only case where no administrator is proven by the run itself); and when it is not in the future on the host's clock, unless the host already has it. `expires: expired` is the explicit way to end an account now. Removing an expiry is never refused by these rules.

75.2a `password_aging.expire_date` sets the same field and passes the same check, with and without `password_hash` (R2, Owner ruling on IA-R1-02): one function decides for both. So a past `expire_date` is refused with the hint to write `expires: expired`, and 0 or a day after 9999-12-31 is a load error. With `password_hash`, `password_aging` may leave `expire_date` out when `expires` is declared; restore-recipe writes that form for an account that had expired. Who remains as administrator is judged with everything this recipe declares for the account (and, in plan, what earlier recipes of the bundle change), a removed administrator group, and `last_change + max_days + inactive_days`, which PAM also treats as the end. The account of the run counts only while it stays usable itself. When the recipe removes an administrator group (or gives it a `gid` that is not certainly its present one), that account counts only if it is root, a member of an administrator group that stays, or a local account in none of the removed ones (its rights then come from elsewhere); an account of LDAP or SSSD does not count then, since the origin of its rights cannot be told. A group that apply has already removed in the same run is judged as it was, so plan and apply agree in either order. `max_days` with `inactive_days` that would end the last administrator at once is refused. Not guarded: a lock, shell, groups or removal of the last administrator, files, commands; accounts of LDAP or SSSD other than that of the run are not counted. Under `sudo sinter` on the host the caller is protected in every rule that protects the connection account.

75.3 Refused through the tunnel and in MCP manifests, as `password_locked` and `password_aging`: no MCP tool reads the shadow record. Design: `docs/design/v1.25.0/r1-features-accounts-selinux.md` §1.

76. `selinux_fcontext` and `selinux_port` (v1.25.0, R1 track E)

76.1 Two core types beside `selinux_boolean` (§71), for one local file context rule and one local port rule. They read `file_contexts.local` / `ports.local` of the policy store, the policy's own rules (`file_contexts`, `semanage port -l -n`) and the equivalences, as root, and change with `semanage fcontext|port -a|-m|-d`. Everything is read again afterwards; an exit code is never success.

76.2 A rule of the policy itself is never changed or removed. `semanage -a` covers it without an error (measured on Rocky Linux 9 and 10), so Sinter decides first: the same type is "as declared", another type for exactly the same target, or for any part of the port, is refused. For files the exact comparison is not enough: a local rule goes before every rule of the policy with a wildcard, whatever is more specific (measured; a local `/home/x(/.*)?` with a relabel ended key login). `selinux_cover` therefore compares the target with every rule of `file_contexts` and `file_contexts.homedirs`, on each plan, apply and audit of a `present` rule. Refused: a target that reaches a `.ssh` directory, `/etc/ssh`, `/etc/pam.d`, `/etc/security`, `/etc/systemd`, `/usr/lib/systemd` or `/boot`, or a whole tree of the operating system (at load); the home of a local account that can log in or has `.ssh`; and rules of another type for something in the target, with their number and an example. A `.` of the target is also read as any one character; an overlap that only this reading has is refused with the hint to write `\.`. A pattern that cannot be compared, and a policy file that cannot be read in full, refuse too. Rules for a name at any place (`/srv/([^/]*/)?ftp(/.*)?`) reach every directory of their tree and are only counted in a note; the same form for home directories (`/home/[^/]+/\.ssh(/.*)?`) refuses. No override. The default port ranges (`reserved_port_t`, `hi_reserved_port_t`, `unreserved_port_t`, `ephemeral_port_t`) are no conflict. Overlapping local ranges are refused. Over SSH a local `ssh_port_t` rule is neither removed nor changed.

76.3 `relabel: true` compares (`restorecon -R -x -n -v`) and corrects (`restorecon -R -x -v`) the fixed part of the target: at least two levels deep, not one of the large trees of the OS, no symlink, no link followed, no other file system. Sinter runs no `restorecon` on its own anywhere else.

76.4 No SELinux, SELinux disabled, an unreadable state and a missing tool are different errors, never "no change". Permissive is accepted and said. The mode is never changed. Refused through MCP and the tunnel. Design and measurements: `docs/design/v1.25.0/r1-features-accounts-selinux.md` §2.

77. Reading an external HTTPS API (v1.25.0, ADR 0012 Stage 2a)

77.1 Only a Sinter built with the cargo feature `api` has it; the feature is off by default and the released program is built without it. Without it the option `--api` is refused and nothing of this section is in the program or its dependency tree (`ureq`, `rustls` with `ring`, `webpki-roots`). There is no code that sends a changing request: `src/plugin/api/net.rs`, the only module that contacts anything, sends GET and nothing else. `apply --api` is refused. (77.9 is the one exception, in a build of its own.) MCP, `sinter serve`, the tunnel and the operate runner refuse an API plugin as before.

77.2 `validate`, `plan` and `audit` take `--api PROFILE` and a recipe with one external API plugin and resources with literal values; everything a host run would use (host, variables, `when`, handlers, checks, approvals) is refused, not ignored. The profile is `[api.NAME]` of `api.toml` in the configuration directory, read with the checks of the plugin root (owner, mode, no link). It names the plugin, the SHA-256 of the catalog whose reads the administrator attests, exactly the hosts and `bind` values of the plugin, and the age file of the token. Neither recipe, plugin, command line nor environment can name a host or a credential.

77.3 Order: recipe, plugin, profile and all values are checked; the token is decrypted into memory; the plugin's identity reads must answer as the profile says; then the resources are read. A failed identity ends the run (exit 3) before any resource. `validate` contacts nothing and does not open the token.

77.4 The connection (for an AWS Emulator see 77.7): TLS 1.2 or later with the built-in roots, or only those of the profile's `ca_file`; no option turns the check off. Every address of the name must be a public one, and the address that was checked is the one that is used. No proxy, no redirect, no compression, no cookie, one request per connection. Limits: 64 KiB of headers, 1 MiB of body, the operation's own time limit. The unit tests reach a mock on loopback through a field of the resolver that exists only under `cfg(test)`; no build of the program has such a switch.

77.5 A GET is repeated at most twice, after 1 and 2 seconds or a `Retry-After` of at most 30, and only when no connection was made or the answer was 429, 502, 503 or 504. When that is not enough, nothing more is asked in this run. An answer that contains the token, also URL-encoded, is dropped. No text of an answer reaches the output except the values of declared facets; for a `sensitive` resource not even those.

77.6 A resource is `no_difference` (`PASS`) only when every facet was read completely. An error, a list with a page missing, several matches or an element that was not asked for make it `not_determined` (`ERROR`): plan ends with exit 4, audit with 6. Differences: plan 0, audit 7. Absence is concluded only from what the catalog of the plugin declares: a status that it lists (for example 404), an error code of its `error_map`, a missing value with `absent_if_missing`, or a complete, empty list. A status outside 2xx is judged without its body, so a declared 404 is absence whoever in between sent it; a catalog must not declare one for a service that answers so when a permission is missing. The audit document is that of every audit with the key `api`; JUnit is written from it.

77.7 AWS Emulator. `auth.kind = "aws-sigv4"` exists only together with `emulator`, a literal IPv4 loopback address with a port and `http` or `https`; every name, every other address and every path is refused before the credential is opened. A client of its own connects to exactly this address: its resolver looks nothing up and gives back nothing else. The client for public hosts cannot sign, and the client for the emulator cannot send a bearer token, so an AWS signature cannot leave the machine and nothing here reaches AWS. Plain `http` is possible only there. The host of the plugin (`s3.REGION.amazonaws.com`) is a header and a part of the signature. The profile must name the account `000000000000`, which AWS gives to nobody, and the key id must begin with `EMULATOR`; a session token is refused. Before any resource `sts:GetCallerIdentity` is asked with `GET` and must answer with that account. Only the service `s3` is read.

77.8 SigV4 is computed for `GET` without a body, over all headers that are sent, anew for each attempt; HMAC is written on the `sha2` crate that Sinter has and is tested with RFC 4231 and with the examples that AWS publishes. XML answers are read by a reader that knows elements, text, the five named entities and one `xmlns`; a DTD, another entity, a comment, CDATA, an attribute, a prefix, a repeated element on the way to the value, more than 64 KiB, 16 levels or 2048 elements make the answer an error. An answer is `absent` only by an entry of the catalog for status and code; without a readable code it is `not_determined`. Where a service gives the same answer for "missing" and "not permitted" (SQS `QueueDoesNotExist`), a catalog must not map it to `absent`.

77.9 Writing to an AWS Emulator (cargo feature `api-emulator-write`, which includes `api`; off by default, no further dependency; docs/design/v1.25.0/r2-cloud.md). `src/plugin/api/write.rs` is the only code that sends anything but GET. Its sender is made from a literal loopback address, its resolver gives back that address and nothing else, and it sends three requests: `PUT /BUCKET`, `PUT /BUCKET?versioning=` and `DELETE /BUCKET`, where the bucket is a value that the recipe states in that resource. The client for public hosts still has no way to send anything but GET. The guards of 77.7 hold. `apply --api` needs `attest_writes`, the SHA-256 of the catalog, in the profile. It reads everything first; when one facet is not determined, nothing is written (exit 4). It shows each request and a digest over all of them, and asks in the approval mode of the command (a delete asks for a code where `confirm` would ask yes or no). One such apply runs at a time for an account of the controller. Directly before each write the state is read again: as declared, nothing is sent; not as in the plan, the run stops. A write is sent once, recorded in the approval ledger before and after, and followed by a read. Only the declared success with the declared state after it is `applied`. No connection, or a status and code of the catalog's `rejected`, is `failed` (exit 5). Everything else is `unknown` (exit 6): it is never repeated, and the run writes nothing more. A delete needs a type whose only facet wants the literal `absent`, `allow_delete = true` in the profile, and a bucket in which Sinter itself found no object, version, delete marker or unfinished upload, in the plan and again directly before the request. MCP, `sinter serve`, the tunnel and the runner refuse an API plugin in this build too.
